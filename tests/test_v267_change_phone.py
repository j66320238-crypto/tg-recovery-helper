"""v2.67: change one account's own phone number in two owner steps.

Offline only: no real account, bot token, session, chat or Telegram request.
The adapter and client below are local stand-ins; the request objects are the
real Telethon ones, so their shape is checked too.
"""
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

from telethon import errors, types

import bot
import owner_ops
import phone_change
from login_guard import LoginSession
from sessions import PasswordInfo
from storage import SafeError, Store

PASSWORD = "universal-pw-2468"
OLD = "+911234567890"
NEW = "+919876543210"
UID = 7777


def sent_code(hash_value="hash-1"):
    return types.auth.SentCode(type=types.auth.SentCodeTypeSms(length=5), phone_code_hash=hash_value,
                               next_type=types.auth.CodeTypeCall(), timeout=60)


def app_code(hash_value="hash-1"):
    """Telegram sent the code to the Telegram app on the account's other devices."""
    return types.auth.SentCode(type=types.auth.SentCodeTypeApp(length=5), phone_code_hash=hash_value,
                               next_type=types.auth.CodeTypeSms(), timeout=0)


def word_code(hash_value="hash-1"):
    """Telegram Premium can send the code as one word inside a longer SMS."""
    return types.auth.SentCode(type=types.auth.SentCodeTypeSmsWord(beginning="Telegram code:"),
                               phone_code_hash=hash_value, next_type=None, timeout=60)


def user(phone="919876543210", uid=UID):
    return types.User(id=uid, phone=phone, first_name="Owner")


def leaves(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from leaves(item)
    elif isinstance(value, list):
        for item in value:
            yield from leaves(item)
    else:
        yield value


class FakeClient:
    def __init__(self, adapter):
        self.adapter = adapter
        self.is_connected = True

    async def __call__(self, request):
        return await self.adapter.handle(request)

    async def connect(self):
        self.is_connected = True

    async def disconnect(self):
        self.is_connected = False


class FakeAdapter:
    """Telethon stand-in: answers the real request objects by class name."""

    library = "telethon"

    def __init__(self, *, created_at, has_password=False, send=None, confirm=None, fresh=None, password_ok=True,
                 check=None, resend=None):
        self.client = FakeClient(self)
        self.created_at = created_at
        self.has_password = has_password
        self.send_results = list(send) if send is not None else [sent_code()]
        self.confirm_results = list(confirm or [])
        self.resend_results = list(resend or [])
        self.fresh = fresh
        self.password_ok = password_ok
        self.check_results = list(check or [])
        self.requests = []
        self.passwords = []

    async def handle(self, request):
        name = type(request).__name__
        self.requests.append(request)
        if name == "SendChangePhoneCodeRequest":
            if not self.send_results:
                raise AssertionError("unexpected code request")
            item = self.send_results.pop(0)
        elif name == "ChangePhoneRequest":
            if not self.confirm_results:
                raise AssertionError("unexpected confirmation")
            item = self.confirm_results.pop(0)
        elif name == "ResendCodeRequest":
            if not self.resend_results:
                raise AssertionError("unexpected resend")
            item = self.resend_results.pop(0)
        elif name == "GetUsersRequest":
            return [] if self.fresh is None else [self.fresh]
        else:
            raise AssertionError(name)
        if isinstance(item, BaseException):
            raise item
        return item

    async def authorizations(self):
        return [LoginSession(11, self.created_at, True), LoginSession(12, self.created_at, False)]

    async def info(self):
        return PasswordInfo(has_password=self.has_password)

    async def check_password(self, password):
        self.passwords.append(password)
        if not self.has_password:
            raise SafeError("This account has no 2FA password, so a password cannot be checked.")
        if self.check_results:
            item = self.check_results.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item
        return self.password_ok

    def names(self):
        return [type(item).__name__ for item in self.requests]


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.a.store.update(account_user_id=UID, detected_user_id=UID, registered=True,
                            owner_phone=OLD, library="telethon",
                            session_name="sessions/fake.session", label="Account 24")
        self.now = int(time.time())
        self.previous = os.environ.get("OWNER_OPS_ONCE")

    async def asyncTearDown(self):
        if self.previous is None:
            os.environ.pop("OWNER_OPS_ONCE", None)
        else:
            os.environ["OWNER_OPS_ONCE"] = self.previous
        await self.rt.registry.close()
        self.temp.cleanup()

    def attach(self, adapter, uid=UID, phone="911234567890"):
        self.a.sessions.me = NS(id=uid, phone=phone)
        self.a.sessions.ensure = AsyncMock(return_value=adapter)
        return adapter

    def saved(self):
        return self.a.store.reload()

    def state(self):
        return phone_change.phone_change_state(self.saved())

    def notices(self):
        return self.rt.store.reload()["notices"]

    async def run_ops(self, spec):
        os.environ["OWNER_OPS_ONCE"] = json.dumps(spec)
        self.assertTrue(await owner_ops.run_one_shot_ops(self.rt))
        await owner_ops.drain()
        return self.rt.store.reload()["owner_ops_once"][spec["id"]]["results"]

    async def pending(self, **kwargs):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, **kwargs))
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertTrue(out["ok"], out)
        return adapter


class RequestTests(Base):
    async def test_the_code_is_requested_without_a_password_when_2fa_is_off(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400))
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertEqual((out["ok"], out["requested"], out["password_used"], out["has_password"]),
                         (True, True, False, False))
        self.assertNotIn("password_demanded", out)
        self.assertEqual((out["phone_tail"], out["other_devices"]), ("7890", 1))
        self.assertGreaterEqual(out["session_age_s"], 30 * 86400)
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
        self.assertEqual(adapter.requests[0].phone_number, NEW)
        self.assertEqual(type(adapter.requests[0].settings).__name__, "CodeSettings")
        self.assertEqual(adapter.passwords, [])
        state = self.state()
        self.assertEqual((state["status"], state["code_type"], state["next_type"], state["old_tail"],
                          state["new_tail"], state["attempts"], state["password_used"]),
                         ("code_sent", "SentCodeTypeSms", "CodeTypeCall", "7890", "", 0, False))
        self.assertEqual(self.rt.vault.open(state["new_phone"]), NEW)
        self.assertEqual(self.rt.vault.open(state["code_hash"]), "hash-1")
        self.assertEqual(self.saved()["owner_phone"], OLD)  # this step never changes the number
        self.assertNotIn("9876543210", json.dumps(self.saved()))  # the new number is sealed, never plain
        self.assertTrue(any("PHONE NUMBER CHANGE - CODE SENT" in n and "No password was needed" in n
                            for n in self.notices()))
        self.assertFalse(any(NEW in n for n in self.notices()))

    async def test_the_saved_password_is_checked_only_when_telegram_demands_it(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, has_password=True,
                                          send=[errors.SessionPasswordNeededError(request=None), sent_code("hash-2")]))
        self.rt.store.update(universal_password=self.rt.vault.seal(PASSWORD))
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertEqual((out["ok"], out["password_demanded"], out["password_ok"], out["password_used"]),
                         (True, True, True, True))
        self.assertEqual(adapter.passwords, [PASSWORD])
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest", "SendChangePhoneCodeRequest"])
        self.assertEqual(self.rt.vault.open(self.state()["code_hash"]), "hash-2")
        saved = json.dumps(self.rt.store.reload()) + json.dumps(self.saved())
        self.assertNotIn(PASSWORD, saved)
        self.assertTrue(any("saved universal password passed its check" in n for n in self.notices()))

    async def test_an_expired_srp_id_is_read_once_more(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, has_password=True,
                                          send=[errors.SessionPasswordNeededError(request=None), sent_code("hash-3")],
                                          check=[errors.SrpIdInvalidError(request=None), True]))
        self.rt.store.update(universal_password=self.rt.vault.seal(PASSWORD))
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertEqual((out["ok"], out["password_ok"], out["password_used"]), (True, True, True))
        self.assertEqual(adapter.passwords, [PASSWORD, PASSWORD])
        self.assertEqual(self.rt.vault.open(self.state()["code_hash"]), "hash-3")

    async def test_a_wrong_saved_password_is_reported_and_nothing_is_sent_again(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, has_password=True, password_ok=False,
                                          send=[errors.SessionPasswordNeededError(request=None)]))
        self.rt.store.update(universal_password=self.rt.vault.seal(PASSWORD))
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertEqual((out["ok"], out["requested"], out["error"], out["stage"]),
                         (False, False, "PasswordRejected", "password"))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
        self.assertEqual(self.state()["status"], "idle")
        self.assertTrue(any("PHONE NUMBER CHANGE NOT STARTED" in n and "is not this" in n for n in self.notices()))

    async def test_a_demanded_password_without_a_saved_one_stops_before_anything_else(self):
        needed = errors.SessionPasswordNeededError(request=None)
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, has_password=True, send=[needed, needed]))
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertEqual((out["error"], out["password_demanded"]), ("PasswordRequired", True))
        self.assertEqual(adapter.passwords, [])
        # The owner can forbid using the saved password at all.
        self.rt.store.update(universal_password=self.rt.vault.seal(PASSWORD))
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True, use_saved_password=False)
        self.assertEqual((out["error"], out["password_demanded"]), ("PasswordRequired", True))
        self.assertEqual(adapter.passwords, [])
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest", "SendChangePhoneCodeRequest"])
        self.assertEqual(self.state()["status"], "idle")

    async def test_telegram_refusals_are_reported_as_they_are(self):
        cases = ((errors.PhoneNumberOccupiedError(request=None), "PhoneNumberOccupiedError", "already has a Telegram account"),
                 (errors.PhoneNumberBannedError(request=None), "PhoneNumberBannedError", "banned the new number"),
                 (errors.FreshChangePhoneForbiddenError(request=None), "FreshChangePhoneForbiddenError", "too new"))
        for error, name, phrase in cases:
            with self.subTest(name=name):
                adapter = self.attach(FakeAdapter(created_at=self.now - 3600, send=[error]))
                out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
                self.assertEqual((out["ok"], out["error"]), (False, name))
                self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
                self.assertEqual(self.state()["status"], "idle")
                self.assertTrue(any("PHONE NUMBER CHANGE NOT STARTED" in n and phrase in n for n in self.notices()))

    async def test_nothing_is_sent_for_another_accounts_session(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400), phone="919999999999")
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertEqual(out["error"], "PhoneMismatch")
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400), uid=8888)
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertEqual(out["error"], "SessionMismatch")
        self.assertEqual(adapter.requests, [])

    async def test_the_request_needs_a_valid_key_number_and_confirmation(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[sent_code()]))
        for key, phone, confirm, name in (
                ("not-a-key", NEW, True, "InvalidKey"),
                (self.a.key, "9876543210", True, "InvalidPhone"),
                (self.a.key, "+0123456789", True, "InvalidPhone"),
                (self.a.key, NEW, False, "ConfirmRequired"),
                (self.a.key, NEW, "yes", "ConfirmRequired")):
            with self.subTest(name=name):
                out = await phone_change.request_code(self.rt, key, phone, confirm=confirm)
                self.assertEqual((out["ok"], out["error"]), (False, name))
        out = await phone_change.request_code(self.rt, self.a.key, OLD, confirm=True)
        self.assertEqual(out["error"], "SameNumber")
        self.assertEqual(adapter.requests, [])
        out = await phone_change.request_code(self.rt, self.a.key, "+91 98765-43210", confirm=True)
        self.assertTrue(out["ok"])
        self.assertEqual(adapter.requests[-1].phone_number, NEW)

    async def test_a_number_already_saved_for_another_profile_is_refused(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400))
        other = self.rt.registry.create()
        other.store.update(owner_phone=NEW, detected_phone=NEW, account_user_id=9999, detected_user_id=9999)
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertEqual(out["error"], "NumberInRoster")
        self.assertEqual(adapter.requests, [])

    async def test_a_second_request_while_one_is_pending_is_refused(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[sent_code("hash-1")]))
        self.assertTrue((await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True))["ok"])
        out = await phone_change.request_code(self.rt, self.a.key, "+919876543211", confirm=True)
        self.assertEqual(out["error"], "AlreadyPending")
        self.assertGreater(out["pending_expires_at"], int(time.time()))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])


class ConfirmTests(Base):
    async def test_the_code_is_confirmed_and_the_new_number_is_saved(self):
        adapter = await self.pending(confirm=[user()])
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual((out["ok"], out["changed"], out["new_tail"], out["old_tail"], out["recovered"],
                          out["normalized"], out["password_used"]),
                         (True, True, "3210", "7890", False, False, False))
        request = adapter.requests[-1]
        self.assertEqual(type(request).__name__, "ChangePhoneRequest")
        self.assertEqual((request.phone_number, request.phone_code_hash, request.phone_code), (NEW, "hash-1", "12345"))
        data = self.saved()
        self.assertEqual((data["owner_phone"], data["detected_phone"], data["registered"],
                          data["account_user_id"], data["detected_user_id"]),
                         (NEW, NEW, True, UID, UID))
        self.assertEqual(self.a.sessions.me.phone, "919876543210")
        state = self.state()
        self.assertEqual((state["status"], state["new_phone"], state["code_hash"], state["new_tail"],
                          state["attempts"]), ("done", "", "", "3210", 1))
        self.assertTrue(any("PHONE NUMBER CHANGED" in n and "did not log out" in n for n in self.notices()))
        self.assertFalse(any(NEW in n for n in self.notices()))

    async def test_a_lost_answer_is_resolved_by_the_live_number(self):
        adapter = await self.pending(confirm=[ConnectionResetError("answer lost"),
                                              errors.PhoneCodeInvalidError(request=None)], fresh=user())
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual((out["ok"], out["changed"], out["recovered"], out["recovered_from"]),
                         (True, True, True, "PhoneCodeInvalidError"))
        self.assertEqual(adapter.names()[-3:], ["ChangePhoneRequest", "ChangePhoneRequest", "GetUsersRequest"])
        self.assertEqual(self.saved()["owner_phone"], NEW)

    async def test_a_wrong_code_keeps_the_request_open_for_a_retry(self):
        adapter = await self.pending(confirm=[errors.PhoneCodeInvalidError(request=None), user()])
        out = await phone_change.confirm_code(self.rt, self.a.key, "00000")
        self.assertEqual((out["ok"], out["changed"], out["error"]), (False, False, "PhoneCodeInvalidError"))
        self.assertEqual((self.state()["status"], self.state()["attempts"], self.state()["last_error"]),
                         ("code_sent", 1, "PhoneCodeInvalidError"))
        self.assertEqual(self.saved()["owner_phone"], OLD)
        self.assertTrue(any("2 attempt(s) left" in n for n in self.notices()))
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertTrue(out["ok"])
        self.assertEqual(self.saved()["owner_phone"], NEW)

    async def test_three_wrong_codes_close_the_request(self):
        wrong = errors.PhoneCodeInvalidError(request=None)
        adapter = await self.pending(confirm=[wrong, wrong, wrong])
        for _ in range(3):
            out = await phone_change.confirm_code(self.rt, self.a.key, "00000")
            self.assertEqual(out["error"], "PhoneCodeInvalidError")
        self.assertEqual(self.state()["status"], "failed")
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual(out["error"], "NoPendingRequest")
        self.assertEqual(adapter.names().count("ChangePhoneRequest"), 3)

    async def test_an_expired_code_closes_the_request(self):
        adapter = await self.pending(confirm=[errors.PhoneCodeExpiredError(request=None)])
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual(out["error"], "PhoneCodeExpiredError")
        self.assertEqual((self.state()["status"], self.state()["code_hash"]), ("failed", ""))
        self.assertEqual(self.saved()["owner_phone"], OLD)

    async def test_a_pending_request_older_than_the_window_is_closed(self):
        adapter = await self.pending()
        state = self.state()
        state["expires_at"] = int(time.time()) - 1
        self.a.store.update(**{phone_change.STATE_KEY: state})
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual(out["error"], "RequestExpired")
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])  # no Telegram request

    async def test_confirming_without_a_request_or_with_a_bad_code_sends_nothing(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400))
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual(out["error"], "NoPendingRequest")
        for code in ("", "12", "123456789", "12a45"):
            with self.subTest(code=code):
                out = await phone_change.confirm_code(self.rt, self.a.key, code)
                self.assertEqual(out["error"], "InvalidCode")
        out = await phone_change.confirm_code(self.rt, "not-a-key", "12345")
        self.assertEqual(out["error"], "InvalidKey")
        self.assertEqual(adapter.requests, [])

    async def test_a_word_code_is_accepted_only_when_telegram_sent_a_word(self):
        adapter = await self.pending(send=[word_code()], confirm=[user()])
        out = await phone_change.confirm_code(self.rt, self.a.key, "12a45")
        self.assertEqual(out["error"], "InvalidCode")
        out = await phone_change.confirm_code(self.rt, self.a.key, " Cactus ")
        self.assertTrue(out["ok"], out)
        self.assertEqual(adapter.requests[-1].phone_code, "Cactus")
        self.assertEqual(self.state()["attempts"], 1)
        # a word is never tried for a digits code (the account now has the new number)
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400), phone="919876543210")
        self.assertTrue((await phone_change.request_code(self.rt, self.a.key, OLD, confirm=True))["ok"])
        out = await phone_change.confirm_code(self.rt, self.a.key, "cactus")
        self.assertEqual(out["error"], "InvalidCode")
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
        self.assertEqual(self.state()["attempts"], 0)

    async def test_an_answer_that_still_shows_the_old_number_is_never_saved(self):
        await self.pending(confirm=[user(phone="911234567890")])
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual((out["ok"], out["changed"], out["error"]), (False, False, "NotChanged"))
        self.assertEqual(self.saved()["owner_phone"], OLD)

    async def test_a_number_the_bot_cannot_read_back_is_not_saved(self):
        await self.pending(confirm=[types.User(id=UID)])
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual((out["ok"], out["changed"], out["error"]), (False, True, "UnverifiedResult"))
        self.assertEqual(self.saved()["owner_phone"], OLD)
        self.assertTrue(any("PHONE NUMBER CHANGED - NOT SAVED" in n for n in self.notices()))

    async def test_a_number_the_bot_cannot_save_is_reported_as_changed_but_not_saved(self):
        await self.pending(confirm=[user()])
        real = self.a.store.update

        def flaky(**changes):
            if "owner_phone" in changes:
                raise OSError("disk full")
            return real(**changes)

        self.a.store.update = flaky
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual((out["ok"], out["changed"], out["error"]), (False, True, "OSError"))
        self.assertEqual(self.saved()["owner_phone"], OLD)
        self.assertTrue(any("PHONE NUMBER CHANGED - NOT SAVED" in n and "OSError" in n for n in self.notices()))

    async def test_a_password_demanded_at_the_confirmation_is_checked_once(self):
        adapter = await self.pending(has_password=True,
                                     confirm=[errors.SessionPasswordNeededError(request=None), user()])
        self.rt.store.update(universal_password=self.rt.vault.seal(PASSWORD))
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual((out["ok"], out["password_demanded"], out["password_used"]), (True, True, True))
        self.assertEqual(adapter.passwords, [PASSWORD])
        self.assertEqual(self.saved()["owner_phone"], NEW)

    async def test_a_password_still_required_after_the_check_closes_the_request(self):
        needed = errors.SessionPasswordNeededError(request=None)
        await self.pending(has_password=True, confirm=[needed, needed])
        self.rt.store.update(universal_password=self.rt.vault.seal(PASSWORD))
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual((out["ok"], out["error"]), (False, "PasswordStillRequired"))
        self.assertEqual(self.state()["status"], "failed")
        self.assertEqual(self.saved()["owner_phone"], OLD)

    async def test_the_confirmation_is_refused_for_another_accounts_session(self):
        adapter = await self.pending()
        self.a.sessions.me = NS(id=UID, phone="919999999999")
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual(out["error"], "PhoneMismatch")
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
        self.assertEqual(self.state()["attempts"], 0)


class ResendTests(Base):
    async def test_the_pending_code_is_sent_again_the_way_the_official_app_does(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[app_code("hash-1")],
                                          resend=[sent_code("hash-2")]))
        self.assertTrue((await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True,
                                                         prefer_sms=False))["ok"])
        out = await phone_change.resend_code(self.rt, self.a.key, confirm=True)
        self.assertEqual((out["ok"], out["resent"], out["previous_type"], out["code_type"], out["next_type"]),
                         (True, True, "SentCodeTypeApp", "SentCodeTypeSms", "CodeTypeCall"))
        request = adapter.requests[-1]
        self.assertEqual(type(request).__name__, "ResendCodeRequest")
        self.assertEqual((request.phone_number, request.phone_code_hash), (NEW, "hash-1"))
        state = self.state()
        self.assertEqual((state["status"], state["code_type"], state["attempts"], state["last_error"]),
                         ("code_sent", "SentCodeTypeSms", 0, ""))
        self.assertEqual(self.rt.vault.open(state["code_hash"]), "hash-2")
        self.assertEqual(self.saved()["owner_phone"], OLD)  # this step never changes the number
        self.assertGreater(out["expires_at"], int(time.time()))
        self.assertTrue(any("PHONE NUMBER CHANGE - CODE SENT AGAIN" in n for n in self.notices()))
        self.assertFalse(any(NEW in n for n in self.notices()))
        # only the new code confirms the number
        self.attach(FakeAdapter(created_at=self.now - 30 * 86400, confirm=[user()]))
        self.assertTrue((await phone_change.confirm_code(self.rt, self.a.key, "12345"))["ok"])
        self.assertEqual(self.saved()["owner_phone"], NEW)

    async def test_nothing_is_sent_without_a_pending_request_or_the_owners_confirmation(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400))
        out = await phone_change.resend_code(self.rt, self.a.key, confirm=True)
        self.assertEqual((out["ok"], out["resent"], out["error"]), (False, False, "NoPendingRequest"))
        self.assertEqual(adapter.requests, [])
        adapter = await self.pending(resend=[sent_code("hash-2")])
        for confirm in (False, "yes"):
            with self.subTest(confirm=confirm):
                out = await phone_change.resend_code(self.rt, self.a.key, confirm=confirm)
                self.assertEqual(out["error"], "ConfirmRequired")
        out = await phone_change.resend_code(self.rt, "not-a-key", confirm=True)
        self.assertEqual(out["error"], "InvalidKey")
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
        self.assertEqual(self.rt.vault.open(self.state()["code_hash"]), "hash-1")

    async def test_a_resend_is_refused_for_another_accounts_session(self):
        adapter = await self.pending(resend=[sent_code("hash-2")])
        self.a.sessions.me = NS(id=UID, phone="919999999999")
        out = await phone_change.resend_code(self.rt, self.a.key, confirm=True)
        self.assertEqual(out["error"], "PhoneMismatch")
        self.a.sessions.me = NS(id=8888, phone="911234567890")
        out = await phone_change.resend_code(self.rt, self.a.key, confirm=True)
        self.assertEqual(out["error"], "SessionMismatch")
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
        self.assertEqual(self.rt.vault.open(self.state()["code_hash"]), "hash-1")

    async def test_a_dead_pending_code_closes_the_request(self):
        adapter = await self.pending(resend=[errors.PhoneCodeExpiredError(request=None)])
        out = await phone_change.resend_code(self.rt, self.a.key, confirm=True, allow_call=True)
        self.assertEqual((out["ok"], out["resent"], out["error"], out["stage"]),
                         (False, False, "PhoneCodeExpiredError", "resend"))
        state = self.state()
        self.assertEqual((state["status"], state["new_phone"], state["code_hash"]), ("failed", "", ""))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest", "ResendCodeRequest"])
        self.assertTrue(any("CODE NOT SENT AGAIN" in n and "expired" in n for n in self.notices()))
        # a new request is possible again
        self.attach(FakeAdapter(created_at=self.now - 30 * 86400))
        self.assertTrue((await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True))["ok"])


class CancelAndStatusTests(Base):
    async def test_cancelling_drops_the_request_without_a_telegram_request(self):
        adapter = await self.pending()
        out = await phone_change.cancel_pending(self.rt, self.a.key)
        self.assertTrue(out["ok"])
        self.assertEqual((self.state()["status"], self.state()["new_phone"], self.state()["code_hash"]),
                         ("cancelled", "", ""))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
        out = await phone_change.cancel_pending(self.rt, self.a.key)
        self.assertEqual(out["error"], "NoPendingRequest")
        out = await phone_change.confirm_code(self.rt, self.a.key, "12345")
        self.assertEqual(out["error"], "NoPendingRequest")
        out = await phone_change.cancel_pending(self.rt, "not-a-key")
        self.assertEqual(out["error"], "InvalidKey")

    async def test_the_status_is_read_only(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400))
        out = await phone_change.status(self.rt, self.a.key)
        self.assertEqual((out["ok"], out["ready"], out["reason"], out["has_password"], out["password_saved"],
                          out["state"], out["other_devices"], out["phone_tail"]),
                         (True, True, "ok", False, False, "idle", 1, "7890"))
        self.assertEqual(adapter.requests, [])
        self.assertEqual(self.saved()[phone_change.STATE_KEY], {})
        self.assertTrue(any("NUMBER CHANGE CHECK" in n and "possible right now" in n for n in self.notices()))
        out = await phone_change.status(self.rt, "not-a-key")
        self.assertEqual(out["error"], "InvalidKey")

    async def test_the_status_explains_a_new_session_and_a_missing_password(self):
        self.attach(FakeAdapter(created_at=self.now - 3600))
        out = await phone_change.status(self.rt, self.a.key)
        self.assertEqual((out["ready"], out["reason"]), (False, "session_too_new"))
        self.attach(FakeAdapter(created_at=self.now - 30 * 86400, has_password=True))
        out = await phone_change.status(self.rt, self.a.key)
        self.assertEqual((out["ready"], out["reason"], out["password_saved"]), (False, "password_needed", False))
        self.rt.store.update(universal_password=self.rt.vault.seal(PASSWORD))
        out = await phone_change.status(self.rt, self.a.key)
        self.assertEqual((out["ready"], out["reason"], out["password_saved"]), (True, "ok", True))


class OneShotTests(Base):
    async def test_the_two_steps_run_as_one_shots_and_an_id_never_runs_twice(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, confirm=[user()]))
        results = await self.run_ops({"id": "t267a", "ops": [
            {"op": "change_phone_status", "key": self.a.key},
            {"op": "change_phone_request", "key": self.a.key, "phone": NEW, "confirm": True}]})
        self.assertEqual([(row["op"], row["ok"]) for row in results],
                         [("change_phone_status", True), ("change_phone_request", True)])
        results = await self.run_ops({"id": "t267b", "ops": [
            {"op": "change_phone_confirm", "key": self.a.key, "code": "12345"}]})
        self.assertEqual((results[0]["op"], results[0]["ok"], results[0]["changed"]),
                         ("change_phone_confirm", True, True))
        self.assertEqual(self.saved()["owner_phone"], NEW)
        self.assertEqual(adapter.names().count("ChangePhoneRequest"), 1)
        os.environ["OWNER_OPS_ONCE"] = json.dumps({"id": "t267b", "ops": [
            {"op": "change_phone_confirm", "key": self.a.key, "code": "12345"}]})
        self.assertFalse(await owner_ops.run_one_shot_ops(self.rt))  # the same id never runs twice
        self.assertEqual(adapter.names().count("ChangePhoneRequest"), 1)
        values = [str(item) for item in leaves(self.rt.store.reload()["owner_ops_once"])]
        self.assertNotIn("12345", values)  # the code is never written to state
        self.assertNotIn(NEW, values)
        self.assertNotIn("919876543210", values)

    async def test_the_resend_runs_as_a_one_shot(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[app_code("hash-1")],
                                          resend=[sent_code("hash-2")]))
        self.assertTrue((await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True,
                                                         prefer_sms=False))["ok"])
        results = await self.run_ops({"id": "t267e", "ops": [
            {"op": "change_phone_resend", "key": self.a.key, "confirm": True},
            {"op": "change_phone_resend", "key": "../etc", "confirm": True}]})
        self.assertEqual([(row["op"], row["ok"]) for row in results],
                         [("change_phone_resend", True), ("change_phone_resend", False)])
        self.assertEqual(results[1]["error"], "InvalidKey")
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest", "ResendCodeRequest"])

    async def test_the_one_shot_can_forbid_the_saved_password_and_refuses_unknown_keys(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, has_password=True,
                                          send=[errors.SessionPasswordNeededError(request=None)]))
        self.rt.store.update(universal_password=self.rt.vault.seal(PASSWORD))
        results = await self.run_ops({"id": "t267c", "ops": [
            {"op": "change_phone_request", "key": self.a.key, "phone": NEW, "confirm": True,
             "use_saved_password": False}]})
        self.assertEqual((results[0]["error"], adapter.passwords), ("PasswordRequired", []))
        results = await self.run_ops({"id": "t267d", "ops": [
            {"op": "change_phone_request", "key": "../etc", "phone": NEW, "confirm": True},
            {"op": "change_phone_confirm", "key": "../etc", "code": "12345"},
            {"op": "change_phone_cancel", "key": "../etc"},
            {"op": "change_phone_status", "key": "../etc"}]})
        self.assertEqual([row["error"] for row in results], ["InvalidKey"] * 4)
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])


class SmsOnlyTests(Base):
    """v2.70: the code comes by SMS; a call is never requested."""

    def app_then(self, next_type, hash_value="hash-1"):
        return types.auth.SentCode(type=types.auth.SentCodeTypeApp(length=5), phone_code_hash=hash_value,
                                   next_type=next_type, timeout=0)

    async def test_the_sms_is_asked_for_at_once_when_the_first_delivery_was_the_app(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[app_code("hash-1")],
                                          resend=[sent_code("hash-2")]))
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertEqual((out["ok"], out["requested"], out["auto_sms"], out["code_type"], out["next_type"]),
                         (True, True, "sent", "SentCodeTypeSms", "CodeTypeCall"))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest", "ResendCodeRequest"])
        self.assertEqual((adapter.requests[1].phone_number, adapter.requests[1].phone_code_hash), (NEW, "hash-1"))
        state = self.state()
        self.assertEqual((state["status"], state["code_type"], state["attempts"]), ("code_sent", "SentCodeTypeSms", 0))
        self.assertEqual(self.rt.vault.open(state["code_hash"]), "hash-2")
        self.assertGreaterEqual(state["expires_at"], int(time.time()) + phone_change.PENDING_TTL - 5)
        self.assertTrue(any("asked Telegram for the SMS at once" in n for n in self.notices()))
        self.assertFalse(any(NEW in n for n in self.notices()))
        self.assertEqual(self.saved()["owner_phone"], OLD)  # asking never changes the number

    async def test_a_failed_sms_request_keeps_the_code_from_the_app(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[app_code("hash-1")],
                                          resend=[errors.FloodWaitError(request=None)]))
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
        self.assertEqual((out["ok"], out["auto_sms"], out["auto_sms_error"], out["code_type"]),
                         (True, "failed", "FloodWaitError", "SentCodeTypeApp"))
        state = self.state()
        self.assertEqual((state["status"], state["code_type"], state["next_type"]),
                         ("code_sent", "SentCodeTypeApp", "CodeTypeSms"))
        self.assertEqual(self.rt.vault.open(state["code_hash"]), "hash-1")
        self.assertTrue(any("but Telegram answered FloodWaitError" in n for n in self.notices()))
        self.attach(FakeAdapter(created_at=self.now - 30 * 86400, confirm=[user()]))
        self.assertTrue((await phone_change.confirm_code(self.rt, self.a.key, "12345"))["ok"])
        self.assertEqual(self.saved()["owner_phone"], NEW)

    async def test_no_sms_request_when_telegram_offers_only_a_call_or_nothing(self):
        for next_type in (types.auth.CodeTypeCall(), None):
            with self.subTest(next_type=next_type):
                adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400,
                                                  send=[self.app_then(next_type, "hash-1")]))
                out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True)
                self.assertEqual((out["ok"], out["auto_sms"], out["code_type"]), (True, "unavailable", "SentCodeTypeApp"))
                self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
                self.assertTrue((await phone_change.cancel_pending(self.rt, self.a.key))["ok"])

    async def test_the_owner_can_keep_the_first_delivery(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[app_code("hash-1")]))
        out = await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True, prefer_sms=False)
        self.assertEqual((out["ok"], out["auto_sms"], out["code_type"]), (True, "kept", "SentCodeTypeApp"))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
        self.assertTrue(any("did not ask for an SMS" in n for n in self.notices()))

    async def test_a_call_is_never_requested_by_the_resend(self):
        adapter = await self.pending(resend=[sent_code("hash-2")])  # SMS first, Telegram offers a call next
        out = await phone_change.resend_code(self.rt, self.a.key, confirm=True)
        self.assertEqual((out["ok"], out["resent"], out["error"], out["next_type"]),
                         (False, False, "CallNotAllowed", "CodeTypeCall"))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])  # nothing was sent
        self.assertEqual(self.state()["status"], "code_sent")
        self.assertTrue(any("does not place calls" in n for n in self.notices()))
        # only an explicit owner decision can ask for the call
        out = await phone_change.resend_code(self.rt, self.a.key, confirm=True, allow_call=True)
        self.assertEqual((out["ok"], out["resent"], out["code_type"]), (True, True, "SentCodeTypeSms"))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest", "ResendCodeRequest"])

    async def test_no_resend_when_telegram_offers_no_further_delivery(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[word_code("hash-1")]))
        self.assertTrue((await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True))["ok"])
        out = await phone_change.resend_code(self.rt, self.a.key, confirm=True)
        self.assertEqual((out["ok"], out["resent"], out["error"], out["next_type"]), (False, False, "NoSmsNext", ""))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])

    async def test_the_status_names_the_delivery_and_the_next_one(self):
        await self.pending(send=[app_code("hash-1")], resend=[sent_code("hash-2")])
        out = await phone_change.status(self.rt, self.a.key)
        self.assertEqual((out["ok"], out["state"], out["code_type"], out["next_type"], out["sms_next"]),
                         (True, "code_sent", "SentCodeTypeSms", "CodeTypeCall", False))

    async def test_the_one_shots_take_the_sms_only_settings(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[app_code("hash-1")]))
        results = await self.run_ops({"id": "t270a", "ops": [
            {"op": "change_phone_request", "key": self.a.key, "phone": NEW, "confirm": True, "prefer_sms": False}]})
        self.assertEqual((results[0]["ok"], results[0]["auto_sms"]), (True, "kept"))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
        self.assertTrue((await phone_change.cancel_pending(self.rt, self.a.key))["ok"])
        adapter = await self.pending(resend=[sent_code("hash-2")])
        results = await self.run_ops({"id": "t270b", "ops": [
            {"op": "change_phone_resend", "key": self.a.key, "confirm": True}]})
        self.assertEqual((results[0]["ok"], results[0]["error"]), (False, "CallNotAllowed"))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])
        results = await self.run_ops({"id": "t270c", "ops": [
            {"op": "change_phone_resend", "key": self.a.key, "confirm": True, "allow_call": True}]})
        self.assertEqual((results[0]["ok"], results[0]["resent"]), (True, True))
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest", "ResendCodeRequest"])


class StateTests(unittest.TestCase):
    def test_a_malformed_saved_state_is_refused(self):
        self.assertEqual(phone_change.phone_change_state({})["status"], "idle")
        for bad in ({"status": "x"}, {"attempts": "1"}, {"attempts": True}, {"expires_at": -1},
                    {"new_phone": "+919876543210"}, {"code_hash": "plain"}, {"last_error": "bad\nline"},
                    {"old_tail": "12345"}, {"password_used": "yes"}, {"allow_password": 1}, {"surprise": 1}):
            with self.subTest(bad=bad):
                with self.assertRaises(SafeError):
                    phone_change.phone_change_state({phone_change.STATE_KEY: bad})

    def test_phone_normalisation(self):
        self.assertEqual(phone_change.normalize_phone(" +91 98765-43210 "), NEW)
        self.assertEqual(phone_change.normalize_phone("+91 (98765) 43210"), NEW)
        for bad in ("9876543210", "+0123456789", "+91987654321012345", "+91abc", "", "+"):
            with self.subTest(bad=bad):
                with self.assertRaises(SafeError):
                    phone_change.normalize_phone(bad)

    def test_password_needed_detection(self):
        self.assertTrue(phone_change._password_needed(errors.SessionPasswordNeededError(request=None)))
        self.assertTrue(phone_change._password_needed(NS(message="session_password_needed")))
        self.assertFalse(phone_change._password_needed(errors.PhoneCodeInvalidError(request=None)))
        self.assertFalse(phone_change._password_needed(NS(message="UNAUTHORIZED")))


class VersionTests(unittest.TestCase):
    def test_version_bumped(self):
        self.assertGreaterEqual(tuple(int(part) for part in bot.VERSION.split(".")), (2, 67))


if __name__ == "__main__":
    unittest.main()
