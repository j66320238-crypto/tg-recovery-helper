"""v2.68: /changenumber — the guided change of one account's own phone number in the bot.

Offline only: no real account, bot token, session, chat or Telegram request.
The adapter and client below are local stand-ins; the request objects are the
real Telethon ones, so their shape is checked too.
"""
import inspect
import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

from telethon import errors, types

import bot
import phone_change
from login_guard import LoginSession
from sessions import PasswordInfo
from storage import Store

OLD = "+911234567890"
NEW = "+919876543210"
UID = 7777
CODE = "90210"


def sent_code(hash_value="hash-1"):
    return types.auth.SentCode(type=types.auth.SentCodeTypeSms(length=5), phone_code_hash=hash_value,
                               next_type=types.auth.CodeTypeCall(), timeout=60)


def app_code(hash_value="hash-1"):
    return types.auth.SentCode(type=types.auth.SentCodeTypeApp(length=5), phone_code_hash=hash_value,
                               next_type=types.auth.CodeTypeSms(), timeout=0)


def sms_then_sms(hash_value="hash-1"):
    """SMS first and an SMS as the next delivery (the bot asks for the next delivery only when it is an SMS)."""
    return types.auth.SentCode(type=types.auth.SentCodeTypeSms(length=5), phone_code_hash=hash_value,
                               next_type=types.auth.CodeTypeSms(), timeout=60)


def user(phone="919876543210", uid=UID):
    return types.User(id=uid, phone=phone, first_name="Owner")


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

    def __init__(self, *, created_at, has_password=False, send=None, confirm=None, fresh=None, resend=None):
        self.client = FakeClient(self)
        self.created_at = created_at
        self.has_password = has_password
        self.send_results = list(send) if send is not None else [sent_code()]
        self.confirm_results = list(confirm or [])
        self.resend_results = list(resend or [])
        self.fresh = fresh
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
        return True

    def names(self):
        return [type(item).__name__ for item in self.requests]


def update(uid=1234, kind="private", action=None):
    return NS(effective_user=NS(id=uid), effective_chat=NS(type=kind),
              effective_message=NS(reply_text=AsyncMock(), delete=AsyncMock()),
              callback_query=NS(data=action, answer=AsyncMock(), edit_message_text=AsyncMock()) if action else None)


def typed(text):
    upd = update()
    upd.effective_message.text = text
    return upd


def context(rt):
    return NS(application=NS(bot_data={"runtime": rt}, bot=NS(send_message=AsyncMock())), user_data={})


def text_of(upd):
    return upd.effective_message.reply_text.await_args.args[0]


def edits_of(upd):
    return [c.args[0] for c in upd.callback_query.edit_message_text.await_args_list]


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.a.store.update(account_user_id=UID, detected_user_id=UID, registered=True,
                            owner_phone=OLD, library="telethon", owner_ui_state={},
                            session_name="sessions/fake.session", label="Account 36")
        self.ctx = context(self.rt)
        self.now = int(time.time())
        self.adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, confirm=[user()]))

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def attach(self, adapter, uid=UID, phone="911234567890"):
        self.a.sessions.me = NS(id=uid, phone=phone)
        self.a.sessions.ensure = AsyncMock(return_value=adapter)
        self.adapter = adapter
        return adapter

    def saved(self):
        return self.a.store.reload()

    def state(self):
        return phone_change.phone_change_state(self.saved())

    def notices(self):
        return self.rt.store.reload()["notices"]


class GuidedFlowTests(Base):
    async def test_number_then_confirmation_then_code_changes_the_number(self):
        upd = update()
        await bot.changenumber_command(upd, self.ctx)
        self.assertEqual(self.ctx.user_data["flow"], "phone_new")
        self.assertIn("CHANGE THIS ACCOUNT'S PHONE NUMBER", text_of(upd))
        self.assertIn("Account 36", text_of(upd))
        self.assertEqual(self.adapter.requests, [])

        card = typed(NEW)
        await bot.text_input(card, self.ctx)
        self.assertEqual(self.ctx.user_data["flow"], "phone_confirm")
        self.assertIn("CONFIRM NUMBER CHANGE", text_of(card))
        self.assertIn(NEW, text_of(card))  # the owner sees what they typed before anything is sent
        self.assertEqual(self.adapter.requests, [])
        self.assertTrue(str(self.ctx.user_data["draft"]["new_phone"]).startswith("fernet:"))
        self.assertNotIn(NEW, json.dumps(self.ctx.user_data))
        card.effective_message.delete.assert_awaited()

        sent = update(action="phone:send")
        await bot.callback(sent, self.ctx)
        self.assertEqual(self.ctx.user_data["flow"], "phone_code")
        self.assertEqual(self.adapter.names(), ["SendChangePhoneCodeRequest"])
        self.assertEqual(self.adapter.requests[0].phone_number, NEW)
        self.assertIn("CODE SENT", edits_of(sent)[0])
        self.assertIn("Delivery: SMS", edits_of(sent)[0])
        self.assertNotIn(NEW, edits_of(sent)[0])
        self.assertEqual(self.saved()["owner_phone"], OLD)  # the request never changes the number
        self.assertEqual(self.ctx.user_data["draft"], {})

        coded = typed(CODE)
        await bot.text_input(coded, self.ctx)
        self.assertIn("NUMBER CHANGED", text_of(coded))
        self.assertNotIn(CODE, text_of(coded))  # the code is never echoed
        self.assertNotIn("flow", self.ctx.user_data)
        self.assertEqual(self.adapter.names(), ["SendChangePhoneCodeRequest", "ChangePhoneRequest"])
        self.assertEqual(self.adapter.requests[-1].phone_code, CODE)
        self.assertEqual((self.saved()["owner_phone"], self.saved()["detected_phone"]), (NEW, NEW))
        coded.effective_message.delete.assert_awaited()
        blob = json.dumps(self.saved()) + json.dumps(self.rt.store.reload()) + json.dumps(self.ctx.user_data)
        self.assertNotIn(CODE, blob)
        self.assertFalse(any(NEW in n for n in self.notices()))

    async def test_a_wrong_code_keeps_the_step_open_and_counts_the_attempt(self):
        self.attach(FakeAdapter(created_at=self.now - 30 * 86400,
                                confirm=[errors.PhoneCodeInvalidError(request=None), user()]))
        await bot.changenumber_command(update(), self.ctx)
        await bot.text_input(typed(NEW), self.ctx)
        await bot.callback(update(action="phone:send"), self.ctx)
        wrong = typed("00000")
        await bot.text_input(wrong, self.ctx)
        self.assertIn("CODE NOT ACCEPTED", text_of(wrong))
        self.assertIn("2 attempt(s) left", text_of(wrong))
        self.assertEqual(self.ctx.user_data["flow"], "phone_code")
        self.assertEqual(self.state()["attempts"], 1)
        self.assertEqual(self.saved()["owner_phone"], OLD)
        right = typed(CODE)
        await bot.text_input(right, self.ctx)
        self.assertIn("NUMBER CHANGED", text_of(right))
        self.assertEqual(self.saved()["owner_phone"], NEW)

    async def test_a_bad_number_is_refused_and_nothing_is_sent_before_the_button(self):
        await bot.changenumber_command(update(), self.ctx)
        bad = typed("9876543210")
        await bot.text_input(bad, self.ctx)
        self.assertIn("country code", text_of(bad))
        self.assertEqual(self.ctx.user_data["flow"], "phone_new")
        same = typed(OLD)
        await bot.text_input(same, self.ctx)
        self.assertIn("already this account's number", text_of(same))
        self.assertEqual(self.ctx.user_data["flow"], "phone_new")
        self.assertEqual(self.adapter.requests, [])
        # a number saved for another profile is refused by the request itself
        other = self.rt.registry.create()
        other.store.update(owner_phone=NEW, detected_phone=NEW, account_user_id=9999, detected_user_id=9999)
        self.rt.registry.select(self.a.key)
        await bot.text_input(typed(NEW), self.ctx)
        self.assertEqual(self.ctx.user_data["flow"], "phone_confirm")
        sent = update(action="phone:send")
        await bot.callback(sent, self.ctx)
        self.assertIn("NUMBER CHANGE NOT STARTED", edits_of(sent)[0])
        self.assertEqual(self.adapter.requests, [])
        self.assertNotIn("flow", self.ctx.user_data)
        self.assertEqual(self.saved()["owner_phone"], OLD)

    async def test_a_pending_request_is_continued_not_replaced(self):
        self.assertTrue((await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True))["ok"])
        upd = update()
        await bot.changenumber_command(upd, self.ctx)
        self.assertEqual(self.ctx.user_data["flow"], "phone_code")
        self.assertIn("ALREADY PENDING", text_of(upd))
        self.assertIn("3210", text_of(upd))
        self.assertEqual(self.adapter.names(), ["SendChangePhoneCodeRequest"])  # nothing was sent again
        coded = typed(CODE)
        await bot.text_input(coded, self.ctx)
        self.assertIn("NUMBER CHANGED", text_of(coded))
        self.assertEqual(self.saved()["owner_phone"], NEW)

    async def test_an_expired_pending_request_is_not_continued(self):
        self.assertTrue((await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True))["ok"])
        state = self.state()
        state["expires_at"] = int(time.time()) - 1
        self.a.store.update(**{phone_change.STATE_KEY: state})
        upd = update()
        await bot.changenumber_command(upd, self.ctx)
        self.assertEqual(self.ctx.user_data["flow"], "phone_new")
        self.assertIn("previous code request has expired", text_of(upd))
        self.assertEqual(self.adapter.names(), ["SendChangePhoneCodeRequest"])  # nothing was sent again

    async def test_a_resend_of_a_dead_code_closes_the_step(self):
        self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[sms_then_sms()],
                                resend=[errors.PhoneCodeExpiredError(request=None)]))
        self.assertTrue((await phone_change.request_code(self.rt, self.a.key, NEW, confirm=True))["ok"])
        await bot.changenumber_command(update(), self.ctx)
        self.assertEqual(self.ctx.user_data["flow"], "phone_code")
        again = update(action="phone:resend")
        await bot.callback(again, self.ctx)
        self.assertIn("expired at Telegram", edits_of(again)[0])
        self.assertNotIn("flow", self.ctx.user_data)
        self.assertEqual(self.state()["status"], "failed")
        self.assertEqual(self.saved()["owner_phone"], OLD)

    async def test_send_again_asks_telegram_for_another_sms_and_drop(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[sms_then_sms("hash-1")],
                                          resend=[sent_code("hash-2")]))
        await bot.changenumber_command(update(), self.ctx)
        await bot.text_input(typed(NEW), self.ctx)
        sent = update(action="phone:send")
        await bot.callback(sent, self.ctx)
        self.assertIn("Delivery: SMS", edits_of(sent)[0])
        again = update(action="phone:resend")
        await bot.callback(again, self.ctx)
        self.assertIn("CODE SENT AGAIN", edits_of(again)[0])
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest", "ResendCodeRequest"])
        self.assertEqual(self.state()["code_type"], "SentCodeTypeSms")
        drop = update(action="phone:drop")
        await bot.callback(drop, self.ctx)
        self.assertIn("PENDING REQUEST DROPPED", edits_of(drop)[0])
        self.assertEqual(self.state()["status"], "cancelled")
        self.assertNotIn("flow", self.ctx.user_data)
        self.assertEqual(self.saved()["owner_phone"], OLD)

    async def test_stop_input_and_cancel_leave_a_sent_request_alone(self):
        await bot.changenumber_command(update(), self.ctx)
        await bot.text_input(typed(NEW), self.ctx)
        await bot.callback(update(action="phone:send"), self.ctx)
        stop = update(action="phone:stop")
        await bot.callback(stop, self.ctx)
        self.assertIn("input stopped", edits_of(stop)[0])
        self.assertNotIn("flow", self.ctx.user_data)
        self.assertEqual(self.state()["status"], "code_sent")  # Telegram was not called again
        self.assertEqual(self.adapter.names(), ["SendChangePhoneCodeRequest"])
        await bot.changenumber_command(update(), self.ctx)
        self.assertEqual(self.ctx.user_data["flow"], "phone_code")  # the command continues the pending request
        await bot.cancel_command(update(), self.ctx)
        self.assertNotIn("flow", self.ctx.user_data)
        self.assertEqual(self.state()["status"], "code_sent")

    async def test_a_switched_account_or_an_expired_step_sends_nothing(self):
        await bot.changenumber_command(update(), self.ctx)
        other = self.rt.registry.create()
        self.rt.registry.select(other.key)
        switched = typed(NEW)
        await bot.text_input(switched, self.ctx)
        self.assertIn("expired or the selected account changed", text_of(switched))
        self.assertEqual(self.adapter.requests, [])
        self.assertNotIn("flow", self.ctx.user_data)
        self.rt.registry.select(self.a.key)
        await bot.changenumber_command(update(), self.ctx)
        self.ctx.user_data["phone_created"] = int(time.time()) - 901
        old = typed(NEW)
        await bot.text_input(old, self.ctx)
        self.assertIn("expired", text_of(old))
        self.assertEqual(self.adapter.requests, [])
        await bot.changenumber_command(update(), self.ctx)
        await bot.text_input(typed(NEW), self.ctx)
        self.ctx.user_data["phone_created"] = int(time.time()) - 901
        stale = update(action="phone:send")
        await bot.callback(stale, self.ctx)
        self.assertIn("expired", edits_of(stale)[0])
        self.assertEqual(self.adapter.requests, [])
        self.assertEqual(self.saved()["owner_phone"], OLD)

    async def test_only_the_owner_can_open_or_use_the_step(self):
        denied = update(uid=999)
        await bot.changenumber_command(denied, self.ctx)
        self.assertEqual(denied.effective_message.reply_text.await_args.args[0], "Access denied.")
        self.assertNotIn("flow", self.ctx.user_data)
        await bot.changenumber_command(update(), self.ctx)
        await bot.text_input(typed(NEW), self.ctx)
        denied_cb = update(uid=999, action="phone:send")
        await bot.callback(denied_cb, self.ctx)
        self.assertEqual(self.adapter.requests, [])
        self.assertEqual(self.saved()["owner_phone"], OLD)

    async def test_a_document_or_an_unknown_command_does_not_break_the_step(self):
        await bot.changenumber_command(update(), self.ctx)
        doc = update()
        doc.effective_message.document = NS(file_size=1024, get_file=AsyncMock())
        await bot.document_input(doc, self.ctx)
        self.assertIn("number-change step is open", text_of(doc))
        doc.effective_message.document.get_file.assert_not_awaited()
        unknown = update()
        await bot.unknown_command(unknown, self.ctx)
        self.assertIn("number-change step is open", text_of(unknown))
        self.assertEqual(self.ctx.user_data["flow"], "phone_new")


    async def test_a_call_is_never_requested(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[sent_code("hash-1")]))
        await bot.changenumber_command(update(), self.ctx)
        await bot.text_input(typed(NEW), self.ctx)
        sent = update(action="phone:send")
        await bot.callback(sent, self.ctx)
        self.assertIn("does not place calls", edits_of(sent)[0])
        again = update(action="phone:resend")
        await bot.callback(again, self.ctx)
        self.assertIn("CODE NOT SENT AGAIN", edits_of(again)[0])
        self.assertIn("does not place calls", edits_of(again)[0])
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])  # no resend was sent
        self.assertEqual(self.state()["status"], "code_sent")
        self.assertEqual(self.ctx.user_data["flow"], "phone_code")

    async def test_the_sms_is_asked_for_at_once_when_the_first_delivery_was_the_app(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[app_code("hash-1")],
                                          resend=[sent_code("hash-2")]))
        await bot.changenumber_command(update(), self.ctx)
        await bot.text_input(typed(NEW), self.ctx)
        sent = update(action="phone:send")
        await bot.callback(sent, self.ctx)
        self.assertIn("Delivery: SMS", edits_of(sent)[0])
        self.assertIn("asked Telegram for the SMS at once", edits_of(sent)[0])
        self.assertNotIn("OTHER devices, not to the new number", edits_of(sent)[0])
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest", "ResendCodeRequest"])
        self.assertEqual(self.state()["code_type"], "SentCodeTypeSms")

    async def test_the_code_can_be_kept_in_the_telegram_app(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[app_code("hash-1")],
                                          confirm=[user()]))
        await bot.changenumber_command(update(), self.ctx)
        card = typed(NEW)
        await bot.text_input(card, self.ctx)
        self.assertIn("Send the code to the Telegram app", text_of(card))
        sent = update(action="phone:sendapp")
        await bot.callback(sent, self.ctx)
        self.assertEqual(self.ctx.user_data["flow"], "phone_code")
        self.assertIn("OTHER devices, not to the new number", edits_of(sent)[0])
        self.assertIn("did not ask for an SMS", edits_of(sent)[0])
        self.assertIn("this code then stops working", edits_of(sent)[0])
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])  # no resend replaced the code
        self.assertEqual(self.state()["code_type"], "SentCodeTypeApp")
        coded = typed(CODE)
        await bot.text_input(coded, self.ctx)
        self.assertIn("NUMBER CHANGED", text_of(coded))
        self.assertEqual(self.saved()["owner_phone"], NEW)

    async def test_the_app_delivery_is_kept_when_telegram_offers_no_sms(self):
        adapter = self.attach(FakeAdapter(created_at=self.now - 30 * 86400, send=[
            types.auth.SentCode(type=types.auth.SentCodeTypeApp(length=5), phone_code_hash="hash-1",
                                next_type=types.auth.CodeTypeCall(), timeout=0)]))
        await bot.changenumber_command(update(), self.ctx)
        await bot.text_input(typed(NEW), self.ctx)
        sent = update(action="phone:send")
        await bot.callback(sent, self.ctx)
        self.assertIn("OTHER devices, not to the new number", edits_of(sent)[0])
        self.assertIn("Telegram offers no SMS for this number", edits_of(sent)[0])
        self.assertEqual(adapter.names(), ["SendChangePhoneCodeRequest"])


class RegistrationTests(unittest.TestCase):
    def test_help_menu_tables_and_version(self):
        self.assertIn("/changenumber", bot.HELP)
        self.assertLessEqual(len(bot.HELP), 3596)
        self.assertIn("changenumber", {b.callback_data for row in bot.menu().inline_keyboard for b in row})
        self.assertIn("changenumber", bot.EXACT_CALLBACKS)
        self.assertTrue(any(prefix == "phone:" for prefix, _ in bot.PREFIX_CALLBACKS))
        self.assertEqual(bot.VERSION, "2.71")
        confirm = [b.callback_data for row in bot.phone_keyboard("confirm").inline_keyboard for b in row]
        self.assertIn("phone:send", confirm)
        self.assertIn("phone:sendapp", confirm)
        with_again = [b.callback_data for row in bot.phone_keyboard("code", again=True).inline_keyboard for b in row]
        without = [b.callback_data for row in bot.phone_keyboard("code", again=False).inline_keyboard for b in row]
        self.assertIn("phone:resend", with_again)
        self.assertNotIn("phone:resend", without)
        self.assertIn("phone:drop", without)
        self.assertIn("changenumber", inspect.getsource(bot.main))
        self.assertIn("phone_account", inspect.getsource(bot.clear_draft))

    def test_the_saved_step_never_holds_a_plain_number_or_code(self):
        from ui_state import KEYS
        self.assertIn("phone_account", KEYS)
        self.assertIn("phone_created", KEYS)


if __name__ == "__main__":
    unittest.main()
