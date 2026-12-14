"""v2.54 Add ID: phone number -> login code -> 2FA password -> new profile.

Offline only: no real account, bot token, login code or session is used. The
checks prove that the code and the password never reach disk or the log, that
a failed login leaves nothing behind, and that the profile keeps the protection
lock ON.
"""
import inspect
import logging
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import add_id
import bot
from add_id import AddIdService, AddIdStopped, clean_code, clean_phone
from ingest import ImportResult
from storage import SafeError, Store

CODE = "54321"
PASSWORD = "SecretPass123"
PHONE = "+919876543210"
USER = NS(id=4242, phone="919876543210", bot=False)


def quiet_loggers(*names):
    saved = []
    for name in names:
        logger = logging.getLogger(name)
        saved.append((logger, logger.propagate, list(logger.handlers)))
        logger.propagate = False
        logger.handlers = [logging.NullHandler()]
    return saved


def restore_loggers(saved):
    for logger, propagate, handlers in saved:
        logger.propagate, logger.handlers = propagate, handlers


class SessionPasswordNeededError(Exception):
    pass


class PhoneCodeInvalidError(Exception):
    pass


class PhoneCodeExpiredError(Exception):
    pass


class PhoneNumberUnoccupiedError(Exception):
    pass


class PhoneNumberInvalidError(Exception):
    pass


class PhoneNumberBannedError(Exception):
    pass


class PasswordHashInvalidError(Exception):
    pass


class TypeNotFoundError(Exception):
    pass


class FloodWaitError(Exception):
    def __init__(self, seconds):
        super().__init__("flood")
        self.seconds = seconds


class FakeClient:
    def __init__(self, *, send_error=None, sign_error=None, password_error=None, me=USER, me_error=None):
        self.send_error = send_error
        self.sign_error = sign_error
        self.password_error = password_error
        self._me = me
        self.me_error = me_error
        self.connected = False
        self.disconnected = 0
        self.sent = []
        self.sign_calls = []

    async def connect(self):
        self.connected = True

    def is_connected(self):
        return self.connected

    async def disconnect(self):
        self.connected = False
        self.disconnected += 1

    async def send_code_request(self, phone):
        self.sent.append(phone)
        if self.send_error is not None:
            raise self.send_error
        return NS(phone_code_hash="HASH")

    async def sign_in(self, phone=None, code=None, password=None, phone_code_hash=None):
        self.sign_calls.append({"phone": phone, "code": code, "password": password,
                                "phone_code_hash": phone_code_hash})
        if password is not None:
            if self.password_error is not None:
                raise self.password_error
        elif self.sign_error is not None:
            raise self.sign_error
        return self._me

    async def get_me(self):
        if self.me_error is not None:
            raise self.me_error
        return self._me


class AddIdFlowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._logs = quiet_loggers("add_id")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.service = self.rt.add_id
        self.account = self.rt.current
        self.imports = []
        self.import_error = None
        self.import_result = ImportResult(self.account, created=False, kept_active_job=False)

        async def fake_import(source):
            self.imports.append(Path(source))
            if self.import_error is not None:
                raise self.import_error
            return self.import_result

        self.rt.router.import_file = fake_import

    async def asyncTearDown(self):
        await self.rt.registry.close()
        restore_loggers(self._logs)
        self.temp.cleanup()

    def leftovers(self):
        return list(self.rt.router.incoming.iterdir())

    async def start(self, phone=PHONE, client=None):
        client = client or FakeClient()
        with patch.object(add_id, "_new_client", lambda *args, **kwargs: client):
            return await self.service.start(phone), client

    async def test_start_requests_a_code_for_the_cleaned_number(self):
        pending, client = await self.start("+91 98765-43210")
        self.assertEqual(client.sent, [PHONE])
        self.assertEqual((pending.phone, pending.code_hash, pending.step), (PHONE, "HASH", "code"))
        self.assertTrue(pending.nonce)
        self.assertIs(self.service.pending, pending)
        self.assertTrue(client.connected)

    async def test_invalid_numbers_never_reach_telegram(self):
        def factory(*args, **kwargs):
            raise AssertionError("a client was created for an invalid number")

        with patch.object(add_id, "_new_client", factory):
            for value in ("", "12345", "9876543210", "+0123456789", "+91 12345", "my number"):
                with self.assertRaises(SafeError):
                    await self.service.start(value)
        self.assertIsNone(self.service.pending)
        self.assertEqual(self.leftovers(), [])

    async def test_send_code_errors_are_controlled_and_leave_nothing(self):
        cases = [
            (PhoneNumberInvalidError("bad"), "does not accept"),
            (PhoneNumberBannedError(), "banned"),
            (FloodWaitError(42), "42 seconds"),
            (ConnectionError("socket"), "connection"),
            (RuntimeError("secret detail"), "RuntimeError"),
        ]
        for error, expected in cases:
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(SafeError) as caught:
                    await self.start(client=FakeClient(send_error=error))
                self.assertIn(expected, str(caught.exception))
                self.assertNotIn("secret detail", str(caught.exception))
                self.assertIsNone(self.service.pending)
                self.assertEqual(self.leftovers(), [])

    async def test_failed_code_request_closes_its_client(self):
        client = FakeClient(send_error=PhoneNumberInvalidError())
        with self.assertRaises(SafeError):
            await self.start(client=client)
        self.assertEqual(client.disconnected, 1)
        self.assertFalse(client.connected)

    async def test_missing_api_credentials_are_refused(self):
        self.controller.update(api_id=0)
        with self.assertRaises(SafeError):
            await self.start()
        self.assertIsNone(self.service.pending)

    async def test_second_start_drops_the_first_login(self):
        first, first_client = await self.start()
        second, second_client = await self.start(client=FakeClient())
        self.assertIs(self.service.pending, second)
        self.assertEqual(first_client.disconnected, 1)
        self.assertFalse(first.folder.exists())
        self.assertTrue(second.folder.exists())
        self.assertEqual(self.leftovers(), [second.folder])

    async def test_wrong_code_keeps_the_step_then_stops(self):
        pending, _client = await self.start(client=FakeClient(sign_error=PhoneCodeInvalidError()))
        for _ in range(AddIdService.MAX_CODE_ATTEMPTS - 1):
            with self.assertRaises(SafeError) as caught:
                await self.service.submit_code(pending.nonce, CODE)
            self.assertNotIsInstance(caught.exception, AddIdStopped)
            self.assertIs(self.service.pending, pending)
        with self.assertRaises(AddIdStopped):
            await self.service.submit_code(pending.nonce, CODE)
        self.assertIsNone(self.service.pending)
        self.assertEqual(self.leftovers(), [])

    async def test_code_text_is_cleaned(self):
        pending, client = await self.start()
        outcome = await self.service.submit_code(pending.nonce, " 5 4 3 2 1 ")
        self.assertEqual(client.sign_calls[0]["code"], CODE)
        self.assertEqual(client.sign_calls[0]["phone_code_hash"], "HASH")
        self.assertEqual(outcome["account"], self.account)

    async def test_text_without_a_code_never_reaches_telegram(self):
        pending, client = await self.start()
        for value in ("hello", "123", "123456789", ""):
            with self.assertRaises(SafeError):
                await self.service.submit_code(pending.nonce, value)
        self.assertEqual(client.sign_calls, [])
        self.assertIs(self.service.pending, pending)

    async def test_password_step(self):
        pending, client = await self.start(client=FakeClient(
            sign_error=SessionPasswordNeededError(), password_error=PasswordHashInvalidError()))
        self.assertEqual(await self.service.submit_code(pending.nonce, CODE), "password")
        self.assertEqual(pending.step, "password")
        with self.assertRaises(SafeError):  # The code was already accepted.
            await self.service.submit_code(pending.nonce, CODE)
        for _ in range(AddIdService.MAX_PASSWORD_ATTEMPTS - 1):
            with self.assertRaises(SafeError) as caught:
                await self.service.submit_password(pending.nonce, PASSWORD)
            self.assertNotIsInstance(caught.exception, AddIdStopped)
        with self.assertRaises(AddIdStopped):
            await self.service.submit_password(pending.nonce, PASSWORD)
        self.assertIsNone(self.service.pending)
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(client.sign_calls[-1]["password"], PASSWORD)

    async def test_password_must_be_one_line(self):
        pending, _client = await self.start(client=FakeClient(sign_error=SessionPasswordNeededError()))
        await self.service.submit_code(pending.nonce, CODE)
        for value in ("", "a\nb", "x" * (add_id.MAX_PASSWORD_LENGTH + 1)):
            with self.assertRaises(SafeError):
                await self.service.submit_password(pending.nonce, value)
        self.assertIs(self.service.pending, pending)

    async def test_password_before_the_code_is_refused(self):
        pending, client = await self.start()
        with self.assertRaises(SafeError):
            await self.service.submit_password(pending.nonce, PASSWORD)
        self.assertEqual(client.sign_calls, [])

    async def test_expired_and_unoccupied_numbers_stop(self):
        for error, expected in ((PhoneCodeExpiredError(), "expired"),
                                (PhoneNumberUnoccupiedError(), "no Telegram account")):
            with self.subTest(error=type(error).__name__):
                pending, _client = await self.start(client=FakeClient(sign_error=error))
                with self.assertRaises(AddIdStopped) as caught:
                    await self.service.submit_code(pending.nonce, CODE)
                self.assertIn(expected, str(caught.exception))
                self.assertIsNone(self.service.pending)
                self.assertEqual(self.leftovers(), [])

    async def test_unknown_error_with_an_authorised_session_still_finishes(self):
        pending, _client = await self.start(client=FakeClient(sign_error=TypeNotFoundError("0x38116ee0")))
        outcome = await self.service.submit_code(pending.nonce, CODE)
        self.assertEqual(outcome["account"], self.account)
        self.assertEqual(len(self.imports), 1)

    async def test_unknown_error_without_a_session_stops(self):
        pending, _client = await self.start(client=FakeClient(sign_error=RuntimeError("x"), me=None))
        with self.assertRaises(AddIdStopped) as caught:
            await self.service.submit_code(pending.nonce, CODE)
        self.assertIn("RuntimeError", str(caught.exception))
        self.assertIsNone(self.service.pending)
        self.assertEqual(self.imports, [])

    async def test_wrong_nonce_no_pending_and_expired_step(self):
        with self.assertRaises(AddIdStopped):
            await self.service.submit_code("abc", CODE)
        pending, _client = await self.start()
        with self.assertRaises(AddIdStopped):
            await self.service.submit_code("other-nonce", CODE)
        self.assertIs(self.service.pending, pending)
        pending.created -= AddIdService.TTL + 1
        with self.assertRaises(AddIdStopped):
            await self.service.submit_code(pending.nonce, CODE)
        await self.service.cancel()
        self.assertIsNone(self.service.pending)

    async def test_finish_imports_the_login_session_and_cleans_up(self):
        pending, client = await self.start()
        source = pending.folder / "login.session"
        outcome = await self.service.submit_code(pending.nonce, CODE)
        self.assertEqual(self.imports, [source])
        self.assertIsNone(self.service.pending)
        self.assertFalse(pending.folder.exists())
        self.assertGreaterEqual(client.disconnected, 1)
        self.assertEqual(outcome, {"account": self.account, "created": False, "kept_active_job": False})

    async def test_import_failure_discards_the_login(self):
        self.import_error = SafeError("The local limit is 10 account profiles.")
        pending, _client = await self.start()
        with self.assertRaises(SafeError):
            await self.service.submit_code(pending.nonce, CODE)
        self.assertIsNone(self.service.pending)
        self.assertEqual(self.leftovers(), [])

    async def test_kept_active_job_changes_nothing_on_that_profile(self):
        self.account.store.update(protection_lock_enabled=False, unlock_deadline=999,
                                  protection_state={"initialized": True, "target_user_id": 1111})
        before = self.account.store.path.read_text()
        self.import_result = ImportResult(self.account, created=False, kept_active_job=True)
        pending, _client = await self.start()
        outcome = await self.service.submit_code(pending.nonce, CODE)
        self.assertTrue(outcome["kept_active_job"])
        self.assertEqual(self.account.store.path.read_text(), before)
        self.assertEqual(self.leftovers(), [])

    async def test_lock_is_armed_again_when_the_slot_was_off(self):
        self.account.store.update(protection_lock_enabled=False, unlock_deadline=999,
                                  protection_state={"initialized": True, "target_user_id": 4242, "armed_at": 5})
        pending, _client = await self.start()
        await self.service.submit_code(pending.nonce, CODE)
        data = self.account.store.reload()
        self.assertTrue(data["protection_lock_enabled"])
        self.assertEqual(data["unlock_deadline"], 0)
        self.assertEqual(data["protection_state"], {})

    async def test_state_of_another_account_is_never_carried_over(self):
        self.account.store.update(
            protection_state={"initialized": True, "target_user_id": 1111, "armed_at": 5},
            security_alerts_state={"cursor": 9}, otp_forward_state={"cursor": 9},
            email_info={"pattern": "x"}, login_email_change={"nonce": "y"},
            security_alerts_enabled=False, otp_forward_enabled=False)
        pending, _client = await self.start()
        await self.service.submit_code(pending.nonce, CODE)
        data = self.account.store.reload()
        self.assertEqual((data["protection_state"], data["security_alerts_state"], data["otp_forward_state"]), ({}, {}, {}))
        self.assertEqual((data["email_info"], data["login_email_change"]), ({}, {}))
        self.assertTrue(data["protection_lock_enabled"])
        self.assertTrue(data["security_alerts_enabled"])
        self.assertTrue(data["otp_forward_enabled"])

    async def test_valid_baseline_of_the_same_account_is_kept(self):
        baseline = {"initialized": True, "target_user_id": 4242, "armed_at": 5, "trusted": ["abc"]}
        self.account.store.update(protection_state=baseline)
        pending, _client = await self.start()
        await self.service.submit_code(pending.nonce, CODE)
        self.assertEqual(self.account.store.reload()["protection_state"], baseline)

    async def test_new_profile_keeps_the_lock_on_by_default(self):
        created = self.rt.registry.create()
        self.import_result = ImportResult(created, created=True, kept_active_job=False)
        pending, _client = await self.start()
        outcome = await self.service.submit_code(pending.nonce, CODE)
        self.assertTrue(outcome["created"])
        data = created.store.reload()
        self.assertTrue(data["protection_lock_enabled"])
        self.assertTrue(data["security_alerts_enabled"])
        self.assertTrue(data["otp_forward_enabled"])

    async def test_startup_sweep_removes_orphans_but_not_a_live_login(self):
        orphan = self.rt.router.incoming / "login-orphan"
        orphan.mkdir()
        (orphan / "login.session").write_bytes(b"leftover")
        pending, _client = await self.start()
        self.assertEqual(self.service.sweep_orphans(), 1)
        self.assertFalse(orphan.exists())
        self.assertTrue(pending.folder.exists())
        self.assertEqual(self.service.sweep_orphans(), 0)

    async def test_cancel_only_drops_its_own_login(self):
        pending, client = await self.start()
        await self.service.cancel("other-nonce")
        self.assertIs(self.service.pending, pending)
        await self.service.cancel(pending.nonce)
        self.assertIsNone(self.service.pending)
        self.assertEqual(client.disconnected, 1)
        self.assertEqual(self.leftovers(), [])
        await self.service.cancel()  # Nothing left: a no-op.

    async def test_code_and_password_never_reach_disk_or_the_log(self):
        client = FakeClient(sign_error=SessionPasswordNeededError())
        with self.assertLogs("add_id", level="INFO") as captured:
            pending, _ = await self.start(client=client)
            self.assertEqual(await self.service.submit_code(pending.nonce, CODE), "password")
            await self.service.submit_password(pending.nonce, PASSWORD)
        for path in self.root.rglob("*.json"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(CODE, text)
            self.assertNotIn(PASSWORD, text)
        self.assertTrue(captured.output)
        for line in captured.output:
            self.assertNotIn(CODE, line)
            self.assertNotIn(PASSWORD, line)
            self.assertNotIn(PHONE, line)


class RealImportTests(unittest.IsolatedAsyncioTestCase):
    """The finished login is handed to the real session importer (no network)."""

    async def asyncSetUp(self):
        self._logs = quiet_loggers("add_id", "sessions", "ingest")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.service = self.rt.add_id

    async def asyncTearDown(self):
        await self.rt.registry.close()
        restore_loggers(self._logs)
        self.temp.cleanup()

    async def test_login_session_becomes_a_normal_profile_session(self):
        import sqlite3
        from sessions import SessionManager

        class FileClient(FakeClient):
            def __init__(self, path):
                super().__init__()
                self.path = Path(str(path) + ".session")

            async def connect(self):
                await super().connect()
                db = sqlite3.connect(self.path)
                try:
                    db.execute("CREATE TABLE sessions (dc_id integer, server_address text, port integer, "
                               "auth_key blob, takeout_id integer)")
                    db.commit()
                finally:
                    db.close()

        async def fake_connected(manager):
            # What the real adapter does on a successful connect, minus the network.
            manager.adapter = NS(library="telethon", close=AsyncMock())
            manager.me = USER
            manager.store.update(library="telethon", detected_user_id=4242, detected_phone=PHONE)
            return manager.adapter

        with patch.object(add_id, "_new_client", lambda path, *args: FileClient(path)), \
                patch.object(SessionManager, "_ensure_connected", fake_connected):
            pending = await self.service.start(PHONE)
            self.assertTrue((pending.folder / "login.session").is_file())
            outcome = await self.service.submit_code(pending.nonce, CODE)
        account = outcome["account"]
        self.assertEqual(account.key, self.rt.registry.active_key)
        data = account.store.reload()
        self.assertTrue(data["session_name"].startswith("sessions/auto_"))
        self.assertTrue((account.store.root / data["session_name"]).is_file())
        self.assertEqual((data["library"], data["registered"]), ("telethon", True))
        self.assertEqual((data["account_user_id"], data["detected_user_id"]), (4242, 4242))
        self.assertEqual((data["owner_phone"], data["detected_phone"]), (PHONE, PHONE))
        self.assertEqual(data["bot_session_logout_at"], 0)
        self.assertTrue(data["protection_lock_enabled"])
        self.assertTrue(data["security_alerts_enabled"])
        self.assertTrue(data["otp_forward_enabled"])
        self.assertIsNone(self.service.pending)
        self.assertEqual(list(self.rt.router.incoming.iterdir()), [])
        self.assertEqual(self.rt.registry.keys(), [account.key])


class CleaningTests(unittest.TestCase):
    def test_phone(self):
        self.assertEqual(clean_phone("+91 98765-43210"), PHONE)
        self.assertEqual(clean_phone(" +4915204190777 "), "+4915204190777")
        for value in ("", None, "919876543210", "+0123", "+12345", "+1" * 9):
            self.assertEqual(clean_phone(value), "")

    def test_code(self):
        self.assertEqual(clean_code("54321"), CODE)
        self.assertEqual(clean_code(" 5 4 3 2 1 "), CODE)
        self.assertEqual(clean_code("Telegram code: 54321. Do not share it."), CODE)
        self.assertEqual(clean_code("code 54321 expires in 5 minutes"), CODE)
        for value in ("", None, "hello", "123", "123456789", "no digits here"):
            self.assertEqual(clean_code(value), "")


class FakeService:
    def __init__(self, account):
        self.account = account
        self.pending = NS(nonce="abc123", phone=PHONE)
        self.started, self.codes, self.passwords = [], [], []
        self.cancelled = 0
        self.abandoned = 0
        self.abandoned_nonces = []
        self.start_error = None
        self.code_error = None
        self.password_error = None
        self.code_outcome = {"account": account, "created": False, "kept_active_job": False}
        self.password_outcome = {"account": account, "created": False, "kept_active_job": False}

    async def start(self, phone):
        self.started.append(phone)
        if self.start_error is not None:
            raise self.start_error
        return self.pending

    async def submit_code(self, nonce, text):
        self.codes.append((nonce, text))
        if self.code_error is not None:
            raise self.code_error
        return self.code_outcome

    async def submit_password(self, nonce, text):
        self.passwords.append((nonce, text))
        if self.password_error is not None:
            raise self.password_error
        return self.password_outcome

    async def cancel(self, nonce=""):
        self.cancelled += 1

    def abandon_later(self, nonce=""):
        self.abandoned += 1
        self.abandoned_nonces.append(nonce)


class AddIdUiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._logs = quiet_loggers("add_id", "bot", "recovery")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.account = self.rt.current
        self.account.store.update(registered=True, account_user_id=4242, detected_user_id=4242,
                                  owner_phone=PHONE, label="Account 23")
        self.service = FakeService(self.account)
        self.rt.add_id = self.service
        self.ctx = NS(application=NS(bot_data={"runtime": self.rt},
                                     bot=NS(send_message=AsyncMock(), pin_chat_message=AsyncMock())),
                      user_data={}, args=[])

    async def asyncTearDown(self):
        await self.rt.registry.close()
        restore_loggers(self._logs)
        self.temp.cleanup()

    def message(self, text="", uid=1234):
        return NS(effective_user=NS(id=uid), effective_chat=NS(type="private"),
                  effective_message=NS(text=text, reply_text=AsyncMock(), delete=AsyncMock()),
                  callback_query=None)

    def pressed(self, data):
        update = self.message()
        update.callback_query = NS(data=data, answer=AsyncMock(), edit_message_text=AsyncMock())
        return update

    @staticmethod
    def shown(update):
        return update.effective_message.reply_text.await_args.args[0]

    async def open(self):
        update = self.message()
        await bot.addid_command(update, self.ctx)
        return update

    async def test_command_opens_the_number_step(self):
        update = await self.open()
        self.assertIn("ADD ID", self.shown(update))
        self.assertEqual(self.ctx.user_data["flow"], "addid_phone")
        self.assertEqual(self.ctx.user_data["draft"]["mode"], "addid")
        self.assertEqual(self.service.started, [])

    async def test_only_the_owner_may_start(self):
        update = self.message(uid=999)
        await bot.addid_command(update, self.ctx)
        self.assertEqual(self.shown(update), "Access denied.")
        self.assertNotIn("flow", self.ctx.user_data)

    async def test_menu_button_opens_the_flow(self):
        update = self.pressed("addid")
        await bot.callback(update, self.ctx)
        self.assertIn("ADD ID", self.shown(update))

    async def test_number_then_code_adds_the_id(self):
        await self.open()
        update = self.message("+91 98765 43210")
        await bot.text_input(update, self.ctx)
        self.assertEqual(self.service.started, ["+91 98765 43210"])
        self.assertEqual(self.ctx.user_data["flow"], "addid_code")
        self.assertEqual(self.ctx.user_data["draft"]["nonce"], "abc123")
        self.assertIn("login code", self.shown(update))
        update.effective_message.delete.assert_awaited()
        update = self.message(CODE)
        await bot.text_input(update, self.ctx)
        self.assertEqual(self.service.codes, [("abc123", CODE)])
        text = self.shown(update)
        self.assertIn("ID ADDED", text)
        self.assertIn("Protection lock: ON", text)
        self.assertIn("Security alerts: ON", text)
        self.assertIn("OTP forward: ON", text)
        self.assertIn("password was not saved", text)
        self.assertNotIn("flow", self.ctx.user_data)
        self.assertNotIn("draft", self.ctx.user_data)
        update.effective_message.delete.assert_awaited()

    async def test_number_error_keeps_the_number_step(self):
        await self.open()
        self.service.start_error = SafeError("Telegram does not accept this phone number.")
        update = self.message("12345")
        await bot.text_input(update, self.ctx)
        self.assertIn("does not accept", self.shown(update))
        self.assertIn("Nothing was added", self.shown(update))
        self.assertEqual(self.ctx.user_data["flow"], "addid_phone")

    async def test_two_factor_password_step(self):
        await self.open()
        await bot.text_input(self.message(PHONE), self.ctx)
        self.service.code_outcome = "password"
        update = self.message(CODE)
        await bot.text_input(update, self.ctx)
        self.assertEqual(self.ctx.user_data["flow"], "addid_password")
        self.assertIn("2FA", self.shown(update))
        update = self.message(PASSWORD)
        await bot.text_input(update, self.ctx)
        self.assertEqual(self.service.passwords, [("abc123", PASSWORD)])
        self.assertIn("ID ADDED", self.shown(update))
        self.assertNotIn(PASSWORD, self.shown(update))
        self.assertNotIn("flow", self.ctx.user_data)

    async def test_wrong_code_keeps_the_code_step(self):
        await self.open()
        await bot.text_input(self.message(PHONE), self.ctx)
        self.service.code_error = SafeError("That login code is not correct.")
        update = self.message("00000")
        await bot.text_input(update, self.ctx)
        self.assertIn("not correct", self.shown(update))
        self.assertEqual(self.ctx.user_data["flow"], "addid_code")

    async def test_stopped_login_clears_the_step(self):
        await self.open()
        await bot.text_input(self.message(PHONE), self.ctx)
        self.service.code_error = AddIdStopped("That login code has expired.")
        update = self.message("00000")
        await bot.text_input(update, self.ctx)
        self.assertIn("expired", self.shown(update))
        self.assertNotIn("flow", self.ctx.user_data)
        self.assertGreaterEqual(self.service.cancelled, 1)

    async def test_expired_draft_is_dropped(self):
        await self.open()
        await bot.text_input(self.message(PHONE), self.ctx)
        self.ctx.user_data["draft"]["created"] = int(time.time()) - 601
        update = self.message(CODE)
        await bot.text_input(update, self.ctx)
        self.assertIn("expired", self.shown(update))
        self.assertEqual(self.service.codes, [])
        self.assertNotIn("flow", self.ctx.user_data)

    async def test_stale_step_without_an_add_id_draft(self):
        self.ctx.user_data.update(flow="addid_code", draft={"mode": "reset", "created": int(time.time())})
        update = self.message(CODE)
        await bot.text_input(update, self.ctx)
        self.assertIn("no longer valid", self.shown(update))
        self.assertEqual(self.service.codes, [])

    async def test_cancel_drops_the_unfinished_login(self):
        await self.open()
        await bot.text_input(self.message(PHONE), self.ctx)
        update = self.message("/cancel")
        await bot.cancel_command(update, self.ctx)
        self.assertNotIn("flow", self.ctx.user_data)
        self.assertEqual(self.service.abandoned_nonces, ["abc123"])

    async def test_kept_active_job_is_reported(self):
        await self.open()
        await bot.text_input(self.message(PHONE), self.ctx)
        self.service.code_outcome = {"account": self.account, "created": False, "kept_active_job": True}
        update = self.message(CODE)
        await bot.text_input(update, self.ctx)
        self.assertIn("SIGNED IN, BUT NOT ATTACHED", self.shown(update))

    async def test_password_starting_with_a_slash_is_accepted(self):
        await self.open()
        await bot.text_input(self.message(PHONE), self.ctx)
        self.service.code_outcome = "password"
        await bot.text_input(self.message(CODE), self.ctx)
        update = self.message("/" + PASSWORD)
        await bot.unknown_command(update, self.ctx)
        self.assertEqual(self.service.passwords, [("abc123", "/" + PASSWORD)])

    async def test_document_during_the_flow_is_not_imported(self):
        await self.open()
        update = self.message()
        update.effective_message.document = NS(file_size=100)
        with patch.object(self.rt.router, "import_file", AsyncMock()) as importer:
            await bot.document_input(update, self.ctx)
        importer.assert_not_awaited()
        self.assertIn("No session file was read", self.shown(update))

    async def test_code_and_password_are_not_saved_in_the_ui_state(self):
        await self.open()
        await bot.text_input(self.message(PHONE), self.ctx)
        self.service.code_outcome = "password"
        await bot.text_input(self.message(CODE), self.ctx)
        await bot.text_input(self.message(PASSWORD), self.ctx)
        saved = self.store.reload()["owner_ui_state"]
        text = repr(saved)
        self.assertNotIn(CODE, text)
        self.assertNotIn(PASSWORD, text)

    def test_command_button_and_help_are_registered(self):
        self.assertGreaterEqual(tuple(int(part) for part in bot.VERSION.split(".")), (2, 54))
        self.assertIn('("addid", addid_command)', inspect.getsource(bot.main))
        self.assertIn('BotCommand("addid"', inspect.getsource(bot.on_startup))
        self.assertIn("addid", bot.EXACT_CALLBACKS)
        labels = {button.callback_data for row in bot.menu().inline_keyboard for button in row}
        self.assertIn("addid", labels)
        self.assertIn("/addid", bot.HELP)
        self.assertLessEqual(len(bot.HELP), 3596)


if __name__ == "__main__":
    unittest.main()
