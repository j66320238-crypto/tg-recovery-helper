"""v2.52 Fetch latest OTP: read-only, and only while the account's protection
lock is OFF. Offline only: no real account, bot token or session is used."""
import inspect
import logging
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import bot
from otp_fetch import age_text, extract_code, fetch_latest_otp
from security_alerts import ServiceEvent
from storage import SafeError, Store

OTP_TEXT = "Telegram code: 54321. Do not give this code to anyone, even if they say they are from Telegram!"
NOTICE_TEXT = "New login. Device: Android. Please don't share login codes with others."


class TypeNotFoundError(Exception):
    invalid_constructor_id = 0x38116EE0


class FloodWaitError(Exception):
    pass


def quiet_loggers(*names):
    """Keep this file's log records away from a root file handler another test
    file leaves behind after its temp directory is gone."""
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


class FakeAdapter:
    def __init__(self, events=(), texts=None, fail_pages=(), page_error=None, text_error=None):
        self.events = list(events)
        self.texts = dict(texts or {})
        self.fail_pages = set(fail_pages)
        self.page_error = page_error
        self.text_error = text_error
        self.page_calls = []
        self.text_calls = []
        self.forward_calls = 0
        self.delete_calls = 0

    async def service_messages(self, offset_id=0, limit=50):
        self.page_calls.append(limit)
        if self.page_error is not None:
            raise self.page_error
        if limit in self.fail_pages:
            raise TypeNotFoundError("unknown object")
        return list(self.events)

    async def fetch_service_texts(self, ids):
        self.text_calls.append(list(ids))
        if self.text_error is not None:
            raise self.text_error
        return {int(i): self.texts.get(int(i), "") for i in ids}

    async def forward_service_messages(self, target, ids):
        self.forward_calls += 1
        return []

    async def delete_service_messages(self, ids):
        self.delete_calls += 1
        return 0


class FetchModuleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._logs = quiet_loggers("otp_fetch")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(protection_lock_enabled=False, session_name="sessions/fake.session",
                          registered=True, account_user_id=7777, detected_user_id=7777, label="Account 23")
        self.adapter = FakeAdapter(
            events=[ServiceEvent(101, 1000, "message"), ServiceEvent(102, 1010, "otp"),
                    ServiceEvent(103, 1020, "message")],
            texts={101: NOTICE_TEXT, 102: OTP_TEXT, 103: "Your password was changed."})
        self.sessions = NS(ensure=AsyncMock(return_value=self.adapter), me=NS(id=7777))
        self.account = NS(key="0fc583a526aa", store=self.store, sessions=self.sessions)

    async def asyncTearDown(self):
        restore_loggers(self._logs)
        self.temp.cleanup()

    async def test_lock_on_reads_nothing(self):
        self.store.update(protection_lock_enabled=True)
        result = await fetch_latest_otp(self.account)
        self.assertEqual(result, {"lock_on": True})
        self.sessions.ensure.assert_not_awaited()
        self.assertEqual(self.adapter.page_calls, [])
        self.assertEqual(self.adapter.text_calls, [])

    async def test_lock_off_returns_the_newest_code(self):
        result = await fetch_latest_otp(self.account)
        self.assertIs(result["lock_on"], False)
        self.assertIs(result["found"], True)
        self.assertEqual(result["code"], "54321")
        self.assertEqual(result["text"], OTP_TEXT)
        self.assertEqual((result["message_id"], result["date"], result["read"]), (102, 1010, 3))
        self.assertEqual(self.adapter.page_calls, [20])
        self.assertEqual(self.adapter.text_calls, [[103, 102, 101]])  # One read, newest first.
        self.assertEqual((self.adapter.forward_calls, self.adapter.delete_calls), (0, 0))

    async def test_newest_code_wins_and_outgoing_messages_are_ignored(self):
        self.adapter.events = [ServiceEvent(102, 1010, "otp"), ServiceEvent(150, 1050, "otp", True),
                               ServiceEvent(160, 1060, "message")]
        self.adapter.texts = {102: OTP_TEXT, 150: "Telegram code: 99999", 160: NOTICE_TEXT}
        result = await fetch_latest_otp(self.account)
        self.assertEqual((result["code"], result["message_id"]), ("54321", 102))
        self.assertEqual(self.adapter.text_calls, [[160, 102]])

    async def test_plain_telegram_code_is_found_whatever_the_label(self):
        self.adapter.events = [ServiceEvent(103, 1020, "message")]
        self.adapter.texts = {103: OTP_TEXT}
        result = await fetch_latest_otp(self.account)
        self.assertEqual((result["found"], result["code"], result["message_id"]), (True, "54321", 103))

    async def test_no_code_in_the_newest_messages(self):
        self.adapter.texts = {101: NOTICE_TEXT, 102: "hello", 103: "Your password was changed."}
        result = await fetch_latest_otp(self.account)
        self.assertEqual((result["found"], result["read"], result["newest_date"]), (False, 3, 1020))
        self.assertNotIn("code", result)

    async def test_empty_chat_is_not_an_error(self):
        self.adapter.events = []
        result = await fetch_latest_otp(self.account)
        self.assertEqual((result["found"], result["read"], result["newest_date"]), (False, 0, 0))
        self.assertEqual(self.adapter.text_calls, [])

    async def test_narrower_page_is_tried_when_the_wide_one_cannot_be_decoded(self):
        self.adapter.fail_pages = {20}
        result = await fetch_latest_otp(self.account)
        self.assertEqual(result["code"], "54321")
        self.assertEqual(self.adapter.page_calls, [20, 5])

    async def test_undecodable_chat_is_a_controlled_error(self):
        self.adapter.fail_pages = {20, 5, 1}
        with self.assertRaises(SafeError) as caught:
            await fetch_latest_otp(self.account)
        self.assertIn("0x38116ee0", str(caught.exception))
        self.assertEqual(self.adapter.page_calls, [20, 5, 1])
        self.assertEqual(self.adapter.text_calls, [])

    async def test_other_read_error_is_controlled_and_not_retried(self):
        self.adapter.page_error = FloodWaitError("wait 30")
        with self.assertRaises(SafeError) as caught:
            await fetch_latest_otp(self.account)
        self.assertIn("FloodWaitError", str(caught.exception))
        self.assertNotIn("wait 30", str(caught.exception))
        self.assertEqual(self.adapter.page_calls, [20])

    async def test_text_read_failure_is_controlled(self):
        self.adapter.text_error = FloodWaitError("wait 30")
        with self.assertRaises(SafeError) as caught:
            await fetch_latest_otp(self.account)
        self.assertIn("FloodWaitError", str(caught.exception))
        self.assertNotIn("54321", str(caught.exception))

    async def test_missing_session_is_refused_before_any_read(self):
        self.store.update(session_name="")
        with self.assertRaises(SafeError):
            await fetch_latest_otp(self.account)
        self.sessions.ensure.assert_not_awaited()

    async def test_unverified_account_is_refused_before_any_read(self):
        self.store.update(account_user_id=0, detected_user_id=0)
        with self.assertRaises(SafeError):
            await fetch_latest_otp(self.account)
        self.sessions.ensure.assert_not_awaited()

    async def test_foreign_session_is_refused_before_any_read(self):
        self.sessions.me = NS(id=1234)
        with self.assertRaises(SafeError):
            await fetch_latest_otp(self.account)
        self.assertEqual(self.adapter.page_calls, [])

    async def test_code_never_reaches_the_log_or_the_saved_state(self):
        before = self.store.path.read_text()
        with self.assertLogs("otp_fetch", level="INFO") as captured:
            await fetch_latest_otp(self.account)
        self.assertEqual(self.store.path.read_text(), before)
        self.assertTrue(captured.output)
        for line in captured.output:
            self.assertNotIn("54321", line)
            self.assertNotIn("Telegram code", line)


class CodeExtractionTests(unittest.TestCase):
    def test_code_follows_its_words(self):
        self.assertEqual(extract_code(OTP_TEXT), "54321")
        self.assertEqual(extract_code("Your login code: 24680"), "24680")
        self.assertEqual(extract_code("Your Telegram code is 13579."), "13579")
        self.assertEqual(extract_code("Telegram code: 54321\n\nYou can also tap on this link to log in:\n"
                                      "https://t.me/login/54321"), "54321")

    def test_security_notice_is_not_a_code(self):
        self.assertEqual(extract_code(NOTICE_TEXT), "")
        self.assertEqual(extract_code("Incomplete login attempt on 09/12/2026. "
                                      "Please don't share login codes with others."), "")

    def test_far_away_digits_are_not_a_code(self):
        self.assertEqual(extract_code("Your login code was requested. " + "x" * 80 + " 12345"), "")

    def test_empty_and_long_text_are_safe(self):
        self.assertEqual(extract_code(None), "")
        self.assertEqual(extract_code("Telegram code: " + "9" * 9000), "")

    def test_age_text(self):
        now = 1_000_000
        self.assertEqual(age_text(now - 5, now), "5s ago")
        self.assertEqual(age_text(now - 125, now), "2m 5s ago")
        self.assertEqual(age_text(now - 3725, now), "1h 2m ago")
        self.assertEqual(age_text(now - 90000, now), "1d 1h ago")
        self.assertEqual(age_text(now + 50, now), "0s ago")


class FetchUiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._logs = quiet_loggers("otp_fetch", "bot", "recovery")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.account = self.rt.current
        self.account.store.update(registered=True, account_user_id=7777, detected_user_id=7777,
                                  owner_phone="+911234567890", label="Account 23",
                                  session_name="sessions/fake.session", protection_lock_enabled=False)
        self.adapter = FakeAdapter(events=[ServiceEvent(102, int(time.time()) - 30, "otp")], texts={102: OTP_TEXT})
        self.account.sessions.ensure = AsyncMock(return_value=self.adapter)
        self.account.sessions.me = NS(id=7777)
        self.ctx = NS(application=NS(bot_data={"runtime": self.rt},
                                     bot=NS(send_message=AsyncMock(), pin_chat_message=AsyncMock())),
                      user_data={}, args=[])

    async def asyncTearDown(self):
        await self.rt.registry.close()
        restore_loggers(self._logs)
        self.temp.cleanup()

    def message(self, uid=1234):
        return NS(effective_user=NS(id=uid), effective_chat=NS(type="private"),
                  effective_message=NS(text="", reply_text=AsyncMock(), delete=AsyncMock()),
                  callback_query=None)

    def pressed(self, data):
        update = self.message()
        update.callback_query = NS(data=data, answer=AsyncMock(), edit_message_text=AsyncMock())
        return update

    @staticmethod
    def shown(update):
        return update.effective_message.reply_text.await_args.args[0]

    async def test_command_with_the_lock_off_shows_the_latest_code(self):
        before = self.account.store.path.read_text()
        update = self.message()
        await bot.fetchotp_command(update, self.ctx)
        text = self.shown(update)
        self.assertIn("LATEST OTP", text)
        self.assertIn("Account 23", text)
        self.assertIn("Code: 54321", text)
        self.assertIn(OTP_TEXT, text)
        self.assertIn("Read-only", text)
        self.assertEqual((self.adapter.forward_calls, self.adapter.delete_calls), (0, 0))
        self.assertEqual(self.account.store.path.read_text(), before)

    async def test_command_with_the_lock_on_refuses_without_reading(self):
        self.account.store.update(protection_lock_enabled=True)
        update = self.message()
        await bot.fetchotp_command(update, self.ctx)
        text = self.shown(update)
        self.assertIn("NOT AVAILABLE", text)
        self.assertIn("/unlock", text)
        self.assertNotIn("54321", text)
        self.assertEqual(self.adapter.page_calls, [])
        self.account.sessions.ensure.assert_not_awaited()

    async def test_menu_button_works(self):
        update = self.pressed("fetchotp")
        await bot.callback(update, self.ctx)
        self.assertIn("Code: 54321", self.shown(update))

    async def test_account_button_reads_that_profile_without_switching(self):
        other = self.rt.registry.create()
        other.store.update(registered=True, account_user_id=8888, detected_user_id=8888,
                           owner_phone="+919876543210", label="Account 24",
                           session_name="sessions/other.session", protection_lock_enabled=False)
        other_adapter = FakeAdapter(events=[ServiceEvent(7, int(time.time()) - 5, "otp")],
                                    texts={7: "Your login code: 24680"})
        other.sessions.ensure = AsyncMock(return_value=other_adapter)
        other.sessions.me = NS(id=8888)
        active = self.rt.registry.active_key
        update = self.pressed("acct:" + other.key + ":fetchotp")
        await bot.callback(update, self.ctx)
        text = self.shown(update)
        self.assertIn("Account 24", text)
        self.assertIn("Code: 24680", text)
        self.assertNotIn("54321", text)
        self.assertEqual(self.rt.registry.active_key, active)
        self.assertEqual(self.adapter.page_calls, [])

    async def test_stale_profile_button_is_refused(self):
        with self.assertRaises(SafeError):
            await bot.callback(self.pressed("acct:deadbeef0000:fetchotp"), self.ctx)
        self.assertEqual(self.adapter.page_calls, [])

    async def test_full_text_switch_off_hides_the_message_text(self):
        self.store.update(otp_owner_full_text=False)
        update = self.message()
        await bot.fetchotp_command(update, self.ctx)
        text = self.shown(update)
        self.assertIn("Code: 54321", text)
        self.assertNotIn("Do not give this code", text)

    async def test_no_code_found_is_said_plainly(self):
        self.adapter.events = [ServiceEvent(101, int(time.time()) - 60, "message")]
        self.adapter.texts = {101: NOTICE_TEXT}
        update = self.message()
        await bot.fetchotp_command(update, self.ctx)
        text = self.shown(update)
        self.assertIn("NO OTP FOUND", text)
        self.assertIn("newest 1 official message", text)
        self.assertNotIn("Android", text)

    async def test_read_failure_is_shown_as_a_controlled_message(self):
        self.adapter.fail_pages = {20, 5, 1}
        with self.assertRaises(SafeError) as caught:
            await bot.fetchotp_command(self.message(), self.ctx)
        self.assertIn("0x38116ee0", str(caught.exception))
        self.assertNotIn("54321", str(caught.exception))

    async def test_non_owner_cannot_fetch(self):
        update = self.message(uid=999)
        await bot.fetchotp_command(update, self.ctx)
        self.assertEqual(self.shown(update), "Access denied.")
        self.assertEqual(self.adapter.page_calls, [])

    async def test_code_never_reaches_the_log(self):
        with self.assertLogs("otp_fetch", level="INFO") as captured:
            await bot.fetchotp_command(self.message(), self.ctx)
        for line in captured.output:
            self.assertNotIn("54321", line)
            self.assertNotIn("Telegram code", line)

    def test_command_is_registered_and_documented(self):
        self.assertGreaterEqual(tuple(int(part) for part in bot.VERSION.split(".")), (2, 52))
        self.assertIn("/fetchotp", bot.HELP)
        self.assertLessEqual(len(bot.HELP), 3596)
        self.assertIn('("fetchotp", fetchotp_command)', inspect.getsource(bot.main))
        self.assertIn('BotCommand("fetchotp"', inspect.getsource(bot.on_startup))
        self.assertIn("fetchotp", bot.EXACT_CALLBACKS)
        labels = {button.callback_data for row in bot.menu().inline_keyboard for button in row}
        self.assertIn("fetchotp", labels)
        self.assertIn("autopass", labels)


if __name__ == "__main__":
    unittest.main()
