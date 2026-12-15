"""v2.56 "End other devices" button, its automatic retry, and the one-shot owner ops.

Offline only: no real account, bot token or session is used. The checks prove
that only OTHER devices are ended (the bot's own session is kept), that a
refusal caused by a session younger than 24 hours schedules a retry at the end
of the remaining wait, that the owner is told, and that a one-shot password is
saved only when Telegram confirms it and never reaches state or logs.
"""
import asyncio
import inspect
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import bot
import owner_ops
from accounts import ACCOUNT_FIELDS
from dashboard import account_keyboard, account_screen
from login_guard import guard_state
from device_reset import (FRESH_FALLBACK_WAIT, FRESH_MARGIN, FRESH_SECONDS, MAX_FRESH_ATTEMPTS,
                          MAX_OTHER_ATTEMPTS, STATE_KEY, DeviceResetService, confirm_screen,
                          device_reset_state, fresh_wait, is_fresh_refusal, other_wait, pending_line)
from sessions import PyrogramAdapter, TelethonAdapter
from recovery import RecoveryEngine
from storage import DEFAULTS, SafeError, Store, Vault

PRIVATE = "PRIVATE-CONTENT 943816 https://example.invalid/login 203.0.113.42"
OTHER_HASH = 6044665349333333311


class FreshResetAuthorisationForbiddenError(Exception):
    pass


class FreshResetAuthorisationForbidden(Exception):
    pass


class SessionTooFreshError(Exception):
    pass


class FloodWaitError(Exception):
    seconds = 600


class AuthKeyUnregisteredError(Exception):
    pass


class RpcError(Exception):
    def __init__(self, message):
        super().__init__(message)
        self.message = message


class FakeAdapter:
    """Stands in for a session adapter: ends OTHER devices only."""

    def __init__(self, now, *, others=2, created=None, error=None):
        self.now = now
        self.others = others
        self.created = now - 10 * 86400 if created is None else created
        self.error = error
        self.calls = 0
        self.reads = 0
        self.read_error = None

    async def end_other_devices(self):
        self.calls += 1
        if self.error is not None:
            raise self.error
        ended, self.others = self.others, 0
        return ended

    async def authorizations(self):
        self.reads += 1
        if self.read_error is not None:
            raise self.read_error
        items = [NS(authorization_hash=0, created_at=self.created, current=True)]
        for index in range(self.others):
            items.append(NS(authorization_hash=OTHER_HASH + index, created_at=self.now - 5000, current=False))
        return items


def event(action=None):
    return NS(effective_user=NS(id=1234), effective_chat=NS(type="private"),
              effective_message=NS(reply_text=AsyncMock(), delete=AsyncMock()),
              callback_query=NS(data=action, answer=AsyncMock(), edit_message_text=AsyncMock()) if action else None)


def context(rt):
    return NS(application=NS(bot_data={"runtime": rt}, bot=NS(send_message=AsyncMock())), user_data={})


def buttons(keyboard):
    return [b for row in keyboard.inline_keyboard for b in row]


class MetadataTests(unittest.TestCase):
    def test_new_state_field_is_a_default_and_migrates(self):
        self.assertEqual(DEFAULTS[STATE_KEY], {})
        self.assertIn(STATE_KEY, ACCOUNT_FIELDS)

    def test_state_rejects_unknown_keys_text_and_bad_types(self):
        for raw in ({"text": PRIVATE}, {"status": "running"}, {"attempts": True}, {"attempts": -1},
                    {"retry_at": "soon"}, {"last_error": PRIVATE}, {"ended": 2**63}):
            with self.subTest(raw=raw), self.assertRaises(SafeError):
                device_reset_state({STATE_KEY: raw})
        self.assertEqual(device_reset_state({})["status"], "idle")

    def test_fresh_refusal_is_recognised_for_both_libraries(self):
        for error in (FreshResetAuthorisationForbiddenError(), FreshResetAuthorisationForbidden(),
                      SessionTooFreshError(), RpcError("FRESH_RESET_AUTHORISATION_FORBIDDEN"),
                      RpcError("SESSION_TOO_FRESH")):
            with self.subTest(error=type(error).__name__):
                self.assertTrue(is_fresh_refusal(error))
        for error in (FloodWaitError(), AuthKeyUnregisteredError(), RpcError("PEER_FLOOD"), ValueError("x")):
            with self.subTest(error=type(error).__name__):
                self.assertFalse(is_fresh_refusal(error))

    def test_remaining_wait_is_the_rest_of_telegram_24_hours(self):
        now = 1800000000
        self.assertEqual(fresh_wait(now - FRESH_SECONDS + 7200, now), 7200 + FRESH_MARGIN)  # 2 h left
        self.assertEqual(fresh_wait(now - 3600, now), FRESH_SECONDS - 3600 + FRESH_MARGIN)
        self.assertEqual(fresh_wait(0, now), FRESH_FALLBACK_WAIT)             # creation time unknown
        self.assertEqual(fresh_wait(now - FRESH_SECONDS - 500, now), FRESH_FALLBACK_WAIT)  # limit already passed
        self.assertEqual(fresh_wait(now + 10 * 86400, now), FRESH_SECONDS + FRESH_MARGIN)  # a skewed clock

    def test_other_wait_respects_flood_and_backs_off(self):
        self.assertEqual(other_wait(FloodWaitError(), 1), 601)
        self.assertEqual(other_wait(TimeoutError(), 1), 120)
        self.assertEqual(other_wait(ValueError("x"), 1), 300)
        self.assertEqual(other_wait(ValueError("x"), 20), 3600)

    def test_pending_line_is_empty_until_requested(self):
        self.assertEqual(pending_line({}, 100), "")
        self.assertIn("automatic retry", pending_line({STATE_KEY: {"status": "waiting", "retry_at": 200}}, 100))
        self.assertIn("due now", pending_line({STATE_KEY: {"status": "waiting", "retry_at": 50}}, 100))
        self.assertIn("not completed", pending_line({STATE_KEY: {"status": "failed", "last_error": "X"}}, 100))


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.now = [1800000000]
        self.api = self.attach(self.a, 7777)
        self.service = DeviceResetService(self.rt.registry, self.controller, clock=lambda: self.now[0])

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def attach(self, account, uid, **kwargs):
        account.store.update(account_user_id=uid, detected_user_id=uid, registered=True,
                             owner_phone="+911234567890", detected_phone="+911234567890",
                             session_name="sessions/fake.session", library="telethon")
        api = FakeAdapter(self.now[0], **kwargs)
        account.sessions.me = NS(id=uid, phone="+911234567890")
        account.sessions.ensure = AsyncMock(return_value=api)
        return api

    def state(self):
        return device_reset_state(self.a.store.reload())

    def notices(self):
        return self.a.store.reload()["notices"]

    async def test_owner_button_ends_other_devices_and_keeps_the_bot_session(self):
        outcome = await self.service.request(self.a.key)
        self.assertEqual(outcome.kind, "done")
        self.assertEqual(self.api.calls, 1)
        self.assertEqual(self.state()["status"], "done")
        self.assertEqual(self.state()["ended"], 2)
        self.assertEqual(self.notices(), [])  # The button's own reply is the notification.
        self.assertIn("2 other device(s) were logged out", outcome.text)

    async def test_nothing_to_end_sends_no_request(self):
        self.api.others = 0
        outcome = await self.service.request(self.a.key)
        self.assertEqual(outcome.kind, "done")
        self.assertEqual(self.state()["ended"], 0)
        self.assertIn("nothing to end", outcome.text)

    async def test_too_new_session_schedules_the_retry_after_the_remaining_wait(self):
        self.api.error = FreshResetAuthorisationForbiddenError()
        self.api.created = self.now[0] - FRESH_SECONDS + 7200  # 2 hours left
        outcome = await self.service.request(self.a.key)
        self.assertEqual(outcome.kind, "scheduled")
        self.assertEqual(self.state()["status"], "waiting")
        self.assertEqual(self.state()["retry_at"], self.now[0] + 7200 + FRESH_MARGIN)
        self.assertEqual(self.state()["created_at"], self.api.created)
        self.assertIn("less than 24 hours old", outcome.text)
        self.assertIn("2h 1m", outcome.text)
        self.assertEqual(self.api.calls, 1)

    async def test_scheduled_retry_is_not_due_before_the_wait_ends(self):
        self.api.error = FreshResetAuthorisationForbiddenError()
        self.api.created = self.now[0] - FRESH_SECONDS + 7200
        await self.service.request(self.a.key)
        self.now[0] += 7200
        self.assertEqual(await self.service.poll_all(), 0)
        self.assertEqual(self.api.calls, 1)
        again = await self.service.request(self.a.key)
        self.assertEqual(again.kind, "pending")  # A second tap never bypasses the wait.
        self.assertEqual(self.api.calls, 1)

    async def test_automatic_retry_runs_when_the_wait_ends_and_tells_the_owner(self):
        self.api.error = FreshResetAuthorisationForbiddenError()
        self.api.created = self.now[0] - FRESH_SECONDS + 7200
        await self.service.request(self.a.key)
        self.api.error = None
        self.now[0] += 7200 + FRESH_MARGIN
        self.assertEqual(await self.service.poll_all(), 1)
        self.assertEqual(self.api.calls, 2)
        self.assertEqual(self.state()["status"], "done")
        self.assertEqual(len(self.notices()), 1)
        self.assertTrue(self.notices()[0].startswith("OTHER DEVICES ENDED\n"))
        self.assertIn("bot's own session was kept", self.notices()[0])

    async def test_retry_that_is_still_refused_moves_one_hour_and_is_reported(self):
        self.api.error = FreshResetAuthorisationForbiddenError()
        self.api.created = self.now[0] - FRESH_SECONDS + 60  # refused at the limit itself
        await self.service.request(self.a.key)
        self.assertEqual(self.state()["retry_at"], self.now[0] + 60 + FRESH_MARGIN)
        self.now[0] = self.state()["retry_at"]
        self.assertEqual(await self.service.poll_all(), 1)
        self.assertEqual(self.state()["retry_at"], self.now[0] + FRESH_FALLBACK_WAIT)
        self.assertEqual(self.state()["fresh_attempts"], 2)
        self.assertEqual(len(self.notices()), 1)
        self.assertTrue(self.notices()[0].startswith("OTHER DEVICES NOT ENDED YET\n"))

    async def test_repeated_fresh_refusals_never_loop_forever(self):
        self.api.error = FreshResetAuthorisationForbiddenError()
        self.api.created = 0  # creation time unknown: one hour per try
        await self.service.request(self.a.key)
        for _ in range(MAX_FRESH_ATTEMPTS):
            self.now[0] = self.state()["retry_at"]
            await self.service.poll_all()
        self.assertEqual(self.state()["status"], "failed")
        self.assertTrue(self.notices()[-1].startswith("OTHER DEVICES COULD NOT BE ENDED\n"))
        before = self.api.calls
        self.now[0] += 10 * 86400
        self.assertEqual(await self.service.poll_all(), 0)
        self.assertEqual(self.api.calls, before)

    async def test_other_errors_back_off_then_stop_with_a_notice(self):
        self.api.error = FloodWaitError()
        outcome = await self.service.request(self.a.key)
        self.assertEqual(outcome.kind, "scheduled")
        self.assertEqual(self.state()["retry_at"], self.now[0] + 601)
        for _ in range(MAX_OTHER_ATTEMPTS):
            self.now[0] = self.state()["retry_at"]
            await self.service.poll_all()
        self.assertEqual(self.state()["status"], "failed")
        self.assertEqual(self.state()["last_error"], "FloodWaitError")
        self.assertTrue(self.notices()[-1].startswith("OTHER DEVICES COULD NOT BE ENDED\n"))

    async def test_dead_session_fails_at_once_without_retrying(self):
        self.api.error = AuthKeyUnregisteredError()
        outcome = await self.service.request(self.a.key)
        self.assertEqual(outcome.kind, "failed")
        self.assertEqual(self.state()["status"], "failed")
        self.assertEqual(self.api.calls, 1)

    async def test_missing_session_fails_without_a_request(self):
        self.a.store.update(session_name="")
        outcome = await self.service.request(self.a.key)
        self.assertEqual(outcome.kind, "failed")
        self.assertEqual(self.state()["last_error"], "NoSession")
        self.assertEqual(self.api.calls, 0)

    async def test_identity_mismatch_never_sends_a_request(self):
        self.a.sessions.me = NS(id=9999, phone="+911234567890")
        outcome = await self.service.request(self.a.key)
        self.assertEqual(outcome.kind, "failed")
        self.assertEqual(self.api.calls, 0)

    async def test_owner_can_cancel_a_scheduled_retry(self):
        self.api.error = FreshResetAuthorisationForbiddenError()
        await self.service.request(self.a.key)
        self.assertTrue(await self.service.cancel(self.a.key))
        self.assertEqual(self.state()["status"], "idle")
        self.assertFalse(await self.service.cancel(self.a.key))
        self.api.error = None
        self.now[0] += 10 * 86400
        self.assertEqual(await self.service.poll_all(), 0)
        self.assertEqual(self.api.calls, 1)

    async def test_removed_profile_is_refused_and_others_are_untouched(self):
        other = self.rt.registry.create()
        other_api = self.attach(other, 8888)
        with self.assertRaises(SafeError):
            await self.service.request("deadbeefcafe")
        self.assertEqual(other_api.calls, 0)

    async def test_unreadable_state_of_one_account_never_blocks_the_others(self):
        self.a.store.update(**{STATE_KEY: {"status": "running"}})
        other = self.rt.registry.create()
        other_api = self.attach(other, 8888)
        other.store.update(**{STATE_KEY: {"status": "waiting", "retry_at": 1, "attempts": 1}})
        self.assertEqual(await self.service.poll_all(), 1)
        self.assertEqual(other_api.calls, 1)
        self.assertEqual(device_reset_state(other.store.reload())["status"], "done")

    async def test_worker_flushes_only_after_an_attempt(self):
        flush = AsyncMock()
        with patch("device_reset.START_DELAY", 0), patch("device_reset.POLL_SECONDS", 0):
            task = asyncio.create_task(self.service.worker(flush))
            await asyncio.sleep(0.05)
            flush.assert_not_awaited()
            self.a.store.update(**{STATE_KEY: {"status": "waiting", "retry_at": 1, "attempts": 1}})
            await asyncio.sleep(0.05)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        flush.assert_awaited()
        self.assertEqual(self.state()["status"], "done")


class ButtonTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.a.store.update(account_user_id=7777, detected_user_id=7777, registered=True,
                            owner_phone="+911234567890", detected_phone="+911234567890",
                            session_name="sessions/fake.session", library="telethon")
        self.now = int(time.time())
        self.api = FakeAdapter(self.now)
        self.a.sessions.me = NS(id=7777, phone="+911234567890")
        self.a.sessions.ensure = AsyncMock(return_value=self.api)
        self.ctx = context(self.rt)

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def test_every_id_dashboard_has_the_button(self):
        keyboard = account_keyboard(self.a.key, self.a.store.reload())
        found = [b for b in buttons(keyboard) if b.callback_data == f"acct:{self.a.key}:devreset"]
        self.assertEqual([b.text for b in found], ["End other devices"])

    def test_confirmation_is_always_a_second_tap(self):
        text, keyboard = confirm_screen(self.a, 1800000000)
        labels = {b.text: b.callback_data for b in buttons(keyboard)}
        self.assertEqual(labels["Yes, end other devices"], f"acct:{self.a.key}:devresetc")
        self.assertEqual(labels["Cancel"], f"acct:{self.a.key}:refresh")
        self.assertNotIn("Cancel scheduled retry", labels)
        self.assertIn("cannot be undone", text)
        for data in labels.values():
            self.assertLessEqual(len(data.encode()), 64)

    def test_pending_retry_can_be_cancelled_from_the_same_screen(self):
        self.a.store.update(**{STATE_KEY: {"status": "waiting", "retry_at": 1800003600,
                                           "last_error": "FreshResetAuthorisationForbiddenError"}})
        text, keyboard = confirm_screen(self.a, 1800000000)
        labels = {b.text: b.callback_data for b in buttons(keyboard)}
        self.assertEqual(labels["Cancel scheduled retry"], f"acct:{self.a.key}:devresetx")
        self.assertIn("already scheduled", text)

    def test_account_option_and_router_accept_the_three_actions(self):
        source = inspect.getsource(bot.account_option)
        for action in ("devreset", "devresetc", "devresetx"):
            self.assertIn(f'"{action}"', source)
        self.assertIn("await account_option(update, context, parts[1], parts[2])",
                      inspect.getsource(bot._cb_acct))

    def test_worker_is_spawned_under_the_supervisor(self):
        self.assertIn('_spawn("other-devices-reset-worker"', inspect.getsource(bot.on_startup))

    async def test_first_tap_only_asks_and_second_tap_acts(self):
        update = event(f"acct:{self.a.key}:devreset")
        await bot.account_option(update, self.ctx, self.a.key, "devreset")
        self.assertEqual(self.api.calls, 0)
        body = update.callback_query.edit_message_text.await_args.args[0]
        self.assertIn("END OTHER DEVICES", body)
        update = event(f"acct:{self.a.key}:devresetc")
        await bot.account_option(update, self.ctx, self.a.key, "devresetc")
        self.assertEqual(self.api.calls, 1)
        body = update.callback_query.edit_message_text.await_args.args[0]
        self.assertIn("OTHER DEVICES ENDED", body)

    async def test_refusal_is_explained_on_the_button_and_cancel_stops_the_retry(self):
        self.api.error = FreshResetAuthorisationForbiddenError()
        self.api.created = self.now - FRESH_SECONDS + 7200
        update = event(f"acct:{self.a.key}:devresetc")
        await bot.account_option(update, self.ctx, self.a.key, "devresetc")
        body = update.callback_query.edit_message_text.await_args.args[0]
        self.assertIn("OTHER DEVICES NOT ENDED YET", body)
        self.assertIn("Automatic retry:", body)
        self.assertIn("2h 1m", body)
        update = event(f"acct:{self.a.key}:devresetx")
        await bot.account_option(update, self.ctx, self.a.key, "devresetx")
        self.assertEqual(device_reset_state(self.a.store.reload())["status"], "idle")

    async def test_devices_screen_offers_the_same_button(self):
        update = event(f"acct:{self.a.key}:devices")
        self.a.sessions.ensure = AsyncMock(return_value=NS(
            device_labels=AsyncMock(return_value=[]), passkeys=AsyncMock(return_value=[])))
        await bot.account_option(update, self.ctx, self.a.key, "devices")
        keyboard = update.callback_query.edit_message_text.await_args.kwargs["reply_markup"]
        self.assertIn(f"acct:{self.a.key}:devreset", [b.callback_data for b in buttons(keyboard)])


class _Auth:
    def __init__(self, hash_value, current=False):
        self.hash = hash_value
        self.current = current


class _AuthList:
    def __init__(self, items):
        self.authorizations = items


class FakeTelethonClient:
    """Models Telegram's authorization list: the all-at-once request removes
    every non-current authorization, a single-hash request removes one."""

    def __init__(self, items, error=None, leftover_error=None, keep=()):
        self.items, self.error, self.leftover_error = list(items), error, leftover_error
        self.keep = set(keep)  # hashes the all-at-once request leaves listed
        self.requests = []
        self.hashes = []

    async def __call__(self, request):
        name = type(request).__name__
        self.requests.append(name)
        if name == "GetAuthorizationsRequest":
            return _AuthList(list(self.items))
        if name == "ResetAuthorizationsRequest":
            if self.error is not None:
                raise self.error
            self.items = [item for item in self.items if item.current or item.hash in self.keep]
            return True
        if name == "ResetAuthorizationRequest":
            self.hashes.append(request.hash)
            if self.leftover_error is not None:
                raise self.leftover_error
            self.items = [item for item in self.items if item.current or item.hash != request.hash]
        return True


class FakePyrogramClient(FakeTelethonClient):
    async def invoke(self, request):
        name = type(request).__name__
        if name == "GetAuthorizations":
            self.requests.append(name)
            return _AuthList(list(self.items))
        if name == "ResetAuthorizations":
            self.requests.append(name)
            if self.error is not None:
                raise self.error
            self.items = [item for item in self.items if item.current or item.hash in self.keep]
            return True
        if name == "ResetAuthorization":
            self.requests.append(name)
            self.hashes.append(request.hash)
            self.items = [item for item in self.items if item.current or item.hash != request.hash]
        return True


class AdapterTests(unittest.IsolatedAsyncioTestCase):
    async def test_telethon_ends_only_other_devices_in_one_request(self):
        client = FakeTelethonClient([_Auth(0, True), _Auth(OTHER_HASH), _Auth(OTHER_HASH + 1)])
        adapter = TelethonAdapter()
        adapter.client = client
        self.assertEqual(await adapter.end_other_devices(), 2)
        self.assertEqual(client.requests, ["GetAuthorizationsRequest", "ResetAuthorizationsRequest",
                                           "GetAuthorizationsRequest", "GetAuthorizationsRequest"])
        self.assertEqual([item.hash for item in client.items], [0])

    async def test_telethon_sends_nothing_when_no_other_device_exists(self):
        client = FakeTelethonClient([_Auth(0, True)])
        adapter = TelethonAdapter()
        adapter.client = client
        self.assertEqual(await adapter.end_other_devices(), 0)
        self.assertEqual(client.requests, ["GetAuthorizationsRequest"])

    async def test_telethon_raises_a_fresh_refusal_and_never_falls_back_to_single_hashes(self):
        client = FakeTelethonClient([_Auth(0, True), _Auth(OTHER_HASH)],
                                    error=FreshResetAuthorisationForbiddenError())
        adapter = TelethonAdapter()
        adapter.client = client
        with self.assertRaises(FreshResetAuthorisationForbiddenError):
            await adapter.end_other_devices()
        self.assertEqual(client.requests, ["GetAuthorizationsRequest", "ResetAuthorizationsRequest"])
        self.assertEqual(client.hashes, [])
        self.assertEqual(len(client.items), 2)  # Nothing was ended.

    async def test_a_device_that_stays_listed_is_never_counted_as_ended(self):
        client = FakeTelethonClient([_Auth(0, True), _Auth(OTHER_HASH)], leftover_error=ValueError("still listed"),
                                    keep=(OTHER_HASH,))
        adapter = TelethonAdapter()
        adapter.client = client
        self.assertEqual(await adapter.end_other_devices(), 0)
        self.assertEqual(client.hashes, [OTHER_HASH])  # Only the other device; never the current hash.
        client = FakeTelethonClient([_Auth(0, True), _Auth(OTHER_HASH)], keep=(OTHER_HASH,))
        adapter = TelethonAdapter()
        adapter.client = client
        self.assertEqual(await adapter.end_other_devices(), 1)  # The single-hash follow-up ended it.
        self.assertEqual([item.hash for item in client.items], [0])

    async def test_pyrogram_ends_only_other_devices(self):
        client = FakePyrogramClient([_Auth(0, True), _Auth(OTHER_HASH)])
        adapter = PyrogramAdapter()
        adapter.client = client
        self.assertEqual(await adapter.end_other_devices(), 1)
        self.assertEqual(client.requests, ["GetAuthorizations", "ResetAuthorizations",
                                           "GetAuthorizations", "GetAuthorizations"])
        client = FakePyrogramClient([_Auth(0, True), _Auth(OTHER_HASH)],
                                    error=FreshResetAuthorisationForbidden())
        adapter = PyrogramAdapter()
        adapter.client = client
        with self.assertRaises(FreshResetAuthorisationForbidden):
            await adapter.end_other_devices()
        self.assertEqual(len(client.items), 2)

    async def test_password_check_is_read_only_and_reports_a_wrong_password(self):
        class Client:
            def __init__(self, error=None, has_password=True):
                self.error, self.has_password, self.requests = error, has_password, []

            async def __call__(self, request):
                self.requests.append(type(request).__name__)
                if type(request).__name__ == "GetPasswordRequest":
                    return NS(has_password=self.has_password)
                if self.error is not None:
                    raise self.error
                return True

        with patch("telethon.password.compute_check", return_value="CHECK") as compute:
            client = Client()
            adapter = TelethonAdapter()
            adapter.client = client
            self.assertTrue(await adapter.check_password("secret"))
            compute.assert_called_once()
            self.assertEqual(client.requests, ["GetPasswordRequest", "CheckPasswordRequest"])
            adapter = TelethonAdapter()
            adapter.client = Client(error=type("PasswordHashInvalidError", (Exception,), {})())
            self.assertFalse(await adapter.check_password("secret"))
            adapter = TelethonAdapter()
            adapter.client = Client(has_password=False)
            with self.assertRaises(SafeError):
                await adapter.check_password("secret")


class OwnerOpsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.a.store.update(account_user_id=7777, detected_user_id=7777, registered=True,
                            owner_phone="+911234567890", detected_phone="+911234567890",
                            session_name="sessions/fake.session", library="telethon")
        self.check = AsyncMock(return_value=True)
        self.now = int(time.time())
        self.a.sessions.me = NS(id=7777, phone="+911234567890")
        self.a.sessions.ensure = AsyncMock(return_value=NS(
            info=AsyncMock(return_value=NS(has_password=True, has_recovery=False, pending_reset_date=0,
                                           recovery_email_unconfirmed=False, login_email_supported=True)),
            authorizations=AsyncMock(return_value=[NS(current=True, created_at=self.now - 7200),
                                                   NS(current=False, created_at=self.now - 9000)]),
            check_password=self.check))
        self.saved = os.environ.pop(owner_ops.ENV_KEY, None)

    async def asyncTearDown(self):
        os.environ.pop(owner_ops.ENV_KEY, None)
        if self.saved is not None:
            os.environ[owner_ops.ENV_KEY] = self.saved
        await self.rt.registry.close()
        self.temp.cleanup()

    def record(self):
        return self.controller.reload()[owner_ops.STATE_KEY]

    async def test_probe_reports_only_safe_fields(self):
        os.environ[owner_ops.ENV_KEY] = json.dumps({"id": "p1", "ops": [{"op": "probe", "keys": [self.a.key]}]})
        await owner_ops.run_one_shot_ops(self.rt)
        result = self.record()["p1"]["results"][0]
        self.assertTrue(result["ok"])
        self.assertEqual(result["phone_tail"], "7890")
        self.assertEqual(result["other_devices"], 1)
        self.assertEqual(result["current_age_s"], 7200)
        self.assertTrue(result["has_password"])
        self.assertNotIn("911234567890", json.dumps(self.record()))

    async def test_correct_password_is_saved_as_the_encrypted_universal_password(self):
        os.environ[owner_ops.ENV_KEY] = json.dumps(
            {"id": "u1", "ops": [{"op": "try_universal", "key": self.a.key, "password": "RIGHT-PASSWORD"}]})
        await owner_ops.run_one_shot_ops(self.rt)
        result = self.record()["u1"]["results"][0]
        self.assertTrue(result["ok"] and result["saved"])
        saved = self.controller.reload()["universal_password"]
        self.assertTrue(saved.startswith("fernet:"))
        self.assertEqual(self.rt.vault.open(saved), "RIGHT-PASSWORD")
        self.assertNotIn("RIGHT-PASSWORD", json.dumps(self.record()) + json.dumps(self.controller.reload()["notices"]))

    async def test_wrong_password_is_never_saved(self):
        self.check.return_value = False
        os.environ[owner_ops.ENV_KEY] = json.dumps(
            {"id": "u2", "ops": [{"op": "try_universal", "key": self.a.key, "password": "WRONG-PASSWORD"}]})
        await owner_ops.run_one_shot_ops(self.rt)
        result = self.record()["u2"]["results"][0]
        self.assertFalse(result["ok"] or result["saved"])
        self.assertEqual(self.controller.reload()["universal_password"], "")
        self.assertNotIn("WRONG-PASSWORD", json.dumps(self.controller.reload()["notices"]))

    async def test_the_same_id_never_runs_twice(self):
        os.environ[owner_ops.ENV_KEY] = json.dumps(
            {"id": "u3", "ops": [{"op": "try_universal", "key": self.a.key, "password": "RIGHT-PASSWORD"}]})
        await owner_ops.run_one_shot_ops(self.rt)
        self.controller.update(universal_password="")
        await owner_ops.run_one_shot_ops(self.rt)
        self.assertEqual(self.check.await_count, 1)
        self.assertEqual(self.controller.reload()["universal_password"], "")

    async def test_bad_input_and_unknown_ops_change_nothing(self):
        for raw in ("not json", "[]", '{"id": "x"}', json.dumps({"id": "bad id", "ops": [{"op": "probe"}]}),
                    json.dumps({"id": "u5", "ops": [{"op": "delete_everything"}]})):
            with self.subTest(raw=raw):
                os.environ[owner_ops.ENV_KEY] = raw
                await owner_ops.run_one_shot_ops(self.rt)
        self.assertEqual(self.record()["u5"]["results"], [{"op": "delete_everything", "error": "UnknownOp"}])
        os.environ[owner_ops.ENV_KEY] = json.dumps(
            {"id": "u4", "ops": [{"op": "try_universal", "key": self.a.key, "password": ""}]})
        await owner_ops.run_one_shot_ops(self.rt)
        self.assertEqual(self.record()["u4"]["results"][0]["error"], "InvalidPasswordInput")
        self.assertEqual(self.check.await_count, 0)
        self.assertEqual(self.controller.reload()["universal_password"], "")

    async def test_tail_selects_the_account_and_the_live_phone_must_agree(self):
        os.environ[owner_ops.ENV_KEY] = json.dumps(
            {"id": "t1", "ops": [{"op": "try_universal", "tail": "7890", "password": "RIGHT-PASSWORD"}]})
        await owner_ops.run_one_shot_ops(self.rt)
        result = self.record()["t1"]["results"][0]
        self.assertTrue(result["ok"] and result["saved"])
        self.assertEqual(result["key"], self.a.key)

    async def test_unknown_ambiguous_or_mismatched_tail_never_sends_the_password(self):
        other = self.rt.registry.create()
        other.store.update(owner_phone="+919999967890", detected_phone="+919999967890")
        for op_id, tail in (("t2", "0000"), ("t3", "7890")):
            os.environ[owner_ops.ENV_KEY] = json.dumps(
                {"id": op_id, "ops": [{"op": "try_universal", "tail": tail, "password": "RIGHT-PASSWORD"}]})
            await owner_ops.run_one_shot_ops(self.rt)
        self.assertEqual(self.record()["t2"]["results"][0]["error"], "NoSuchAccount")
        self.assertEqual(self.record()["t3"]["results"][0]["error"], "AmbiguousTail")
        other.store.update(owner_phone="+919999900000", detected_phone="+919999900000")  # no longer ambiguous
        self.a.sessions.me = NS(id=7777, phone="+910000000000")  # the live session is another number
        os.environ[owner_ops.ENV_KEY] = json.dumps(
            {"id": "t4", "ops": [{"op": "try_universal", "tail": "7890", "password": "RIGHT-PASSWORD"}]})
        await owner_ops.run_one_shot_ops(self.rt)
        self.assertEqual(self.record()["t4"]["results"][0]["error"], "PhoneMismatch")
        self.assertEqual(self.check.await_count, 0)
        self.assertEqual(self.controller.reload()["universal_password"], "")

class ApplyAdapter:
    """A 2FA-OFF account whose session is too new to end other logins."""

    def __init__(self, now, logout_error):
        self.now, self.logout_error = now, logout_error
        self.logout_calls = 0
        self.ended = 1

    async def info(self):
        from sessions import PasswordInfo
        return PasswordInfo(False)

    async def set_password(self, password, hint):
        return True

    async def device_labels(self):
        return []

    async def reset_other_sessions(self):
        self.logout_calls += 1
        raise self.logout_error

    async def authorizations(self):
        return [NS(authorization_hash=0, created_at=self.now - 7200, current=True),
                NS(authorization_hash=OTHER_HASH, created_at=self.now - 9000, current=False)]

    async def end_other_devices(self):
        self.logout_calls += 1
        return self.ended


class PasswordApplyRetryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.vault = Vault(self.root)
        self.store.update(owner_id=1234, account_user_id=1234, registered=True, owner_phone="+911234567890",
                          session_name="sessions/fake.session", library="telethon",
                          pending_new_password=self.vault.seal("job-password"), pending_hint="",
                          password_apply_status="pending", password_action="reset")
        self.now = [1800000000]
        self.adapter = ApplyAdapter(self.now[0], FreshResetAuthorisationForbiddenError())
        self.engine = RecoveryEngine(self.store, NS(ensure=AsyncMock(return_value=self.adapter)),
                                     self.vault, lambda: self.now[0])

    async def asyncTearDown(self):
        self.temp.cleanup()

    def account(self):
        return NS(key="main", store=self.store, engine=NS(lock=asyncio.Lock()), label=lambda: "Account test",
                  sessions=NS(me=NS(id=1234), ensure=AsyncMock(return_value=self.adapter)))

    async def test_password_set_on_a_new_session_schedules_the_device_logout(self):
        await self.engine._apply(self.adapter)
        self.assertEqual(self.store.reload()["password_apply_status"], "applied")
        state = device_reset_state(self.store.reload())
        self.assertEqual(state["status"], "waiting")
        self.assertEqual(state["retry_at"], self.now[0] + FRESH_SECONDS - 7200 + FRESH_MARGIN)
        notice = self.store.reload()["notices"][-1]
        self.assertIn("PASSWORD RESET DONE", notice)
        self.assertIn("less than 24 hours old", notice)
        self.assertIn("automatically at", notice)

    async def test_the_scheduled_logout_runs_by_itself_and_tells_the_owner(self):
        await self.engine._apply(self.adapter)
        account = self.account()
        service = DeviceResetService(NS(keys=lambda: ["main"], get=lambda key=None: account), self.store,
                                     clock=lambda: self.now[0])
        self.assertEqual(await service.poll_all(), 0)
        self.now[0] = device_reset_state(self.store.reload())["retry_at"]
        self.assertEqual(await service.poll_all(), 1)
        self.assertEqual(device_reset_state(self.store.reload())["status"], "done")
        self.assertTrue(self.store.reload()["notices"][-1].startswith("OTHER DEVICES ENDED\n"))

    async def test_an_existing_schedule_is_not_pushed_back(self):
        self.store.update(**{STATE_KEY: {"status": "waiting", "retry_at": self.now[0] + 60, "attempts": 1,
                                         "fresh_attempts": 1, "requested_at": self.now[0] - 10,
                                         "last_error": "FreshResetAuthorisationForbiddenError"}})
        await self.engine._apply(self.adapter)
        state = device_reset_state(self.store.reload())
        self.assertEqual(state["retry_at"], self.now[0] + 60)
        self.assertEqual(state["attempts"], 1)

    async def test_other_logout_errors_schedule_nothing(self):
        self.adapter.logout_error = FloodWaitError()
        await self.engine._apply(self.adapter)
        self.assertEqual(device_reset_state(self.store.reload())["status"], "idle")
        self.assertIn("could not be confirmed (FloodWaitError)", self.store.reload()["notices"][-1])

class DeadSessionDisplayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.a.store.update(account_user_id=7777, detected_user_id=7777, registered=True,
                            owner_phone="+911234567890", detected_phone="+911234567890",
                            session_name="sessions/fake.session", library="telethon")

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def screen(self):
        return account_screen(self.a, 1800000000)[0]

    async def test_dashboard_says_the_session_is_not_logged_in(self):
        self.a.store.update(otp_forward_state={"error": "AuthKeyUnregisteredError"})
        text = self.screen()
        self.assertIn("NOT LOGGED IN", text)
        self.assertIn("AuthKeyUnregisteredError", text)
        self.assertIn("NEW session file", text)

    async def test_no_banner_for_other_errors_or_a_disabled_forwarder(self):
        for state, enabled in (({"error": "FloodWaitError"}, True),
                               ({"error": "AuthKeyUnregisteredError"}, False)):
            with self.subTest(state=state, enabled=enabled):
                self.a.store.update(otp_forward_state=state, otp_forward_enabled=enabled)
                self.assertNotIn("NOT LOGGED IN", self.screen())

    async def test_protection_lock_records_the_real_reason(self):
        self.a.sessions.ensure = AsyncMock(side_effect=SafeError(
            "This Telethon session is not logged in. Provide a valid existing session of your own account."))
        await self.rt.guard.poll_account(self.a)
        self.assertEqual(guard_state(self.a.store.reload())["error"], "SessionNotLoggedIn")
        self.a.store.update(otp_forward_state={}, otp_forward_enabled=False)
        self.assertIn("NOT LOGGED IN", self.screen())

    async def test_a_profile_mismatch_is_still_not_called_a_dead_session(self):
        self.a.store.update(account_user_id=8888, detected_user_id=8888)
        self.a.sessions.me = NS(id=7777)
        self.a.sessions.ensure = AsyncMock(return_value=NS())
        await self.rt.guard.poll_account(self.a)
        self.assertEqual(guard_state(self.a.store.reload())["error"], "SafeError")
        self.assertNotIn("NOT LOGGED IN", self.screen())


class StatusTests(unittest.TestCase):
    def test_log_tail_pages_backwards_and_redacts_digits(self):
        import render_entry
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "bot.log").write_text("".join("line %d code 12345\n" % i for i in range(10)))
            self.assertEqual(render_entry._log_tail(Path(tmp), 2), ["line 8 code ****", "line 9 code ****"])
            self.assertEqual(render_entry._log_tail(Path(tmp), 2, 3), ["line 5 code ****", "line 6 code ****"])
            self.assertEqual(render_entry._log_tail(Path(tmp), 5, 50), [])
            self.assertEqual(render_entry._log_tail(Path(tmp), 3, 0), ["line 7 code ****", "line 8 code ****",
                                                                       "line 9 code ****"])


if __name__ == "__main__":
    unittest.main()
