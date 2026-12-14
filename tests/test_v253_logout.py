"""v2.53 one-shot logout of the bot's OWN session for a profile.

Offline only: no real account, bot token or session is used. The checks prove
that only the bot's own auth key is ended (auth.logOut), that no other device
is ever touched, and that a finished logout can never run twice.
"""
import asyncio
import inspect
import logging
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch

import bot
import session_logout
from accounts import AccountContext
from session_logout import logout_bot_session, run_one_shot_logouts
from sessions import SessionManager
from storage import SafeError, Store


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


class FloodWaitError(Exception):
    pass


class AuthKeyUnregisteredError(Exception):
    pass


def make_session_file(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    try:
        db.execute("CREATE TABLE sessions (dc_id integer, server_address text, port integer, "
                   "auth_key blob, takeout_id integer)")
        db.commit()
    finally:
        db.close()
    return path


class FakeClient:
    def __init__(self, error=None):
        self.calls = []
        self.error = error
        self.disconnected = 0

    async def __call__(self, request):
        self.calls.append(request)
        if self.error is not None:
            raise self.error
        return True

    async def disconnect(self):
        self.disconnected += 1


class FakeAdapter:
    library = "telethon"

    def __init__(self, error=None):
        self.client = FakeClient(error)
        self.closed = 0
        self.rpc_timeout = 5.0

    async def close(self):
        self.closed += 1

    async def reset_other_sessions(self):  # Must never be called by a logout.
        raise AssertionError("other devices were touched")


class LogoutTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._logs = quiet_loggers("session_logout")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.file = make_session_file(self.root / "sessions" / "auto_1234.session")
        self.store.update(session_name="sessions/auto_1234.session", library="telethon", registered=True,
                          account_user_id=7777, detected_user_id=7777, owner_phone="+4915204190777",
                          detected_phone="+4915204190777", label="Account 23", protection_lock_enabled=True,
                          protection_state={"initialized": True, "armed_at": 100})
        self.sessions = SessionManager(self.store)
        self.adapter = FakeAdapter()
        self.sessions.adapter = self.adapter
        self.sessions.me = NS(id=7777)
        self.ensure_error = None
        self.ensure_calls = 0

        async def _ensure_connected():
            self.ensure_calls += 1
            if self.ensure_error is not None:
                raise self.ensure_error
            return self.sessions.adapter

        self.sessions._ensure_connected = _ensure_connected
        self.account = AccountContext("0fc583a526aa", self.store, self.sessions, NS(lock=asyncio.Lock()))

    async def asyncTearDown(self):
        restore_loggers(self._logs)
        self.temp.cleanup()

    async def test_logout_ends_only_the_bot_session(self):
        result = await logout_bot_session(self.account)
        self.assertEqual(len(self.adapter.client.calls), 1)
        request = self.adapter.client.calls[0]
        self.assertEqual(type(request).__name__, "LogOutRequest")
        self.assertEqual(type(request).__module__, "telethon.tl.functions.auth")
        self.assertEqual(result, {"file_removed": True, "shared_file_kept": False})
        self.assertFalse(self.file.exists())
        self.assertIsNone(self.sessions.adapter)
        self.assertIsNone(self.sessions.me)
        data = self.store.reload()
        self.assertEqual((data["session_name"], data["library"]), ("", ""))
        self.assertGreater(data["bot_session_logout_at"], 0)
        # The profile, its identity and every protection setting stay as they were.
        self.assertTrue(data["protection_lock_enabled"])
        self.assertEqual(data["protection_state"], {"initialized": True, "armed_at": 100})
        self.assertEqual((data["account_user_id"], data["registered"]), (7777, True))
        self.assertEqual(data["owner_phone"], "+4915204190777")
        self.assertEqual(self.account.label(), "Account 23 | ID 7777 (bot session logged out)")

    async def test_dead_session_is_finalised_without_a_request(self):
        self.sessions.adapter = None
        self.ensure_error = SafeError("This Telethon session is not logged in. Provide a valid existing session.")
        result = await logout_bot_session(self.account)
        self.assertEqual(self.ensure_calls, 1)
        self.assertEqual(result, {"file_removed": True, "shared_file_kept": False})
        self.assertFalse(self.file.exists())
        self.assertEqual(self.store.reload()["session_name"], "")

    async def test_failed_request_keeps_the_session_and_the_file(self):
        self.adapter = FakeAdapter(FloodWaitError("wait"))
        self.sessions.adapter = self.adapter
        with self.assertRaises(FloodWaitError):
            await logout_bot_session(self.account)
        self.assertTrue(self.file.exists())
        data = self.store.reload()
        self.assertEqual(data["session_name"], "sessions/auto_1234.session")
        self.assertEqual(data["bot_session_logout_at"], 0)
        self.assertIs(self.sessions.adapter, self.adapter)

    async def test_key_already_dead_after_the_request_is_treated_as_logged_out(self):
        self.adapter = FakeAdapter(AuthKeyUnregisteredError("dead"))
        self.sessions.adapter = self.adapter
        result = await logout_bot_session(self.account)
        self.assertEqual(result["file_removed"], True)
        self.assertEqual(self.store.reload()["session_name"], "")
        self.assertIsNone(self.sessions.adapter)

    async def test_shared_session_file_is_never_deleted(self):
        shared = make_session_file(self.root / "shared.session")
        self.store.update(session_name="@local/shared.session")
        result = await logout_bot_session(self.account)
        self.assertEqual(result, {"file_removed": False, "shared_file_kept": True})
        self.assertTrue(shared.exists())
        self.assertEqual(self.store.reload()["session_name"], "")

    async def test_missing_file_still_detaches_the_profile(self):
        self.file.unlink()
        result = await logout_bot_session(self.account)
        self.assertEqual(result["file_removed"], False)
        self.assertEqual(self.store.reload()["session_name"], "")

    async def test_selecting_a_session_clears_the_logout_marker(self):
        await logout_bot_session(self.account)
        make_session_file(self.file)
        await self.sessions.select("sessions/auto_1234.session")
        self.assertEqual(self.store.reload()["bot_session_logout_at"], 0)
        self.assertEqual(self.account.label(), "Account 23 | ID 7777 (phone unverified)")


class OneShotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._logs = quiet_loggers("session_logout")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.calls = []
        self.error = None

        async def fake_logout(account):
            self.calls.append(account.key)
            if self.error is not None:
                raise self.error
            return {"file_removed": True, "shared_file_kept": False}

        self.fake_logout = fake_logout
        self.rt = NS(store=self.controller, registry=NS(get=lambda key: NS(key=key)))

    async def asyncTearDown(self):
        restore_loggers(self._logs)
        self.temp.cleanup()

    async def run_once(self, value="0fc583a526aa"):
        with patch.dict(os.environ, {"LOGOUT_BOT_SESSIONS": value}, clear=False), \
                patch.object(session_logout, "logout_bot_session", self.fake_logout):
            await run_one_shot_logouts(self.rt)

    async def test_no_environment_value_does_nothing(self):
        with patch.dict(os.environ, {}, clear=True):
            await run_one_shot_logouts(self.rt)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.controller.reload()["bot_session_logouts"], {})

    async def test_logout_runs_once_and_is_recorded(self):
        await self.run_once()
        self.assertEqual(self.calls, ["0fc583a526aa"])
        record = self.controller.reload()["bot_session_logouts"]["0fc583a526aa"]
        self.assertEqual((record["done"], record["attempts"], record["error"]), (True, 1, ""))
        self.assertGreater(record["at"], 0)
        await self.run_once()
        await self.run_once(" 0fc583a526aa , other ")
        self.assertEqual(self.calls, ["0fc583a526aa", "other"])

    async def test_failure_is_retried_up_to_the_limit(self):
        self.error = FloodWaitError("wait")
        for _ in range(session_logout.MAX_ATTEMPTS + 2):
            await self.run_once()
        self.assertEqual(self.calls, ["0fc583a526aa"] * session_logout.MAX_ATTEMPTS)
        record = self.controller.reload()["bot_session_logouts"]["0fc583a526aa"]
        self.assertEqual((record["done"], record["attempts"], record["error"]),
                         (False, session_logout.MAX_ATTEMPTS, "FloodWaitError"))

    async def test_unknown_profile_is_an_ordinary_failure(self):
        def missing(key):
            raise SafeError("That account no longer exists. Use /accounts again.")

        self.rt = NS(store=self.controller, registry=NS(get=missing))
        await self.run_once("deadbeefcafe")
        record = self.controller.reload()["bot_session_logouts"]["deadbeefcafe"]
        self.assertEqual((record["done"], record["error"]), (False, "SafeError"))


class WiringTests(unittest.TestCase):
    def test_startup_runs_the_one_shot_before_any_worker(self):
        source = inspect.getsource(bot.on_startup)
        self.assertIn("run_one_shot_logouts(rt)", source)
        self.assertLess(source.index("run_one_shot_logouts(rt)"), source.index('_spawn("multi-account-recovery-scheduler"'))

    def test_module_never_logs_out_other_devices(self):
        source = inspect.getsource(session_logout)
        self.assertNotIn(".reset_other_sessions(", source)
        self.assertIn("auth.LogOutRequest()", source)

    def test_version_and_defaults(self):
        self.assertGreaterEqual(tuple(int(part) for part in bot.VERSION.split(".")), (2, 53))
        from storage import DEFAULTS
        self.assertEqual(DEFAULTS["bot_session_logouts"], {})
        self.assertEqual(DEFAULTS["bot_session_logout_at"], 0)


if __name__ == "__main__":
    unittest.main()
