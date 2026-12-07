"""v2.19 additions: auto-relock timer, deliberate unlock, store cache, OTP flood pause."""
import asyncio
import contextlib
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import bot
import login_guard
import otp_forward
from storage import Store


class AutoRelockTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.account = self.rt.current
        self.account.store.update(registered=True, account_user_id=7777, detected_user_id=7777,
                                  owner_phone="+911234567890", label="Account 1",
                                  session_name="sessions/fake.session")
        self.guard = self.rt.guard

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    async def test_unlock_is_deliberate_and_sets_a_pending_timer(self):
        self.guard.clock = lambda: 1000
        self.account.store.update(auto_relock_seconds=60)
        await self.guard.set_lock(self.account.key, False)
        data = self.account.store.reload()
        self.assertFalse(data["protection_lock_enabled"])
        self.assertEqual(int(data["unlock_deadline"]), 1060)
        self.assertEqual(int(data["protection_generation"]), 1)

    async def test_unlock_with_disabled_timer_stays_off(self):
        self.guard.clock = lambda: 1000
        self.account.store.update(auto_relock_seconds=0)
        await self.guard.set_lock(self.account.key, False)
        data = self.account.store.reload()
        self.assertFalse(data["protection_lock_enabled"])
        self.assertEqual(int(data["unlock_deadline"]), 0)

    async def test_lock_on_clears_the_pending_timer(self):
        self.account.store.update(protection_lock_enabled=False, unlock_deadline=5000)
        with patch.object(login_guard.LoginGuard, "_adapter",
                          new=AsyncMock(return_value=(NS(), 7777))), \
             patch.object(login_guard.LoginGuard, "_read",
                          new=AsyncMock(return_value=({}, NS(current=True)))):
            await self.guard.set_lock(self.account.key, True)
        data = self.account.store.reload()
        self.assertTrue(data["protection_lock_enabled"])
        self.assertEqual(int(data["unlock_deadline"]), 0)

    async def test_auto_relock_fires_after_the_deadline_with_fresh_baseline(self):
        self.guard.clock = lambda: 2000
        self.account.store.update(protection_lock_enabled=False, unlock_deadline=1900, auto_relock_seconds=60)
        with patch.object(login_guard.LoginGuard, "set_lock", new=AsyncMock()) as mock_set:
            await self.guard.auto_relock(self.account.key)
        mock_set.assert_awaited_once_with(self.account.key, True)

    async def test_auto_relock_waits_while_the_deadline_is_future(self):
        self.guard.clock = lambda: 1000
        self.account.store.update(protection_lock_enabled=False, unlock_deadline=5000)
        with patch.object(login_guard.LoginGuard, "set_lock", new=AsyncMock()) as mock_set:
            await self.guard.auto_relock(self.account.key)
        mock_set.assert_not_awaited()

    async def test_auto_relock_ignores_an_already_locked_account(self):
        self.guard.clock = lambda: 1000
        self.account.store.update(protection_lock_enabled=True, unlock_deadline=900)
        with patch.object(login_guard.LoginGuard, "set_lock", new=AsyncMock()) as mock_set:
            await self.guard.auto_relock(self.account.key)
        mock_set.assert_not_awaited()

    async def test_auto_relock_fallback_keeps_the_previous_baseline(self):
        self.guard.clock = lambda: 2000
        self.account.store.update(protection_lock_enabled=False, unlock_deadline=1900,
                                  protection_state={"initialized": True, "armed_at": 100,
                                                    "target_user_id": 7777, "generation": 0},
                                  protection_generation=0)
        with patch.object(login_guard.LoginGuard, "set_lock",
                          new=AsyncMock(side_effect=login_guard.SafeError("read failed"))):
            await self.guard.auto_relock(self.account.key)
        data = self.account.store.reload()
        self.assertTrue(data["protection_lock_enabled"])  # Fallback re-armed state-only.
        self.assertEqual(int(data["unlock_deadline"]), 0)
        self.assertTrue(any("AUTO-ON" in notice for notice in data["notices"]))

    async def test_worker_does_not_rearm_without_a_deadline(self):
        self.account.store.update(protection_lock_enabled=False, unlock_deadline=0)
        with patch.object(login_guard.LoginGuard, "auto_relock", new=AsyncMock()) as mock_relock, \
             patch.object(login_guard.LoginGuard, "poll_account", new=AsyncMock()), \
             patch.object(login_guard.LoginGuard, "flush_account", new=AsyncMock()):
            task = asyncio.ensure_future(self.guard._account_worker(self.account.key, NS()))
            await asyncio.sleep(0.05)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        mock_relock.assert_not_awaited()

    async def test_worker_fires_auto_relock_when_a_deadline_exists(self):
        self.account.store.update(protection_lock_enabled=False, unlock_deadline=1)
        with patch.object(login_guard.LoginGuard, "auto_relock", new=AsyncMock()) as mock_relock, \
             patch.object(login_guard.LoginGuard, "poll_account", new=AsyncMock()), \
             patch.object(login_guard.LoginGuard, "flush_account", new=AsyncMock()):
            task = asyncio.ensure_future(self.guard._account_worker(self.account.key, NS()))
            await asyncio.sleep(0.05)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        mock_relock.assert_awaited()


class ParseDurationTests(unittest.TestCase):
    def test_units_and_plain_seconds(self):
        self.assertEqual(login_guard.parse_duration("45"), 45)
        self.assertEqual(login_guard.parse_duration("45s"), 45)
        self.assertEqual(login_guard.parse_duration("90m"), 5400)
        self.assertEqual(login_guard.parse_duration("2h"), 7200)
        self.assertEqual(login_guard.parse_duration("1d"), 86400)
        self.assertEqual(login_guard.parse_duration(" 5 m "), 300)

    def test_invalid_values(self):
        self.assertIsNone(login_guard.parse_duration("abc"))
        self.assertIsNone(login_guard.parse_duration("-5"))
        self.assertIsNone(login_guard.parse_duration(""))
        self.assertIsNone(login_guard.parse_duration("5x"))


class OtpFloodPauseTests(unittest.TestCase):
    async def test_calm_flood_backoff_caps_at_one_day(self):
        store_dir = tempfile.TemporaryDirectory()
        try:
            store = Store(Path(store_dir.name))
            store.update(owner_id=1, api_id=1, api_hash="a" * 32,
                         otp_forward_state={"initialized": True, "flood_strikes": 20})
            forwarder = otp_forward.OtpForwarder(NS(keys=lambda: []), NS(), clock=lambda: 1000)
            account = NS(store=store, key="main")

            class PeerFlood(Exception):
                pass

            forwarder._defer(account, PeerFlood())  # _defer is a sync helper.
            state = otp_forward.forward_state(store.reload())
            self.assertEqual(int(state["fwd_retry_at"]), 1000 + 86400)  # One quiet day, no hammering.
            self.assertEqual(state["error"], "PeerFlood")
        finally:
            store_dir.cleanup()


class StoreCacheTests(unittest.TestCase):
    def test_cache_returns_same_object_until_the_file_changes(self):
        store_dir = tempfile.TemporaryDirectory()
        try:
            store = Store(Path(store_dir.name))
            first = store.reload()
            self.assertIs(store.reload(), first)  # Unchanged file → cached dict.
            store.update(owner_id=4321)
            self.assertEqual(store.reload()["owner_id"], 4321)
        finally:
            store_dir.cleanup()

    def test_repeated_updates_stay_consistent(self):
        store_dir = tempfile.TemporaryDirectory()
        try:
            store = Store(Path(store_dir.name))
            for index in range(5):
                store.update(notices=[str(index)])
                self.assertEqual(store.reload()["notices"], [str(index)])
            self.assertTrue(store.path.exists())
        finally:
            store_dir.cleanup()


if __name__ == "__main__":
    unittest.main()
