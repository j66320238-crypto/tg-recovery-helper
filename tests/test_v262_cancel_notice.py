"""v2.62: a reset cancelled outside the bot is reported well within 24 hours.

Offline only: no real account, bot token, session or chat is used. The checks
prove that every reset event is saved (so "which reset was cancelled, and when"
survives a restart), that one account the monitor cannot read no longer blocks
the accounts behind it, that a check which cannot run is reported once a day
instead of staying silent, that two passes are never more than six hours apart,
that the hourly scheduler notices a monitor that stopped completing passes, and
that the read-only reset_report op reads the disk without opening any session.
"""
import asyncio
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
from recovery import EVENTS_MAX, RecoveryEngine
from sessions import PasswordInfo
from storage import SafeError, Store


def info(pending=0, has_password=True):
    return PasswordInfo(has_password=has_password, has_recovery=False, hint="",
                        pending_reset_date=pending, login_email_pattern="",
                        login_email_supported=True, recovery_email_unconfirmed=False)


def waiting(store, label="Account 1"):
    store.update(registered=True, account_user_id=7777, detected_user_id=7777,
                 owner_phone="+911234567890", label=label, session_name="sessions/fake.session",
                 reset_status="waiting", phase="waiting", wait_kind="reset",
                 reset_started_at=1000, reset_until_date=5000, next_attempt_at=5000)


class ResetHistoryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.account = self.rt.current
        waiting(self.account.store)
        self.account.store.update(pending_new_password=self.rt.vault.seal("pw"), pending_hint="")

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def engine_with(self, info_result, clock=1000, ensure_error=None, decline=True):
        adapter = NS(info=AsyncMock(return_value=info_result), decline=AsyncMock(return_value=decline))

        async def ensure():
            if ensure_error is not None:
                raise ensure_error
            return adapter

        return RecoveryEngine(self.account.store, NS(ensure=ensure), self.rt.vault, lambda: clock)

    def events(self):
        return self.account.store.reload()["reset_events"]

    async def test_a_cancel_outside_is_recorded_once_per_deadline(self):
        engine = self.engine_with(info(pending=0, has_password=True))
        kind, _text = await engine.audit()
        self.assertEqual(kind, "cancelled")
        self.assertEqual(self.events(), [{"at": 1000, "event": "cancelled_outside", "until": 5000}])
        data = self.account.store.reload()
        self.assertEqual((data["last_audit_at"], data["last_audit_error"], data["last_audit_kind"]),
                         (1000, "", "cancelled"))
        notice = data["notices"][-1]
        self.assertIn("RESET WAS STOPPED (daily monitor)", notice)
        self.assertIn("will NOT request the reset again", notice)  # v2.62: the wording matches the rule
        await engine.audit()
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(sum(1 for n in self.account.store.reload()["notices"] if "daily monitor" in n), 1)

    async def test_an_active_reset_only_records_the_check(self):
        engine = self.engine_with(info(pending=5000))
        kind, _text = await engine.audit()
        self.assertEqual(kind, "ok")
        self.assertEqual(self.events(), [])
        self.assertEqual((self.account.store.reload()["last_audit_at"], self.account.store.reload()["last_audit_kind"]),
                         (1000, "ok"))

    async def test_a_changed_deadline_is_recorded(self):
        engine = self.engine_with(info(pending=9999))
        kind, _text = await engine.audit()
        self.assertEqual(kind, "changed")
        self.assertEqual(self.events(), [{"at": 1000, "event": "deadline_changed", "until": 9999}])

    async def test_a_new_request_and_an_attached_timer_are_recorded(self):
        engine = self.engine_with(info(pending=5000))
        engine._waiting(7000)
        engine._waiting(8000, existing=True)
        self.assertEqual([(item["event"], item["until"]) for item in self.events()],
                         [("reset_requested", 7000), ("attached", 8000)])

    async def test_the_owner_cancel_is_recorded(self):
        engine = self.engine_with(info(pending=5000))
        text = await engine.cancel()
        self.assertIn("Cancellation confirmed", text)
        self.assertEqual(self.events(), [{"at": 1000, "event": "cancelled_by_owner"}])
        self.assertEqual(self.account.store.reload()["reset_status"], "cancelled")

    async def test_a_dead_session_cancel_is_recorded_as_local_only(self):
        engine = self.engine_with(info(), ensure_error=SafeError("This Telethon session is not logged in."))
        text = await engine.cancel()
        self.assertIn("could NOT be declined", text)
        self.assertEqual(self.events(), [{"at": 1000, "event": "cancelled_by_owner_local_only"}])

    async def test_the_job_closed_at_the_deadline_records_the_cancel_once(self):
        engine = self.engine_with(info(pending=0, has_password=True), clock=6000)
        await engine.tick()
        data = self.account.store.reload()
        self.assertEqual(data["reset_status"], "cancelled")
        self.assertEqual(self.events(), [{"at": 6000, "event": "cancelled_outside", "until": 5000}])
        # A cancel the monitor had already seen is not written a second time.
        waiting(self.account.store)
        self.account.store.update(cancel_detected_for=5000, reset_events=[])
        await engine.tick()
        self.assertEqual(self.account.store.reload()["reset_status"], "cancelled")
        self.assertEqual(self.events(), [])

    async def test_the_history_keeps_the_newest_events_only(self):
        engine = self.engine_with(info())
        for number in range(EVENTS_MAX + 5):
            engine.clock = lambda value=number + 2000: value
            engine._record("owner_confirmed")
        events = self.events()
        self.assertEqual(len(events), EVENTS_MAX)
        self.assertEqual([item["at"] for item in events], list(range(2005, 2000 + EVENTS_MAX + 5)))

    async def test_a_failed_check_is_reported_once_a_day(self):
        now = 1795000000  # a real clock: "never told" is a timestamp of 0
        engine = self.engine_with(info(), clock=now)
        engine.audit_failed("SafeError")
        data = self.account.store.reload()
        self.assertEqual(data["last_audit_error"], "SafeError")
        self.assertEqual(data["last_audit_kind"], "failed")  # v2.63: the verdict of the last attempt
        self.assertEqual(data["reset_status"], "waiting")  # the job is never changed
        self.assertEqual(data["reset_until_date"], 5000)
        self.assertEqual(sum(1 for n in data["notices"] if "RESET CHECK FAILED" in n), 1)
        engine.clock = lambda: now + 3600
        engine.audit_failed("SafeError")
        self.assertEqual(sum(1 for n in self.account.store.reload()["notices"] if "RESET CHECK FAILED" in n), 1)
        engine.clock = lambda: now + 86400
        engine.audit_failed("TimeoutError")
        data = self.account.store.reload()
        self.assertEqual(data["last_audit_error"], "TimeoutError")
        self.assertEqual(sum(1 for n in data["notices"] if "RESET CHECK FAILED" in n), 2)
        # An account without a waiting job is not reported at all.
        self.account.store.update(reset_status="done", phase="done", notices=[])
        engine.audit_failed("SafeError")
        self.assertEqual(self.account.store.reload()["notices"], [])


class MonitorPassTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.a = self.rt.current
        self.b = self.rt.registry.create()
        waiting(self.a.store, "Account 1")
        waiting(self.b.store, "Account 2")
        self.app = NS(bot=NS(send_message=AsyncMock()))

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def sent(self):
        return "\n".join(call.args[1] for call in self.app.bot.send_message.await_args_list)

    async def test_one_stuck_account_no_longer_blocks_the_others(self):
        never = asyncio.Event()

        async def _hang():
            await never.wait()

        self.a.sessions.ensure = AsyncMock(side_effect=_hang)
        self.b.engine.audit = AsyncMock(return_value=("ok", "fine"))
        with patch.object(bot, "AUDIT_TIMEOUT", 0.05):
            await self.rt.daily_audit_all(self.app)
        self.b.engine.audit.assert_awaited_once()
        data = self.a.store.reload()
        self.assertEqual(data["last_audit_error"], "TimeoutError")
        self.assertEqual((data["reset_status"], data["reset_until_date"]), ("waiting", 5000))
        self.assertIn("RESET CHECK FAILED", self.sent())
        self.assertIn("TimeoutError", self.sent())
        state = self.store.reload()["reset_monitor"]
        self.assertEqual((state["waiting"], state["checked"], state["failed"]), (2, 1, 1))
        self.assertGreater(state["last_pass_at"], 0)

    async def test_a_pass_without_a_waiting_job_changes_nothing(self):
        self.a.store.update(reset_status="done", phase="done")
        self.b.store.update(reset_status="done", phase="done")
        await self.rt.daily_audit_all(self.app)
        self.assertEqual(self.app.bot.send_message.await_count, 0)
        state = self.store.reload()["reset_monitor"]
        self.assertEqual((state["waiting"], state["checked"], state["failed"]), (0, 0, 0))

    def test_two_passes_are_never_more_than_six_hours_apart(self):
        self.assertEqual(bot.reset_monitor_delay({"daily_audit_seconds": 86400}), 21600)
        self.assertEqual(bot.reset_monitor_delay({}), 21600)
        self.assertEqual(bot.reset_monitor_delay({"daily_audit_seconds": 7200}), 7200)
        self.assertEqual(bot.reset_monitor_delay({"daily_audit_seconds": 300}), 3600)
        self.assertEqual(bot.reset_monitor_delay({"daily_audit_seconds": "soon"}), 21600)
        self.assertEqual(bot.reset_monitor_delay({"daily_audit_seconds": 86400,
                                                  "reset_monitor_max_seconds": 7200}), 7200)
        self.assertEqual(bot.reset_monitor_delay({"daily_audit_seconds": 86400,
                                                  "reset_monitor_max_seconds": 999999}), 21600)

    def test_the_hourly_watchdog_warns_once_a_day_when_no_pass_completed(self):
        now = int(time.time())
        self.store.update(reset_monitor={"last_pass_at": now - 3600, "waiting": 2, "checked": 2, "failed": 0})
        self.rt.reset_monitor_watchdog()
        self.assertEqual(self.store.reload()["notices"], [])
        self.store.update(reset_monitor={"last_pass_at": now - 13 * 3600, "waiting": 2, "checked": 2, "failed": 0})
        self.rt.reset_monitor_watchdog()
        notices = self.store.reload()["notices"]
        self.assertEqual(len(notices), 1)
        self.assertIn("RESET MONITOR CHECK", notices[0])
        self.rt.reset_monitor_watchdog()
        self.assertEqual(len(self.store.reload()["notices"]), 1)
        self.store.update(notices=[], reset_monitor_warned_at=now - 86401)  # delivered; a day has passed
        self.rt.reset_monitor_watchdog()
        self.assertEqual(len(self.store.reload()["notices"]), 1)
        # Nothing is waiting: the watchdog stays quiet whatever the monitor did.
        self.store.update(notices=[])
        for account in (self.a, self.b):
            account.store.update(reset_status="done", phase="done")
        self.rt.reset_monitor_watchdog()
        self.assertEqual(self.store.reload()["notices"], [])


class ResetReportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.a = self.rt.current
        waiting(self.a.store, "Account 24")
        self.a.store.update(owner_phone="+48573568931", account_user_id=5313287701,
                            cancel_detected_for=5000, last_audit_at=1500,
                            reset_events=[{"at": 1000, "event": "reset_requested", "until": 5000},
                                          {"at": 1500, "event": "cancelled_outside", "until": 5000},
                                          {"at": 1600, "event": "Bad Name", "secret": "never reported"}])
        self.b = self.rt.registry.create()
        self.b.store.update(label="Account 25", owner_phone="+84583134632", account_user_id=12345,
                            reset_status="cancelled", phase="cancelled")
        self.a.sessions.ensure = AsyncMock(side_effect=AssertionError("no session may be opened"))
        self.b.sessions.ensure = AsyncMock(side_effect=AssertionError("no session may be opened"))
        # A profile that was removed from the bot: its folder is still on the disk.
        self.removed = self.rt.registry.folder / "3ed75da45543"
        self.removed.mkdir()
        (self.removed / "config.json").write_text(json.dumps({
            "label": "Account 29", "owner_phone": "+919876543210", "account_user_id": 987654321,
            "registered": True, "session_name": "sessions/old.session",
            "reset_status": "cancelled", "phase": "cancelled", "password_apply_status": "not_started",
            "reset_started_at": 1794731712, "reset_until_date": 1795336512,
            "cancel_detected_for": 1795336512, "pending_new_password": "fernet:never-reported",
            "reset_events": [{"at": 1794753773, "event": "cancelled_by_owner"}],
        }), encoding="utf-8")
        self.saved = os.environ.pop(owner_ops.ENV_KEY, None)

    async def asyncTearDown(self):
        os.environ.pop(owner_ops.ENV_KEY, None)
        if self.saved is not None:
            os.environ[owner_ops.ENV_KEY] = self.saved
        await self.rt.registry.close()
        self.temp.cleanup()

    async def test_the_report_reads_every_profile_folder_without_a_session(self):
        os.environ[owner_ops.ENV_KEY] = json.dumps({"id": "r1", "ops": [{"op": "reset_report"}]})
        self.assertTrue(await owner_ops.run_one_shot_ops(self.rt))
        result = self.store.reload()[owner_ops.STATE_KEY]["r1"]["results"][0]
        self.assertEqual((result["op"], result["ok"]), ("reset_report", True))
        rows = result["accounts"]
        self.assertEqual([(row["key"], row["in_roster"]) for row in rows],
                         [(self.a.key, True), (self.b.key, True), ("3ed75da45543", False)])
        first = rows[0]
        self.assertEqual((first["label"], first["phone_tail"], first["user_id_tail"]), ("Account 24", "8931", "7701"))
        self.assertEqual((first["reset_status"], first["phase"], first["reset_until_date"]), ("waiting", "waiting", 5000))
        self.assertEqual((first["cancel_detected_for"], first["last_audit_at"]), (5000, 1500))
        self.assertEqual(first["last_audit_kind"], "")
        self.assertEqual(first["events"], [{"at": 1000, "event": "reset_requested", "until": 5000},
                                           {"at": 1500, "event": "cancelled_outside", "until": 5000}])
        self.assertEqual((rows[1]["reset_status"], rows[1]["phone_tail"]), ("cancelled", "4632"))
        removed = rows[2]
        self.assertEqual((removed["label"], removed["phone_tail"], removed["user_id_tail"]), ("Account 29", "3210", "4321"))
        self.assertEqual((removed["reset_status"], removed["cancel_detected_for"]), ("cancelled", 1795336512))
        self.assertTrue(removed["has_pending_password"])
        self.assertEqual(removed["events"], [{"at": 1794753773, "event": "cancelled_by_owner"}])
        self.assertEqual(result["monitor"], {"last_pass_at": 0, "waiting": 0, "checked": 0, "failed": 0})
        self.assertEqual(result["monitor_max_seconds"], 21600)
        text = json.dumps(result)
        for secret in ("48573568931", "5313287701", "84583134632", "987654321", "9876543210", "fernet:", "never reported"):
            self.assertNotIn(secret, text)
        self.a.sessions.ensure.assert_not_awaited()
        self.b.sessions.ensure.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
