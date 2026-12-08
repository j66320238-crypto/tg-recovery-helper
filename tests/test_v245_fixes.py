"""v2.45 gates: bounded off-loop state I/O, warning dedupe, last_msg_at,
runtime->durable session sync-back, and bounded Telegram RPCs (call_once)."""
import asyncio
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from storage import SafeError  # noqa: E402
from otp_forward import _io, forward_state  # noqa: E402


class IoHelperTests(unittest.TestCase):
    def test_io_returns_result(self):
        async def run():
            return await _io(lambda: 41 + 1)
        self.assertEqual(asyncio.run(run()), 42)

    def test_io_passes_arguments(self):
        async def run():
            return await _io(lambda a, b: a * b, 6, 7)
        self.assertEqual(asyncio.run(run()), 42)

    def test_io_runs_off_the_event_loop(self):
        async def run():
            ticks = []

            async def ticker():
                for _ in range(25):
                    await asyncio.sleep(0.02)
                    ticks.append(1)

            def blocking_io():
                time.sleep(0.35)

            await asyncio.gather(_io(blocking_io), ticker())
            return len(ticks)
        self.assertGreaterEqual(asyncio.run(run()), 8,
                                "the loop must keep ticking while blocking I/O runs in a thread")

    def test_io_timeout_raises_safeerror(self):
        async def run():
            return await _io(time.sleep, 0.6, timeout=0.1)
        with self.assertRaises(SafeError):
            asyncio.run(run())


class ForwardStateFieldTests(unittest.TestCase):
    def test_last_msg_at_is_allowed_and_numbered(self):
        st = forward_state({"otp_forward_state": {"initialized": True, "last_msg_at": 123}})
        self.assertEqual(st["last_msg_at"], 123)
        st2 = forward_state({"otp_forward_state": {"initialized": True}})
        self.assertEqual(st2["last_msg_at"], 0)

    def test_unknown_state_key_still_rejected(self):
        with self.assertRaises(SafeError):
            forward_state({"otp_forward_state": {"initialized": True, "totally_unknown": 1}})


class DedupeTests(unittest.TestCase):
    def test_duplicate_warning_suppressed_within_window(self):
        import logging

        import bot
        f = bot._DedupeFilter()
        rec = logging.LogRecord(
            "login_guard", logging.WARNING, "p", 1,
            "Protection check deferred (%s); no identifiers or exception values logged",
            ("SafeError",), None)
        self.assertTrue(f.filter(rec))
        self.assertFalse(f.filter(rec))  # same logger + template inside the window
        other = logging.LogRecord("otp_forward", logging.WARNING, "p", 1, "other %s", ("X",), None)
        self.assertTrue(f.filter(other))
        info_rec = logging.LogRecord("any", logging.INFO, "p", 1, "same message", None, None)
        self.assertTrue(f.filter(info_rec))  # INFO never suppressed


class RuntimeSyncBackTests(unittest.TestCase):
    def _owner_cls(self):
        import sessions
        for name in dir(sessions):
            obj = getattr(sessions, name)
            if isinstance(obj, type) and getattr(obj, "_runtime_copy", None):
                return obj
        raise AssertionError("_runtime_copy owner class not found")

    def _fresh_source(self, tmpdir):
        import sqlite3 as s3
        src = Path(tmpdir) / "acct.session"
        con = s3.connect(src)
        con.execute("create table t(k text primary key, v int)")
        con.execute("insert into t values('a', 1)")
        con.commit()
        con.close()
        return src

    def test_aged_runtime_state_folds_back_into_durable(self):
        import os
        import sqlite3 as s3
        import time as t
        cls = self._owner_cls()
        tmpdir = tempfile.mkdtemp(prefix="sync-test-")
        src = self._fresh_source(tmpdir)
        inst = cls.__new__(cls)
        target = inst._runtime_copy(src, "telethon")
        self.assertTrue(target.exists())
        con = s3.connect(target)
        con.execute("insert into t values('b', 2)")
        con.commit()
        con.close()
        old = t.time() - 3600
        os.utime(target, (old, old))
        inst._runtime_copy(src, "telethon")  # second call: aged + differing -> sync
        con = s3.connect(src)
        row = con.execute("select v from t where k='b'").fetchone()
        con.close()
        self.assertEqual(row, (2,), "runtime state must fold back into the durable file")

    def test_fresh_runtime_copy_is_not_synced_immediately(self):
        import sqlite3 as s3
        cls = self._owner_cls()
        tmpdir = tempfile.mkdtemp(prefix="sync-fresh-")
        src = self._fresh_source(tmpdir)
        inst = cls.__new__(cls)
        target = inst._runtime_copy(src, "telethon")
        con = s3.connect(target)
        con.execute("insert into t values('b', 2)")
        con.commit()
        con.close()
        inst._runtime_copy(src, "telethon")  # freshly written this boot -> no sync yet
        con = s3.connect(src)
        row = con.execute("select count(*) from t where k='b'").fetchone()
        con.close()
        self.assertEqual(row, (0,), "a just-created runtime copy must not churn the durable file")


class CallOnceBoundedTests(unittest.TestCase):
    def _owner(self, timeout=0.25):
        import sessions

        class Owner:
            def __init__(self):
                self._reconnecting = False
                self.rpc_timeout = timeout
                self.client = self
                self.connect_calls = 0

            async def connect(self):
                self.connect_calls += 1
                return True

        return sessions, Owner()

    def test_success_returns_value(self):
        s, owner = self._owner()

        async def mk():
            return 1

        self.assertEqual(asyncio.run(s.call_once(owner, mk)), 1)

    def test_timeout_reconnects_and_retries_once(self):
        s, owner = self._owner(timeout=0.25)
        state = {"n": 0}

        def mk():
            state["n"] += 1

            async def inner():
                if state["n"] == 1:
                    await asyncio.sleep(8)  # first attempt hangs (the wedge!)
                return 42

            return inner()

        self.assertEqual(asyncio.run(s.call_once(owner, mk)), 42)
        self.assertGreaterEqual(owner.client.connect_calls, 1)

    def test_double_timeout_raises_safeerror_never_hangs(self):
        s, owner = self._owner(timeout=0.2)

        def mk():
            async def inner():
                await asyncio.sleep(8)

            return inner()

        async def run():
            return await s.call_once(owner, mk)

        with self.assertRaises(SafeError):
            asyncio.run(run())

    def test_connection_error_still_retries_once(self):
        s, owner = self._owner()
        state = {"n": 0}

        def mk():
            state["n"] += 1

            async def inner():
                if state["n"] == 1:
                    raise ConnectionError("dropped")
                return 7

            return inner()

        self.assertEqual(asyncio.run(s.call_once(owner, mk)), 7)


if __name__ == "__main__":
    unittest.main()


class BootStaggerTests(unittest.TestCase):
    def test_stagger_is_deterministic_and_in_range(self):
        import sessions
        a = sessions.boot_stagger_seconds("/some/account-A")
        b = sessions.boot_stagger_seconds("/some/account-B")
        self.assertEqual(a, sessions.boot_stagger_seconds("/some/account-A"))
        self.assertTrue(0 <= a < 90)
        self.assertTrue(0 <= b < 90)

    def test_stagger_spreads_accounts(self):
        import sessions
        vals = {sessions.boot_stagger_seconds(f"/acct-{i}") for i in range(40)}
        self.assertGreater(len(vals), 20, "hashes should spread across the window")


class SupervisorSurvivalTests(unittest.IsolatedAsyncioTestCase):
    """v2.45h: the forwarder supervisor must never die on a reaped worker,
    and the reaper must age a worker from its CURRENT cycle, not its spawn."""

    def _forwarder(self):
        import otp_forward
        fw = object.__new__(otp_forward.OtpForwarder)
        fw.registry = {"a": object()}
        fw.clock = lambda: 0
        return fw

    async def test_reaper_ages_from_current_cycle(self):
        fw = self._forwarder()
        fw.MAX_CYCLE_SECONDS = 900
        loop = asyncio.get_running_loop()
        task = asyncio.create_task(asyncio.sleep(30))
        try:
            times = {"a": loop.time()}          # cycle started just now
            fw._reap_stuck({"a": task}, times)
            self.assertEqual(task.cancelling(), 0, "healthy current cycle must not be reaped")
            times["a"] = loop.time() - 1000      # genuinely stuck cycle (cancel window)
            fw._reap_stuck({"a": task}, times)
            self.assertGreater(task.cancelling(), 0, "stuck cycle must be cancelled")
        finally:
            task.cancel()

    async def test_supervisor_survives_reaped_worker(self):
        import otp_forward
        fw = self._forwarder()
        fw.MAX_CYCLE_SECONDS = 0.02
        fw.FWD_HB_EVERY = 1

        class _Ctl:
            root = None

        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            _Ctl.root = __import__("pathlib").Path(tmp)
            fw.controller = _Ctl()

            async def fake_worker(key, app):
                while True:
                    times = getattr(fw, "_cycle_times", None)
                    if times is not None:
                        times[key] = asyncio.get_running_loop().time()
                    await asyncio.sleep(0.01)

            fw._account_worker = fake_worker
            old = otp_forward.DISCOVERY_INTERVAL
            otp_forward.DISCOVERY_INTERVAL = 0.01
            try:
                sup = asyncio.create_task(fw.worker(None))
                await asyncio.sleep(0.6)
                self.assertFalse(sup.done(), "supervisor must survive cancelled workers")
                self.assertTrue((_Ctl.root / ".otp_heartbeat").exists(), "stamp must keep being written")
                sup.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await sup
            finally:
                otp_forward.DISCOVERY_INTERVAL = old


class SupervisorSurvivalTests(unittest.IsolatedAsyncioTestCase):
    """v2.45h: the forwarder supervisor must never die on a reaped worker,
    and the reaper must age a worker from its CURRENT cycle, not its spawn."""

    def _forwarder(self):
        import otp_forward
        fw = object.__new__(otp_forward.OtpForwarder)
        fw.registry = {"a": object()}
        fw.clock = lambda: 0
        return fw

    async def test_reaper_ages_from_current_cycle(self):
        fw = self._forwarder()
        fw.MAX_CYCLE_SECONDS = 900
        loop = asyncio.get_running_loop()
        task = asyncio.create_task(asyncio.sleep(30))
        try:
            times = {"a": loop.time()}          # cycle started just now
            fw._reap_stuck({"a": task}, times)
            self.assertEqual(task.cancelling(), 0, "healthy current cycle must not be reaped")
            times["a"] = loop.time() - 1000      # genuinely stuck cycle (cancel window)
            fw._reap_stuck({"a": task}, times)
            self.assertGreater(task.cancelling(), 0, "stuck cycle must be cancelled")
        finally:
            task.cancel()

    async def test_supervisor_survives_reaped_worker(self):
        import otp_forward
        fw = self._forwarder()
        fw.MAX_CYCLE_SECONDS = 0.02
        fw.FWD_HB_EVERY = 1

        class _Ctl:
            root = None

        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            _Ctl.root = __import__("pathlib").Path(tmp)
            fw.controller = _Ctl()

            async def fake_worker(key, app):
                while True:
                    times = getattr(fw, "_cycle_times", None)
                    if times is not None:
                        times[key] = asyncio.get_running_loop().time()
                    await asyncio.sleep(0.01)

            fw._account_worker = fake_worker
            old = otp_forward.DISCOVERY_INTERVAL
            otp_forward.DISCOVERY_INTERVAL = 0.01
            try:
                sup = asyncio.create_task(fw.worker(None))
                await asyncio.sleep(0.6)
                self.assertFalse(sup.done(), "supervisor must survive cancelled workers")
                self.assertTrue((_Ctl.root / ".otp_heartbeat").exists(), "stamp must keep being written")
                sup.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await sup
            finally:
                otp_forward.DISCOVERY_INTERVAL = old


class SupervisorTests(unittest.IsolatedAsyncioTestCase):
    """v2.45i: no background task may stay dead."""

    async def _run(self, factory, *, forever=True, seconds=0.35):
        import supervisor
        old_min, old_max = supervisor.BACKOFF_MIN, supervisor.BACKOFF_MAX
        supervisor.BACKOFF_MIN, supervisor.BACKOFF_MAX = 0.01, 0.02
        with tempfile.TemporaryDirectory() as tmp:
            health = Path(tmp) / "task_health.json"
            task = asyncio.create_task(
                supervisor.supervised("unit", factory, forever=forever, health_path=health))
            try:
                await asyncio.sleep(seconds)
                self.assertFalse(task.done(), "supervised task should still be running")
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                supervisor.BACKOFF_MIN, supervisor.BACKOFF_MAX = old_min, old_max
            import json as _json
            data = _json.loads(health.read_text()) if health.exists() else {}
            return data

    async def test_restarts_after_exception(self):
        calls = []

        async def boom():
            calls.append(1)
            raise ValueError("secret-value-must-not-be-recorded")

        data = await self._run(boom)
        self.assertGreaterEqual(len(calls), 3, "a dying task must be re-entered")
        self.assertEqual(data["unit"]["last_error"], "ValueError")
        self.assertGreaterEqual(data["unit"]["restarts"], 2)

    async def test_restarts_after_cancelled_inner(self):
        # The 8 Dec failure mode: a BaseException (CancelledError) escaping the
        # inner task used to leave the feature dead in silence.
        calls = []

        async def cancelled():
            calls.append(1)
            raise asyncio.CancelledError()

        data = await self._run(cancelled)
        self.assertGreaterEqual(len(calls), 3)
        self.assertEqual(data["unit"]["last_error"], "CancelledError")

    async def test_forever_task_returning_is_restarted(self):
        calls = []

        async def returns():
            calls.append(1)

        data = await self._run(returns)
        self.assertGreaterEqual(len(calls), 3)
        self.assertEqual(data["unit"]["last_error"], "returned")

    async def test_one_shot_task_returns_once(self):
        calls = []

        async def once():
            calls.append(1)

        import supervisor
        with tempfile.TemporaryDirectory() as tmp:
            await supervisor.supervised("oneshot", once, forever=False,
                                        health_path=Path(tmp) / "h.json")
        self.assertEqual(len(calls), 1)

    async def test_one_shot_gives_up_after_max_attempts(self):
        calls = []

        async def boom():
            calls.append(1)
            raise RuntimeError()

        import supervisor
        old_min = supervisor.BACKOFF_MIN
        supervisor.BACKOFF_MIN = 0.001
        try:
            with tempfile.TemporaryDirectory() as tmp:
                await supervisor.supervised("oneshot", boom, forever=False, max_attempts=3,
                                            health_path=Path(tmp) / "h.json")
        finally:
            supervisor.BACKOFF_MIN = old_min
        self.assertEqual(len(calls), 3)

    async def test_shutdown_cancel_propagates(self):
        async def sleeper():
            await asyncio.sleep(30)

        import supervisor
        task = asyncio.create_task(supervisor.supervised("s", sleeper))
        await asyncio.sleep(0.05)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

    async def test_system_exit_propagates(self):
        async def exits():
            raise SystemExit(3)

        import supervisor
        with self.assertRaises(SystemExit):
            await supervisor.supervised("x", exits)


class SupervisorSurvivalTests(unittest.IsolatedAsyncioTestCase):
    """v2.45h: the forwarder supervisor must never die on a reaped worker,
    and the reaper must age a worker from its CURRENT cycle, not its spawn."""

    def _forwarder(self):
        import otp_forward
        fw = object.__new__(otp_forward.OtpForwarder)
        fw.registry = {"a": object()}
        fw.clock = lambda: 0
        return fw

    async def test_reaper_ages_from_current_cycle(self):
        fw = self._forwarder()
        fw.MAX_CYCLE_SECONDS = 900
        loop = asyncio.get_running_loop()
        task = asyncio.create_task(asyncio.sleep(30))
        try:
            times = {"a": loop.time()}          # cycle started just now
            fw._reap_stuck({"a": task}, times)
            self.assertEqual(task.cancelling(), 0, "healthy current cycle must not be reaped")
            times["a"] = loop.time() - 1000      # genuinely stuck cycle (cancel window)
            fw._reap_stuck({"a": task}, times)
            self.assertGreater(task.cancelling(), 0, "stuck cycle must be cancelled")
        finally:
            task.cancel()

    async def test_supervisor_survives_reaped_worker(self):
        import otp_forward
        fw = self._forwarder()
        fw.MAX_CYCLE_SECONDS = 0.02
        fw.FWD_HB_EVERY = 1

        class _Ctl:
            root = None

        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            _Ctl.root = __import__("pathlib").Path(tmp)
            fw.controller = _Ctl()

            async def fake_worker(key, app):
                while True:
                    times = getattr(fw, "_cycle_times", None)
                    if times is not None:
                        times[key] = asyncio.get_running_loop().time()
                    await asyncio.sleep(0.01)

            fw._account_worker = fake_worker
            old = otp_forward.DISCOVERY_INTERVAL
            otp_forward.DISCOVERY_INTERVAL = 0.01
            try:
                sup = asyncio.create_task(fw.worker(None))
                await asyncio.sleep(0.6)
                self.assertFalse(sup.done(), "supervisor must survive cancelled workers")
                self.assertTrue((_Ctl.root / ".otp_heartbeat").exists(), "stamp must keep being written")
                sup.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await sup
            finally:
                otp_forward.DISCOVERY_INTERVAL = old


class SupervisorTests(unittest.IsolatedAsyncioTestCase):
    """v2.45i: no background task may stay dead."""

    async def _run(self, factory, *, forever=True, seconds=0.35):
        import supervisor
        old_min, old_max = supervisor.BACKOFF_MIN, supervisor.BACKOFF_MAX
        supervisor.BACKOFF_MIN, supervisor.BACKOFF_MAX = 0.01, 0.02
        with tempfile.TemporaryDirectory() as tmp:
            health = Path(tmp) / "task_health.json"
            task = asyncio.create_task(
                supervisor.supervised("unit", factory, forever=forever, health_path=health))
            try:
                await asyncio.sleep(seconds)
                self.assertFalse(task.done(), "supervised task should still be running")
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                supervisor.BACKOFF_MIN, supervisor.BACKOFF_MAX = old_min, old_max
            import json as _json
            data = _json.loads(health.read_text()) if health.exists() else {}
            return data

    async def test_restarts_after_exception(self):
        calls = []

        async def boom():
            calls.append(1)
            raise ValueError("secret-value-must-not-be-recorded")

        data = await self._run(boom)
        self.assertGreaterEqual(len(calls), 3, "a dying task must be re-entered")
        self.assertEqual(data["unit"]["last_error"], "ValueError")
        self.assertGreaterEqual(data["unit"]["restarts"], 2)

    async def test_restarts_after_cancelled_inner(self):
        # The 8 Dec failure mode: a BaseException (CancelledError) escaping the
        # inner task used to leave the feature dead in silence.
        calls = []

        async def cancelled():
            calls.append(1)
            raise asyncio.CancelledError()

        data = await self._run(cancelled)
        self.assertGreaterEqual(len(calls), 3)
        self.assertEqual(data["unit"]["last_error"], "CancelledError")

    async def test_forever_task_returning_is_restarted(self):
        calls = []

        async def returns():
            calls.append(1)

        data = await self._run(returns)
        self.assertGreaterEqual(len(calls), 3)
        self.assertEqual(data["unit"]["last_error"], "returned")

    async def test_one_shot_task_returns_once(self):
        calls = []

        async def once():
            calls.append(1)

        import supervisor
        with tempfile.TemporaryDirectory() as tmp:
            await supervisor.supervised("oneshot", once, forever=False,
                                        health_path=Path(tmp) / "h.json")
        self.assertEqual(len(calls), 1)

    async def test_one_shot_gives_up_after_max_attempts(self):
        calls = []

        async def boom():
            calls.append(1)
            raise RuntimeError()

        import supervisor
        old_min = supervisor.BACKOFF_MIN
        supervisor.BACKOFF_MIN = 0.001
        try:
            with tempfile.TemporaryDirectory() as tmp:
                await supervisor.supervised("oneshot", boom, forever=False, max_attempts=3,
                                            health_path=Path(tmp) / "h.json")
        finally:
            supervisor.BACKOFF_MIN = old_min
        self.assertEqual(len(calls), 3)

    async def test_shutdown_cancel_propagates(self):
        async def sleeper():
            await asyncio.sleep(30)

        import supervisor
        task = asyncio.create_task(supervisor.supervised("s", sleeper))
        await asyncio.sleep(0.05)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

    async def test_system_exit_propagates(self):
        async def exits():
            raise SystemExit(3)

        import supervisor
        with self.assertRaises(SystemExit):
            await supervisor.supervised("x", exits)


class FloodPauseVisibilityTests(unittest.TestCase):
    """v2.45j: a paused forward queue must stay visible, and the flood backoff
    must not black out an account for a full day."""

    def _state(self, **over):
        import otp_forward
        st = otp_forward.forward_state({})
        st.update(initialized=True, **over)
        return st

    def test_error_stays_while_queue_paused(self):
        import otp_forward
        st = self._state(error="PeerFloodError", error_notified="PeerFloodError",
                         pending=[11, 12], fwd_retry_at=1000)
        otp_forward.OtpForwarder._clear_reported_error(st, now=900)
        self.assertEqual(st["error"], "PeerFloodError", "a paused queue must keep its reason visible")

    def test_error_clears_once_queue_is_free(self):
        import otp_forward
        st = self._state(error="PeerFloodError", error_notified="PeerFloodError",
                         pending=[11], fwd_retry_at=1000)
        otp_forward.OtpForwarder._clear_reported_error(st, now=1001)
        self.assertEqual(st["error"], "")

    def test_unreported_error_is_never_cleared(self):
        import otp_forward
        st = self._state(error="PeerFloodError", error_notified="", pending=[], fwd_retry_at=0)
        otp_forward.OtpForwarder._clear_reported_error(st, now=10)
        self.assertEqual(st["error"], "PeerFloodError")

    def test_flood_backoff_is_capped_at_six_hours(self):
        import otp_forward
        cls = otp_forward.OtpForwarder
        self.assertEqual(cls._flood_delay(1), 900)
        self.assertEqual(cls._flood_delay(2), 1800)
        self.assertEqual(cls._flood_delay(12), cls.FLOOD_MAX_DELAY)
        self.assertEqual(cls.FLOOD_MAX_DELAY, 21600)
        self.assertLessEqual(cls._flood_delay(24), 21600)


class RenderEntryDashboardTests(unittest.TestCase):
    """v2.45k regression: the public dashboard must render for every state
    combination (a NameError here closes the connection and the proxy answers
    502, which looks like a full outage)."""

    def _render(self, state, extra=None):
        import render_entry
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "accounts" / "acct1").mkdir(parents=True)
            (root / "config.json").write_text(json.dumps({"profiles": ["acct1"]}), encoding="utf-8")
            cfg = {"label": "Account 9", "otp_forward_state": state,
                   "reset_status": "waiting", "reset_until_date": int(time.time()) + 3600,
                   "protection_state": {"initialized": True, "other_devices": 0,
                                        "last_check": int(time.time())}}
            cfg.update(extra or {})
            (root / "accounts" / "acct1" / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
            old = render_entry.ROOT
            render_entry.ROOT = root
            try:
                return render_entry._dashboard_html()
            finally:
                render_entry.ROOT = old

    def test_dashboard_renders_spam_hold(self):
        html = self._render({"pending": [1, 2], "forwarded": 0, "spam_hold": True,
                             "spam_since": int(time.time()) - 7200,
                             "spam_reason": "PeerFloodError",
                             "fwd_retry_at": int(time.time()) + 6 * 3600})
        self.assertIn("SPAM HOLD", html)
        self.assertIn("spam-limit", html)
        self.assertIn("Account 9", html)
        # A held account has NO automatic retry: the line must never promise one.
        self.assertNotIn("auto-retry", html)

    def test_dashboard_renders_healthy_and_paused(self):
        self.assertIn("CHALU", self._render({"pending": [], "forwarded": 7}))
        self.assertIn("auto-retry", self._render({"pending": [3], "forwarded": 0,
                                                  "fwd_retry_at": int(time.time()) + 600,
                                                  "error": "FloodWaitError"}))
        self.assertIn("khaali", self._render({}))

    def test_dashboard_never_shows_phone_digits(self):
        html = self._render({"pending": [], "forwarded": 1},
                            extra={"owner_phone": "+919699014190", "detected_phone": "+919699014190"})
        self.assertNotIn("919699014190", html)

    def test_dashboard_shows_unreadable_count_without_ids(self):
        # v2.45l: an undecodable service message is kept in place. The card
        # shows only how many - never an ID that could be mistaken for a number
        # belonging to a person.
        html = self._render({"pending": [], "forwarded": 3, "unreadable": [193336, 193334]})
        self.assertIn("Unreadable: 2", html)
        self.assertIn("delete nahi", html)
        self.assertNotIn("193336", html)
        self.assertNotIn("Unreadable", self._render({"pending": [], "forwarded": 3}))

    def test_status_payload_carries_unreadable_count(self):
        import render_entry
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "accounts" / "acct1").mkdir(parents=True)
            (root / "config.json").write_text(json.dumps({"profiles": ["acct1"]}), encoding="utf-8")
            (root / "accounts" / "acct1" / "config.json").write_text(json.dumps(
                {"label": "Account 23", "otp_forward_state": {"pending": [], "unreadable": [7, 9]}}),
                encoding="utf-8")
            old = render_entry.ROOT
            render_entry.ROOT = root
            try:
                payload = render_entry._safe_status_payload()
            finally:
                render_entry.ROOT = old
        self.assertEqual(payload["accounts"][0]["fwd_unreadable"], 2)

    def test_status_payload_carries_spam_hold(self):
        import render_entry
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "accounts" / "acct1").mkdir(parents=True)
            (root / "config.json").write_text(json.dumps({"profiles": ["acct1"]}), encoding="utf-8")
            (root / "accounts" / "acct1" / "config.json").write_text(json.dumps(
                {"label": "Account 9", "otp_forward_state": {"pending": [1], "spam_hold": True,
                                                              "spam_since": 5, "spam_reason": "PeerFloodError"}}),
                encoding="utf-8")
            old = render_entry.ROOT
            render_entry.ROOT = root
            try:
                payload = render_entry._safe_status_payload()
            finally:
                render_entry.ROOT = old
        acc = payload["accounts"][0]
        self.assertTrue(acc["spam_hold"])
        self.assertEqual(acc["spam_reason"], "PeerFloodError")
        self.assertEqual(acc["spam_since"], 5)
