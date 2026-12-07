"""v2.45 gates: bounded off-loop state I/O (_io) — the loop never waits on NFS."""
import asyncio
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from storage import SafeError  # noqa: E402
from otp_forward import _io  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()


class ForwardStateFieldTests(unittest.TestCase):
    def test_last_msg_at_is_allowed_and_numbered(self):
        from otp_forward import forward_state
        st = forward_state({"otp_forward_state": {"initialized": True, "last_msg_at": 123}})
        self.assertEqual(st["last_msg_at"], 123)
        st2 = forward_state({"otp_forward_state": {"initialized": True}})
        self.assertEqual(st2["last_msg_at"], 0)

    def test_unknown_state_key_still_rejected(self):
        from otp_forward import forward_state
        with self.assertRaises(SafeError):
            forward_state({"otp_forward_state": {"initialized": True, "totally_unknown": 1}})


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
