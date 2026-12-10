"""v2.42 audit-fix regression tests: one test per fixed bug, all offline.

Covers the seven fixes from the v2.42 error audit:
1. storage.atomic_json retries transient shared-disk OSErrors and tolerates
   a directory fsync the shared disk cannot perform.
2. TelethonAdapter.delete_target_messages recovers from an uncached target
   peer instead of failing the delete chain on a broken `if False` fallback.
3. SessionManager._runtime_copy builds the runtime copy atomically; a partial
   copy left by a crash is rebuilt, never reused.
4. OtpForwarder._sweep_service_chat never deletes IDs an in-progress backlog
   scan has already collected.
5. AutoBackup.send_backup builds the zip off the event loop.
6. Runtime heartbeat stamps are atomic (tmp+rename) and written off the loop.
7. Runtime.maintenance spares .runtime entries whose inner files are fresh.
No login code, OTP, or session RPC is requested by anything in this file.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import bot
from backup import AutoBackup
from otp_forward import STATE_KEY, OtpForwarder
from security_alerts import ServiceEvent
from sessions import SessionManager, TelethonAdapter
from storage import Store, atomic_json


def make_session_file(path: Path):
    """A minimal valid SQLite session database with a sessions table."""
    db = sqlite3.connect(path)
    try:
        db.execute("CREATE TABLE sessions (key BLOB PRIMARY KEY, value BLOB)")
        db.execute("INSERT INTO sessions VALUES (x'01', x'02')")
        db.commit()
    finally:
        db.close()


def tables_of(path: Path):
    db = sqlite3.connect("file:" + str(path) + "?mode=ro", uri=True)
    try:
        return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        db.close()


class AtomicJsonTests(unittest.IsolatedAsyncioTestCase):
    """Fix 1: shared-disk write robustness in the config store."""

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def test_transient_shared_disk_errors_are_retried(self):
        path = self.root / "config.json"
        real_replace = os.replace
        failures = {"left": 2}

        def flaky_replace(src, dst):
            if failures["left"]:
                failures["left"] -= 1
                raise OSError("NFS stall")
            return real_replace(src, dst)

        with patch("storage.os.replace", side_effect=flaky_replace):
            atomic_json(path, {"label": "retried"})
        self.assertEqual(json.loads(path.read_text()), {"label": "retried"})
        leftovers = [p for p in self.root.iterdir() if ".config-" in p.name]
        self.assertEqual(leftovers, [], "failed attempts must clean their temp files")

    async def test_directory_fsync_failure_is_tolerated(self):
        # The replace is already atomic; a shared disk that cannot fsync a
        # directory must not turn a finished write into a reported failure.
        path = self.root / "config.json"
        real_open = os.open

        def no_dir_fsync(target, flags, *args, **kwargs):
            if Path(target) == self.root and flags == os.O_RDONLY:
                raise OSError("directory fsync unsupported")
            return real_open(target, flags, *args, **kwargs)

        with patch("storage.os.open", side_effect=no_dir_fsync):
            atomic_json(path, {"label": "kept"})
        self.assertEqual(json.loads(path.read_text()), {"label": "kept"})


class DeleteTargetFallbackTests(unittest.IsolatedAsyncioTestCase):
    """Fix 2: the delete chain survives an uncached target peer."""

    async def test_uncached_peer_is_resolved_and_deletion_retried(self):
        adapter = TelethonAdapter()
        resolved = object()
        calls = []

        async def delete_messages(peer, ids):
            calls.append((peer, list(ids)))
            if isinstance(peer, str):
                raise ValueError("Could not find the entity in the session cache")
            return True

        async def get_input_entity(name):
            return resolved

        adapter.client = NS(delete_messages=delete_messages, get_input_entity=get_input_entity)
        count = await adapter.delete_target_messages("@tgidsel", [51, 52])
        self.assertEqual(count, 2)
        self.assertEqual(calls, [("@tgidsel", [51, 52]), (resolved, [51, 52])])

    async def test_direct_deletion_still_works_when_the_peer_is_cached(self):
        adapter = TelethonAdapter()
        calls = []

        async def delete_messages(peer, ids):
            calls.append((peer, list(ids)))
            return True

        adapter.client = NS(delete_messages=delete_messages,
                            get_input_entity=AsyncMock(side_effect=AssertionError("unused")))
        self.assertEqual(await adapter.delete_target_messages("@tgidsel", [51]), 1)
        self.assertEqual(calls, [("@tgidsel", [51])])


class RuntimeCopyTests(unittest.IsolatedAsyncioTestCase):
    """Fix 3: the .runtime working copy is built atomically."""

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.manager = SessionManager(self.store, shared_root=None)
        self.source = self.root / "sessions" / "auto_x.session"
        self.source.parent.mkdir(parents=True, exist_ok=True)
        make_session_file(self.source)

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def test_partial_tmp_leftover_is_rebuilt_never_reused(self):
        target = self.manager._runtime_copy(self.source, "telethon")
        self.assertEqual(tables_of(target), {"sessions"})
        # Simulate a crash mid-copy: the target is gone, a partial tmp stays.
        tmp = target.parent / "account.session.tmp"
        target.unlink()
        tmp.write_bytes(b"SQLite format 3\x00 but truncated garbage")
        rebuilt = self.manager._runtime_copy(self.source, "telethon")
        self.assertEqual(rebuilt, target)
        self.assertFalse(tmp.exists(), "the leftover tmp must be consumed, not renamed blindly")
        self.assertEqual(tables_of(rebuilt), {"sessions"}, "a partial copy must never be served")

    async def test_existing_valid_copy_is_reused_without_recopying(self):
        target = self.manager._runtime_copy(self.source, "telethon")
        first = target.stat().st_mtime_ns
        time.sleep(0.02)
        again = self.manager._runtime_copy(self.source, "telethon")
        self.assertEqual(again, target)
        self.assertEqual(target.stat().st_mtime_ns, first, "a healthy copy is not rewritten")


class SweepScanIdsTests(unittest.IsolatedAsyncioTestCase):
    """Fix 4: the service-chat sweep must not delete in-scan arrivals."""

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.now = 1800000000
        self.history = self.attach(self.a, 7777)
        self.forwarder = OtpForwarder(self.rt.registry, self.controller, clock=lambda: self.now)

    def attach(self, account, uid):
        account.store.update(account_user_id=uid, detected_user_id=uid, registered=True,
                             owner_phone="+911234567890", library="telethon",
                             session_name="sessions/fake.session", service_chat_quieted=True)
        history = SweepHistory()
        account.sessions.me = NS(id=uid)
        account.sessions.ensure = AsyncMock(return_value=history)
        return history

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    async def test_in_progress_scan_ids_survive_the_sweep(self):
        # A backlog scan collected id 70 (older than SWEEP_MIN_AGE) but has not
        # finished; the sweep must protect it exactly like a queued ID. v2.47:
        # nothing above the cursor was seen by a completed check yet, so the
        # unqueued arrival 71 is not deleted either.
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 50,
                                           "scan": {"ids": [70], "high": 70}}})
        self.history.events = [ServiceEvent(70, self.now - 300, "otp"),
                               ServiceEvent(71, self.now - 300, "otp")]
        await self.forwarder._sweep_service_chat(self.a)
        self.assertEqual(self.history.deleted, [],
                         "an arrival no completed check has seen is never deleted")
        # The check completes (cursor 71, nothing queued): now both are leftovers.
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 71}})
        self.forwarder._sweep_at = {}
        await self.forwarder._sweep_service_chat(self.a)
        self.assertEqual(self.history.deleted, [70, 71])

    async def test_queued_and_scan_ids_are_both_protected(self):
        # v2.47: the cursor covers every id here, so ONLY the queued/scan
        # protections hold 70 and 80 back; 81 is an ordinary leftover.
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 81, "pending": [70],
                                           "scan": {"ids": [80], "high": 81}}})
        self.history.events = [ServiceEvent(70, self.now - 300, "otp"),
                               ServiceEvent(80, self.now - 300, "otp"),
                               ServiceEvent(81, self.now - 300, "otp")]
        await self.forwarder._sweep_service_chat(self.a)
        self.assertEqual(self.history.deleted, [81])


class SweepHistory:
    """Fake adapter: only the two RPCs the sweep uses."""

    def __init__(self, events=()):
        self.events = list(events)
        self.deleted = []

    async def service_messages(self, offset_id=0, limit=50):
        return [e for e in self.events if not offset_id or e.message_id < offset_id][:limit]

    async def delete_service_messages(self, message_ids):
        self.deleted.extend(message_ids)
        return len(message_ids)


class OffLoopTests(unittest.IsolatedAsyncioTestCase):
    """Fixes 5+6: long file work must never freeze the event loop."""

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=42)

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def test_backup_zip_build_runs_off_the_event_loop(self):
        self.store.update(profiles=["abc123"])
        (self.root / "accounts" / "abc123").mkdir(parents=True)
        # v2.43: send_backup now reads the zip back and requires a complete
        # restore package (controller secrets + code + profile config).
        (self.root / "accounts" / "abc123" / "config.json").write_text("{}")
        (self.root / ".secret.key").write_text("key")
        (self.root / "bot.py").write_text("# code\n")
        (self.root / "storage.py").write_text("# code\n")
        backup = AutoBackup(None, self.store, root=self.root)
        real_build = backup.build_zip
        building = asyncio.Event()

        def slow_build(dest):
            building.set()
            time.sleep(0.3)  # A blocked worker thread, like a stalled shared disk.
            return real_build(dest)

        backup.build_zip = slow_build
        app = NS(bot=NS(send_document=AsyncMock()))
        ticks = {"count": 0}

        async def ticker():
            while not building.is_set() or ticks["count"] < 8:
                await asyncio.sleep(0.02)
                ticks["count"] += 1
                if building.is_set() and ticks["count"] >= 8:
                    return

        ticker_task = asyncio.create_task(ticker())
        send_task = asyncio.create_task(backup.send_backup(app))
        await send_task
        ticker_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await ticker_task
        app.bot.send_document.assert_awaited_once()
        self.assertGreaterEqual(ticks["count"], 8,
                                "the event loop must keep serving while the zip is built")

    async def test_heartbeat_stamp_is_atomic_and_fresh(self):
        hb = self.root / ".heartbeat"
        bot.Runtime._touch_heartbeat(hb)
        stamp = hb.read_text().strip()
        self.assertTrue(stamp.isdigit())
        self.assertFalse((self.root / ".heartbeat.tmp").exists(),
                         "the tmp file must be renamed away, never left behind")
        self.assertLess(abs(int(stamp) - int(time.time())), 5)

    async def test_heartbeat_task_touches_the_file_and_stays_cancellable(self):
        rt = bot.Runtime(self.store)
        try:
            task = asyncio.create_task(rt.heartbeat())
            await asyncio.sleep(0.25)  # The first touch is immediate.
            hb = self.root / ".heartbeat"
            self.assertTrue(hb.exists() and hb.read_text().strip().isdigit())
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            self.assertTrue(task.cancelled() or task.done())
        finally:
            await rt.registry.close()


class MaintenanceRuntimeTests(unittest.IsolatedAsyncioTestCase):
    """Fix 7: .runtime cleanup judges staleness by the newest inner file."""

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        # maintenance() sweeps the APP-ROOT .runtime folder (registry.root).
        self.session = (self.root / ".runtime" / "aa11-newest" / "telethon"
                        / "account.session")
        self.session.parent.mkdir(parents=True)
        self.session.write_bytes(b"x" * 64)
        self.old = time.time() - 20 * 86400

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    async def test_fresh_inner_file_spares_an_old_dated_folder(self):
        os.utime(self.session.parent.parent, (self.old, self.old))  # folders look ancient
        os.utime(self.session.parent, (self.old, self.old))
        with patch("bot.asyncio.sleep", new=AsyncMock(return_value=None)):
            await self.rt.maintenance()
        self.assertTrue(self.session.exists(),
                        "a live runtime database must not be deleted under its adapter")

    async def test_truly_stale_entries_are_still_removed(self):
        os.utime(self.session.parent.parent, (self.old, self.old))
        os.utime(self.session.parent, (self.old, self.old))
        os.utime(self.session, (self.old, self.old))
        with patch("bot.asyncio.sleep", new=AsyncMock(return_value=None)):
            await self.rt.maintenance()
        self.assertFalse(self.session.exists())


if __name__ == "__main__":
    unittest.main()
