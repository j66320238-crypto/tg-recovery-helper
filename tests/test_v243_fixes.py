"""v2.43 hardening regression tests: one test per change, all offline.

Covers the v2.43 owner-requested changes:
1. /shutdown writes a durable marker; a marked installation refuses every
   start path (main() exits before touching Telegram or any session).
2. The shutdown confirmation only fires on a fresh matching nonce and ends
   in the same clean SIGTERM path manage.py stop uses; no kill is involved.
3. AutoBackup reads the finished zip back (CRC + required restore files)
   before mailing it; a failed check sends nothing, records the reason and
   queues an owner notice. A verified backup records its state.
4. A shutdown marker travels inside the auto-backup zip (hidden files are
   kept), so a failover restore cannot silently restart the bot either.
5. The server-time probe reports an offset through an already-connected
   adapter (read-only GetState) and warns once a day on a big drift.
6. storage.atomic_json records write latency; a >5s write is counted and
   logged at most once per 15 minutes while the state stays durable.
7. The daily digest head counts WARNING classes since the last offset; a
   rotated log restarts from zero and message bodies are never copied.
8. The bot's own log rotates at 50 MB with two generations kept.
9. /diag lists every profile with guard, OTP and reset state without any
   adapter connect or other RPC.
No login code, OTP, or session RPC is requested by anything in this file.
"""
from __future__ import annotations

import contextlib
import io
import logging
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import bot
import storage
from backup import AutoBackup
from storage import Store, atomic_json, write_stats


def fake_context(rt, user_data=None):
    return NS(application=NS(bot_data={"runtime": rt}),
              user_data=user_data if user_data is not None else {})


def fake_update(callback_data=None):
    update = NS(effective_message=NS(reply_text=AsyncMock()),
                effective_user=NS(id=1), effective_chat=NS(type="private"))
    update.callback_query = NS(data=callback_data, answer=AsyncMock()) if callback_data else None
    return update


class ShutdownMarkerTests(unittest.TestCase):
    """Fix 1: the marker is durable, readable and blocks every start."""

    def test_marker_write_and_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertFalse(bot.shutdown_requested(root))
            bot.write_shutdown_marker(root)
            self.assertTrue(bot.shutdown_requested(root))
            text = (root / bot.SHUTDOWN_MARKER).read_text()
            self.assertIn("requested=", text)
            self.assertIn("by=owner", text)
            (root / bot.SHUTDOWN_MARKER).unlink()
            self.assertFalse(bot.shutdown_requested(root))

    def test_marked_installation_refuses_to_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bot.write_shutdown_marker(root)
            with patch.object(bot, "ROOT", root), patch.object(sys, "argv", ["bot.py"]):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    bot.main()
            self.assertIn("no start", buf.getvalue())
            self.assertIn(bot.SHUTDOWN_MARKER, buf.getvalue())
            # No Telegram bootstrap happened: no token requirement was raised.
            self.assertNotIn("A valid bot token is required", buf.getvalue())


class ShutdownCommandTests(unittest.IsolatedAsyncioTestCase):
    """Fix 2: nonce-confirmed clean stop, marker first, SIGTERM last."""

    async def test_action_sets_nonce(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(bot, "ROOT", Path(tmp)), \
                patch.object(bot, "allowed", new=AsyncMock(return_value=True)), \
                patch.object(bot, "reply", new=AsyncMock()):
            context = fake_context(NS(store=Store(Path(tmp))))
            await bot.shutdown_action(fake_update(), context)
            self.assertIn("shutdown_nonce", context.user_data)
            self.assertIn("shutdown_created", context.user_data)

    async def test_wrong_nonce_refused(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(bot, "ROOT", Path(tmp)), \
                patch.object(bot, "reply", new=AsyncMock()):
            context = fake_context(None, {"shutdown_nonce": "abc", "shutdown_created": int(time.time())})
            with self.assertRaises(bot.SafeError):
                await bot._cb_shutdown_yes(fake_update("shutdown_yes:nope"), context, None)
            self.assertFalse(bot.shutdown_requested(Path(tmp)))

    async def test_stale_confirmation_refused(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(bot, "ROOT", Path(tmp)), \
                patch.object(bot, "reply", new=AsyncMock()):
            context = fake_context(None, {"shutdown_nonce": "abc",
                                         "shutdown_created": int(time.time()) - 3600})
            with self.assertRaises(bot.SafeError):
                await bot._cb_shutdown_yes(fake_update("shutdown_yes:abc"), context, None)
            self.assertFalse(bot.shutdown_requested(Path(tmp)))

    async def test_confirm_writes_marker_then_clean_signal(self):
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(bot, "ROOT", Path(tmp)), \
                patch.object(bot, "reply", new=AsyncMock()), \
                patch("bot.signal.raise_signal") as stop:
            context = fake_context(None, {"shutdown_nonce": "abc", "shutdown_created": int(time.time())})
            await bot._cb_shutdown_yes(fake_update("shutdown_yes:abc"), context, None)
            self.assertTrue(bot.shutdown_requested(Path(tmp)))
            stop.assert_called_once()


def make_app_files(root: Path, marker: bool = False):
    root.mkdir(parents=True, exist_ok=True)
    (root / ".secret.key").write_text("key")
    (root / "bot.py").write_text("code")
    (root / "storage.py").write_text("code")
    (root / "config.json").write_text("{}")
    account = root / "accounts" / "aaaaaaaaaaaa"
    account.mkdir(parents=True)
    (account / "config.json").write_text("{}")
    if marker:
        bot.write_shutdown_marker(root)
    return root


class BackupVerifyTests(unittest.IsolatedAsyncioTestCase):
    """Fix 3: read the zip back before it passes as the restore package."""

    def _backup(self, root: Path, store_dir: Path):
        store = Store(store_dir)
        store.update(owner_id=1, profiles=["aaaaaaaaaaaa"])
        return store, AutoBackup(None, store, root=root)

    def test_verify_accepts_complete_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_app_files(Path(tmp) / "app")
            store, backup = self._backup(root, Path(tmp) / "state")
            path = backup.build_zip(root / "backup_zips")
            ok, detail, entries = backup.verify_zip(path, ["aaaaaaaaaaaa"])
            self.assertTrue(ok, detail)
            self.assertGreaterEqual(entries, 5)

    def test_verify_rejects_zip_without_controller_secrets(self):
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.json").write_text("{}")
            path = root / "broken.zip"
            with zipfile.ZipFile(path, "w") as zf:
                zf.write(root / "config.json", "config.json")
            store, backup = self._backup(root, Path(tmp) / "state")
            ok, detail, _ = backup.verify_zip(path, [])
            self.assertFalse(ok)
            self.assertIn(".secret.key", detail)

    async def test_send_backup_records_verified_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_app_files(Path(tmp) / "app")
            store, backup = self._backup(root, Path(tmp) / "state")
            send = AsyncMock()
            app = NS(bot=NS(send_document=send))
            await backup.send_backup(app)
            send.assert_awaited_once()
            data = store.reload()
            self.assertGreater(int(data["backup_last_at"]), 0)
            self.assertGreaterEqual(int(data["backup_last_files"]), 5)
            self.assertTrue(str(data["backup_last_name"]).startswith("tg-backup-"))
            self.assertEqual(data["backup_last_error"], "")

    async def test_failed_verification_sends_nothing_and_notifies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_app_files(Path(tmp) / "app")
            store, backup = self._backup(root, Path(tmp) / "state")
            with patch.object(backup, "verify_zip", return_value=(False, "missing: .secret.key", 0)):
                send = AsyncMock()
                app = NS(bot=NS(send_document=send))
                await backup.send_backup(app)
            send.assert_not_awaited()
            data = store.reload()
            self.assertIn("missing: .secret.key", str(data["backup_last_error"]))
            self.assertGreater(int(data["backup_last_error_at"]), 0)
            self.assertTrue(any("AUTO-BACKUP CHECK FAILED" in n for n in data["notices"]))

    def test_shutdown_marker_travels_in_backup(self):
        """Fix 4: a failover restore carries the stop intent with it."""
        with tempfile.TemporaryDirectory() as tmp:
            import zipfile
            root = make_app_files(Path(tmp) / "app", marker=True)
            store, backup = self._backup(root, Path(tmp) / "state")
            path = backup.build_zip(root / "backup_zips")
            with zipfile.ZipFile(path) as zf:
                self.assertIn(bot.SHUTDOWN_MARKER, zf.namelist())


class TimeProbeTests(unittest.IsolatedAsyncioTestCase):
    """Fix 5: read-only offset report through a connected adapter."""

    def _runtime_with_fake_adapter(self, tmp: Path, server_seconds_behind: int):
        store = Store(tmp)
        rt = bot.Runtime(store)
        adapter = NS(client=NS(is_connected=lambda: True),
                     server_now=AsyncMock(return_value=int(time.time()) - server_seconds_behind))
        account = NS(store=Store(tmp / "acct"), sessions=NS(adapter=adapter),
                     label=lambda: "Account 18")
        rt.registry.keys = lambda: ["aaaaaaaaaaaa"]
        rt.registry.get = lambda key: account
        return rt, store

    async def test_offset_reported_and_stored(self):
        with tempfile.TemporaryDirectory() as tmp:
            rt, store = self._runtime_with_fake_adapter(Path(tmp), 3600)
            with self.assertLogs("bot", level="WARNING"):
                offset = await rt.probe_time_offset()
            self.assertTrue(3590 <= offset <= 3610)
            data = store.reload()
            self.assertEqual(data["time_offset_source"], "Account 18")
            self.assertTrue(3590 <= int(data["time_offset_seconds"]) <= 3610)

    async def test_big_drift_warns_once_per_day(self):
        with tempfile.TemporaryDirectory() as tmp:
            rt, store = self._runtime_with_fake_adapter(Path(tmp), 9000)
            with self.assertLogs("bot", level="WARNING"):
                await rt.probe_time_offset()
            with self.assertNoLogs("bot", level="WARNING"):
                await rt.probe_time_offset()

    async def test_internal_mtproto_offset_needs_no_request(self):
        """The primary path reads Telethon's own maintained clock correction;
        server - local = -3 means the host runs 3 seconds AHEAD, and no RPC
        is made at all."""
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp))
            rt = bot.Runtime(store)
            adapter = NS(client=NS(is_connected=lambda: True,
                                    _sender=NS(_state=NS(time_offset=-3))),
                          server_now=AsyncMock(return_value=int(time.time())))
            account = NS(store=Store(Path(tmp) / "acct"), sessions=NS(adapter=adapter),
                         label=lambda: "Account 18")
            rt.registry.keys = lambda: ["aaaaaaaaaaaa"]
            rt.registry.get = lambda key: account
            offset = await rt.probe_time_offset()
            self.assertEqual(offset, 3)
            adapter.server_now.assert_not_awaited()
            data = store.reload()
            self.assertEqual(int(data["time_offset_seconds"]), 3)
            self.assertEqual(data["time_offset_source"], "Account 18")

    async def test_no_connected_adapter_reports_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp))
            rt = bot.Runtime(store)
            self.assertEqual(await rt.probe_time_offset(), None)

    async def test_disconnected_adapter_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp))
            rt = bot.Runtime(store)
            adapter = NS(client=NS(is_connected=lambda: False),
                         server_now=AsyncMock(return_value=int(time.time())))
            account = NS(store=Store(Path(tmp) / "acct"), sessions=NS(adapter=adapter),
                         label=lambda: "Account 18")
            rt.registry.keys = lambda: ["aaaaaaaaaaaa"]
            rt.registry.get = lambda key: account
            self.assertEqual(await rt.probe_time_offset(), None)


class StorageStatsTests(unittest.TestCase):
    """Fix 6: write latency is visible; a slow write is a stall, not a loss."""

    def test_counts_finished_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = write_stats()["writes"]
            atomic_json(Path(tmp) / "state.json", {"a": 1})
            self.assertEqual(write_stats()["writes"], before + 1)

    def test_slow_write_counted_and_logged_rate_limited(self):
        storage._STALL_LOG_AT = 0.0
        before = write_stats()["slow_writes"]
        with self.assertLogs("storage", level="WARNING"):
            storage._record_write(storage.time.monotonic() - 6.0)
        self.assertEqual(write_stats()["slow_writes"], before + 1)
        # Still slow, but inside the 15-minute window: counted, not logged.
        with self.assertNoLogs("storage", level="WARNING"):
            storage._record_write(storage.time.monotonic() - 7.0)
        self.assertEqual(write_stats()["slow_writes"], before + 2)


class DigestTests(unittest.TestCase):
    """Fix 7: WARNING classes are counted; bodies never leave the log."""

    def test_counts_warning_heads_since_offset(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bot.log"
            lines = (
                "2026-12-05 01:00:00 UTC INFO __main__: fine\n"
                "2026-12-05 01:01:00 UTC WARNING __main__: OTP-forward check deferred (FloodWaitError); no text\n"
                "2026-12-05 01:02:00 UTC WARNING __main__: OTP-forward check deferred (FloodWaitError); no text\n"
                "2026-12-05 01:03:00 UTC WARNING login_guard: Protection check deferred (TimeoutError); no text\n"
                "2026-12-05 01:04:00 UTC INFO __main__: fine again\n"
            )
            path.write_text(lines)
            result = bot.Runtime._digest_lines(None, path, 0)
            self.assertIsNotNone(result)
            counts, end = result
            self.assertEqual(counts["__main__: OTP-forward check deferred"], 2)
            self.assertEqual(counts["login_guard: Protection check deferred"], 1)
            self.assertEqual(end, path.stat().st_size)

    def test_rotation_resets_offset(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bot.log"
            path.write_text("2026-12-05 01:00:00 UTC WARNING __main__: one\n")
            result = bot.Runtime._digest_lines(None, path, 10_000)
            self.assertIsNotNone(result)
            counts, _ = result
            self.assertEqual(counts["__main__: one"], 1)

    def test_missing_log_returns_none(self):
        self.assertIsNone(bot.Runtime._digest_lines(None, Path("/nonexistent/bot.log"), 0))


class LogHandlerTests(unittest.TestCase):
    """Fix 8: the running process rotates its own bot.log."""

    def test_rotating_file_handler_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            from logging.handlers import RotatingFileHandler
            handler = bot._log_handler(Path(tmp))
            try:
                self.assertIsInstance(handler, RotatingFileHandler)
                self.assertEqual(handler.maxBytes, 50 * 1024 * 1024)
                self.assertEqual(handler.backupCount, 2)
            finally:
                handler.close()

    def test_main_never_leaves_the_log_file_open(self):
        """An open fd survives as .nfs* on the shared host and then blocks
        the whole temporary folder from being deleted (Errno 39)."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            Store(root).update(owner_id=1234, api_id=12345, api_hash="a" * 32,
                               bot_token="123456:" + "x" * 35)
            with patch.object(bot, "ROOT", root), patch.object(sys, "argv", ["bot.py", "--run-once"]):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    bot.main()
            roots = [str(getattr(h, "baseFilename", "")) for h in logging.getLogger().handlers]
            self.assertNotIn(str(root / "bot.log"), roots)


class DiagScreenTests(unittest.TestCase):
    """Fix 9: one read-only screen over every profile; no adapter RPC."""

    def test_screen_lists_every_account_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            account_store = Store(root / "acct")
            account_store.update(
                label="Account 18",
                otp_forward_state={"last_check": int(time.time()) - 5, "pending": [11, 12]},
                protection_lock_enabled=True,
                reset_status="waiting", reset_until_date=int(time.time()) + 86400)
            account = NS(store=account_store, sessions=NS(adapter=None), label=lambda: "Account 18")
            rt = NS(store=Store(root / "controller"), started_at=int(time.time()) - 3600,
                    registry=NS(keys=lambda: ["aaaaaaaaaaaa"], get=lambda key: account))
            with patch.object(bot, "ROOT", root):
                screen = bot._diag_screen(rt, "3s vs Telegram — ok")
            self.assertIn("DIAGNOSTICS (read-only) — v" + bot.VERSION, screen)
            self.assertIn("Heartbeat: missing", screen)
            self.assertIn("State writes:", screen)
            self.assertIn("Shutdown marker: none", screen)
            self.assertIn("Time: 3s vs Telegram — ok", screen)
            self.assertIn("-- Account 18: lock ON", screen)
            self.assertRegex(screen, r"OTP \d+s")
            self.assertIn("queued 2", screen)
            self.assertIn("reset until", screen)
            self.assertIn("not connected", screen)

    def test_connected_adapter_flagged_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            account_store = Store(root / "acct")
            account_store.update(label="Account 21", otp_forward_state={"last_check": int(time.time())},
                                 protection_lock_enabled=False)
            adapter = NS(client=NS(is_connected=lambda: True))
            account = NS(store=account_store, sessions=NS(adapter=adapter), label=lambda: "Account 21")
            rt = NS(store=Store(root / "controller"), started_at=int(time.time()),
                    registry=NS(keys=lambda: ["bbbbbbbbbbbb"], get=lambda key: account))
            with patch.object(bot, "ROOT", root):
                screen = bot._diag_screen(rt, "no connected adapter yet")
            self.assertIn("OK Account 21: lock OFF", screen)
            self.assertIn("no connected adapter yet", screen)


class VersionTests(unittest.TestCase):
    def test_version_bumped(self):
        self.assertIn(bot.VERSION, ("2.43", "2.44", "2.45", "2.47", "2.48", "2.49", "2.50", "2.51", "2.52", "2.53", "2.54", "2.55", "2.56", "2.56.1", "2.56.2", "2.57", "2.58", "2.59", "2.60", "2.61", "2.62", "2.63", "2.64", "2.65", "2.66", "2.66.1", "2.66.2", "2.66.3", "2.66.4", "2.66.5", "2.67", "2.67.1", "2.68", "2.68.1", "2.69", "2.69.1", "2.70", "2.71", "2.72"))


if __name__ == "__main__":
    unittest.main()
