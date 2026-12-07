"""v2.38: the auto-backup zip must contain the whole folder minus junk, and
its caption must state which profiles have sessions and which do not."""
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

from backup import AutoBackup, KEEP_ZIPS
from storage import Store


class BackupTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=42, profiles=["abc123", "nokey777"])
        (self.root / "accounts" / "abc123" / "sessions").mkdir(parents=True)
        (self.root / "accounts" / "abc123" / "sessions" / "auto_x.session").write_bytes(b"x" * 20)
        (self.root / "accounts" / "abc123" / "config.json").write_text(json.dumps(
            {"label": "Account 9", "detected_phone": "9641234567890"}))
        (self.root / "accounts" / "nokey777").mkdir(parents=True)  # profile with NO session
        (self.root / ".venv" / "lib").mkdir(parents=True)
        (self.root / ".venv" / "lib" / "junk.so").write_bytes(b"v")
        (self.root / "sessions.py").write_text("# code\n")
        # v2.43: a mailed zip is read back and must be a complete restore
        # package, so the fixture carries the controller secrets + code.
        (self.root / ".secret.key").write_text("key")
        (self.root / "bot.py").write_text("# code\n")
        (self.root / "storage.py").write_text("# code\n")
        (self.root / "bot.log").write_text("log line\n")
        self.backup = AutoBackup(None, self.store, root=self.root)

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def test_zip_has_everything_but_excluded_junk(self):
        path = self.backup.build_zip(self.root / "backup_zips")
        names = zipfile.ZipFile(path).namelist()
        self.assertIn("config.json", names)
        self.assertIn("sessions.py", names)
        self.assertIn("bot.log", names)
        self.assertIn("accounts/abc123/sessions/auto_x.session", names)
        self.assertNotIn(".venv/lib/junk.so", names)
        self.assertFalse(any(n.startswith("backup_zips/") for n in names),
                         "the backup folder must never nest inside the zip")

    async def test_zip_too_big_drops_logs(self):
        (self.root / "bot.log").write_text("y" * (46 * 1024 * 1024))
        self.backup.build_zip(self.root / "backup_zips")
        zips = list((self.root / "backup_zips").glob("tg-backup-*.zip"))
        self.assertEqual(len(zips), 1)
        self.assertLess(zips[0].stat().st_size, 45 * 1024 * 1024)

    async def test_session_report_and_caption(self):
        have, missing = self.backup.session_report()
        self.assertEqual(have, ["Account 9 (+9641234567890)"])
        self.assertEqual(missing, ["Account 2"])
        path = self.backup.build_zip(self.root / "backup_zips")
        text = self.backup.caption(path)
        self.assertIn("NO SESSION FILE (1)", text)
        self.assertIn("/addaccount", text)
        self.assertIn("SESSIONS OK (1)", text)

    async def test_send_backup_delivers_one_document_to_owner(self):
        app = NS(bot=NS(send_document=AsyncMock()))
        await self.backup.send_backup(app)
        app.bot.send_document.assert_awaited_once()
        kwargs = app.bot.send_document.await_args.kwargs
        self.assertEqual(kwargs["chat_id"], 42)
        self.assertIn("AUTO-BACKUP", kwargs["caption"])
        self.assertTrue(str(kwargs["filename"]).startswith("tg-backup-"))

    async def test_prune_keeps_only_the_last_few_zips(self):
        dest = self.root / "backup_zips"
        dest.mkdir(parents=True, exist_ok=True)
        for stamp in ("20260101-010101", "20260101-020202", "20260101-030303",
                      "20260101-040404", "20260101-050505"):
            (dest / ("tg-backup-" + stamp + ".zip")).write_bytes(b"z")
        self.backup._prune(dest)
        left = sorted(p.name for p in dest.glob("tg-backup-*.zip"))
        self.assertEqual(len(left), KEEP_ZIPS)
        self.assertEqual(left[-1], "tg-backup-20260101-050505.zip")


if __name__ == "__main__":
    unittest.main()
