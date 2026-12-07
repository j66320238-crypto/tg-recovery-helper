"""v2.38: Automatic full-folder backup zips, mailed to the owner.

The whole application folder (code, config, account states and sessions) is
zipped every few hours and sent to the owner as a Telegram document, so a
complete restore package survives even if the server itself is lost. The
caption always states which accounts have a session file and which do not.
Zips never contain the virtualenv, caches or backups folder, and nothing is
sent anywhere except the owner's own chat."""
import asyncio
import json
import logging
import time
import zipfile
from datetime import datetime, timezone, timedelta
from pathlib import Path

log = logging.getLogger(__name__)

IST = timezone(timedelta(hours=5, minutes=30))

EXCLUDED_DIRS = {".venv", "venv", "__pycache__", ".runtime", ".cache", ".mypy_cache",
                 ".pytest_cache", ".backups", "backup_zips", ".upgrade-multi-31d93df0"}
EXCLUDED_SUFFIXES = (".pyc", ".session-journal", ".session-wal", ".session-shm")
LOG_NAMES = ("bot.log",)
MAX_DOCUMENT_BYTES = 45 * 1024 * 1024   # Bot API documents cap at 50 MB.
KEEP_ZIPS = 3


class AutoBackup:
    """Periodic whole-folder zip delivered to the owner chat.

    A failure only defers the next attempt; it never disturbs the recovery
    workers, and it never logs anything private."""

    FIRST_DELAY = 120
    INTERVAL = 4 * 3600

    def __init__(self, registry, store, root=None):
        self.registry = registry
        self.store = store
        self.root = Path(root).resolve() if root else Path(__file__).resolve().parent
        self.task = None

    # ---- folder snapshot ----

    def _candidates(self, include_logs):
        for item in sorted(self.root.rglob("*")):
            if item.is_dir() or item.is_symlink():
                continue
            rel = item.relative_to(self.root)
            if any(part in EXCLUDED_DIRS for part in rel.parts):
                continue
            if item.name.endswith(EXCLUDED_SUFFIXES):
                continue
            if not include_logs and item.name in LOG_NAMES:
                continue
            try:
                if item.stat().st_size > MAX_DOCUMENT_BYTES:
                    continue
            except OSError:
                continue
            yield rel, item

    def build_zip(self, dest_dir) -> Path:
        dest = Path(dest_dir)
        dest.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(IST).strftime("%Y%m%d-%H%M%S")
        path = dest / ("tg-backup-" + stamp + ".zip")
        for include_logs in (True, False):
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, strict_timestamps=False) as zf:
                for rel, item in self._candidates(include_logs):
                    try:
                        zf.write(item, arcname=str(rel))
                    except (OSError, ValueError):
                        continue
            if path.stat().st_size <= MAX_DOCUMENT_BYTES:
                break
            # Too large for one document: rebuild without the logs. The loop
            # ends with the smaller zip either way.
        return path

    def _prune(self, dest_dir):
        zips = sorted(Path(dest_dir).glob("tg-backup-*.zip"))
        for old in zips[:-KEEP_ZIPS]:
            try:
                old.unlink()
            except OSError:
                pass

    # v2.43: a restore package is only good if reading it back succeeds. The
    # controller secrets and every profile's config must be inside, or the
    # zip is not a complete restore and must not quietly pass as one.
    REQUIRED_FILES = ("config.json", ".secret.key", "bot.py", "storage.py")

    def verify_zip(self, path: Path, profiles) -> tuple[bool, str, int]:
        """(ok, detail, entry_count): CRC-test every entry and confirm a
        restore would carry the controller secrets. Read-only."""
        try:
            with zipfile.ZipFile(path) as zf:
                bad = zf.testzip()
                if bad is not None:
                    return False, "unreadable entry: " + str(bad)[:80], 0
                names = set(zf.namelist())
        except (OSError, zipfile.BadZipFile, ValueError) as error:
            return False, type(error).__name__, 0
        missing = [name for name in self.REQUIRED_FILES if name not in names]
        # A profile's config is required only when it exists on disk right
        # now: a half-created profile must not fail an otherwise good zip.
        missing += ["accounts/%s/config.json" % key for key in profiles
                    if (self.root / "accounts" / key / "config.json").is_file()
                    and "accounts/%s/config.json" % key not in names]
        if missing:
            return False, "missing: " + ", ".join(missing[:4]), len(names)
        return True, "", len(names)

    # ---- owner-facing report ----

    def session_report(self):
        """(lines_with_session, lines_without_session) over local profiles."""
        data = self.store.reload()
        have, missing = [], []
        for index, key in enumerate(data.get("profiles") or [], 1):
            config_path = self.root / "accounts" / key / "config.json"
            account = {}
            if config_path.exists():
                try:
                    account = json.loads(config_path.read_text())
                except (OSError, ValueError):
                    account = {}
            label = account.get("label") or ("Account " + str(index))
            phone = str(account.get("detected_phone") or "")
            sessions_dir = self.root / "accounts" / key / "sessions"
            try:
                has_session = bool(sessions_dir.exists() and list(sessions_dir.glob("*.session")))
            except OSError:
                has_session = False
            line = label + (" (+" + phone.lstrip("+") + ")" if phone else "")
            (have if has_session else missing).append(line)
        return have, missing

    def caption(self, path) -> str:
        try:
            import bot  # Local import: bot.py already imports this module.
            version = bot.VERSION
        except Exception:
            version = "?"
        have, missing = self.session_report()
        lines = ["AUTO-BACKUP v" + str(version) + " — "
                 + datetime.now(IST).strftime("%d %b %Y, %H:%M:%S IST"),
                 "Full folder zip: " + path.name + " ("
                 + str(round(path.stat().st_size / 1024)) + " KB)",
                 "",
                 "SESSIONS OK (" + str(len(have)) + "): "
                 + (", ".join(have) if have else "none")]
        if missing:
            lines.append("NO SESSION FILE (" + str(len(missing)) + "): "
                         + ", ".join(missing) + " — needs a fresh /addaccount login")
        else:
            lines.append("Every local profile has a session file.")
        return "\n".join(lines)[:1000]

    async def send_backup(self, app):
        owner_id = int(self.store.reload().get("owner_id") or 0)
        if not owner_id:
            return
        # v2.42 audit fix: the folder walk + deflate zip is a long blocking
        # file run; on a stalled shared disk it used to freeze the whole event
        # loop with it. It is pure file I/O, so it runs in a worker thread and
        # the loop (and the heartbeat) stays responsive.
        profiles = [str(key) for key in self.store.reload().get("profiles") or []]
        path = await asyncio.to_thread(self.build_zip, self.root / "backup_zips")
        # v2.43: read the finished zip back before mailing it. A broken or
        # incomplete package must never quietly pass as this week's good
        # backup; the failure is reported and the next cycle retries.
        ok, detail, entries = await asyncio.to_thread(self.verify_zip, path, profiles)
        if not ok:
            log.warning("Auto-backup verification failed (%s); no zip was sent", detail)
            self.store.update(backup_last_error=detail[:80], backup_last_error_at=int(time.time()))
            self.store.queue("AUTO-BACKUP CHECK FAILED\nThe latest zip (" + path.name
                             + ") did not read back cleanly: " + detail
                             + ".\nNo zip was sent. The next automatic attempt is in 4 hours; "
                               "/diag shows the last verified backup.")
            return
        self._prune(self.root / "backup_zips")
        with path.open("rb") as handle:
            await app.bot.send_document(chat_id=owner_id, document=handle,
                                        filename=path.name, caption=self.caption(path))
        log.info("Auto-backup delivered (%d KB); the zip went only to the owner chat",
                 path.stat().st_size // 1024)
        self.store.update(backup_last_at=int(time.time()), backup_last_kb=path.stat().st_size // 1024,
                          backup_last_files=entries, backup_last_name=path.name, backup_last_error="")

    async def worker(self, app):
        await asyncio.sleep(self.FIRST_DELAY)
        while True:
            try:
                await self.send_backup(app)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("Auto-backup deferred (%s); no values logged",
                            type(error).__name__)
            await asyncio.sleep(self.INTERVAL)
