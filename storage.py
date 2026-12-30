"""Private, atomic configuration storage. Never log configuration values."""
from __future__ import annotations

import copy
import json
import logging
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

log = logging.getLogger(__name__)

# v2.43: write-latency instrumentation. A stalled shared disk used to be
# visible only through downstream symptoms; these counters make one visible
# on the read-only /diag screen, and a write over STALL_SECONDS is logged
# (rate-limited) while the state itself stays durable.
_WRITE_STATS = {"writes": 0, "slow_writes": 0, "last_seconds": 0.0, "worst_seconds": 0.0}
_STALL_LOG_AT = 0.0
STALL_SECONDS = 5.0


def write_stats() -> dict:
    """A copy of the atomic-write counters; read-only, for /diag."""
    return dict(_WRITE_STATS)


def _record_write(started: float) -> None:
    """Charge one finished atomic write; a long one is a stall, not a failure."""
    global _STALL_LOG_AT
    seconds = time.monotonic() - started
    _WRITE_STATS["writes"] += 1
    _WRITE_STATS["last_seconds"] = round(seconds, 3)
    _WRITE_STATS["worst_seconds"] = max(_WRITE_STATS["worst_seconds"], round(seconds, 3))
    if seconds > STALL_SECONDS:
        _WRITE_STATS["slow_writes"] += 1
        if time.time() - _STALL_LOG_AT >= 900:
            _STALL_LOG_AT = time.time()
            log.warning("Atomic state write stalled for %.1fs; the state is still durable", seconds)


class SafeError(Exception):
    """An error whose message is safe to display to the owner."""


DEFAULTS: dict[str, Any] = {
    "schema_version": 2,
    "multi_account_version": 0,
    "profiles": [],
    "active_account": "",
    "max_accounts": 10,
    "next_account_number": 1,
    "account_user_id": 0,
    "detected_user_id": 0,
    "detected_phone": "",
    "label": "",
    "bot_token": "",
    "api_id": 0,
    "api_hash": "",
    "owner_id": 0,
    "owner_ui_state": {},
    # v2.53: one-shot bot-session logouts already handled: {profile key: {attempts, done, at, error}}.
    "bot_session_logouts": {},
    "owner_phone": "",
    "registered": False,
    "session_name": "",
    "library": "",
    # v2.53: when the bot logged out its OWN session for this profile (owner request).
    "bot_session_logout_at": 0,
    # v2.72: Telegram refused this profile's auth key (the session is dead and
    # must not be connected again). The class is Telegram's own error class;
    # the key id ties the record to the exact session file; the notified class
    # keeps the owner notice to one per dead session.
    "session_dead_class": "",
    "session_dead_at": 0,
    "session_dead_key": "",
    "session_dead_notified_class": "",
    # v2.56: owner button "End other devices" and its automatic retry.
    "device_reset_state": {},
    # v2.67: a pending phone-number change (the new number and Telegram's
    # phone_code_hash are sealed; the number changes only on confirmation).
    "phone_change_state": {},
    "reset_status": "idle",
    "reset_started_at": 0,
    "reset_until_date": 0,
    "pending_new_password": "",
    "pending_hint": "",
    "phase": "idle",
    "wait_kind": "",
    "retry_at": 0,
    "next_attempt_at": 0,
    "password_apply_status": "not_started",
    "allow_session_upload": True,
    "scheduler_interval_seconds": 3600,
    "last_spamcheck_at": 0,
    "last_error_code": "",
    "notices": [],
    "security_alerts_enabled": True,
    "security_alerts_state": {},
    "protection_lock_enabled": True,
    "otp_forward_enabled": True,
    "otp_forward_state": {},
    # v2.66 (owner request): keep THIS account's own official service (OTP)
    # chat in the archive at all times. While the switch is ON the forwarder
    # reads the chat's folder and archives it again whenever it is found back
    # in the main chat list. Only metadata is saved (never message content).
    "service_chat_keep_archived": False,
    "service_chat_archive_state": "",
    "service_chat_archive_detail": "",
    "service_chat_archive_refused_at": 0,
    "service_chat_archive_refused_notified": False,
    "service_chat_archive_checked_at": 0,
    "service_chat_rearchived_at": 0,
    "service_chat_rearchived_count": 0,
    "service_chat_archive_error": "",
    "forward_target": "@tgidsel",
    "protection_generation": 0,
    "protection_state": {},
    "email_info": {},
    "login_email_change": {},
    # v2.64: the disposable mailbox used for the one-tap login-email change
    # (sealed credentials and the masked address only).
    "login_email_tempbox": {},
    "universal_password": "",
    "password_action": "",
    # v2.51 (owner request): when ON, every time the reset flow ends with 2FA
    # OFF (the password is disabled) the bot applies the saved universal
    # password. /autopass turns it OFF; then every job keeps its own password.
    "auto_universal_when_2fa_off": True,
    # Auto-relock: after /unlock, the protection lock turns ON again by itself
    # after this many seconds (0 = stay OFF until /lock). Default 1 minute.
    "auto_relock_seconds": 60,
    "unlock_deadline": 0,
    # Passive daily reset monitor: every waiting job is checked once a day
    # against Telegram in real time (deadline changes, outside cancellations,
    # 2FA unexpectedly OFF) and the owner is informed.
    "daily_audit_seconds": 86400,
    "cancel_detected_for": 0,
    # v2.62: the reset monitor never waits longer than this between two passes
    # (six hours), so a reset cancelled outside the bot is reported well within
    # 24 hours. The controller keeps the last pass in "reset_monitor"; every
    # account keeps when Telegram was last read for it, the last failure CLASS,
    # when the owner was last told about a failure, and a short history of
    # reset events (timestamps and fixed names only).
    "reset_monitor_max_seconds": 21600,
    "reset_monitor": {},
    "reset_monitor_warned_at": 0,
    "last_audit_at": 0,
    "last_audit_error": "",
    "last_audit_kind": "",
    "audit_fail_notified_at": 0,
    "reset_events": [],
    # OTP handling defaults (both ON per owner request, 2026-11-29):
    # forwarded OTP copies are deleted from the target chat after a few
    # seconds, and the owner notification includes the full message text.
    "otp_delete_after_forward": True,
    "otp_owner_full_text": True,
    # v2.28: after the bot forwarded (checked) a service message, the ORIGINAL
    # copy in this account's own Telegram service chat is deleted as well.
    "otp_delete_source_after_forward": True,
    # v2.31: while the protection lock is ON, every arrived message in this
    # account's own Telegram service chat is deleted, and the chat is muted
    # and archived once. A password change logs out all other devices.
    "service_auto_delete_when_locked": True,
    "service_chat_quieted": False,
    # v2.33: a few seconds after forwarding, the chat the copy landed in (the
    # forward target) is removed from THIS account's own chat list — the
    # forward target's chat and history are never touched.
    "otp_delete_target_chat_after_forward": True,
    # v2.43: controller-level observability state, written only
    # programmatically and read by /diag: last verified auto-backup, the
    # server-time probe result, and the daily WARNING digest offset.
    "backup_last_at": 0,
    "backup_last_kb": 0,
    "backup_last_files": 0,
    "backup_last_name": "",
    "backup_last_error": "",
    "backup_last_error_at": 0,
    "time_offset_seconds": 0,
    "time_offset_at": 0,
    "time_offset_source": "",
    "time_offset_warned_at": 0,
    "log_digest_offset": 0,
    "log_digest_at": 0,
    "log_digest_seconds": 86400,
}


def heal_saved_reset(data: dict) -> bool:
    """A saved reset exists when the waiting phase carries a real deadline.

    An older or out-of-band writer could set the waiting phase fields without
    ``reset_status``. The job must still be seen by every guard, the dashboard,
    the cancel/remove flows and the daily monitor, so the flag is healed here
    (durably) on the very next reload. Consistent states are never touched.
    """
    if (data.get("reset_status") != "waiting"
            and data.get("phase") == "waiting"
            and data.get("wait_kind") == "reset"
            and int(data.get("reset_until_date") or 0) > 0):
        data["reset_status"] = "waiting"
        return True
    return False


def private_mode(path: Path, directory: bool = False) -> None:
    """POSIX permissions; on Windows also restrict access with the OS account ACL."""
    try:
        path.chmod(0o700 if directory else 0o600)
    except OSError:
        if os.name != "nt":
            raise


def atomic_json(path: Path, data: dict) -> None:
    """Replace the file only after the new complete JSON has reached disk.

    A stalled shared disk (NFS) can fail a write or a metadata sync with a
    transient OSError. The whole replace is retried a few times before the
    caller sees a failure, so a hiccup never rolls back durable state.
    """
    started = time.monotonic()
    last_error: OSError | None = None
    for attempt in range(3):
        fd, tmp = tempfile.mkstemp(prefix=".config-", suffix=".tmp", dir=path.parent)
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(data, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
            private_mode(path)
            if os.name != "nt":
                # Best effort: some shared-disk setups cannot fsync a directory
                # at all; the replace above is already atomic, so this must not
                # turn a finished write into a reported failure.
                try:
                    dfd = os.open(path.parent, os.O_RDONLY)
                    try:
                        os.fsync(dfd)
                    finally:
                        os.close(dfd)
                except OSError:
                    pass
            _record_write(started)
            return
        except OSError as error:
            last_error = error
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        time.sleep(0.05 * (attempt + 1))  # Transient shared-disk writes are retried.
    assert last_error is not None
    raise last_error


class Store:
    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / "config.json"
        if self.path.is_symlink():
            raise SafeError("config.json must not be a symbolic link.")
        if not self.path.exists():
            atomic_json(self.path, copy.deepcopy(DEFAULTS))
        self._io_lock = threading.RLock()
        self._stamp = None
        self._cache = None
        self.reload()
        private_mode(self.path)

    def reload(self) -> dict:
        with self._io_lock:
            return self._reload_locked()

    def _reload_locked(self) -> dict:
        # Unchanged files (same size + mtime) reuse the last parsed dict. The
        # atomic writer replaces the file, so a real change always moves the
        # stamp; a stale cache can therefore never survive a genuine write.
        try:
            status = self.path.stat()
            stamp = (status.st_mtime_ns, status.st_size)
        except OSError:
            stamp = None
        if stamp is not None and self._stamp == stamp and isinstance(self._cache, dict):
            return self._cache
        loaded = None
        for attempt in range(3):
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                break
            except ValueError:
                raise SafeError(
                    "config.json cannot be read. Do not delete it: restore a private backup first. "
                    "An unreadable state must never silently start a new reset."
                ) from None
            except OSError as error:
                if attempt == 2:
                    raise SafeError(
                        "config.json cannot be read. Do not delete it: restore a private backup first. "
                        "An unreadable state must never silently start a new reset."
                    ) from error
                time.sleep(0.05 * (attempt + 1))  # Transient shared-disk reads are retried.
        if not isinstance(loaded, dict):
            raise SafeError(
                "config.json cannot be read. Do not delete it: restore a private backup first. "
                "An unreadable state must never silently start a new reset."
            )
        self.data = copy.deepcopy(DEFAULTS)
        self.data.update(loaded)
        if heal_saved_reset(self.data):
            atomic_json(self.path, self.data)  # The heal is durable for every reader.
            try:
                status = self.path.stat()
                stamp = (status.st_mtime_ns, status.st_size)
            except OSError:
                stamp = None
        self._stamp, self._cache = stamp, self.data
        return self.data

    def update(self, **changes: Any) -> None:
        # Reload on every state change. Thread lock + engine lock serialize writers.
        with self._io_lock:
            current = copy.deepcopy(self._reload_locked())
            current.update(changes)
            atomic_json(self.path, current)
            self.data = current
            try:
                status = self.path.stat()
                self._stamp = (status.st_mtime_ns, status.st_size)
            except OSError:
                self._stamp = None
            self._cache = self.data

    def queue(self, text: str) -> None:
        notices = list(self.reload().get("notices", []))
        if text not in notices:
            notices.append(text)
        self.update(notices=notices[-20:])


class Vault:
    """Encrypt pending passwords; the key and all session files are still sensitive."""
    def __init__(self, root: Path):
        self.path = Path(root) / ".secret.key"

    def _cipher(self, create: bool = False) -> Fernet:
        if self.path.is_symlink():
            raise SafeError("The password key must not be a symbolic link.")
        if not self.path.exists():
            if not create:
                raise SafeError(
                    "The local .secret.key is missing. Automatic reset is paused. "
                    "Restore the matching key or cancel and choose a new pending password."
                )
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(Fernet.generate_key())
                handle.flush()
                os.fsync(handle.fileno())
        private_mode(self.path)
        try:
            return Fernet(self.path.read_bytes())
        except (ValueError, OSError):
            raise SafeError("The local password-encryption key is invalid. Restore its private backup.") from None

    def seal(self, plaintext: str) -> str:
        return "fernet:" + self._cipher(create=True).encrypt(plaintext.encode("utf-8")).decode("ascii")

    def open(self, encrypted: str) -> str:
        if not encrypted or not encrypted.startswith("fernet:"):
            raise SafeError(
                "No valid encrypted pending password is saved. Reset is paused; "
                "cancel locally and run /resetpassword again."
            )
        try:
            return self._cipher().decrypt(encrypted[7:].encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeError, ValueError):
            raise SafeError("The saved password cannot be decrypted. Restore the matching .secret.key.") from None


class ProcessLock:
    """Prevent two pollers/state writers on the same installation."""
    def __init__(self, path: Path):
        self.path = path
        self.handle = None

    def __enter__(self):
        self.handle = open(self.path, "a+b")
        private_mode(self.path)
        try:
            if os.name == "nt":
                import msvcrt
                self.handle.seek(0)
                self.handle.write(b"0")
                self.handle.flush()
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, BlockingIOError):
            self.handle.close()
            self.handle = None
            raise SafeError("Another copy is already running. Stop it before starting a second copy.") from None
        self.handle.seek(0)
        self.handle.truncate()
        self.handle.write((str(os.getpid()) + "\n").encode("ascii"))
        self.handle.flush()
        return self

    def __exit__(self, *_):
        if self.handle:
            self.handle.close()
