"""Auto-route a controller-supplied SQLite session to its own account profile.

Preview uses only connect/get_me, never password reset or messaging. Upload
permission is checked by the bot UI before this module is called.
"""
from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from accounts import AccountContext, AccountRegistry
from sessions import (MAX_SESSION_BYTES, SessionManager, dead_session_class, identity_from_user,
                      saved_dead_class, session_key_id)
from storage import SafeError, Store, private_mode

log = logging.getLogger(__name__)


def without_dead_marks(raw):
    """A saved worker state with the marks of a DEAD session removed.

    The rest is kept: the protection lock keeps its baseline (armed_at and the
    devices it trusts) when a fresh session is attached to the same account.
    """
    if not isinstance(raw, dict):
        return raw
    state = dict(raw)
    if dead_session_class(state.get("error")):
        state.update(error="", error_notified="", retry_at=0, notify_retry_at=0, delivery_error="")
    return state


@dataclass
class ImportResult:
    account: AccountContext
    created: bool
    kept_active_job: bool
    replaced_dead: bool = False  # v2.72: the previous session of this profile was dead


def snapshot(source: Path, target: Path):
    source = Path(source)
    if source.is_symlink() or not source.is_file() or not 16 <= source.stat().st_size <= MAX_SESSION_BYTES:
        raise SafeError("Send a valid SQLite .session file up to 5 MB.")
    with source.open("rb") as handle:
        if handle.read(16) != b"SQLite format 3\x00":
            raise SafeError("This is not a SQLite .session file. Session strings and ZIPs are not supported.")
    src = sqlite3.connect("file:" + quote(str(source.resolve())) + "?mode=ro", uri=True)
    dst = sqlite3.connect(target)
    try:
        src.backup(dst)
    except sqlite3.DatabaseError:
        raise SafeError("This session database is damaged or unreadable.") from None
    finally:
        dst.close()
        src.close()
    private_mode(target)
    if target.stat().st_size > MAX_SESSION_BYTES:
        raise SafeError("The complete session database exceeds the 5 MB limit.")


class SessionRouter:
    def __init__(self, registry: AccountRegistry):
        self.registry = registry
        self.root = registry.root
        self.lock = asyncio.Lock()
        self.incoming = self.root / ".imports"
        if self.incoming.is_symlink():
            raise SafeError("The temporary import directory must not be a symbolic link.")
        self.incoming.mkdir(exist_ok=True)
        private_mode(self.incoming, directory=True)

    def _find(self, uid: int):
        matches = []
        for key in self.registry.keys():
            account = self.registry.get(key)
            data = account.store.reload()
            known = int(data["account_user_id"] or data["detected_user_id"] or 0)
            if known == uid:
                matches.append(account)
        if len(matches) > 1:
            raise SafeError("This account already has duplicate local profiles. Resolve them before importing another session; no timer was changed.")
        return matches[0] if matches else None

    def _empty_profile(self):
        for key in self.registry.keys():
            account = self.registry.get(key)
            data = account.store.reload()
            if (not data["session_name"] and not data["registered"]
                    and not data["account_user_id"] and not data["detected_user_id"]
                    and data["reset_status"] == "idle"):
                return account
        return None

    def _profile_holding_key(self, key_id, exclude: str = ""):
        """v2.72: the profile whose attached session file already holds this auth key.

        Two profiles must never share one session file, and a file that is
        already attached must not be opened a second time: Telegram ends a
        session that sends requests from two connections at once
        (AUTH_KEY_DUPLICATED). Read-only: no connection is opened here.
        """
        if key_id is None:
            return None
        for key in self.registry.keys():
            if key == exclude:
                continue
            try:
                account = self.registry.get(key)
                name = str(account.store.reload().get("session_name") or "")
                if not name:
                    continue
                path = account.sessions.checked_path(name)
            except (SafeError, OSError, ValueError):
                continue
            if session_key_id(path) == key_id:
                return account
        return None

    async def import_file(self, source: Path) -> ImportResult:
        async with self.lock:
            previous_active = self.registry.active_key
            temp = Path(tempfile.mkdtemp(prefix="session-", dir=self.incoming))
            private_mode(temp, directory=True)
            preview = None
            account = None
            created = False
            new_path = None
            previous_fields = None
            try:
                source_copy = temp / "source.session"
                snapshot(Path(source), source_copy)
                uploaded_key = session_key_id(source_copy)
                holder = self._profile_holding_key(uploaded_key)
                if holder is not None:
                    live = holder.sessions.adapter is not None
                    dead = saved_dead_class(holder.store.reload())
                    if dead:
                        why = (" Telegram has ended that session (" + dead + "), and a session file cannot "
                               "be used again after that. Send a NEW session for this account, or use /addid.")
                    else:
                        why = (" The bot is using it right now, so a second connection was not opened: "
                               "Telegram ends a session that is used from two connections at once."
                               if live else "")
                    raise SafeError("This exact session file is already attached to " + holder.label() + "."
                                    + why + " Nothing was changed.")
                log.info("Session import: checking an uploaded session file")
                state = Store(temp)
                common = self.registry.controller.reload()
                state.update(api_id=common["api_id"], api_hash=common["api_hash"], session_name="source.session")
                preview = SessionManager(state)
                await preview.ensure()  # Telethon first; Pyrogram only on format mismatch.
                me = preview.me
                uid, phone = identity_from_user(me)
                library = state.data["library"]
                await preview.close()
                account = self._find(uid)
                if account is None:
                    account = self._empty_profile()
                    if account is None:
                        account = self.registry.create()
                        created = True
                async with account.engine.lock:
                    data = account.store.reload()
                    # Never replace the authentication key of a running recovery
                    # as a side effect of uploading a duplicate session. The one
                    # exception (v2.72): the profile's own session is DEAD, so a
                    # fresh login for the same account replaces it and the saved
                    # job is kept exactly as it is.
                    dead_before = saved_dead_class(data)
                    if data["reset_status"] == "waiting" and not dead_before:
                        self.registry.select(account.key)
                        return ImportResult(account, created=False, kept_active_job=True)
                    pinned = int(data["account_user_id"] or 0)
                    if pinned and pinned != uid:
                        raise SafeError("This verified profile belongs to a different account. No existing account was overwritten.")
                    previous_fields = {key: data[key] for key in
                                       ("session_name", "library", "detected_user_id", "detected_phone", "registered", "owner_phone",
                                        "account_user_id", "bot_session_logout_at", "session_dead_class", "session_dead_at",
                                        "session_dead_key", "session_dead_notified_class", "protection_state",
                                        "otp_forward_state")}
                    name = "sessions/auto_" + secrets.token_hex(10) + ".session"
                    new_path = account.store.root / name
                    shutil.copyfile(source_copy, new_path)
                    private_mode(new_path)
                    await account.sessions.close()
                    changes = dict(
                        session_name=name, library=library, detected_user_id=uid, account_user_id=uid,
                        detected_phone=phone, owner_phone=phone, registered=True, bot_session_logout_at=0,
                        session_dead_class="", session_dead_at=0, session_dead_key="",
                        session_dead_notified_class="",
                    )
                    # The new session is alive: the marks the workers left for
                    # the dead one are cleared. The protection lock keeps its
                    # baseline (the owner wants it ON: a new login is still
                    # terminated, the attached session itself is never touched).
                    for worker in ("protection_state", "otp_forward_state"):
                        if worker in data:
                            changes[worker] = without_dead_marks(data[worker])
                    account.store.update(**changes)
                    self.registry.select(account.key)
                    self.registry.assert_unique(account.key)
                    log.info("Session import: the session was attached to profile %s%s", account.key,
                             " (its previous session was dead; the saved job is kept)" if dead_before else "")
                    return ImportResult(account, created=created, kept_active_job=False,
                                        replaced_dead=bool(dead_before))
            except Exception:
                rollback_ok = True
                if created and account is not None:
                    # A failed import must not consume a profile slot or affect
                    # an existing account's job. No reset is ever started here.
                    with contextlib.suppress(Exception):
                        await self.registry.remove(account.key)
                elif account is not None and previous_fields is not None:
                    try:
                        account.store.update(**previous_fields)
                    except Exception:
                        rollback_ok = False  # Keep the copied session if state cannot be restored.
                with contextlib.suppress(Exception):
                    if previous_active in self.registry.keys():
                        self.registry.select(previous_active)
                if new_path is not None and rollback_ok:
                    new_path.unlink(missing_ok=True)
                raise
            finally:
                if preview:
                    with contextlib.suppress(Exception):
                        await preview.close()
                shutil.rmtree(temp, ignore_errors=True)
