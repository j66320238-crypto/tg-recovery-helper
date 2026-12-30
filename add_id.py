"""Owner-driven login: phone number -> login code -> 2FA password -> new profile.

The bot signs in to one of the owner's OWN Telegram accounts with the
controller's API credentials and hands the finished session to the normal
session importer, so the new ID becomes an ordinary profile.

The login code and the 2FA password are used once and are never stored, never
logged and never shown again. Nothing else is changed: no other device is
logged out, no other account is touched, and the profile keeps the protection
lock ON (plus the alert and OTP-forward defaults).
"""
from __future__ import annotations

import asyncio
import contextlib
import hmac
import logging
import re
import secrets
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from sessions import RECONNECT_SETTLE_SECONDS, identity_from_user
from storage import SafeError, private_mode

log = logging.getLogger(__name__)

PHONE_RE = re.compile(r"\+[1-9]\d{6,14}\Z")
CODE_RE = re.compile(r"\d{4,8}\Z")
MAX_PASSWORD_LENGTH = 256


class AddIdStopped(SafeError):
    """The login was stopped; nothing was added and no session is kept."""


@dataclass
class PendingLogin:
    nonce: str
    phone: str
    folder: Path
    client: object
    code_hash: str
    created: int
    step: str = "code"
    code_attempts: int = 0
    password_attempts: int = 0


def clean_phone(text: str) -> str:
    value = re.sub(r"[\s()-]", "", str(text or "").strip())
    return value if PHONE_RE.fullmatch(value) else ""


def clean_code(text: str) -> str:
    value = str(text or "").strip()
    compact = re.sub(r"[\s-]", "", value)
    if CODE_RE.fullmatch(compact):
        return compact
    if re.fullmatch(r"\d+", compact):
        return ""  # Digits only, but not a code length: never cut a longer number down.
    found = re.search(r"(?<!\d)\d{4,8}(?!\d)", value)
    return found.group(0) if found else ""


def _wait_text(error: Exception) -> str:
    seconds = getattr(error, "seconds", None)
    if isinstance(seconds, int) and not isinstance(seconds, bool) and seconds > 0:
        return f"Telegram asks to wait {seconds} seconds before the next try."
    return "Telegram rate-limited this step."


def _send_code_error(error: Exception) -> SafeError:
    """Only controlled sentences; never an exception value (it may hold the number)."""
    if isinstance(error, SafeError):
        return error
    name = type(error).__name__
    lowered = name.lower()
    if name == "PhoneNumberInvalidError":
        return SafeError("Telegram does not accept this phone number. Check the country code and the digits.")
    if name == "PhoneNumberBannedError":
        return SafeError("Telegram has banned this number.")
    if name == "PhoneNumberFloodError":
        return SafeError("Telegram has received too many code requests for this number. Wait a while and try again.")
    if name == "SendCodeUnavailableError":
        return SafeError("Telegram cannot deliver a login code to this number right now.")
    if "flood" in lowered:
        return SafeError(_wait_text(error))
    if "apiid" in lowered or "apihash" in lowered:
        return SafeError("Telegram rejected the bot's API ID/hash. Correct them with the private setup.")
    if isinstance(error, (TimeoutError, asyncio.TimeoutError, ConnectionError, OSError)) or any(
            word in lowered for word in ("timeout", "network", "connection", "servererror")):
        return SafeError("The connection to Telegram dropped while asking for the code.")
    return SafeError(f"Telegram did not send a login code ({name}).")


_MIGRATE_ERRORS = ("PhoneMigrateError", "NetworkMigrateError", "UserMigrateError")


async def _request(client, call, timeout: float):
    """Send one login request, following Telegram to another data centre once.

    Telegram answers "this number/account lives on another DC" with a migrate
    error. Telethon moves the connection there, but with request_retries=1 it
    does not send the request again: after switching it raises a bare
    ValueError. Here the request is sent once more - and only when the DC
    really changed, or when the migrate error itself came through.
    """
    def dc_id():
        return getattr(getattr(client, "session", None), "dc_id", None)

    before = dc_id()
    for attempt in range(2):
        try:
            return await asyncio.wait_for(call(), timeout)
        except Exception as error:
            if attempt:
                raise
            name = type(error).__name__
            moved = before is not None and dc_id() not in (None, before)
            if name in _MIGRATE_ERRORS and not moved:
                switch = getattr(client, "_switch_dc", None)
                new_dc = getattr(error, "new_dc", None)
                if not callable(switch) or not new_dc:
                    raise
                await asyncio.wait_for(switch(int(new_dc)), timeout)
            elif not moved:
                raise
            if not client.is_connected():
                await asyncio.wait_for(client.connect(), timeout)
            before = dc_id()
    raise SafeError("Telegram did not answer this step.")


def _new_client(path: Path, api_id: int, api_hash: str):
    from telethon import TelegramClient
    return TelegramClient(
        str(path), api_id, api_hash,
        receive_updates=False, flood_sleep_threshold=0,
        request_retries=1, connection_retries=2, timeout=15,
    )


class AddIdService:
    """One login at a time, kept in memory only (never a code or a password)."""

    TTL = 600
    MAX_CODE_ATTEMPTS = 5
    MAX_PASSWORD_ATTEMPTS = 3

    def __init__(self, registry, router, clock=time.time):
        self.registry = registry
        self.router = router
        self.clock = clock
        self.lock = asyncio.Lock()
        self.pending: PendingLogin | None = None
        self._tasks: set = set()

    # ---- lifecycle helpers -------------------------------------------------

    async def _disconnect(self, pending: PendingLogin) -> None:
        client = pending.client
        if client is None:
            return
        try:
            await asyncio.wait_for(client.disconnect(), 10)
        except Exception:
            pass

    async def _close(self, pending: PendingLogin) -> None:
        await self._disconnect(pending)
        shutil.rmtree(pending.folder, ignore_errors=True)

    async def _cleanup(self) -> None:
        pending, self.pending = self.pending, None
        if pending is not None:
            await self._close(pending)

    async def cancel(self, nonce: str = "") -> None:
        """Drop an unfinished login. A non-empty nonce only cancels its own login."""
        async with self.lock:
            pending = self.pending
            if pending is None:
                return
            if nonce and not hmac.compare_digest(pending.nonce, str(nonce)):
                return
            await self._cleanup()

    def abandon_later(self, nonce: str = "") -> None:
        """Schedule a cancel from synchronous UI code (clear_draft).

        A nonce only ever drops the login it belongs to, so a delayed task
        can never cancel a newer login.
        """
        try:
            task = asyncio.get_running_loop().create_task(self.cancel(str(nonce or "")))
        except RuntimeError:
            return
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def sweep_orphans(self) -> int:
        """Remove login folders a crash or restart left behind (nothing is pending at startup)."""
        removed = 0
        try:
            entries = list(self.router.incoming.glob("login-*"))
        except OSError:
            return 0
        keep = self.pending.folder if self.pending is not None else None
        for folder in entries:
            if folder == keep or folder.is_symlink() or not folder.is_dir():
                continue
            shutil.rmtree(folder, ignore_errors=True)
            removed += 1
        if removed:
            log.info("Add ID: removed %d unfinished login folder(s) left by an earlier run", removed)
        return removed

    def _require(self, nonce: str) -> PendingLogin:
        pending = self.pending
        if pending is None or not nonce or not hmac.compare_digest(pending.nonce, str(nonce)):
            raise AddIdStopped("This Add ID step is no longer active (it expired or the bot restarted). Start Add ID again.")
        if int(self.clock()) - pending.created > self.TTL:
            raise AddIdStopped("This Add ID step expired after 10 minutes. Start Add ID again.")
        return pending

    async def _me(self, client):
        try:
            return await _request(client, lambda: client.get_me(), 30)
        except Exception:
            return None

    # ---- steps -------------------------------------------------------------

    async def start(self, phone: str) -> PendingLogin:
        """Ask Telegram for a login code. Any earlier unfinished login is dropped."""
        cleaned = clean_phone(phone)
        if not cleaned:
            raise SafeError("Enter a full phone number with country code, such as +919876543210.")
        async with self.lock:
            await self._cleanup()
            common = self.registry.controller.reload()
            api_id, api_hash = int(common["api_id"] or 0), str(common["api_hash"] or "")
            if not api_id or not re.fullmatch(r"[a-fA-F0-9]{32}", api_hash):
                raise SafeError("API credentials are missing or invalid. Run python bot.py --setup in your own terminal.")
            folder = Path(tempfile.mkdtemp(prefix="login-", dir=self.router.incoming))
            private_mode(folder, directory=True)
            pending = PendingLogin(nonce=secrets.token_hex(8), phone=cleaned, folder=folder,
                                   client=None, code_hash="", created=int(self.clock()))
            try:
                client = _new_client(folder / "login", api_id, api_hash)
                pending.client = client  # Owned by the pending login from here on, so every failure path closes it.
                await asyncio.wait_for(client.connect(), 45)
                sent = await _request(client, lambda: client.send_code_request(cleaned), 60)
                pending.code_hash = str(getattr(sent, "phone_code_hash", "") or "")
                if not pending.code_hash:
                    raise SafeError("Telegram did not return a login-code reference.")
            except Exception as error:
                await self._close(pending)
                raise _send_code_error(error) from None
            self.pending = pending
            log.info("Add ID: a login code was requested for one number")
            return pending

    async def submit_code(self, nonce: str, text: str) -> str | dict:
        code = clean_code(text)
        if not code:
            raise SafeError("Send only the digits of the login code Telegram sent.")
        async with self.lock:
            pending = self._require(nonce)
            if pending.step != "code":
                raise SafeError("The login code was already accepted. Send the 2FA password.")
            client = pending.client
            try:
                if not client.is_connected():
                    await asyncio.wait_for(client.connect(), 30)
                await _request(
                    client,
                    lambda: client.sign_in(phone=pending.phone, code=code,
                                           phone_code_hash=pending.code_hash), 60)
            except Exception as error:
                name = type(error).__name__
                if name == "SessionPasswordNeededError":
                    pending.step = "password"
                    pending.created = int(self.clock())
                    log.info("Add ID: Telegram asked for the 2FA password")
                    return "password"
                if name in ("PhoneCodeInvalidError", "PhoneCodeEmptyError", "CodeInvalidError"):
                    pending.code_attempts += 1
                    if pending.code_attempts >= self.MAX_CODE_ATTEMPTS:
                        await self._cleanup()
                        raise AddIdStopped("Too many wrong codes. The login was stopped. Start Add ID again.") from None
                    raise SafeError("That login code is not correct. Check the newest code and send it again.") from None
                if name in ("PhoneCodeExpiredError", "PhoneCodeHashEmptyError", "PhoneHashExpiredError"):
                    await self._cleanup()
                    raise AddIdStopped("That login code has expired. Start Add ID again to get a new code.") from None
                if name == "PhoneNumberUnoccupiedError":
                    await self._cleanup()
                    raise AddIdStopped("This number has no Telegram account. This bot never creates new accounts.") from None
                if "flood" in name.lower():
                    raise SafeError(_wait_text(error) + " Send the code again after that.") from None
                if await self._me(client) is None:
                    await self._cleanup()
                    raise AddIdStopped(f"Telegram refused this step ({name}). Start Add ID again.") from None
                # The key was authorised anyway (the error came from a follow-up read).
            return await self._finish(pending)

    async def submit_password(self, nonce: str, text: str) -> dict:
        password = str(text or "")
        if not password or "\n" in password or "\r" in password or "\x00" in password or len(password) > MAX_PASSWORD_LENGTH:
            raise SafeError(f"Send the account's 2FA password as one line (up to {MAX_PASSWORD_LENGTH} characters).")
        async with self.lock:
            pending = self._require(nonce)
            if pending.step != "password":
                raise SafeError("Telegram has not asked for a 2FA password yet. Send the login code first.")
            client = pending.client
            try:
                if not client.is_connected():
                    await asyncio.wait_for(client.connect(), 30)
                await _request(
                    client, lambda: client.sign_in(phone=pending.phone, password=password), 60)
            except Exception as error:
                name = type(error).__name__
                if name == "PasswordHashInvalidError":
                    pending.password_attempts += 1
                    if pending.password_attempts >= self.MAX_PASSWORD_ATTEMPTS:
                        await self._cleanup()
                        raise AddIdStopped("Too many wrong passwords. The login was stopped. Start Add ID again.") from None
                    raise SafeError("That 2FA password is not correct. Send it again.") from None
                if "flood" in name.lower():
                    raise SafeError(_wait_text(error) + " Send the password again after that.") from None
                if await self._me(client) is None:
                    await self._cleanup()
                    raise AddIdStopped(f"Telegram refused this step ({name}). Start Add ID again.") from None
            return await self._finish(pending)

    # ---- completion --------------------------------------------------------

    async def _finish(self, pending: PendingLogin) -> dict:
        client = pending.client
        try:
            me = await _request(client, lambda: client.get_me(), 30)
            if me is None or getattr(me, "bot", False) or getattr(me, "is_bot", False):
                raise AddIdStopped("Telegram did not return a signed-in user account.")
            uid, phone = identity_from_user(me)
            if phone != pending.phone:
                raise AddIdStopped("Telegram signed in a different number than the one requested.")
        except AddIdStopped:
            await self._cleanup()
            raise
        except Exception as error:
            await self._cleanup()
            raise AddIdStopped(f"The signed-in account could not be read ({type(error).__name__}). Start Add ID again.") from None
        try:
            await asyncio.wait_for(client.disconnect(), 15)
        except Exception:
            await self._cleanup()
            raise AddIdStopped("The login session could not be closed safely. Start Add ID again.") from None
        # v2.72: Telegram must see the login connection go before the import
        # opens the same auth key again (one connection per auth key).
        await asyncio.sleep(RECONNECT_SETTLE_SECONDS)
        self.pending = None
        try:
            result = await self.router.import_file(pending.folder / "login.session")
        except Exception:
            shutil.rmtree(pending.folder, ignore_errors=True)
            raise
        shutil.rmtree(pending.folder, ignore_errors=True)
        if result.kept_active_job:
            # The importer kept the account's existing session; nothing of that
            # profile may be changed as a side effect of this discarded login.
            log.info("Add ID: signed in, but the profile has an active saved job; the new session was discarded")
            return {"account": result.account, "created": False, "kept_active_job": True}
        outcome = await self._adopt(result, uid)
        log.info("Add ID: signed in and the session was attached to a profile")
        return outcome

    async def _adopt(self, result, uid: int) -> dict:
        """Keep the profile's protection ON; never carry another account's device state."""
        account = result.account
        async with account.engine.lock:
            data = account.store.reload()
            changes = {}
            if not data.get("protection_lock_enabled", True):
                # The slot's lock was OFF: arm it again from a fresh baseline.
                changes.update(protection_lock_enabled=True, unlock_deadline=0, protection_state={})
            state = data.get("protection_state")
            if isinstance(state, dict) and state.get("initialized") and int(state.get("target_user_id") or 0) != uid:
                changes.update(protection_state={}, security_alerts_state={}, otp_forward_state={},
                              email_info={}, login_email_change={},
                              security_alerts_enabled=True, otp_forward_enabled=True,
                              protection_lock_enabled=True, unlock_deadline=0)
            if changes:
                account.store.update(**changes)
        return {"account": account, "created": bool(result.created),
                "kept_active_job": bool(result.kept_active_job)}
