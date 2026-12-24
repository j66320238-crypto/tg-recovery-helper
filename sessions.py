"""Local SQLite session detection and small, equivalent library adapters.

No interactive login, OTP request, logout, account deletion, or arbitrary bot
messaging is implemented. Bot-controller ID and session-account ID are separate.
Each registered account profile is pinned to its own verified session ID.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import shutil
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from storage import SafeError, Store, private_mode
from security_alerts import SERVICE_USER_ID, ServiceEvent, classify_service_text
from login_guard import LoginSession, hash_key
from login_email import LoginEmailCode, LoginEmailReceipt

log = logging.getLogger(__name__)

# v2.46/v2.49: Telegram sometimes answers with OLD-layer constructors that
# Telethon 1.46 cannot decode: dialog#d58a08c6 / #a8edd0f5, and the message
# list envelopes messagesSlice#3a54685e / #762b263d and messages#8c718e87.
# Registering them keeps getDialogs / getPeerDialogs / getHistory /
# getMessages (and Telethon's own entity fallback) from failing the whole
# response. Idempotent; see tlcompat.py.
try:
    import tlcompat as _tlcompat

    _tlcompat.install()
except Exception:  # pragma: no cover - never let a shim break the import
    pass

# Peer-addressing errors worth ONE retry with the other addressing form.
_PEER_RETRY_CLASSES = {"UserIdInvalidError", "PeerIdInvalidError",
                       "InputUserDeactivatedError", "ChannelInvalidError"}


def _peer_retryable(error) -> bool:
    """True when a request failed only because of HOW the peer was addressed."""
    if isinstance(error, (ValueError, TypeError)):
        return True
    return type(error).__name__ in _PEER_RETRY_CLASSES


def dialog_archived(dialog) -> bool:
    """v2.66: is a raw dialog row in the archive folder?

    Layers differ: the folder is carried as ``folder_id`` (1 = archive; absent
    or 0 = the main chat list) and newer layers may add an ``archived`` flag.
    """
    folder = getattr(dialog, "folder_id", None)
    if isinstance(folder, int) and not isinstance(folder, bool):
        return folder == 1
    return bool(getattr(dialog, "archived", False))


def _dialog_facts(facts: dict, row) -> None:
    """v2.66.1: fill the row facts (folder, pinned, unread, muted) from a dialog row."""
    folder = getattr(row, "folder_id", None)
    unread = getattr(row, "unread_count", 0)
    mentions = getattr(row, "unread_mentions_count", 0)
    facts.update(present=True,
                 folder=folder if isinstance(folder, int) and not isinstance(folder, bool) else -1,
                 pinned=bool(getattr(row, "pinned", False)),
                 unread=unread if isinstance(unread, int) and not isinstance(unread, bool) else 0,
                 mentions=mentions if isinstance(mentions, int) and not isinstance(mentions, bool) else 0,
                 unread_mark=bool(getattr(row, "unread_mark", False)),
                 muted=_muted(getattr(getattr(row, "notify_settings", None), "mute_until", None)))


def folder_change_named(result, user_id: int, folder_id: int) -> bool:
    """v2.66.2: does an Updates answer carry updateFolderPeers for this peer and folder?

    A folder request Telegram accepts without moving anything answers with no
    such update; the caller reports that as "not applied"."""
    for update in (getattr(result, "updates", None) or []):
        if type(update).__name__ != "UpdateFolderPeers":
            continue
        for item in (getattr(update, "folder_peers", None) or []):
            peer = getattr(item, "peer", None)
            if (peer is not None and int(getattr(peer, "user_id", 0) or 0) == user_id
                    and int(getattr(item, "folder_id", -1) or -1) == folder_id):
                return True
    return False


def _muted(mute_until) -> bool:
    """v2.66.1: is a notify-settings mute_until still in the future?

    Telethon hands the field over as a datetime, Pyrogram's raw types as an int."""
    if isinstance(mute_until, datetime):
        if mute_until.tzinfo is None:
            mute_until = mute_until.replace(tzinfo=timezone.utc)
        return mute_until > datetime.now(timezone.utc)
    if isinstance(mute_until, int) and not isinstance(mute_until, bool):
        return mute_until > time.time()
    return False


def folder_word(facts: dict) -> bool | None:
    """v2.66: the folder of a service chat from service_chat_folder_facts().

    The dialog row's own folder wins; otherwise the two listings decide. A row
    without a folder that neither listing reaches is treated as the main list
    (the listings only read the first 100 rows)."""
    if facts.get("folder") == 1:
        return True
    if facts.get("in_main"):
        return False
    if facts.get("in_archive"):
        return True
    return False if facts.get("present") else None


# v2.46 delete read-back. Presence is read from the chat's OWN history: a
# multi-id messages.getMessages call is never trusted, because with a list of
# ids Telegram can answer "empty" for ids a single-id read still returns (seen
# live on the 777000 chat), which would be reported as a clean delete.
_PRESENCE_WINDOW = 100  # newest messages read back after a delete
_PRESENCE_SINGLE_MAX = 12  # ids below that window are verified one by one

# Telegram's official SpamBot. Every /spamcheck conversation with it is wiped
# by clear_spambot_chat() once the check completed.
SPAMBOT_USERNAME = "spambot"
MAX_SESSION_BYTES = 5 * 1024 * 1024


def client_is_up(client) -> bool:
    try:
        flag = client.is_connected
        if callable(flag):
            flag = flag()
        return bool(flag)
    except Exception:
        return False


async def reconnect_client(client):
    """Reconnect the same client. This is not a logout."""
    try:
        if client_is_up(client):
            await client.disconnect()
    except Exception:
        pass
    await client.connect()


RPC_TIMEOUT = 45.0  # v2.45e: no Telegram request may ever await without a deadline.

_BOOT_TS = time.time()
_STAGGER_DONE = set()  # v2.45h: each account waits at most ONCE per boot
_STAGGER_BUDGET_UNTIL = _BOOT_TS + 120  # and never past 2 minutes after boot


def boot_stagger_seconds(key, window: int = 90) -> int:
    # v2.45g: after a boot every account reconnects from the host's current
    # outbound IP. All of them switching IP inside the same second is a
    # mass-login pattern Telegram's heuristics dislike (the migration window
    # that coincided with Acc7/13's termination looked like that). A
    # deterministic per-account delay spreads the reconnects over ~90s.
    return int(hashlib.sha256(str(key).encode()).hexdigest()[:8], 16) % max(1, window)


async def call_once(owner, func, *args, **kwargs):
    """Run one request with a hard deadline. v2.45e root-fix: the old version
    awaited without a timeout, so one dead-silent connection (black-holed TCP
    while the main loop stayed healthy) froze a whole account cycle — the
    forwarder wedges seen on Render. Now: one bounded attempt, one bounded
    reconnect, one bounded retry, then a clean SafeError the engine already
    treats as an ordinary per-account error. A network hang can never freeze
    a cycle again."""
    timeout = float(getattr(owner, "rpc_timeout", RPC_TIMEOUT) or RPC_TIMEOUT)
    try:
        return await asyncio.wait_for(func(*args, **kwargs), timeout)
    except (asyncio.TimeoutError, ConnectionError):
        pass  # fall through to the single bounded reconnect + retry
    if getattr(owner, "_reconnecting", False):
        raise SafeError("Telegram request failed") from None
    owner._reconnecting = True
    try:
        await asyncio.wait_for(reconnect_client(owner.client), 20.0)
        return await asyncio.wait_for(func(*args, **kwargs), timeout)
    except (asyncio.TimeoutError, ConnectionError):
        raise SafeError("Telegram request failed after reconnect") from None
    finally:
        owner._reconnecting = False


@dataclass
class PasswordInfo:
    has_password: bool
    has_recovery: bool = False
    hint: str = ""
    pending_reset_date: int = 0
    login_email_pattern: str = ""
    login_email_supported: bool = False
    recovery_email_unconfirmed: bool = False


@dataclass
class ResetResult:
    kind: str  # ok | wait | cooldown
    date: int = 0


@dataclass(frozen=True)
class DeviceLabel:
    """Owner display only. Never a termination identifier and never stored."""
    app: str
    device: str
    country: str
    created_at: int
    active_at: int
    current: bool = False


def public_device_text(value, limit=42) -> str:
    text = " ".join(str(value or "").split())
    text = re.sub(r"https?://\S+", "", text, flags=re.I)
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "", text)
    text = re.sub(r"\b\d{5,}\b", "", text)
    text = "".join(ch for ch in text if ch.isalnum() or ch in " .,_+-()")
    text = " ".join(text.split())[:limit]
    return text or "Unknown"


@dataclass(frozen=True)
class PasskeyInfo:
    """Owner display only. key_id is Telegram's transient passkey identifier."""
    key_id: str
    name: str
    created_at: int = 0


def device_label_from(item) -> DeviceLabel:
    return DeviceLabel(
        public_device_text(getattr(item, "app_name", "")),
        public_device_text(getattr(item, "device_model", "")),
        public_device_text(getattr(item, "country", "")),
        timestamp(getattr(item, "date_created", 0)),
        timestamp(getattr(item, "date_active", 0)),
        bool(getattr(item, "current", False)),
    )


def timestamp(value) -> int:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return int(value.timestamp())
    return int(value or 0)


def convert_reset(result) -> ResetResult:
    name = type(result).__name__
    if name == "ResetPasswordOk":
        return ResetResult("ok")
    if name == "ResetPasswordRequestedWait":
        return ResetResult("wait", timestamp(result.until_date))
    if name == "ResetPasswordFailedWait":
        return ResetResult("cooldown", timestamp(result.retry_date))
    raise SafeError("Telegram returned an unknown reset result. State was preserved; update the libraries before retrying.")



def email_unconfirmed(error: Exception) -> bool:
    return type(error).__name__ in ("EmailUnconfirmedError", "EmailUnconfirmed")


async def apply_without_email(submit, cancel) -> None:
    """Set 2FA without sending or confirming a recovery email.

    A pending unconfirmed recovery-email code can make Telegram reject the
    password update. That code is cancelled, then the same password-only
    update is retried once. No address and no emailed code are requested.
    """
    try:
        await submit()
        return
    except Exception as error:
        if not email_unconfirmed(error):
            raise
    try:
        await cancel()
    except Exception as cancel_error:
        log.warning("Pending recovery-email code was not cancelled (%s); retrying password set without email",
                    type(cancel_error).__name__)
    try:
        await submit()
    except Exception as error:
        if email_unconfirmed(error):
            raise SafeError(
                "Telegram still has an unconfirmed recovery-email step blocking this password. "
                "The password was NOT applied. No email address or code was requested. The saved password remains."
            ) from None
        raise


def phone_digits(value: str) -> str:
    return re.sub(r"\D", "", value or "")


def identity_from_user(user) -> tuple[int, str]:
    """Phone and ID reported by a live logged-in session, never by a filename."""
    uid = int(getattr(user, "id", 0) or 0)
    phone = phone_digits(getattr(user, "phone", "") or getattr(user, "phone_number", ""))
    if not uid or not 7 <= len(phone) <= 15:
        raise SafeError("This session did not provide its account phone number. Use a valid session of your own account.")
    return uid, "+" + phone


def account_identity(data: dict) -> str:
    digits = phone_digits(str(data.get("owner_phone") or data.get("detected_phone") or ""))
    uid = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
    label = " ".join(str(data.get("label") or "Account").split())[:60] or "Account"
    return f"Account: {label}\nPhone: {'+' + digits if digits else 'not saved'}\nTelegram ID: {uid or 'unknown'}"




def public_error(error: Exception) -> str:
    """Only return controlled strings; exceptions can contain credentials/URLs."""
    if isinstance(error, SafeError):
        return str(error)
    name = type(error).__name__.lower()
    if "flood" in name or "slowmode" in name:
        return "Telegram rate-limited this request. The bot will respect Telegram's retry time."
    if any(w in name for w in ("authkey", "sessionrevoked", "sessionexpired", "unauthorized")):
        return "This session is expired or revoked. Use a valid session of your own account. No login code will be requested here."
    if "apiid" in name or "apihash" in name:
        return "Telegram rejected the API ID/hash. Correct the local configuration using --setup."
    if "sessiontoofresh" in name or "freshauth" in name or "freshresetauthoris" in name:
        return ("Telegram will not let a session younger than 24 hours terminate other logins. "
                "This bot session was not logged out. The lock stays ON and retries when Telegram allows it.")
    if "passwordmissing" in name:
        return "Telegram reports that no 2FA password is set. Use /status, then /setpassword if needed."
    if "resetrequestmissing" in name:
        return "Telegram reports no active password-reset request. Use /status to check the account."
    if any(w in name for w in ("youblockeduser", "userisblocked", "blockeduser")):
        return "This account has blocked that chat, usually @SpamBot. Open it in Telegram, tap Unblock, then try again. The session was not logged out."
    if isinstance(error, (TimeoutError, ConnectionError, OSError)) or any(
        word in name for word in ("timeout", "network", "connection", "servererror")
    ):
        return "The account connection dropped. The session was not logged out. Try the command again."
    if "sqlite" in type(error).__module__ or isinstance(error, sqlite3.DatabaseError):
        return "The session database is busy, damaged, or in an unsupported format. Close other programs using it and check the file."
    return "The operation could not be completed. Saved state was preserved. Check the console error class and /status."


def retry_seconds(error: Exception) -> int:
    for attr in ("seconds", "value", "retry_after"):
        value = getattr(error, attr, None)
        try:
            if value is not None and 0 < int(value) < 366 * 86400:
                return max(60, int(value))
        except (ValueError, TypeError):
            pass
    name = type(error).__name__.lower()
    if isinstance(error, (TimeoutError, ConnectionError, OSError)) or any(
        word in name for word in ("timeout", "connection", "network")
    ):
        return 120
    return 3600


def dead_session_class(name) -> bool:
    """v2.56: True when an error CLASS name means Telegram no longer accepts
    the session (a saved state keeps the class name, not the exception)."""
    low = str(name or "").lower()
    return any(word in low for word in ("authkey", "sessionrevoked", "sessionexpired", "userdeactivated",
                                        "sessionnotloggedin"))


def session_is_dead(error: Exception) -> bool:
    """True only when Telegram itself refuses this session, or the adapter
    proved it is not logged in. A dropped connection, a timeout or a rate limit
    is NOT a dead session and must never be mistaken for one."""
    if isinstance(error, SafeError) and "not logged in" in str(error).lower():
        return True
    return dead_session_class(type(error).__name__)


class TelethonAdapter:
    library = "telethon"

    async def connect(self, path: Path, api_id: int, api_hash: str):
        from telethon import TelegramClient
        self.client = TelegramClient(
            str(path.with_suffix("")), api_id, api_hash,
            receive_updates=False, flood_sleep_threshold=0,
            request_retries=1, connection_retries=2, timeout=15,
        )
        await self.client.connect()
        if not await self.client.is_user_authorized():
            raise SafeError("This Telethon session is not logged in. Provide a valid existing session of your own account.")
        return await self.client.get_me()

    async def info(self) -> PasswordInfo:
        from telethon import functions
        result = await call_once(self, self.client, functions.account.GetPasswordRequest())
        return PasswordInfo(
            bool(result.has_password), bool(result.has_recovery), result.hint or "",
            timestamp(getattr(result, "pending_reset_date", 0)),
            str(getattr(result, "login_email_pattern", "") or ""),
            True,
            bool(getattr(result, "email_unconfirmed_pattern", None)),
        )

    async def server_now(self) -> int:
        """v2.43: Telegram's own unix clock via one read-only updates.GetState
        call. Used to report a wrong HOST clock (a phone failover can drift);
        no clock is changed, and nothing about the session is modified."""
        from telethon import functions
        state = await call_once(self, self.client, functions.updates.GetStateRequest())
        return timestamp(getattr(state, "date", 0))

    async def request_login_email_code(self, email: str) -> LoginEmailCode:
        from telethon import functions, types
        result = await self.client(functions.account.SendVerifyEmailCodeRequest(
            purpose=types.EmailVerifyPurposeLoginChange(), email=email))
        if type(result).__name__ != "SentEmailCode":
            raise SafeError("Telegram did not return the expected login-email code response.")
        return LoginEmailCode(str(getattr(result, "email_pattern", "") or ""), int(result.length))

    async def confirm_login_email_code(self, code: str, email: str) -> LoginEmailReceipt:
        from telethon import functions, types
        result = await self.client(functions.account.VerifyEmailRequest(
            purpose=types.EmailVerifyPurposeLoginChange(),
            verification=types.EmailVerificationCode(code=code)))
        # v2.64: a LOGIN-email change is answered with account.emailVerifiedLogin
        # (the email plus the login code Telegram sends to it); the plain
        # account.emailVerified is accepted too. Anything else is not success.
        if type(result).__name__ not in ("EmailVerified", "EmailVerifiedLogin"):
            raise SafeError("Telegram did not return the expected login-email confirmation.")
        return LoginEmailReceipt(True, "")

    async def reset(self) -> ResetResult:
        from telethon import functions
        return convert_reset(await self.client(functions.account.ResetPasswordRequest()))

    async def decline(self):
        from telethon import functions
        return await self.client(functions.account.DeclinePasswordResetRequest())

    async def set_password(self, password: str, hint: str):
        """Enable 2FA with the saved password only. The email flag is omitted."""
        from telethon import functions, password as pwd_mod, types

        hint = "" if hint is None else str(hint)
        if len(hint) > 80:
            raise SafeError("The saved hint is too long. The password was not sent.")

        async def submit():
            current = await self.client(functions.account.GetPasswordRequest())
            if getattr(current, "has_password", False):
                raise SafeError("2FA is already ON. The saved password was not written over an existing password.")
            algo = current.new_algo
            algo.salt1 += os.urandom(32)
            await self.client(functions.account.UpdatePasswordSettingsRequest(
                password=types.InputCheckPasswordEmpty(),
                new_settings=types.account.PasswordInputSettings(
                    new_algo=algo,
                    new_password_hash=pwd_mod.compute_digest(algo, password),
                    hint=hint,
                    email=None,
                ),
            ))

        async def cancel():
            await self.client(functions.account.CancelPasswordEmailRequest())

        await apply_without_email(submit, cancel)
        confirmed = await self.client(functions.account.GetPasswordRequest())
        if not getattr(confirmed, "has_password", False):
            raise SafeError("Telegram did not confirm the new 2FA password. It was not reported as set, and no email was requested.")
        return True

    async def spamcheck(self) -> str:
        sent = await call_once(self, self.client.send_message, "SpamBot", "/start")
        for _ in range(12):
            await asyncio.sleep(2)
            messages = await call_once(self, self.client.get_messages, "SpamBot", limit=10)
            replies = [m for m in messages if m.id > sent.id and not m.out and m.message]
            if replies:
                return "\n\n".join(m.message for m in reversed(replies))[:3300]
        raise SafeError("The official @SpamBot did not reply within 24 seconds. Try /spamcheck again later.")

    async def authorizations(self) -> list[LoginSession]:
        from telethon import functions
        result = await call_once(self, self.client, functions.account.GetAuthorizationsRequest())
        return [LoginSession(int(a.hash), timestamp(a.date_created), bool(a.current)) for a in result.authorizations]

    async def device_labels(self) -> list[DeviceLabel]:
        from telethon import functions
        result = await call_once(self, self.client, functions.account.GetAuthorizationsRequest())
        return [device_label_from(item) for item in result.authorizations]

    async def terminate_session(self, authorization_hash: int):
        from telethon import functions
        safe_hash = int(hash_key(authorization_hash))  # Refuse zero/current hash.
        return await self.client(functions.account.ResetAuthorizationRequest(hash=safe_hash))

    async def end_other_devices(self) -> int:
        """v2.56 owner button: log out every OTHER device in ONE request; this
        session is kept. Returns how many other authorizations existed before
        it. A refusal (e.g. FRESH_RESET_AUTHORISATION_FORBIDDEN for a session
        younger than 24 hours) is raised so the caller schedules its own retry."""
        from telethon import functions
        before = await call_once(self, self.client, functions.account.GetAuthorizationsRequest())
        others = [item for item in getattr(before, "authorizations", [])
                  if not getattr(item, "current", False)]
        if not others:
            return 0
        await call_once(self, self.client, functions.auth.ResetAuthorizationsRequest())
        ended = len(others)
        try:
            after = await call_once(self, self.client, functions.account.GetAuthorizationsRequest())
        except asyncio.CancelledError:
            raise
        except Exception:
            return ended  # The request was accepted; the re-read is only a check.
        for item in getattr(after, "authorizations", []):
            if getattr(item, "current", False):
                continue
            hash_value = int(getattr(item, "hash", 0) or 0)
            if not hash_value:
                continue
            try:
                await call_once(self, self.client, functions.account.ResetAuthorizationRequest(hash=hash_value))
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("One remaining device could not be logged out (%s)", type(error).__name__)
        try:
            final = await call_once(self, self.client, functions.account.GetAuthorizationsRequest())
        except asyncio.CancelledError:
            raise
        except Exception:
            return ended
        left = [item for item in getattr(final, "authorizations", []) if not getattr(item, "current", False)]
        return max(0, ended - len(left))  # Only a confirmed absence is counted as ended.

    async def check_password(self, password: str) -> bool:
        """v2.56 read-only: True when `password` is this account's current 2FA
        password. Nothing is changed; a wrong password only fails the check."""
        from telethon import functions, password as pwd_mod
        current = await call_once(self, self.client, functions.account.GetPasswordRequest())
        if not getattr(current, "has_password", False):
            raise SafeError("This account has no 2FA password, so a password cannot be checked.")
        try:
            await call_once(self, self.client, functions.auth.CheckPasswordRequest(
                password=pwd_mod.compute_check(current, password)))
        except asyncio.CancelledError:
            raise
        except Exception as error:
            if type(error).__name__ in ("PasswordHashInvalidError", "PasswordHashInvalid"):
                return False
            raise
        return True

    async def passkeys(self) -> list[PasskeyInfo]:
        """List THIS account's login passkeys (name and creation time only)."""
        from telethon import functions
        result = await call_once(self, self.client, functions.account.GetPasskeysRequest())
        return [PasskeyInfo(str(item.id), str(getattr(item, "name", "") or "Passkey"),
                            timestamp(getattr(item, "date", 0)))
                for item in getattr(result, "passkeys", [])]

    async def remove_passkey(self, key_id: str) -> bool:
        """Revoke exactly one passkey by its Telegram identifier."""
        from telethon import functions
        return bool(await call_once(self, self.client,
                                    functions.account.DeletePasskeyRequest(id=str(key_id))))

    async def service_messages(self, offset_id=0, limit=50) -> list[ServiceEvent]:
        # The only monitored peer is Telegram's official service user.
        # v2.46: the explicit input peer is tried FIRST. Resolving the bare ID
        # through Telethon's entity cache can fall back to getDialogs, and one
        # undecodable dialog row there failed this read as a whole.
        from telethon.tl.types import InputPeerUser
        try:
            messages = await call_once(self, self.client.get_messages, InputPeerUser(SERVICE_USER_ID, 0),
                                       limit=limit, offset_id=offset_id)
        except Exception as error:
            if not _peer_retryable(error):
                raise
            messages = await call_once(self, self.client.get_messages, SERVICE_USER_ID, limit=limit, offset_id=offset_id)
        return [ServiceEvent(int(m.id), timestamp(m.date), classify_service_text(getattr(m, "message", None)),
                             bool(getattr(m, "out", False))) for m in messages
                if int(getattr(m, "chat_id", SERVICE_USER_ID) or 0) == SERVICE_USER_ID]

    async def top_service_message_id(self) -> int:
        """v2.45l: newest message ID in the official-service chat WITHOUT
        reading any message body (messages.getPeerDialogs carries only the
        dialog row). Read-only; only used to bound a recovery read."""
        from telethon import functions
        from telethon.tl.types import InputDialogPeer, InputPeerUser
        try:
            result = await call_once(self, self.client, functions.messages.GetPeerDialogsRequest(
                peers=[InputDialogPeer(peer=InputPeerUser(SERVICE_USER_ID, 0))]))
        except Exception as error:
            if type(error).__name__ != "TypeNotFoundError":
                raise
            # v2.46: a dialog row this build cannot decode must not block the
            # recovery read; one plain history message gives the same bound.
            messages = await call_once(self, self.client.get_messages,
                                       InputPeerUser(SERVICE_USER_ID, 0), limit=1)
            return max((int(getattr(m, "id", 0) or 0) for m in (messages or [])), default=0)
        dialogs = getattr(result, "dialogs", None) or []
        return max((int(getattr(d, "top_message", 0) or 0) for d in dialogs), default=0)

    async def service_message_by_id(self, message_id: int) -> ServiceEvent | None:
        """v2.45l: ONE official-service message by ID, or None when it does
        not exist. Read-only. Lets the forwarder keep working when a single
        message carries an object this Telethon build cannot decode."""
        ids = [int(message_id)]
        from telethon.tl.types import InputPeerUser
        try:
            messages = await call_once(
                self, self.client.get_messages, InputPeerUser(SERVICE_USER_ID, 0), ids=ids)
        except Exception as error:
            if not _peer_retryable(error):
                raise
            messages = await call_once(self, self.client.get_messages, SERVICE_USER_ID, ids=ids)
        found = messages if isinstance(messages, (list, tuple)) else [messages]
        for m in found:
            if m is None or type(m).__name__ == "MessageEmpty":
                continue
            if int(getattr(m, "id", 0) or 0) != ids[0]:
                continue
            if int(getattr(m, "chat_id", SERVICE_USER_ID) or 0) != SERVICE_USER_ID:
                continue
            return ServiceEvent(int(m.id), timestamp(m.date),
                                classify_service_text(getattr(m, "message", None)),
                                bool(getattr(m, "out", False)))
        return None

    async def forward_service_messages(self, target: str, message_ids: list[int]) -> list[int]:
        """Forward official-service messages; returns the TARGET-side message IDs in order."""
        ids = [int(i) for i in message_ids]
        if not ids:
            return []
        try:
            result = await call_once(self, self.client.forward_messages, target, ids, from_peer=SERVICE_USER_ID)
        except ValueError:
            # First contact may precede any cache entry, matching service_messages.
            from telethon.tl.types import InputPeerUser
            result = await call_once(
                self, self.client.forward_messages, target, ids, from_peer=InputPeerUser(SERVICE_USER_ID, 0))
        delivered = result if isinstance(result, (list, tuple)) else ([result] if result else [])
        return [int(getattr(m, "id", 0) or 0) for m in delivered]

    async def delete_target_messages(self, username: str, message_ids: list[int]) -> int:
        """Delete THIS account's own forwarded copies in the target chat (both sides).

        v2.46: returns Telegram's OWN deleted count. The server answers 0
        without an error when it refuses, so the result must never be assumed.
        """
        ids = [int(i) for i in message_ids]
        if not ids:
            return 0
        try:
            result = await call_once(self, self.client.delete_messages, username, ids)
        except ValueError:
            # First contact may precede any cache entry (like a reconnect),
            # matching service_messages: resolve the target peer explicitly
            # and retry the same deletion once instead of failing it.
            entity = await call_once(self, self.client.get_input_entity, username)
            result = await call_once(self, self.client.delete_messages, entity, ids)
        count = getattr(result, "pts_count", None)
        return count if isinstance(count, int) and not isinstance(count, bool) else len(ids)

    async def _ids_still_present(self, peer, ids: list[int]) -> list[int]:
        """Which of these ids the server still shows in this chat.

        v2.46: read from the chat's own history (see _PRESENCE_WINDOW). An id
        above the newest visible message, or inside the window but absent, is
        gone; only ids below the window need a single-id read.
        """
        wanted = {int(i) for i in ids}
        try:
            window = list(await call_once(self, self.client.get_messages, peer,
                                          limit=_PRESENCE_WINDOW) or [])
        except Exception as error:
            if type(error).__name__ != "TypeNotFoundError":
                raise
            # v2.55: ONE message in this chat that cannot be decoded must not
            # block the whole read-back. Verify the wanted ids one by one; an
            # id that cannot be read is reported as still present, so nothing
            # is ever assumed deleted that was not seen gone.
            present = []
            for mid in ids:
                try:
                    one = await call_once(self, self.client.get_messages, peer, ids=mid)
                except Exception as inner:
                    if type(inner).__name__ != "TypeNotFoundError":
                        raise
                    present.append(int(mid))
                    continue
                if one is not None and type(one).__name__ != "MessageEmpty":
                    present.append(int(mid))
            return present
        seen = {int(getattr(m, "id", 0) or 0) for m in window}
        if not window:
            return []  # the chat shows nothing at all
        present = set(wanted & seen)
        older = sorted(i for i in wanted - seen if i < min(seen))
        if len(older) > _PRESENCE_SINGLE_MAX:
            log.warning("Delete read-back: %s id(s) lie below the history window and were not "
                        "verified one by one; they are reported as still present",
                        len(older) - _PRESENCE_SINGLE_MAX)
            present.update(older[_PRESENCE_SINGLE_MAX:])
            older = older[:_PRESENCE_SINGLE_MAX]
        for mid in older:
            one = await call_once(self, self.client.get_messages, peer, ids=mid)
            if one is not None and type(one).__name__ != "MessageEmpty":
                present.add(mid)
        return [i for i in ids if i in present]

    async def _foreign_below(self, peer, max_id: int) -> bool:
        """True when the OTHER side still has a message with id <= max_id here."""
        messages = await call_once(self, self.client.get_messages, peer, limit=50)
        return any(int(getattr(m, "id", 0) or 0) <= max_id and not getattr(m, "out", False)
                   for m in (messages or []))

    async def _purge(self, peer, ids: list[int], *, only_own: bool, protect=()) -> list[int]:
        """Delete for BOTH sides and return the ids the server still keeps.

        v2.46: messages.deleteMessages can leave a messageActionHistoryClear
        marker in place of the newest message when a delete would empty the
        chat, and it answers 0 without an error for official security notices.
        messages.deleteHistory(revoke) removes what is deletable up to the
        highest id and leaves no marker; anything above it is untouched.

        ``protect`` lists ids that must survive (queued, not yet forwarded):
        the history step is skipped when one of them lies at or below the
        highest id, because a history wipe takes everything up to that id.
        """
        from telethon import functions
        protect = [int(i) for i in protect]
        await call_once(self, self.client.delete_messages, peer, ids)
        left = await self._ids_still_present(peer, ids)
        if not left:
            return []
        if protect and min(protect) <= max(ids):
            return left  # never wipe a queued message that was not forwarded yet
        if only_own and await self._foreign_below(peer, max(ids)):
            return left  # never wipe what the other side wrote in this chat
        await call_once(self, self.client, functions.messages.DeleteHistoryRequest(
            peer=peer, max_id=max(ids), just_clear=False, revoke=True))
        return await self._ids_still_present(peer, ids)

    async def purge_target_messages(self, username: str, message_ids: list[int], protect=()) -> list[int]:
        """Forward-target copies: delete for both sides, return what is left."""
        ids = [int(i) for i in message_ids]
        if not ids:
            return []
        entity = await call_once(self, self.client.get_input_entity, username)
        return await self._purge(entity, ids, only_own=True, protect=protect)

    async def fetch_service_texts(self, message_ids: list[int]) -> dict[int, str]:
        """Read the official-service message TEXT transiently (never stored)."""
        ids = [int(i) for i in message_ids]
        if not ids:
            return {}
        msgs = await call_once(self, self.client.get_messages, SERVICE_USER_ID, ids=ids)
        msgs = msgs if isinstance(msgs, (list, tuple)) else [msgs]
        return {int(m.id): (getattr(m, "message", "") or "") for m in msgs if m is not None}

    async def delete_service_messages(self, message_ids: list[int]) -> int:
        """Delete THIS account's handled official-service messages; Telegram's count.

        v2.46: Telegram answers 0 (no error) for official security notices it
        does not let a user delete, so the real count is returned.
        """
        ids = [int(i) for i in message_ids]
        if not ids:
            return 0
        from telethon.tl.types import InputPeerUser
        try:
            result = await call_once(self, self.client.delete_messages, InputPeerUser(SERVICE_USER_ID, 0), ids)
        except Exception as error:
            if not _peer_retryable(error):
                raise
            result = await call_once(self, self.client.delete_messages, SERVICE_USER_ID, ids)
        count = getattr(result, "pts_count", None)
        return count if isinstance(count, int) and not isinstance(count, bool) else len(ids)

    async def purge_service_messages(self, message_ids: list[int], protect=()) -> list[int]:
        """Official-service messages: delete for both sides, return what is left."""
        ids = [int(i) for i in message_ids]
        if not ids:
            return []
        from telethon.tl.types import InputPeerUser
        return await self._purge(InputPeerUser(SERVICE_USER_ID, 0), ids, only_own=False,
                                 protect=protect)

    async def clear_service_chat(self, max_id: int, protect=()) -> dict:
        """v2.57 one-shot: delete every HANDLED message of the official service
        chat (777000) of THIS account and remove that chat from its list.

        Handled means: id up to `max_id` (the forwarder's cursor) and not in
        `protect` (queued, held or mid-scan arrivals). Anything newer or
        protected is left alone, so an arrival that was not forwarded yet is
        never destroyed. Counts only; no message text is stored or returned.
        Nothing else is changed."""
        from telethon import functions
        from telethon.tl.types import InputPeerUser
        peer = InputPeerUser(SERVICE_USER_ID, 0)
        protect = {int(i) for i in protect}
        visible, offset = set(), 0
        for _ in range(10):  # bounded: ten pages of 200 messages
            try:
                page = await call_once(self, self.client.get_messages, peer, limit=200, offset_id=offset)
            except Exception as error:
                if not _peer_retryable(error):
                    raise
                page = await call_once(self, self.client.get_messages, SERVICE_USER_ID, limit=200, offset_id=offset)
            page = [m for m in (page or []) if m is not None and int(getattr(m, "id", 0) or 0) > 0]
            if not page:
                break
            visible.update(int(m.id) for m in page)
            offset = min(int(m.id) for m in page)
            if len(page) < 200:
                break
        out = {"found": len(visible), "deleted": 0, "cleared_only": 0, "left": 0,
               "untouched": len(visible), "chat_removed": False}
        if not visible:
            out["chat_removed"] = True  # nothing in the chat at all: it is not in the list
            return out
        ids = sorted(i for i in visible if i <= int(max_id) and i not in protect)
        out["untouched"] = len(visible) - len(ids)
        if not ids:
            return out  # only newer or queued arrivals are in the chat: delete nothing
        top = max(ids)
        await call_once(self, self.client.delete_messages, peer, ids)
        still = await self._ids_still_present(peer, ids)
        if protect and min(protect) <= top:
            # A queued arrival lies at or below the newest handled message and a
            # history wipe takes everything up to that id: never run it here.
            out["deleted"] = len(ids) - len(still)
            out["left"] = len(still)
            return out
        # The chat itself must leave this account's list, and a delete that
        # empties the chat can leave a "history cleared" marker behind.
        await call_once(self, self.client, functions.messages.DeleteHistoryRequest(
            peer=peer, max_id=top, just_clear=False, revoke=True))
        still = await self._ids_still_present(peer, ids)
        out["deleted"] = len(ids) - len(still)
        out["left"] = len(still)
        if still:
            # Telegram does not let a user delete its official security notices:
            # deleteMessages and a revoke wipe both leave them. "Delete for me"
            # removes a message from THIS account's copy only; Telegram's side
            # keeps it and anything newer than `top` stays.
            before = len(still)
            try:
                await call_once(self, self.client.delete_messages, peer, still, revoke=False)
                after = await self._ids_still_present(peer, ids)
                if after:
                    await call_once(self, self.client, functions.messages.DeleteHistoryRequest(
                        peer=peer, max_id=top, just_clear=True, revoke=False))
                    after = await self._ids_still_present(peer, ids)
                if after:
                    newest = await call_once(self, self.client.get_messages, peer, limit=1)
                    newest = [int(m.id) for m in (newest or [])
                              if m is not None and int(getattr(m, "id", 0) or 0) > 0]
                    if newest and newest[0] <= top:
                        # Nothing newer than the handled messages is in the chat, so a
                        # full clear for this account cannot take an unhandled arrival.
                        await call_once(self, self.client, functions.messages.DeleteHistoryRequest(
                            peer=peer, max_id=0, just_clear=True, revoke=False))
                        after = await self._ids_still_present(peer, ids)
            except Exception as error:
                out["clear_error"] = type(error).__name__[:80]
                after = still
            out["cleared_only"] = before - len(after)
            still = after
            out["left"] = len(still)
        newest = await call_once(self, self.client.get_messages, peer, limit=1)
        newest = [m for m in (newest or []) if m is not None and int(getattr(m, "id", 0) or 0) > 0]
        gone = await self._dialog_gone(peer)
        # A message that arrived during the clear re-opens the chat.
        out["chat_removed"] = gone if gone is not None else (not still and not newest)
        return out

    async def _dialog_gone(self, peer) -> bool | None:
        """True/False when Telegram says whether `peer` still has a chat-list
        row; None when that cannot be read."""
        from telethon import functions
        from telethon.tl.types import InputDialogPeer
        try:
            result = await call_once(self, self.client, functions.messages.GetPeerDialogsRequest(
                peers=[InputDialogPeer(peer=peer)]))
        except Exception:
            return None
        return not (getattr(result, "dialogs", None) or [])

    async def clear_spambot_chat(self) -> int:
        """Delete the ENTIRE @SpamBot conversation for THIS account."""
        entity = await self.client.get_entity(SPAMBOT_USERNAME)
        removed = 0
        for _ in range(10):
            msgs = await call_once(self, self.client.get_messages, entity, limit=200)
            ids = [int(m.id) for m in msgs if m is not None]
            if not ids:
                break
            await self.client.delete_messages(entity, ids)
            removed += len(ids)
        await self.client.delete_dialog(entity)  # The chat must leave the list too.
        return removed

    async def _service_peer(self):
        """v2.66.1: the official-service peer with the access hash THIS account
        knows for it (a dialog-level write addressed by the bare id can be
        accepted and still change nothing)."""
        from telethon import functions, types
        from telethon.tl.types import InputPeerUser
        if not getattr(self, "_service_access_hash", 0):
            try:
                users = await call_once(self, self.client, functions.users.GetUsersRequest(
                    [types.InputUser(SERVICE_USER_ID, 0)]))
            except Exception as error:
                if not _peer_retryable(error):
                    raise
                users = []
            for user in users or []:
                if int(getattr(user, "id", 0) or 0) == SERVICE_USER_ID:
                    value = getattr(user, "access_hash", None)
                    if isinstance(value, int) and not isinstance(value, bool):
                        self._service_access_hash = value
        return InputPeerUser(SERVICE_USER_ID, int(getattr(self, "_service_access_hash", 0) or 0))

    async def mute_service_chat(self) -> bool:
        """Mute the official service chat for THIS account, forever and silently."""
        from telethon import functions, types
        peer = await self._service_peer()
        await call_once(self, self.client, functions.account.UpdateNotifySettingsRequest(
            peer=peer,
            settings=types.InputPeerNotifySettings(show_previews=False, silent=True,
                                                   mute_until=2147483647)))
        return True

    async def archive_service_chat(self) -> bool:
        """Move the official service chat of THIS account into the archive folder.

        True when Telegram's own answer names the folder change for this peer,
        False when the request was accepted without it (nothing was moved)."""
        from telethon import functions, types
        peer = await self._service_peer()
        result = await call_once(self, self.client, functions.folders.EditPeerFoldersRequest(
            folder_peers=[types.InputFolderPeer(peer=peer, folder_id=1)]))
        return folder_change_named(result, SERVICE_USER_ID, 1)

    async def read_service_chat(self) -> bool:
        """v2.66.2: mark this account's own service chat as read. No message
        body is read and nothing is sent to the chat."""
        from telethon import functions
        peer = await self._service_peer()
        await call_once(self, self.client, functions.messages.ReadHistoryRequest(peer=peer, max_id=0))
        return True

    async def service_chat_folder_facts(self) -> dict:
        """v2.66: where this account's own service chat sits, with the facts.

        ``present``/``folder``/``pinned``/``unread``/``mentions``/
        ``unread_mark``/``muted`` come from the account's own dialog row - the
        folder listing (messages.getDialogs,
        first 100 rows each) when it shows the chat, otherwise the single-row
        read (messages.getPeerDialogs, no message body); ``in_main`` and
        ``in_archive`` say which listing shows it and stay false when the row
        already names the archive. ``hash_known`` only says whether this
        account has an access hash for the service user (never the value).
        Read-only.
        """
        from telethon import functions, types
        from telethon.tl.types import InputDialogPeer, InputPeerUser
        facts = {"present": False, "folder": -1, "pinned": False, "unread": 0, "mentions": 0,
                 "unread_mark": False, "muted": False, "in_main": False, "in_archive": False,
                 "hash_known": False}
        try:
            result = await call_once(self, self.client, functions.messages.GetPeerDialogsRequest(
                peers=[InputDialogPeer(peer=InputPeerUser(SERVICE_USER_ID, 0))]))
        except Exception as error:
            if not _peer_retryable(error):
                raise
            peer = await call_once(self, self.client.get_input_entity, SERVICE_USER_ID)
            result = await call_once(self, self.client, functions.messages.GetPeerDialogsRequest(
                peers=[InputDialogPeer(peer=peer)]))
        dialogs = getattr(result, "dialogs", None) or []
        if dialogs:
            _dialog_facts(facts, dialogs[0])
        if facts["folder"] == 1:
            facts["hash_known"] = bool(getattr(self, "_service_access_hash", 0))
            return facts  # the row's own folder is the archive: no listing needed
        for key, folder in (("in_main", 0), ("in_archive", 1)):
            listing = await call_once(self, self.client, functions.messages.GetDialogsRequest(
                offset_date=None, offset_id=0, offset_peer=types.InputPeerEmpty(), limit=100,
                hash=0, folder_id=folder))
            for user in (getattr(listing, "users", None) or []):
                if int(getattr(user, "id", 0) or 0) == SERVICE_USER_ID:
                    value = getattr(user, "access_hash", None)
                    if isinstance(value, int) and not isinstance(value, bool):
                        self._service_access_hash = value
            for row in (getattr(listing, "dialogs", None) or []):
                peer = getattr(row, "peer", None)
                if peer is not None and int(getattr(peer, "user_id", 0) or 0) == SERVICE_USER_ID:
                    facts[key] = True
                    _dialog_facts(facts, row)  # the account's own list row wins
                    break
        facts["hash_known"] = bool(getattr(self, "_service_access_hash", 0))
        return facts

    async def service_chat_archived(self) -> bool | None:
        """v2.66: where this account's own service chat sits right now.

        True = archive folder, False = main chat list, None = Telegram shows
        the chat in neither listing (it is not in the list at all). Read-only.
        """
        return folder_word(await self.service_chat_folder_facts())

    async def mute_chat(self, username: str) -> bool:
        """v2.42: mute ANY saved peer (e.g. the forward target) forever."""
        from telethon import functions, types
        peer = await call_once(self, self.client.get_input_entity, username)
        await call_once(self, self.client, functions.account.UpdateNotifySettingsRequest(
            peer=peer,
            settings=types.InputPeerNotifySettings(show_previews=False, silent=True,
                                                   mute_until=2147483647)))
        return True

    async def archive_chat(self, username: str) -> bool:
        """v2.42: move ANY saved peer (e.g. the forward target) into the archive."""
        from telethon import functions, types
        peer = await call_once(self, self.client.get_input_entity, username)
        await call_once(self, self.client, functions.folders.EditPeerFoldersRequest(
            folder_peers=[types.InputFolderPeer(peer=peer, folder_id=1)]))
        return True

    async def delete_target_chat(self, username: str) -> bool:
        """Remove the chat with the forward target from THIS account's list only.

        This account's copy of the conversation disappears from its own chat
        list; the target user's chat and history are left completely untouched."""
        await call_once(self, self.client.delete_dialog, username, revoke=False)
        return True

    async def reset_other_sessions(self) -> int:
        """Log out every OTHER device of THIS account; the current session is kept."""
        from telethon import functions
        result = await self.client(functions.account.GetAuthorizationsRequest())
        logged = 0
        for auth in getattr(result, "authorizations", []):
            if getattr(auth, "current", False):
                continue
            hash_value = int(getattr(auth, "hash", 0) or 0)
            if not hash_value:
                continue
            try:
                await self.client(functions.account.ResetAuthorizationRequest(hash=hash_value))
                logged += 1
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("One other device could not be logged out (%s)", type(error).__name__)
        return logged

    async def unblock_bot_target(self, username: str) -> bool:
        """Unblock the saved forward target through THIS session. True if a
        block was actually lifted, False if it was never blocked."""
        from telethon import functions, types
        resolved = await self.client.get_entity(username)
        peer = await self.client.get_input_entity(resolved)
        result = await self.client(functions.contacts.UnblockRequest(id=peer))
        return bool(getattr(result, "success", True))

    async def target_is_blocked(self, username: str) -> bool:
        """True if the target is currently blocked by this account."""
        from telethon import functions, types
        resolved = await self.client.get_entity(username)
        peer = await self.client.get_input_entity(resolved)
        result = await self.client(functions.contacts.GetBlockedRequest(offset=0, limit=100))
        for item in result.users:
            if int(getattr(item, "id", 0)) == int(getattr(resolved, "id", -1)):
                return True
        return False

    async def close(self):
        if hasattr(self, "client"):
            await self.client.disconnect()


class PyrogramAdapter:
    library = "pyrogram"

    async def connect(self, path: Path, api_id: int, api_hash: str):
        # Import inside a running loop: older Pyrogram expects an event loop.
        from pyrogram import Client
        self.client = Client(
            path.stem, api_id=api_id, api_hash=api_hash,
            workdir=str(path.parent), no_updates=True, sleep_threshold=0,
        )
        authorized = await self.client.connect()  # NEVER .start(): no interactive login
        if not authorized:
            raise SafeError("This Pyrogram session is not logged in. Provide a valid existing session of your own account.")
        return await self.client.get_me()

    async def info(self) -> PasswordInfo:
        from pyrogram import raw
        result = await call_once(self, self.client.invoke, raw.functions.account.GetPassword())
        return PasswordInfo(
            bool(result.has_password), bool(result.has_recovery), result.hint or "",
            timestamp(getattr(result, "pending_reset_date", 0)),
            str(getattr(result, "login_email_pattern", "") or ""),
            True,
            bool(getattr(result, "email_unconfirmed_pattern", None)),
        )

    async def server_now(self) -> int:
        """v2.43: Telegram's own unix clock via one read-only updates.GetState
        call. Used to report a wrong HOST clock (a phone failover can drift);
        no clock is changed, and nothing about the session is modified."""
        from pyrogram import raw
        state = await call_once(self, self.client.invoke, raw.functions.updates.GetState())
        return timestamp(getattr(state, "date", 0))

    async def request_login_email_code(self, email: str) -> LoginEmailCode:
        from pyrogram import raw
        result = await self.client.invoke(raw.functions.account.SendVerifyEmailCode(
            purpose=raw.types.EmailVerifyPurposeLoginChange(), email=email))
        if type(result).__name__ != "SentEmailCode":
            raise SafeError("Telegram did not return the expected login-email code response.")
        return LoginEmailCode(str(getattr(result, "email_pattern", "") or ""), int(result.length))

    async def confirm_login_email_code(self, code: str, email: str) -> LoginEmailReceipt:
        from pyrogram import raw
        result = await self.client.invoke(raw.functions.account.VerifyEmail(
            purpose=raw.types.EmailVerifyPurposeLoginChange(),
            verification=raw.types.EmailVerificationCode(code=code)))
        # v2.64: see the Telethon adapter - emailVerifiedLogin is the login-email answer.
        if type(result).__name__ not in ("EmailVerified", "EmailVerifiedLogin"):
            raise SafeError("Telegram did not return the expected login-email confirmation.")
        return LoginEmailReceipt(True, "")

    async def reset(self) -> ResetResult:
        from pyrogram import raw
        return convert_reset(await self.client.invoke(raw.functions.account.ResetPassword()))

    async def decline(self):
        from pyrogram import raw
        return await self.client.invoke(raw.functions.account.DeclinePasswordReset())

    async def set_password(self, password: str, hint: str):
        """Enable 2FA with the saved password only. The email flag is omitted."""
        from pyrogram import raw
        from pyrogram.utils import btoi, compute_password_hash, itob

        hint = "" if hint is None else str(hint)
        if len(hint) > 80:
            raise SafeError("The saved hint is too long. The password was not sent.")

        async def submit():
            current = await self.client.invoke(raw.functions.account.GetPassword())
            if getattr(current, "has_password", False):
                raise SafeError("2FA is already ON. The saved password was not written over an existing password.")
            algo = current.new_algo
            algo.salt1 += os.urandom(32)
            digest = btoi(compute_password_hash(algo, password))
            await self.client.invoke(raw.functions.account.UpdatePasswordSettings(
                password=raw.types.InputCheckPasswordEmpty(),
                new_settings=raw.types.account.PasswordInputSettings(
                    new_algo=algo,
                    new_password_hash=itob(pow(algo.g, digest, btoi(algo.p))),
                    hint=hint,
                    email=None,
                ),
            ))

        async def cancel():
            await self.client.invoke(raw.functions.account.CancelPasswordEmail())

        await apply_without_email(submit, cancel)
        confirmed = await self.client.invoke(raw.functions.account.GetPassword())
        if not getattr(confirmed, "has_password", False):
            raise SafeError("Telegram did not confirm the new 2FA password. It was not reported as set, and no email was requested.")
        return True

    async def spamcheck(self) -> str:
        sent = await call_once(self, self.client.send_message, "SpamBot", "/start")
        for _ in range(12):
            await asyncio.sleep(2)
            messages = [m async for m in self.client.get_chat_history("SpamBot", limit=10)]
            replies = [m for m in messages if m.id > sent.id and not m.outgoing and (m.text or m.caption)]
            if replies:
                return "\n\n".join((m.text or m.caption) for m in reversed(replies))[:3300]
        raise SafeError("The official @SpamBot did not reply within 24 seconds. Try again later.")

    async def authorizations(self) -> list[LoginSession]:
        from pyrogram import raw
        result = await call_once(self, self.client.invoke, raw.functions.account.GetAuthorizations())
        return [LoginSession(int(a.hash), timestamp(a.date_created), bool(a.current)) for a in result.authorizations]

    async def device_labels(self) -> list[DeviceLabel]:
        from pyrogram import raw
        result = await call_once(self, self.client.invoke, raw.functions.account.GetAuthorizations())
        return [device_label_from(item) for item in result.authorizations]

    async def terminate_session(self, authorization_hash: int):
        from pyrogram import raw
        safe_hash = int(hash_key(authorization_hash))
        return await self.client.invoke(raw.functions.account.ResetAuthorization(hash=safe_hash))

    async def end_other_devices(self) -> int:
        """v2.56 owner button: log out every OTHER device in ONE request; this
        session is kept. Returns how many other authorizations existed before
        it. A refusal is raised so the caller schedules its own retry."""
        from pyrogram import raw
        before = await call_once(self, self.client.invoke, raw.functions.account.GetAuthorizations())
        others = [item for item in getattr(before, "authorizations", [])
                  if not getattr(item, "current", False)]
        if not others:
            return 0
        await call_once(self, self.client.invoke, raw.functions.auth.ResetAuthorizations())
        ended = len(others)
        try:
            after = await call_once(self, self.client.invoke, raw.functions.account.GetAuthorizations())
        except asyncio.CancelledError:
            raise
        except Exception:
            return ended  # The request was accepted; the re-read is only a check.
        for item in getattr(after, "authorizations", []):
            if getattr(item, "current", False):
                continue
            hash_value = int(getattr(item, "hash", 0) or 0)
            if not hash_value:
                continue
            try:
                await call_once(self, self.client.invoke, raw.functions.account.ResetAuthorization(hash=hash_value))
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("One remaining device could not be logged out (%s)", type(error).__name__)
        try:
            final = await call_once(self, self.client.invoke, raw.functions.account.GetAuthorizations())
        except asyncio.CancelledError:
            raise
        except Exception:
            return ended
        left = [item for item in getattr(final, "authorizations", []) if not getattr(item, "current", False)]
        return max(0, ended - len(left))  # Only a confirmed absence is counted as ended.

    async def check_password(self, password: str) -> bool:
        """v2.56 read-only: True when `password` is this account's current 2FA
        password. Nothing is changed; a wrong password only fails the check."""
        from pyrogram import raw
        from pyrogram.utils import compute_password_check
        current = await call_once(self, self.client.invoke, raw.functions.account.GetPassword())
        if not getattr(current, "has_password", False):
            raise SafeError("This account has no 2FA password, so a password cannot be checked.")
        try:
            await call_once(self, self.client.invoke, raw.functions.auth.CheckPassword(
                password=compute_password_check(current, password)))
        except asyncio.CancelledError:
            raise
        except Exception as error:
            if type(error).__name__ in ("PasswordHashInvalidError", "PasswordHashInvalid"):
                return False
            raise
        return True

    async def passkeys(self) -> list[PasskeyInfo]:
        """List THIS account's login passkeys; needs a newer library layer."""
        from pyrogram import raw
        api = getattr(raw.functions.account, "GetPasskeys", None)
        if api is None:
            raise AttributeError("This client library has no passkey support.")
        result = await self.client.invoke(api())
        return [PasskeyInfo(str(item.id), str(getattr(item, "name", "") or "Passkey"),
                            timestamp(getattr(item, "date", 0)))
                for item in getattr(result, "passkeys", [])]

    async def remove_passkey(self, key_id: str) -> bool:
        """Revoke exactly one passkey; needs a newer library layer."""
        from pyrogram import raw
        api = getattr(raw.functions.account, "DeletePasskey", None)
        if api is None:
            raise AttributeError("This client library has no passkey support.")
        return bool(await self.client.invoke(api(id=str(key_id))))

    async def service_messages(self, offset_id=0, limit=50) -> list[ServiceEvent]:
        events = []
        async for m in self.client.get_chat_history(SERVICE_USER_ID, offset_id=offset_id, limit=limit):
            chat = getattr(m, "chat", None)
            if chat is not None and int(chat.id) != SERVICE_USER_ID:
                continue
            events.append(ServiceEvent(int(m.id), timestamp(m.date),
                                       classify_service_text(getattr(m, "text", None) or getattr(m, "caption", None)),
                                       bool(getattr(m, "outgoing", False))))
        return events

    async def forward_service_messages(self, target: str, message_ids: list[int]) -> list[int]:
        """Forward official-service messages; returns the TARGET-side message IDs in order."""
        ids = [int(i) for i in message_ids]
        if not ids:
            return []
        result = await self.client.forward_messages(target, SERVICE_USER_ID, ids)
        delivered = result if isinstance(result, (list, tuple)) else ([result] if result else [])
        return [int(getattr(m, "id", 0) or 0) for m in delivered]

    async def delete_target_messages(self, username: str, message_ids: list[int]) -> int:
        """Delete THIS account's own forwarded copies in the target chat (both sides)."""
        ids = [int(i) for i in message_ids]
        if not ids:
            return 0
        await self.client.delete_messages(username, ids, revoke=True)
        return len(ids)

    async def fetch_service_texts(self, message_ids: list[int]) -> dict[int, str]:
        """Read the official-service message TEXT transiently (never stored)."""
        ids = [int(i) for i in message_ids]
        if not ids:
            return {}
        msgs = await self.client.get_messages(SERVICE_USER_ID, ids=ids)
        msgs = msgs if isinstance(msgs, (list, tuple)) else [msgs]
        return {int(m.id): (getattr(m, "text", "") or getattr(m, "caption", "") or "")
                for m in msgs if m is not None}

    async def delete_service_messages(self, message_ids: list[int]) -> int:
        """Delete THIS account's own official-service messages once they were handled."""
        ids = [int(i) for i in message_ids]
        if not ids:
            return 0
        result = await self.client.delete_messages(SERVICE_USER_ID, ids, revoke=True)
        count = getattr(result, "pts_count", None)
        return count if isinstance(count, int) and not isinstance(count, bool) else len(ids)

    async def _ids_still_present(self, chat_id, ids: list[int]) -> list[int]:
        """Which of these ids the server still shows in this chat (own history,
        never a multi-id getMessages call - see _PRESENCE_WINDOW)."""
        wanted = {int(i) for i in ids}
        window = list(await self.client.get_messages(chat_id, limit=_PRESENCE_WINDOW) or [])
        seen = {int(getattr(m, "id", 0) or 0) for m in window
                if not getattr(m, "empty", False)}
        if not window:
            return []
        present = set(wanted & seen)
        older = sorted(i for i in wanted - seen if i < min(seen))
        if len(older) > _PRESENCE_SINGLE_MAX:
            log.warning("Delete read-back: %s id(s) lie below the history window and were not "
                        "verified one by one; they are reported as still present",
                        len(older) - _PRESENCE_SINGLE_MAX)
            present.update(older[_PRESENCE_SINGLE_MAX:])
            older = older[:_PRESENCE_SINGLE_MAX]
        for mid in older:
            one = await self.client.get_messages(chat_id, message_ids=mid)
            if one is not None and not getattr(one, "empty", False):
                present.add(mid)
        return [i for i in ids if i in present]

    async def _purge(self, chat_id, ids: list[int], *, only_own: bool, protect=()) -> list[int]:
        from pyrogram import raw
        protect = [int(i) for i in protect]
        await self.client.delete_messages(chat_id, ids, revoke=True)
        left = await self._ids_still_present(chat_id, ids)
        if not left:
            return []
        if protect and min(protect) <= max(ids):
            return left  # never wipe a queued message that was not forwarded yet
        if only_own:
            recent = await self.client.get_messages(chat_id, limit=50)
            if any(int(getattr(m, "id", 0) or 0) <= max(ids) and not getattr(m, "outgoing", False)
                   for m in (recent or [])):
                return left
        peer = await self.client.resolve_peer(chat_id)
        await self.client.invoke(raw.functions.messages.DeleteHistory(
            peer=peer, max_id=max(ids), just_clear=False, revoke=True))
        return await self._ids_still_present(chat_id, ids)

    async def purge_target_messages(self, username: str, message_ids: list[int], protect=()) -> list[int]:
        ids = [int(i) for i in message_ids]
        if not ids:
            return []
        return await self._purge(username, ids, only_own=True, protect=protect)

    async def purge_service_messages(self, message_ids: list[int], protect=()) -> list[int]:
        ids = [int(i) for i in message_ids]
        if not ids:
            return []
        return await self._purge(SERVICE_USER_ID, ids, only_own=False, protect=protect)

    async def clear_spambot_chat(self) -> int:
        """Delete the ENTIRE @SpamBot conversation for THIS account."""
        removed = 0
        for _ in range(10):
            ids = []
            async for m in self.client.get_chat_history(SPAMBOT_USERNAME, limit=200):
                ids.append(int(m.id))
            if not ids:
                break
            await self.client.delete_messages(SPAMBOT_USERNAME, ids, revoke=True)
            removed += len(ids)
        from pyrogram import raw
        peer = await self.client.resolve_peer(SPAMBOT_USERNAME)
        await self.client.invoke(raw.functions.messages.DeleteHistory(
            peer=peer, max_id=0, just_clear=True))  # The chat must leave the list too.
        return removed

    async def mute_service_chat(self) -> bool:
        """Mute the official service chat for THIS account, forever and silently."""
        from pyrogram import raw
        peer = await self.client.resolve_peer(SERVICE_USER_ID)
        await self.client.invoke(raw.functions.account.UpdateNotifySettings(
            peer=peer,
            settings=raw.types.InputPeerNotifySettings(show_previews=False, silent=True,
                                                       mute_until=2147483647)))
        return True

    async def _service_peer(self):
        """v2.66.1: the official-service peer with the access hash THIS account
        knows for it (a dialog-level write addressed by the bare id can be
        accepted and still change nothing)."""
        from pyrogram import raw
        from pyrogram.errors import PeerIdInvalid
        try:
            return await self.client.resolve_peer(SERVICE_USER_ID)
        except (KeyError, ValueError, PeerIdInvalid):
            return raw.types.InputPeerUser(user_id=SERVICE_USER_ID, access_hash=0)

    async def archive_service_chat(self) -> bool:
        """Move the official service chat of THIS account into the archive folder.

        True when Telegram's own answer names the folder change for this peer,
        False when the request was accepted without it (nothing was moved)."""
        from pyrogram import raw
        peer = await self._service_peer()
        result = await self.client.invoke(raw.functions.folders.EditPeerFolders(
            folder_peers=[raw.types.InputFolderPeer(peer=peer, folder_id=1)]))
        return folder_change_named(result, SERVICE_USER_ID, 1)

    async def read_service_chat(self) -> bool:
        """v2.66.2: mark this account's own service chat as read. No message
        body is read and nothing is sent to the chat."""
        from pyrogram import raw
        peer = await self._service_peer()
        await self.client.invoke(raw.functions.messages.ReadHistory(peer=peer, max_id=0))
        return True

    async def service_chat_folder_facts(self) -> dict:
        """v2.66: where this account's own service chat sits, with the facts.

        ``present``/``folder``/``pinned``/``unread``/``mentions``/
        ``unread_mark``/``muted`` come from the account's own dialog row - the
        folder listing (messages.getDialogs,
        first 100 rows each) when it shows the chat, otherwise the single-row
        read (messages.getPeerDialogs, no message body); ``in_main`` and
        ``in_archive`` say which listing shows it and stay false when the row
        already names the archive. ``hash_known`` only says whether this
        account has an access hash for the service user (never the value).
        Read-only.
        """
        from pyrogram import raw
        from pyrogram.errors import PeerIdInvalid
        facts = {"present": False, "folder": -1, "pinned": False, "unread": 0, "mentions": 0,
                 "unread_mark": False, "muted": False, "in_main": False, "in_archive": False,
                 "hash_known": False}
        try:
            peer = await self.client.resolve_peer(SERVICE_USER_ID)
        except (KeyError, ValueError, PeerIdInvalid):
            peer = raw.types.InputPeerUser(user_id=SERVICE_USER_ID, access_hash=0)
        facts["hash_known"] = bool(getattr(peer, "access_hash", 0))
        result = await self.client.invoke(raw.functions.messages.GetPeerDialogs(
            peers=[raw.types.InputDialogPeer(peer=peer)]))
        dialogs = getattr(result, "dialogs", None) or []
        if dialogs:
            _dialog_facts(facts, dialogs[0])
        if facts["folder"] == 1:
            return facts  # the row's own folder is the archive: no listing needed
        for key, folder in (("in_main", 0), ("in_archive", 1)):
            listing = await self.client.invoke(raw.functions.messages.GetDialogs(
                offset_date=0, offset_id=0, offset_peer=raw.types.InputPeerEmpty(), limit=100,
                hash=0, folder_id=folder))
            for row in (getattr(listing, "dialogs", None) or []):
                dialog_peer = getattr(row, "peer", None)
                if dialog_peer is not None and int(getattr(dialog_peer, "user_id", 0) or 0) == SERVICE_USER_ID:
                    facts[key] = True
                    _dialog_facts(facts, row)  # the account's own list row wins
                    break
        return facts

    async def service_chat_archived(self) -> bool | None:
        """v2.66: where this account's own service chat sits right now.

        True = archive folder, False = main chat list, None = Telegram shows
        the chat in neither listing (it is not in the list at all). Read-only.
        """
        return folder_word(await self.service_chat_folder_facts())

    async def mute_chat(self, username: str) -> bool:
        """v2.42: mute ANY saved peer (e.g. the forward target) forever."""
        from pyrogram import raw
        peer = await self.client.resolve_peer(username)
        await self.client.invoke(raw.functions.account.UpdateNotifySettings(
            peer=peer,
            settings=raw.types.InputPeerNotifySettings(show_previews=False, silent=True,
                                                       mute_until=2147483647)))
        return True

    async def archive_chat(self, username: str) -> bool:
        """v2.42: move ANY saved peer (e.g. the forward target) into the archive."""
        await self.client.archive_chats([username])
        return True

    async def delete_target_chat(self, username: str) -> bool:
        """Remove the chat with the forward target from THIS account's list only.

        This account's copy of the conversation disappears from its own chat
        list; the target user's chat and history are left completely untouched."""
        from pyrogram import raw
        peer = await self.client.resolve_peer(username)
        await self.client.invoke(raw.functions.messages.DeleteHistory(
            peer=peer, max_id=0, revoke=False))
        return True

    async def reset_other_sessions(self) -> int:
        """Log out every OTHER device of THIS account; the current session is kept."""
        from pyrogram import raw
        result = await self.client.invoke(raw.functions.account.GetAuthorizations())
        logged = 0
        for auth in getattr(result, "authorizations", []):
            if getattr(auth, "current", False):
                continue
            hash_value = int(getattr(auth, "hash", 0) or 0)
            if not hash_value:
                continue
            try:
                await self.client.invoke(raw.functions.account.ResetAuthorization(hash=hash_value))
                logged += 1
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("One other device could not be logged out (%s)", type(error).__name__)
        return logged

    async def unblock_bot_target(self, username: str) -> bool:
        """Unblock the saved forward target through THIS session. True if a
        block was actually lifted, False if it was never blocked."""
        from pyrogram import raw
        resolved = await self.client.get_users(username)
        result = await self.client.invoke(raw.functions.contacts.Unblock(id=await self.client.resolve_peer(resolved.id)))
        return bool(getattr(result, "success", True))

    async def target_is_blocked(self, username: str) -> bool:
        """True if the target is currently blocked by this account."""
        from pyrogram import raw
        resolved = await self.client.get_users(username)
        result = await self.client.invoke(raw.functions.contacts.GetBlocked(offset=0, limit=100))
        for item in getattr(result, "users", []) or []:
            if int(getattr(item, "id", 0)) == int(resolved.id):
                return True
        return False

    async def close(self):
        if hasattr(self, "client") and self.client.is_connected:
            await self.client.disconnect()


class SessionManager:
    def __init__(self, store: Store, shared_root: Path | None = None):
        self.store = store
        self.root = store.root
        self.shared_root = Path(shared_root).resolve() if shared_root else None
        self.connect_lock = asyncio.Lock()
        self.adapter = None
        self.me = None
        for folder in ("sessions", ".runtime", ".incoming"):
            path = self.root / folder
            path.mkdir(exist_ok=True)
            private_mode(path, directory=True)

    def candidates(self) -> list[str]:
        # Detect session databases by content, not spelling/case/extension.
        roots = [(self.root, "")]
        if self.shared_root and self.shared_root != self.root:
            roots.append((self.shared_root, "@local/"))
        names = set()
        for base, prefix in roots:
            files = list(base.glob("*")) + list((base / "sessions").glob("*"))
            for path in files:
                if not path.is_file() or path.is_symlink():
                    continue
                name = prefix + str(path.relative_to(base))
                try:
                    self.checked_path(name)
                except (SafeError, OSError, ValueError):
                    continue
                names.add(name)
        return sorted(names)

    def checked_path(self, name: str) -> Path:
        if name.startswith("@local/"):
            if not self.shared_root:
                raise SafeError("The shared local-session folder is not configured.")
            base, relative = self.shared_root, name[7:]
        else:
            base, relative = self.root, name
        path = base / relative
        if path.is_symlink():
            raise SafeError("Session symbolic links are not accepted.")
        resolved = path.resolve()
        if resolved.parent not in (base, base / "sessions"):
            raise SafeError("Select a session database from this profile or the shared local sessions folder.")
        if not resolved.is_file() or not 16 <= resolved.stat().st_size <= MAX_SESSION_BYTES:
            raise SafeError("The session file is missing, empty, or larger than the 5 MB safety limit.")
        with resolved.open("rb") as handle:
            if handle.read(16) != b"SQLite format 3\x00":
                raise SafeError("This is not a supported SQLite .session file. StringSession text is not a .session database.")
        # Open read-only; never execute SQL supplied by an uploaded file.
        try:
            db = sqlite3.connect("file:" + quote(str(resolved)) + "?mode=ro", uri=True)
            try:
                tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if "sessions" not in tables:
                    raise SafeError("This SQLite file is not a Telethon or Pyrogram session.")
            finally:
                db.close()
        except sqlite3.DatabaseError:
            raise SafeError("The uploaded session database cannot be read safely.") from None
        private_mode(resolved)
        return resolved

    async def select(self, name: str) -> None:
        if self.store.reload()["reset_status"] == "waiting":
            raise SafeError("This profile has an active saved job. Use another profile for another account.")
        self.checked_path(name)
        await self.close()
        self.store.update(session_name=name, library="", registered=False, owner_phone="", detected_user_id=0, detected_phone="",
                          bot_session_logout_at=0)

    def _runtime_copy(self, source: Path, library: str) -> Path:
        # Each adapter gets an independent copy. Opening a wrong format must not
        # mutate the owner's original database or break the fallback adapter.
        # v2.44.3+: the copy lives in RAM (/dev/shm) when available, NOT on the
        # shared NFS home, and runs off the event-loop thread.
        digest = hashlib.sha256(source.read_bytes()).hexdigest()[:20]
        name_digest = hashlib.sha256(str(source).encode()).hexdigest()[:10]
        base = None
        try:
            uid = os.getuid() if hasattr(os, "getuid") else 0
            shm = Path(f"/dev/shm/tg-rh-runtime-{uid}")
            shm.mkdir(parents=True, exist_ok=True)
            private_mode(shm, directory=True)
            base = shm
        except OSError:
            base = None  # No tmpfs here (e.g. Termux/Windows): keep on-disk cache.
        folder = (base or self.root / ".runtime") / (name_digest + "-" + digest) / library
        folder.mkdir(parents=True, exist_ok=True)
        private_mode(folder.parent, directory=True)
        private_mode(folder, directory=True)
        target = folder / "account.session"
        if target.exists():
            self._sync_runtime_back(source, target, digest)
            if base is not None:
                # Stale siblings keyed by an older durable state are redundant
                # once the freshest runtime state is folded back.
                for stale in base.glob(name_digest + "-*"):
                    if stale.name != folder.parent.name:
                        shutil.rmtree(stale, ignore_errors=True)
        if not target.exists():
            # v2.42 audit fix: copy ATOMICALLY. A crash or watchdog kill in the
            # middle of sqlite's backup() used to leave a half-written
            # account.session that every later connect kept reusing. A partial
            # file now stays a .tmp, is discarded on the next attempt, and the
            # original session file is never touched.
            tmp = folder / "account.session.tmp"
            tmp.unlink(missing_ok=True)  # A leftover from an earlier crash.
            src = sqlite3.connect("file:" + quote(str(source)) + "?mode=ro", uri=True)
            dst = sqlite3.connect(tmp)
            try:
                src.backup(dst)
            finally:
                dst.close()
                src.close()
            os.replace(tmp, target)
            private_mode(target)
        return target

    def _sync_runtime_back(self, source: Path, target: Path, digest: str) -> None:
        # v2.45d: the runtime copy is the one the app actually writes (auth
        # state, sequence, salts). tmpfs dies with the container, so before a
        # rebuild-from-durable could silently lose that newer state, fold it
        # back into the durable original — atomically, and only when the
        # contents really differ and the runtime has seen real use (>120s old,
        # so a fresh same-content copy never churns). Best-effort: any failure
        # leaves the durable file untouched and still lets the bot connect.
        try:
            if hashlib.sha256(target.read_bytes()).hexdigest()[:20] == digest:
                return  # Identical content: nothing to fold back.
            if time.time() - target.stat().st_mtime < 120:
                return  # Written by this boot; let the app use it first.
            tmp = source.parent / (source.name + ".sync-tmp")
            tmp.unlink(missing_ok=True)
            rt = sqlite3.connect("file:" + quote(str(target)) + "?mode=ro", uri=True)
            dst = sqlite3.connect(tmp)
            try:
                rt.backup(dst)
            finally:
                dst.close()
                rt.close()
            os.replace(tmp, source)
            private_mode(source)
        except (OSError, sqlite3.DatabaseError):
            try:
                (source.parent / (source.name + ".sync-tmp")).unlink(missing_ok=True)
            except OSError:
                pass

    async def ensure(self):
        async with self.connect_lock:
            return await self._ensure_connected()

    async def _reuse_cached(self) -> bool:
        """Keep a live client. If it dropped, connect the same client again. Never log out."""
        adapter = self.adapter
        if adapter is None:
            return False
        client = getattr(adapter, "client", None)
        if client is None or not hasattr(client, "connect"):
            return True
        if client_is_up(client):
            return True
        try:
            await asyncio.wait_for(client.connect(), 30)
            return True
        except Exception as error:
            log.warning("Session reconnect failed (%s); no logout", type(error).__name__)
            return False

    async def _drop_cached(self):
        adapter = self.adapter
        self.adapter = None
        self.me = None
        close = getattr(adapter, "close", None)
        if close is None:
            return
        try:
            await asyncio.wait_for(close(), 10)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    async def _ensure_connected(self):
        if self.adapter:
            if await self._reuse_cached():
                return self.adapter
            await self._drop_cached()
        data = self.store.reload()
        if not int(data["api_id"] or 0) or not re.fullmatch(r"[a-fA-F0-9]{32}", str(data["api_hash"])):
            raise SafeError("API credentials are missing or invalid. Run python bot.py --setup in your own terminal.")
        name = data["session_name"]
        if not name:
            choices = self.candidates()
            if len(choices) != 1:
                raise SafeError("No single session is selected. Use /session to select or upload your own .session file.")
            name = choices[0]
            self.store.update(session_name=name)
        # v2.45h: one-shot per account + global 120s budget. The first version
        # slept on EVERY ensure() for 8 minutes, which stretched startup and
        # made the stamp-watchdog kill the service before the first stamp.
        _key = str(self.store.root)
        if time.time() < _STAGGER_BUDGET_UNTIL and _key not in _STAGGER_DONE:
            _STAGGER_DONE.add(_key)
            await asyncio.sleep(boot_stagger_seconds(self.store.root, 60))
        source = await asyncio.to_thread(self.checked_path, name)
        preferred = data.get("library")
        order = [preferred] if preferred in ("telethon", "pyrogram") else ["telethon", "pyrogram"]
        for index, library in enumerate(order):
            adapter = TelethonAdapter() if library == "telethon" else PyrogramAdapter()
            try:
                target = await asyncio.to_thread(self._runtime_copy, source, library)
                me = await asyncio.wait_for(adapter.connect(target, int(data["api_id"]), data["api_hash"]), 60)
                if not me or getattr(me, "bot", False) or getattr(me, "is_bot", False):
                    raise SafeError("A logged-in human user session is required, not a bot session.")
                expected = int(self.store.data.get("account_user_id") or self.store.data.get("detected_user_id") or 0)
                if expected and int(me.id) != expected:
                    raise SafeError("The session account ID does not match this profile's verified account. Use /addaccount for a different account. No reset was requested.")
                # Never derive or overwrite the bot controller ID from a session.
                self.adapter, self.me = adapter, me
                actual_phone = phone_digits(getattr(me, "phone", "") or getattr(me, "phone_number", ""))
                self.store.update(library=library, detected_user_id=int(me.id),
                                  detected_phone="+" + actual_phone if actual_phone else "")
                return adapter
            except asyncio.CancelledError:
                try:
                    await asyncio.wait_for(adapter.close(), 10)
                except Exception:
                    pass
                raise
            except Exception as error:
                try:
                    await asyncio.wait_for(adapter.close(), 10)
                except Exception:
                    pass
                format_error = isinstance(error, sqlite3.DatabaseError) or (
                    isinstance(error, (ValueError, TypeError)) and any(
                        word in str(error).lower() for word in ("session", "column", "unpack", "database")
                    )
                )
                if not (format_error and index + 1 < len(order)):
                    if format_error:
                        raise SafeError("The session format does not match the selected library. Re-select it with /session, or export a valid SQLite session.") from None
                    raise
        raise SafeError("Neither session adapter could open the file.")

    def adopt_live_identity(self) -> bool:
        """Mark the profile verified from the connected session. No logout and no reset."""
        if not self.me:
            return False
        try:
            uid, phone = identity_from_user(self.me)
        except SafeError:
            return False
        data = self.store.reload()
        pinned = int(data.get("account_user_id") or 0)
        detected = int(data.get("detected_user_id") or 0)
        if (pinned and pinned != uid) or (detected and detected != uid):
            raise SafeError("This session account ID does not match this profile. Use /addaccount for a different account. No reset was requested.")
        self.store.update(detected_user_id=uid, account_user_id=uid, detected_phone=phone, owner_phone=phone, registered=True)
        return True

    async def verify_phone(self, entered: str) -> None:
        cleaned = re.sub(r"[\s()-]", "", entered.strip())
        if not re.fullmatch(r"\+[1-9]\d{6,14}", cleaned):
            raise SafeError("Enter a full phone number with country code, such as +919876543210.")
        adapter = await self.ensure()
        me = self.me
        # v2.69: compare with the LIVE account. The copy cached at connect time is stale
        # when the number was changed in the official app while this session stayed connected.
        try:
            fresh = await asyncio.wait_for(adapter.client.get_me(), 30)
            if fresh is not None and int(getattr(fresh, "id", 0) or 0) == int(getattr(me, "id", 0) or 0):
                me = self.me = fresh
        except Exception as error:
            log.warning("Live account read for verification failed (%s); the cached copy is used", type(error).__name__)
        actual = phone_digits(getattr(me, "phone", "") or getattr(me, "phone_number", ""))
        if not actual or actual != phone_digits(cleaned):
            raise SafeError("Phone mismatch. This session does not match the phone number you entered. No reset was requested.")
        self.store.update(owner_phone="+" + actual, detected_phone="+" + actual, registered=True,
                          account_user_id=int(me.id), detected_user_id=int(me.id))

    async def close(self):
        if self.adapter:
            try:
                await self.adapter.close()
            finally:
                self.adapter = None
                self.me = None
