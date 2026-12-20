"""Explicit owner-driven LOGIN-email change; never 2FA recovery-email change.

Only GetPassword, SendVerifyEmailCode(LoginChange) and VerifyEmail(LoginChange)
are used. No sign-in, phone/SMS-code request, login-email reset helper, password update,
logout, session revocation or account-deletion method exists in this feature.
Codes exist only transiently in the caller/RPC; never journaled or echoed.

v2.64: `change_to_tempmail` is the one-tap form. It creates a disposable mailbox
(`tempmail.py`), asks Telegram to email the code there, reads the code once and
confirms the change; a second GetPassword then reads the login-email status back,
so a confirmation Telegram did not really apply is reported as a failure. The
mailbox credentials stay sealed in the account's own store (`login_email_tempbox`).
"""
from __future__ import annotations

import asyncio
import copy
import hmac
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass

import tempmail
from security_alerts import retry_delay, stamp
from storage import SafeError

CACHE_KEY = "email_info"
STATE_KEY = "login_email_change"
TEMP_KEY = "login_email_tempbox"
TTL = 600
RPC_TIMEOUT = 25
SEND_COOLDOWN = 120
MAX_SENDS_PER_HOUR = 3
MAX_CODE_ATTEMPTS = 3
RESUME = ("sending", "send_uncertain", "awaiting_code", "verifying", "verify_uncertain")
ADDRESS_REFUSED = ("emailinvalid", "emailnotallowed")  # Telegram rejected the address itself; no email was sent
TEMP_PAUSE = 5        # seconds between two mailbox providers
TEMP_RETRY_PAUSE = 6  # Telegram's own short pause between two code attempts
TEMP_RETRIES = 2      # code candidates tried for one request
log = logging.getLogger(__name__)


@dataclass(frozen=True)
class LoginEmailCode:
    pattern: str
    length: int


@dataclass(frozen=True)
class LoginEmailReceipt:
    confirmed: bool
    pattern: str = ""


def normalize_email(value):
    if not isinstance(value, str): raise SafeError("Enter one email address, not a link or message.")
    value = value.strip()
    if not 5 <= len(value) <= 254 or value.count("@") != 1 or any(c.isspace() or ord(c) < 32 for c in value):
        raise SafeError("Enter one valid email address without spaces, line breaks or links.")
    local, domain = value.rsplit("@", 1)
    if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}", local) or local.startswith(".") or local.endswith(".") or ".." in local:
        raise SafeError("Use a valid, common ASCII email address; quoted/Unicode local parts are not supported.")
    try: domain = domain.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError): raise SafeError("The email domain is invalid.") from None
    labels = domain.split(".")
    if len(labels) < 2 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels) or len(labels[-1]) < 2:
        raise SafeError("Enter a valid email domain, such as example.com.")
    result = (local + "@" + domain).lower()
    if len(result) > 254: raise SafeError("The email address is too long.")
    return result


def masked_email(value):
    """Always conceal the local part AND most of the domain, even for raw/full input."""
    if not isinstance(value, str) or not value or len(value) > 254 or "@" not in value:
        return "Configured (hidden)" if value else ""
    local, domain = value.rsplit("@", 1)
    first = local[:1] if local[:1].isascii() and local[:1].isalnum() else "*"
    domain_first = domain[:1] if domain[:1].isascii() and domain[:1].isalnum() else "*"
    suffix = domain.rsplit(".", 1)[-1]
    suffix = suffix if re.fullmatch(r"[A-Za-z]{2,12}", suffix) else "hidden"
    return (first + "***@" + domain_first + "***." + suffix).lower()


def _number(value):
    if type(value) is not int or not 0 <= value < 2**63: raise SafeError("Invalid email-operation metadata; no request was sent.")
    return value


def _error(value):
    if not isinstance(value, str) or value and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", value):
        raise SafeError("Email errors may contain a class name only, not private values.")


def _rpc_name(error) -> str:
    """Class name plus Telegram's own RPC code (EMAIL_INVALID ...), lower-case
    and without punctuation; never a value, a message body or an address. A saved
    label (a plain string) is normalised the same way."""
    text = error if isinstance(error, str) else type(error).__name__
    code = "" if isinstance(error, str) else getattr(error, "message", "")
    if isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{2,59}", code):
        text += "_" + code
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _rpc_label(error) -> str:
    """The fixed name saved for a failed request: Telegram's RPC code when it
    has one, otherwise the exception class."""
    code = getattr(error, "message", "")
    if isinstance(code, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{2,59}", code):
        return code[:80]
    return type(error).__name__[:80]


def _pattern(value):
    if value not in ("", "Configured (hidden)") and (not isinstance(value, str) or not re.fullmatch(r"[a-z0-9*]\*{3}@[a-z0-9*]\*{3}\.[a-z]{2,12}", value)):
        raise SafeError("An unmasked email pattern was rejected.")


def email_cache(data):
    result = {"checked_at": 0, "login_status": "unknown", "login_pattern": "", "recovery_status": "unknown",
              "two_factor": "unknown", "error": "", "retry_at": 0}
    raw = data.get(CACHE_KEY, {})
    if not isinstance(raw, dict) or set(raw) - set(result): raise SafeError("Email-status cache needs private backup repair.")
    result.update(copy.deepcopy(raw))
    _number(result["checked_at"]); _number(result["retry_at"]); _error(result["error"]); _pattern(result["login_pattern"])
    if result["login_status"] not in ("unknown", "set", "not_set", "unsupported") or result["recovery_status"] not in ("unknown", "set", "not_set", "unconfirmed", "set_pending") or result["two_factor"] not in ("unknown", "on", "off"):
        raise SafeError("Invalid email-status category.")
    return result


def info_cache(info, now):
    supported = bool(getattr(info, "login_email_supported", False))
    pattern = getattr(info, "login_email_pattern", "") or ""
    recovery = bool(info.has_recovery)
    pending = bool(getattr(info, "recovery_email_unconfirmed", False))
    result = email_cache({})
    result.update(checked_at=int(now), login_status=("set" if pattern else "not_set") if supported else "unsupported",
                  login_pattern=masked_email(pattern) if supported and pattern else "",
                  recovery_status=("set_pending" if recovery else "unconfirmed") if pending else ("set" if recovery else "not_set"),
                  two_factor="on" if info.has_password else "off")
    return email_cache({CACHE_KEY: result})


def email_lines(data):
    try: cache = email_cache(data)
    except SafeError: return ["Login email: UNKNOWN — status needs attention", "2FA recovery email: UNKNOWN"]
    login = {"unknown": "UNKNOWN — use Email status", "unsupported": "UNKNOWN — adapter unavailable", "set": "SET", "not_set": "NOT SET"}[cache["login_status"]]
    recovery = {"unknown": "UNKNOWN", "set": "SET", "not_set": "NOT SET", "unconfirmed": "UNCONFIRMED", "set_pending": "SET (update unconfirmed)"}[cache["recovery_status"]]
    if cache["login_pattern"]: login += " (" + cache["login_pattern"] + ")"
    stale = bool(cache["checked_at"]) and int(time.time()) - cache["checked_at"] > TTL
    suffix = " — last known; refresh needed" if (cache["error"] or stale) else ""
    return ["Login email: " + login + suffix, "2FA recovery email: " + recovery + suffix]


def change_state(data):
    state = {"stage": "idle", "target_user_id": 0, "nonce": "", "created_at": 0, "expires_at": 0,
             "encrypted_email": "", "new_pattern": "", "before_pattern": "", "code_length": 0,
             "code_attempts": 0, "verify_retry_at": 0, "last_request_at": 0, "window_at": 0,
             "window_count": 0, "retry_at": 0, "error": "", "last_success_at": 0, "readback": 0}
    raw = data.get(STATE_KEY, {})
    if not isinstance(raw, dict) or set(raw) - set(state): raise SafeError("Login-email journal is invalid; no change was guessed.")
    state.update(copy.deepcopy(raw))
    if state["stage"] not in ("idle", "confirm_send", "sending", "send_uncertain", "awaiting_code", "verifying", "verify_uncertain", "completed", "expired", "cancelled", "failed"):
        raise SafeError("Invalid login-email stage.")
    for key in ("target_user_id", "created_at", "expires_at", "code_length", "code_attempts", "verify_retry_at", "last_request_at", "window_at", "window_count", "retry_at", "last_success_at", "readback"): _number(state[key])
    if not isinstance(state["nonce"], str) or state["nonce"] and not re.fullmatch(r"[a-f0-9]{16}", state["nonce"]): raise SafeError("Invalid email confirmation token.")
    encrypted = state["encrypted_email"]
    if not isinstance(encrypted, str) or encrypted and (not encrypted.startswith("fernet:") or len(encrypted) > 3000): raise SafeError("Only an encrypted destination may enter the email journal.")
    _pattern(state["new_pattern"]); _pattern(state["before_pattern"]); _error(state["error"])
    if state["code_length"] > 16: raise SafeError("Unsupported email verification-code length.")
    return state


def tempbox_state(data):
    """v2.64: the disposable mailbox saved for one account. Only the sealed
    credentials and the masked address are ever stored."""
    state = {"provider": "", "created_at": 0, "confirmed_at": 0, "sealed": "", "pattern": ""}
    raw = data.get(TEMP_KEY, {})
    if not isinstance(raw, dict) or set(raw) - set(state):
        raise SafeError("The saved temporary-mailbox record is invalid; nothing was changed.")
    state.update(copy.deepcopy(raw))
    _number(state["created_at"]); _number(state["confirmed_at"]); _pattern(state["pattern"])
    if not isinstance(state["provider"], str) or state["provider"] and not re.fullmatch(r"[a-z0-9.]{1,20}", state["provider"]):
        raise SafeError("Invalid temporary-mailbox provider name.")
    sealed = state["sealed"]
    if not isinstance(sealed, str) or sealed and (not sealed.startswith("fernet:") or len(sealed) > 3000):
        raise SafeError("Only an encrypted mailbox record may be saved.")
    return state


def normalize_code(value, length=0):
    if not isinstance(value, str) or "\n" in value or "\r" in value: raise SafeError("Enter only the code EMAILED for this request, not a login code or link.")
    code = value.strip().replace(" ", "").replace("-", "")
    if not re.fullmatch(r"[A-Za-z0-9]{3,16}", code) or length and len(code) != length:
        raise SafeError("Enter only the emailed verification code" + (f" ({length} characters)" if length else "") + ". No code was submitted.")
    return code


class LoginEmailService:
    def __init__(self, registry, controller, clock=time.time):
        self.registry, self.controller, self.clock = registry, controller, clock
        self.vault = registry.vault

    def _save(self, account, state): account.store.update(**{STATE_KEY: change_state({STATE_KEY: state})})

    async def _adapter(self, account):
        data = account.store.reload()
        uid = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
        if not uid or not data.get("session_name"): raise SafeError("Add/select your own valid session first. No login code will be requested.")
        adapter = await account.sessions.ensure()
        if not account.sessions.me or int(account.sessions.me.id) != uid: raise SafeError("Email action stopped: the session ID does not match this account.")
        return adapter, uid

    def _prune(self, account):
        state = change_state(account.store.reload())
        if state["expires_at"] and int(self.clock()) > state["expires_at"] and state["stage"] not in ("completed", "cancelled", "expired"):
            state.update(stage="expired", encrypted_email="", nonce="", expires_at=0)
            self._save(account, state)
        return state

    async def _info_locked(self, account):
        cache = email_cache(account.store.reload())
        if cache["retry_at"] > int(self.clock()): raise SafeError("Email status is rate-limited/delayed until " + stamp(cache["retry_at"]) + ".")
        try:
            adapter, _ = await self._adapter(account)
            info = await asyncio.wait_for(adapter.info(), RPC_TIMEOUT)
            cache = info_cache(info, int(self.clock()))
            account.store.update(**{CACHE_KEY: cache})
            return cache
        except asyncio.CancelledError: raise
        except SafeError:
            raise  # Controlled local identity/session problems stay explicit, no cache guess.
        except Exception as error:
            cache.update(error=type(error).__name__[:80], retry_at=int(self.clock()) + retry_delay(error))
            account.store.update(**{CACHE_KEY: cache})
            log.warning("Email-status read deferred (%s); no private values logged", type(error).__name__)
            raise SafeError("Email status could not be refreshed. Last known information is preserved; try later.") from None

    async def refresh(self, key):
        account = self.registry.get(key)
        async with account.engine.lock:
            self._prune(account)
            return await self._info_locked(account)

    async def refresh_all(self):
        async def one(key):
            try:
                account = self.registry.get(key); data = account.store.reload()
                if (data.get("account_user_id") or data.get("detected_user_id")) and data.get("session_name"): await self.refresh(key)
            except asyncio.CancelledError: raise
            except Exception as error: log.warning("Email-status account isolated (%s); no values logged", type(error).__name__)
        await asyncio.gather(*(one(key) for key in self.registry.keys()))

    def _mutable(self, data):
        if data.get("reset_status") == "waiting" and data.get("phase") in ("requesting", "old_removed", "applying"):
            raise SafeError("Password recovery is in a sensitive application phase. Finish/check it before changing login email. Read-only email status is still available.")

    def _eligible(self, cache):
        if cache["login_status"] == "not_set": raise SafeError("Telegram reports NO login email configured. This is a change-only flow. Set up login email in the official app if Telegram offers it; no sign-in/SMS flow is started here.")
        if cache["login_status"] != "set" or cache["error"]: raise SafeError("A fresh supported login-email status is required before changing it.")

    async def begin(self, key):
        account = self.registry.get(key)
        async with account.engine.lock:
            state = self._prune(account)
            if state["stage"] == "verify_uncertain" and any(x in _rpc_name(state["error"]) for x in ADDRESS_REFUSED):
                # v2.64: Telegram refused the address at the confirmation step, so
                # nothing is in flight and nothing changed; the step is closed.
                state.update(stage="confirm_send", encrypted_email="", nonce="", expires_at=0, verify_retry_at=0, retry_at=0)
                self._save(account, state)
            if state["stage"] in ("sending", "send_uncertain", "awaiting_code", "verifying", "verify_uncertain"):
                return state  # Resume; never implicitly resend or replace a live request.
            self._mutable(account.store.reload())
            self._eligible(await self._info_locked(account))
            return state

    async def prepare(self, key, email):
        email = normalize_email(email)
        account = self.registry.get(key)
        async with account.engine.lock:
            old = self._prune(account)
            if old["stage"] in ("sending", "send_uncertain", "awaiting_code", "verifying", "verify_uncertain"): raise SafeError("An email request already exists for this account. Resume it or stop local input first.")
            self._mutable(account.store.reload())
            cache = await self._info_locked(account); self._eligible(cache)
            _, uid = await self._adapter(account)
            now = int(self.clock())
            old.update(stage="confirm_send", target_user_id=uid, nonce=secrets.token_hex(8), created_at=now,
                       expires_at=now + TTL, encrypted_email=self.vault.seal(email), new_pattern=masked_email(email),
                       before_pattern=cache["login_pattern"], code_length=0, code_attempts=0, verify_retry_at=0, error="")
            self._save(account, old)
            return old

    def _bound(self, account, nonce, allowed):
        state = self._prune(account)
        uid = int(account.store.data.get("account_user_id") or account.store.data.get("detected_user_id") or 0)
        if state["stage"] not in allowed or not state["nonce"] or not hmac.compare_digest(state["nonce"], str(nonce)) or state["target_user_id"] != uid or not state["expires_at"]:
            raise SafeError("This login-email step expired or belongs to another account. Open /email on the intended account.")
        if state["retry_at"] > int(self.clock()): raise SafeError("Telegram/email retry delay is active until " + stamp(state["retry_at"]) + ".")
        return state

    def _destination(self, state): return normalize_email(self.vault.open(state["encrypted_email"]))

    def _failed(self, account, state, error, stage):
        state.update(stage=stage, error=_rpc_label(error), retry_at=int(self.clock()) + retry_delay(error))
        self._save(account, state)
        log.warning("Login-email operation deferred (%s); no address/code/exception values logged", type(error).__name__)

    async def send(self, key, nonce, *, resend=False):
        account = self.registry.get(key)
        async with account.engine.lock:
            allowed = {"confirm_send"} | ({"sending", "send_uncertain", "awaiting_code"} if resend else set())
            state = self._bound(account, nonce, allowed)
            self._mutable(account.store.reload())
            now = int(self.clock())
            if state["last_request_at"] and now - state["last_request_at"] < SEND_COOLDOWN: raise SafeError("Wait at least two minutes between email-code requests for this account. Check the mailbox first.")
            if now - state["window_at"] >= 3600: state.update(window_at=now, window_count=0)
            if state["window_count"] >= MAX_SENDS_PER_HOUR: raise SafeError("This account reached the local limit of three email-code requests per hour. Try later.")
            cache = await self._info_locked(account); self._eligible(cache)
            if cache["login_pattern"] != state["before_pattern"]: raise SafeError("The login-email status changed elsewhere. Refresh/review it before starting a different request.")
            adapter, uid = await self._adapter(account)
            if uid != state["target_user_id"]: raise SafeError("Email action identity changed; request stopped.")
            destination = self._destination(state)
            state.update(stage="sending", last_request_at=now, window_count=state["window_count"] + 1,
                         expires_at=now + TTL, code_attempts=0, verify_retry_at=0, error="")
            self._save(account, state)  # Intent durable BEFORE the email-request RPC.
            try:
                result = await asyncio.wait_for(adapter.request_login_email_code(destination), RPC_TIMEOUT)
                if not isinstance(result, LoginEmailCode) or type(result.length) is not int or not 0 <= result.length <= 16:
                    raise SafeError("The email request response could not be verified.")
                state.update(stage="awaiting_code", code_length=result.length, retry_at=0, error="")
                self._save(account, state)
                return state
            except asyncio.CancelledError: raise
            except SafeError as error:
                self._failed(account, state, error, "send_uncertain")
                raise  # A controlled response-shape failure is never success.
            except Exception as error:
                name = _rpc_name(error)
                definite = any(x in name for x in ("emailinvalid", "emailnotallowed", "emailnotsetup", "flood", "slowmode"))
                self._failed(account, state, error, "confirm_send" if definite else "send_uncertain")
                if "emailnotsetup" in name: raise SafeError("Telegram refused change: no existing login email is set. No setup/sign-in fallback was attempted.") from None
                if "emailinvalid" in name or "emailnotallowed" in name: raise SafeError("Telegram rejected that email address. Stop local input, then choose another address; no code value was logged.") from None
                if "flood" in name or "slowmode" in name: raise SafeError("Telegram rate-limited the email request. Its retry time is saved; no automatic resend will occur.") from None
                raise SafeError("Email-request outcome is uncertain. Check the new mailbox; resume with its code if received. The bot will NOT automatically resend.") from None
            finally: destination = ""

    async def verify(self, key, nonce, code):
        account = self.registry.get(key)
        async with account.engine.lock:
            state = self._bound(account, nonce, {"sending", "send_uncertain", "awaiting_code"})
            self._mutable(account.store.reload())
            if state["code_attempts"] >= MAX_CODE_ATTEMPTS: raise SafeError("Three code attempts were used. Stop local input and review the email status; no automatic retry is made.")
            if state["verify_retry_at"] > int(self.clock()): raise SafeError("Wait a few seconds before submitting another emailed code.")
            code = normalize_code(code, state["code_length"])
            adapter, uid = await self._adapter(account)
            if uid != state["target_user_id"]: raise SafeError("Email verification belongs to another account.")
            destination = self._destination(state)
            state.update(stage="verifying", code_attempts=state["code_attempts"] + 1, verify_retry_at=int(self.clock()) + 5)
            self._save(account, state)  # Never store the code, even for restart recovery.
            try:
                receipt = await asyncio.wait_for(adapter.confirm_login_email_code(code, destination), RPC_TIMEOUT)
                if not isinstance(receipt, LoginEmailReceipt) or receipt.confirmed is not True:
                    raise SafeError("Telegram did not return a matching login-email confirmation.")
                # v2.64: read the login-email status back from Telegram. The
                # confirmation is only a success when the account really shows
                # the new address; a status read that fails keeps the receipt
                # (readback 2) and is reported as such to the caller.
                cache, readback = email_cache(account.store.reload()), 1
                try:
                    fresh = await self._info_locked(account)
                except asyncio.CancelledError:
                    raise
                except SafeError:
                    fresh = None
                    readback = 2
                    cache.update(checked_at=int(self.clock()), login_status="set", login_pattern=masked_email(destination), error="", retry_at=0)
                if fresh is not None:
                    if fresh["login_status"] != "set" or fresh["login_pattern"] != masked_email(destination):
                        raise SafeError("Telegram returned a confirmation, but this account's login-email status still shows a different address. "
                                        "Nothing else was changed. Check the official app before starting another request.")
                    cache = fresh
                state.update(stage="completed", encrypted_email="", nonce="", expires_at=0, retry_at=0, error="", last_success_at=int(self.clock()), readback=readback)
                account.store.update(**{CACHE_KEY: cache, STATE_KEY: change_state({STATE_KEY: state})})
                return state
            except asyncio.CancelledError: raise
            except SafeError as error:
                self._failed(account, state, error, "verify_uncertain")
                raise  # No automatic replay and no success claim for a rejected receipt.
            except Exception as error:
                name = _rpc_name(error)
                invalid = "codeinvalid" in name or "emailcodeinvalid" in name
                expired = "verifyexpired" in name or "codeexpired" in name or "hashexpired" in name
                flood = "flood" in name or "slowmode" in name
                stage = "awaiting_code" if invalid or flood else "expired" if expired else "verify_uncertain"
                self._failed(account, state, error, stage)
                if any(x in name for x in ADDRESS_REFUSED):
                    # v2.64: Telegram accepted the request but refuses this address for the
                    # login email (EMAIL_NOT_ALLOWED ...). Nothing is in flight and nothing
                    # changed; the step is closed so another address can be started.
                    state.update(stage="confirm_send", encrypted_email="", nonce="", expires_at=0, verify_retry_at=0)
                    self._save(account, state)
                    raise SafeError("Telegram refused that email address at the confirmation step (" + _rpc_label(error) +
                                    "). The login email was NOT changed; choose another address.") from None
                if expired:
                    state.update(encrypted_email="", nonce="", expires_at=0); self._save(account, state)
                    raise SafeError("Telegram reports that this email verification expired. Check the current status before explicitly starting another request.") from None
                if invalid:
                    state["retry_at"] = int(self.clock()) + 5; self._save(account, state)
                    raise SafeError("Telegram did not accept the emailed code. It was not echoed/saved; check the same mailbox and request.") from None
                if flood: raise SafeError("Telegram rate-limited verification. Retry time is saved; no code is automatically replayed.") from None
                label = _rpc_label(error)
                if label != type(error).__name__:  # Telegram's own code for a refusal it does not name in a class
                    raise SafeError("Telegram refused the verification (" + label + "). Nothing was changed by this request; "
                                    "no code is replayed automatically.") from None
                raise SafeError("Verification outcome is uncertain. Check login-email status in the official app. The bot will not automatically replay the code or claim success.") from None
            finally:
                code = ""; destination = ""  # Best effort: Python/cloud chats are not secure erasure.

    # ---- v2.64: one-tap change through a disposable mailbox ----------------

    def _save_box(self, account, box, confirmed_at=0):
        record = {"provider": box.provider, "created_at": int(box.created_at), "confirmed_at": int(confirmed_at),
                  "sealed": self.vault.seal(json.dumps({"address": box.address, "secret": box.secret})),
                  "pattern": masked_email(box.address)}
        account.store.update(**{TEMP_KEY: tempbox_state({TEMP_KEY: record})})

    def open_box(self, key) -> tempmail.TempMailbox:
        """The mailbox saved for this account (sealed credentials opened locally)."""
        account = self.registry.get(key)
        record = tempbox_state(account.store.reload())
        if not record["sealed"]:
            raise SafeError("No temporary mailbox is saved for this account.")
        try:
            saved = json.loads(self.vault.open(record["sealed"]))
        except ValueError:
            raise SafeError("The saved temporary-mailbox record cannot be read; nothing was changed.") from None
        address = normalize_email(str(saved.get("address") or "")) if isinstance(saved, dict) else ""
        secret = str(saved.get("secret") or "") if isinstance(saved, dict) else ""
        if len(secret) > 400:
            raise SafeError("The saved temporary-mailbox record is incomplete; nothing was changed.")
        # A public inbox (maildrop.cc, emailbin.net, best-tempmail free tier) has no secret:
        # anyone who knows the address can read it, which is what a disposable mailbox is.
        return tempmail.TempMailbox(record["provider"], address, secret, record["created_at"])

    async def _next_destination(self, account):
        """Telegram refused an address, so nothing is in flight and the next one
        may be tried. Returns the seconds to wait first (0 when no email was
        sent, the remaining send cooldown when one was), or None when this was
        not a refused address. The hourly request counter is always kept."""
        async with account.engine.lock:
            state = change_state(account.store.reload())
            if state["stage"] != "confirm_send" or not any(x in _rpc_name(state["error"]) for x in ADDRESS_REFUSED):
                return None
            wait = 0
            if state["code_length"] and state["last_request_at"]:
                wait = max(0, state["last_request_at"] + SEND_COOLDOWN - int(self.clock()))
            else:
                state.update(last_request_at=0)
            state.update(retry_at=0)
            self._save(account, state)
            return wait

    async def change_to_tempmail(self, key, mail, *, wait=tempmail.WAIT_SECONDS, interval=tempmail.POLL_SECONDS):
        """New disposable mailbox -> Telegram's emailed code -> confirmation ->
        status read-back. Returns the result; every failure raises SafeError and
        never claims a change that Telegram did not confirm."""
        account = self.registry.get(key)
        state = await self.begin(key)  # Fresh official status; refuses NOT SET/unsupported/sensitive phase.
        if state["stage"] in RESUME:
            raise SafeError("A saved login-email step already exists for this account. Resume it or stop local input first; nothing was resent.")
        refused, tried = [], 0
        for provider in mail.providers:
            try:
                box = await mail.create(provider)
            except SafeError:
                refused.append(provider + " unavailable")
                continue
            tried += 1
            self._save_box(account, box)  # Readable from the Email screen even if the code never arrives.
            prepared = await self.prepare(key, box.address)
            try:
                sent = await self.send(key, prepared["nonce"])
            except SafeError:
                wait = await self._next_destination(account)
                if wait is None:
                    raise
                refused.append(provider + " address refused by Telegram")
                await asyncio.sleep(max(TEMP_PAUSE, wait))
                continue
            try:
                candidates = await mail.wait_code(box, length=sent["code_length"], timeout=wait, interval=interval)
            except asyncio.CancelledError:
                raise
            except SafeError as error:
                raise SafeError("Telegram accepted the request, but the code could not be read from the temporary mailbox ("
                                + str(error) + "). The step is saved, nothing is resent automatically, and the mailbox stays "
                                "readable from the Email screen.") from None
            done, problem = None, ""
            for code in candidates[:TEMP_RETRIES]:
                try:
                    done = await self.verify(key, sent["nonce"], code)
                    break
                except asyncio.CancelledError:
                    raise
                except SafeError as error:
                    problem = str(error)
                    if "did not accept the emailed code" in problem:
                        await asyncio.sleep(TEMP_RETRY_PAUSE)
                        continue  # another candidate of the same email may be the right one
                    break
            code = ""
            if done is None and "refused that email address at the confirmation step" in problem:
                wait = await self._next_destination(account)  # Telegram sent the code but refuses this address
                if wait is not None:
                    refused.append(provider + " address refused by Telegram")
                    await asyncio.sleep(max(TEMP_PAUSE, wait))
                    continue
            if done is None:
                raise SafeError(problem or "Telegram did not accept the emailed code.")
            try:
                self._save_box(account, box, done["last_success_at"])
            except SafeError as error:  # The change is confirmed; only the mailbox note is missing.
                log.warning("Temporary mailbox note could not be saved (%s)", type(error).__name__)
            log.info("Login email changed through a temporary mailbox; status read-back %s",
                     "confirmed" if done["readback"] == 1 else "delayed")
            return {"ok": True, "provider": box.provider, "address": box.address, "pattern": masked_email(box.address),
                    "before": done["before_pattern"], "changed_at": done["last_success_at"], "readback": done["readback"]}
        if not tried:
            raise SafeError("No temporary mailbox could be created (" + ", ".join(refused) + "). Nothing was sent to Telegram; the login email was NOT changed.")
        raise SafeError("Telegram refused every temporary address that was tried (" + ", ".join(refused) + "). The login email was NOT changed. "
                        "Use Change LOGIN email to enter an address of your own.")

    async def cancel_local(self, key):
        account = self.registry.get(key)
        async with account.engine.lock:
            state = change_state(account.store.reload())
            state.update(stage="cancelled", encrypted_email="", nonce="", expires_at=0)
            self._save(account, state)  # Rate-limit counters/retry time deliberately retained.


def email_screen(account):
    from telegram import InlineKeyboardButton as Button, InlineKeyboardMarkup as Markup
    data = account.store.reload(); cache = email_cache(data); state = change_state(data)
    try: box = tempbox_state(data)
    except SafeError: box = tempbox_state({})
    lines = ["LOGIN EMAIL", account.label(), *email_lines(data), "Checked: " + stamp(cache["checked_at"]), "",
             "Login email receives sign-in codes; it is NOT your 2FA recovery email. Changing it does not bypass password recovery."]
    if cache["retry_at"] > int(time.time()):
        lines.append("Status retry allowed after: " + stamp(cache["retry_at"]))
    if state["retry_at"] > int(time.time()):
        lines.append("Email-change retry allowed after: " + stamp(state["retry_at"]))
    if state["stage"] == "completed" and state["last_success_at"]:
        lines.append("Last confirmed change: " + stamp(state["last_success_at"]))
    if box["sealed"]:
        if box["confirmed_at"] and box["pattern"] == cache["login_pattern"]:
            note = " — set as login email " + stamp(box["confirmed_at"])
        else:
            note = " — created " + stamp(box["created_at"]) + "; not the current login email"
        lines.append("Temporary mailbox (" + box["provider"] + "): " + box["pattern"] + note)
    rows = [[Button("Refresh email status", callback_data=f"acct:{account.key}:emailrefresh")]]
    if box["sealed"]:
        rows.append([Button("Temp mailbox: latest mail", callback_data=f"acct:{account.key}:emailbox"),
                     Button("Temp mailbox address", callback_data=f"acct:{account.key}:emailaddr")])
    active = state["stage"] in ("confirm_send", "sending", "send_uncertain", "awaiting_code", "verifying", "verify_uncertain")
    if active:
        lines += ["", "Saved email step: " + state["stage"].replace("_", " "), "Destination: " + state["new_pattern"],
                  "Local input expires: " + stamp(state["expires_at"])]
        if state["stage"] in ("verifying", "verify_uncertain"):
            lines.append("Previous verification may have completed. Review the official app; no automatic replay occurs.")
        else: rows.append([Button("Resume email step", callback_data=f"acct:{account.key}:emailresume")])
        rows.append([Button("Stop LOCAL email input", callback_data=f"acct:{account.key}:emailcancel")])
    elif cache["login_status"] == "set" and not cache["error"]:
        rows.append([Button("Change LOGIN mail (temp mail, 1 tap)", callback_data=f"acct:{account.key}:emailtemp"),
                     Button("Change LOGIN email", callback_data=f"acct:{account.key}:emailchange")])
    else:
        lines.append("Only an existing login email can be changed here. If NOT SET, use the official app's setup when Telegram offers it; this bot never creates a login/SMS flow.")
    rows += [[Button("Open account", callback_data="account:" + account.key), Button("My IDs", callback_data="myids")]]
    lines.append("New address and code pass through this private Telegram bot chat. Codes are deleted best-effort, never echoed or saved by the helper. Enter only the verification code emailed for YOUR explicit request.")
    return "\n".join(lines), Markup(rows)
