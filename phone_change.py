"""v2.67: change ONE account's own Telegram phone number, in two owner steps.

Telegram's own "Change Number" flow is exactly two requests (the official
Android app sends the same pair from LoginActivity, MODE_CHANGE_PHONE_NUMBER):

    account.sendChangePhoneCode(phone_number, CodeSettings) -> auth.SentCode
    account.changePhone(phone_number, phone_code_hash, phone_code) -> User

Neither request has a password parameter, and the confirmation code is
delivered to the NEW number only. The first request can be answered with
401 SESSION_PASSWORD_NEEDED; the official app then asks for the 2FA cloud
password (account.getPassword -> SRP auth.checkPassword) and tries again.
There is no other password step and no way around it:

  * 2FA OFF on the account -> no password is asked for at any point;
  * 2FA ON on the account  -> the cloud password is required. The bot can
    only answer that check with the SAVED universal password (SRP), exactly
    as the app does; a forgotten password means Telegram's own recovery
    email or its ~7-day reset, never a bypass.

The request step never changes anything: the number changes only when
account.changePhone accepts the code. Telegram decides HOW the code is
delivered: when the account has other live sessions it sends the code to the
Telegram app on those devices (auth.sentCodeTypeApp) and offers SMS as the
next type. The official app then asks for the next delivery from its shared
code view with auth.resendCode(phone_number, phone_code_hash)
(LoginActivitySmsView.resendCode, used for the change-number flow too);
resend_code sends exactly that request and nothing else (v2.70: only when Telegram says the next
delivery is an SMS, never a call; request_code asks for the SMS at once when the first delivery went
to the app, unless the owner keeps the app delivery with prefer_sms=False). After that the bot saves
the number
Telegram itself reports, so the phone-tail guard of every later op keeps
working. Nothing else is touched: no logout, no other device, no other
account, no password change, no reset job.

Durable state (`phone_change_state`) keeps a pending request for a bounded
time. The new number and Telegram's phone_code_hash are stored encrypted
(`fernet:`); no password, no code and no full number is ever written to
state, logs or notices.
"""
from __future__ import annotations

import asyncio
import copy
import logging
import re
import time

from accounts import PROFILE_KEY
from sessions import call_once, phone_digits
from storage import SafeError

log = logging.getLogger(__name__)

STATE_KEY = "phone_change_state"
STATUSES = ("idle", "code_sent", "done", "failed", "cancelled")
FRESH_SECONDS = 86400      # Telegram's documented minimum age of the session that changes a number.
PENDING_TTL = 900          # The bot confirms a code only inside this window.
MAX_CODE_ATTEMPTS = 3
_KEY = PROFILE_KEY
_WORD = re.compile(r"[A-Za-z0-9_]{0,80}\Z")
_TAIL = re.compile(r"\d{0,4}\Z")
_PHONE = re.compile(r"\+[1-9]\d{6,14}\Z")
_CODE = re.compile(r"\d{4,8}\Z")
# Telegram Premium can deliver the code as ONE word inside a longer SMS.
_WORD_CODE = re.compile(r"[A-Za-z][A-Za-z'\-]{2,31}\Z")
_WORD_TYPES = ("SentCodeTypeSmsWord", "SentCodeTypeSmsPhrase")
# v2.70: the owner wants the code by SMS. Telegram names the delivery of the NEXT resend in next_type;
# the bot asks for it only when that is an SMS and never requests a call.
SMS_NEXT = frozenset({"CodeTypeSms", "CodeTypeSmsWord", "CodeTypeSmsPhrase", "CodeTypeFragmentSms"})
CALL_NEXT = frozenset({"CodeTypeCall", "CodeTypeFlashCall", "CodeTypeMissedCall"})
_SENT_SMS = frozenset({"SentCodeTypeSms", "SentCodeTypeSmsWord", "SentCodeTypeSmsPhrase", "SentCodeTypeFragmentSms"})
# A confirmation failure after which a new code must be requested.
_FINAL = frozenset({"PhoneCodeExpiredError", "PhoneCodeHashEmptyError", "PhoneNumberOccupiedError",
                    "PhoneNumberInvalidError", "PasswordStillRequired"})


def _class(error) -> str:
    if isinstance(error, SafeError) and "not logged in" in str(error).lower():
        return "SessionNotLoggedIn"
    return type(error).__name__[:80]


def _one_line(text, limit: int = 200) -> str:
    return " ".join(str(text or "").split())[:limit]


def _digits_of(user) -> str:
    return phone_digits(str(getattr(user, "phone", "") or getattr(user, "phone_number", "") or ""))


def _delivery(sent) -> tuple[str, str]:
    """(delivery Telegram used, delivery Telegram offers next or "")."""
    return (type(getattr(sent, "type", None)).__name__[:80],
            type(sent.next_type).__name__[:80] if getattr(sent, "next_type", None) is not None else "")


def sms_next(state) -> bool:
    """True when Telegram itself says the next delivery of the pending code is an SMS."""
    return str(state.get("next_type") or "") in SMS_NEXT


def _saved_digits(data: dict) -> str:
    return phone_digits(str(data.get("owner_phone") or data.get("detected_phone") or ""))


def _span(seconds: int) -> str:
    seconds = max(0, int(seconds))
    if seconds >= 86400:
        return str(seconds // 86400) + " d " + str((seconds % 86400) // 3600) + " h"
    if seconds >= 3600:
        return str(seconds // 3600) + " h " + str((seconds % 3600) // 60) + " min"
    return str(max(1, seconds // 60)) + " min"


def normalize_phone(text) -> str:
    """The new number as +<country><number>, exactly as verify_phone accepts it."""
    cleaned = re.sub(r"[\s()\-]", "", str(text or "").strip())
    if not _PHONE.fullmatch(cleaned):
        raise SafeError("Enter the new number with its country code, such as +919876543210.")
    return cleaned


def _clean_code(code) -> tuple:
    """(is_word, text). Digits are accepted as typed; a word only for a word code."""
    text = str(code or "").strip()
    digits = re.sub(r"[\s\-]", "", text)
    if _CODE.fullmatch(digits):
        return False, digits
    if _WORD_CODE.fullmatch(text):
        return True, text
    return False, ""


def phone_change_state(data) -> dict:
    """The validated durable state of one account's number change."""
    raw = data.get(STATE_KEY, {})
    state = {"status": "idle", "requested_at": 0, "expires_at": 0, "new_phone": "", "code_hash": "",
             "code_type": "", "next_type": "", "password_used": False, "allow_password": True,
             "attempts": 0, "last_error": "", "done_at": 0, "old_tail": "", "new_tail": ""}
    if not isinstance(raw, dict) or set(raw) - set(state):
        raise SafeError("Phone-change state needs private backup repair. No number was changed.")
    state.update(copy.deepcopy(raw))
    if state["status"] not in STATUSES:
        raise SafeError("Invalid phone-change status word. No number was changed.")
    for key in ("requested_at", "expires_at", "attempts", "done_at"):
        value = state[key]
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**63:
            raise SafeError("Invalid phone-change counter or timestamp. No number was changed.")
    for key in ("new_phone", "code_hash"):
        value = state[key]
        if not isinstance(value, str) or not (value == "" or (value.startswith("fernet:") and len(value) <= 8192)):
            raise SafeError("Invalid phone-change sealed field. No number was changed.")
    for key in ("code_type", "next_type", "last_error"):
        if not isinstance(state[key], str) or not _WORD.fullmatch(state[key]):
            raise SafeError("Invalid phone-change text field. No number was changed.")
    for key in ("old_tail", "new_tail"):
        if not isinstance(state[key], str) or not _TAIL.fullmatch(state[key]):
            raise SafeError("Invalid phone-change number tail. No number was changed.")
    for key in ("password_used", "allow_password"):
        if not isinstance(state[key], bool):
            raise SafeError("Invalid phone-change flag. No number was changed.")
    return state


def _password_needed_name(name) -> bool:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower()).startswith("sessionpasswordneeded")


def _password_needed(error) -> bool:
    """True when Telegram answered 401 SESSION_PASSWORD_NEEDED."""
    if _password_needed_name(type(error).__name__):
        return True
    return "SESSION_PASSWORD_NEEDED" in str(getattr(error, "message", "") or "").upper()


def _srp_id_invalid(error) -> bool:
    """True when Telegram's SRP id expired before the password check (the app re-reads it once)."""
    name = re.sub(r"[^a-z0-9]", "", type(error).__name__.lower())
    if name.startswith("srpidinvalid"):
        return True
    return "SRP_ID_INVALID" in str(getattr(error, "message", "") or "").upper()


def _number_in_roster(rt, key: str, phone: str) -> bool:
    wanted = phone_digits(phone)
    for other in rt.registry.keys():
        if other == key:
            continue
        try:
            if _saved_digits(rt.registry.get(other).store.reload()) == wanted:
                return True
        except Exception:
            continue
    return False


async def _send_code(adapter, phone: str):
    """account.sendChangePhoneCode: Telegram sends the code to the NEW number."""
    from telethon import functions, types
    return await call_once(adapter, adapter.client, functions.account.SendChangePhoneCodeRequest(
        phone_number=phone, settings=types.CodeSettings()))


async def _change_phone(adapter, phone: str, code_hash: str, code: str):
    """account.changePhone: the only request that changes the number. No password parameter exists."""
    from telethon import functions
    return await call_once(adapter, adapter.client, functions.account.ChangePhoneRequest(
        phone_number=phone, phone_code_hash=code_hash, phone_code=code))


async def _resend(adapter, phone: str, code_hash: str):
    """auth.resendCode: the official app's own "resend code" request for a pending code."""
    from telethon import functions
    return await call_once(adapter, adapter.client, functions.auth.ResendCodeRequest(
        phone_number=phone, phone_code_hash=code_hash))


async def _fresh_self(adapter):
    """The account's own user read fresh from Telegram (never the client's cached copy)."""
    from telethon import functions, types
    users = await call_once(adapter, adapter.client, functions.users.GetUsersRequest([types.InputPeerSelf()]))
    return users[0] if users else None


async def _confirm(adapter, phone: str, code_hash: str, code: str, uid: int):
    """(user, failure class, recovered). After a failure the live identity decides:
    Telegram may have changed the number before the answer was lost."""
    try:
        return await _change_phone(adapter, phone, code_hash, code), "", False
    except asyncio.CancelledError:
        raise
    except Exception as error:
        failure = _class(error)
    try:
        fresh = await _fresh_self(adapter)
    except asyncio.CancelledError:
        raise
    except Exception:
        fresh = None
    if (fresh is not None and int(getattr(fresh, "id", 0) or 0) == uid
            and _digits_of(fresh) == phone_digits(phone)):
        return fresh, failure, True
    return None, failure, False


async def _saved_password_check(rt, adapter, out: dict, allow: bool) -> bool:
    """Telegram demanded the cloud password: check the SAVED universal password (SRP).
    Nothing is read from the environment, shown or logged."""
    out["password_demanded"] = True
    if not allow:
        out["error"] = "PasswordRequired"
        return False
    saved = str(rt.store.reload().get("universal_password") or "")
    if not saved.startswith("fernet:"):
        out["error"] = "PasswordRequired"
        return False
    try:
        password = rt.vault.open(saved)
    except SafeError:
        out["error"] = "SavedPasswordUnreadable"
        return False
    try:
        try:
            correct = bool(await asyncio.wait_for(adapter.check_password(password), 60))
        except asyncio.CancelledError:
            raise
        except Exception as error:
            if not _srp_id_invalid(error):
                raise
            # One re-read of account.getPassword with a fresh SRP id, exactly as the official app does.
            correct = bool(await asyncio.wait_for(adapter.check_password(password), 60))
    finally:
        password = ""  # Best effort only; Python cannot guarantee memory erasure.
    out["password_ok"] = correct
    if not correct:
        out["error"] = "PasswordRejected"
        return False
    return True


def _reason(out: dict) -> str:
    error = str(out.get("error") or "")
    if error == "PasswordRequired":
        return ("Telegram requires this account's 2FA cloud password before it sends the code, and the bot "
                "has no saved universal password to answer that check.")
    if error == "PasswordRejected":
        return ("Telegram required the 2FA cloud password, and the saved universal password is not this "
                "account's password.")
    if error == "SavedPasswordUnreadable":
        return "The saved universal password could not be opened, so nothing was sent."
    if error == "FreshChangePhoneForbiddenError":
        wait = int(out.get("session_created_at") or 0) + FRESH_SECONDS - int(time.time())
        return ("Telegram refused because this session is too new (its documented minimum is 24 hours after "
                "login)" + (", about " + _span(wait) + " left." if wait > 0 else "."))
    if error == "PhoneNumberOccupiedError":
        return "The new number already has a Telegram account."
    if error == "PhoneNumberBannedError":
        return "Telegram has banned the new number."
    if error == "PhoneNumberInvalidError":
        return "Telegram says the new number is not valid."
    if error == "NumberInRoster":
        return "That number is already saved for another profile in this bot."
    if error == "SameNumber":
        return "That is already this account's number."
    if error == "AlreadyPending":
        return "A code request is already pending for this account."
    if error == "NoSession":
        return "This profile has no session selected."
    if error == "SessionMismatch":
        return "The live session does not belong to this profile."
    if error == "PhoneMismatch":
        return ("The live session's number is not the number saved for this profile. Verify the profile first; "
                "nothing was sent.")
    if error == "UnsupportedLibrary":
        return "Only a Telethon session can change a number."
    if error == "NoPendingRequest":
        return "There is no pending code request for this account."
    if error == "RequestExpired":
        return "The pending code request is older than 15 minutes. Request a new code."
    if error == "TooManyAttempts":
        return "Too many wrong codes were tried for this request. Request a new code."
    if error == "PendingUnreadable":
        return "The pending request could not be opened (its encryption key is missing). Request a new code."
    if error == "CallNotAllowed":
        return ("Telegram's next delivery for this code is a phone call, and the bot does not place calls. "
                "Use the code already sent, or request a new code.")
    if error == "NoSmsNext":
        return ("Telegram offers no SMS for this number right now, so the bot did not ask for another delivery. "
                "Use the code already sent, or request a new code.")
    if error == "FloodWaitError":
        return ("Telegram rate-limited the request" + ("; wait about " + _span(int(out.get("flood_wait_s") or 0))
                                                     if out.get("flood_wait_s") else "") + ".")
    if error == "PhoneCodeInvalidError":
        return "Telegram did not accept that code."
    if error == "InvalidCode":
        return ("That is not a code. Enter the code exactly as Telegram sent it (digits, or one word for a Premium "
                "word code).")
    if error == "PhoneCodeExpiredError":
        return "The code expired at Telegram. Request a new code."
    if error == "PhoneCodeHashEmptyError":
        return "The pending code request is no longer valid at Telegram. Request a new code."
    if error == "SendCodeUnavailableError":
        return "Telegram has no other way to deliver this code right now."
    if error == "PasswordStillRequired":
        return ("Telegram still requires the 2FA cloud password after the saved universal password passed "
                "its check.")
    text = "The step could not be completed (" + (error or "unknown") + ")."
    if out.get("detail"):
        text += " " + str(out["detail"])
    return text


def explain(out: dict) -> str:
    """One plain sentence for the owner: why a step did not complete."""
    return _reason(out)


def _not_started(rt, out: dict, label: str) -> dict:
    try:
        rt.store.queue("PHONE NUMBER CHANGE NOT STARTED\n\n" + label + ": " + _reason(out)
                       + " The account's number was NOT changed.")
    except Exception:
        pass
    return out


def _not_confirmed(rt, out: dict, label: str, state: dict) -> dict:
    error = str(out.get("error") or "")
    text = _reason(out) + " The account's number was NOT changed."
    if error == "PhoneCodeInvalidError" and state.get("status") == "code_sent":
        left = max(0, MAX_CODE_ATTEMPTS - int(state.get("attempts") or 0))
        text += " " + (str(left) + " attempt(s) left for this code." if left else "Request a new code.")
    try:
        rt.store.queue("PHONE NUMBER CHANGE NOT CONFIRMED\n\n" + label + ": " + text)
    except Exception:
        pass
    return out


def _not_resent(rt, out: dict, label: str) -> dict:
    try:
        rt.store.queue("PHONE NUMBER CHANGE - CODE NOT SENT AGAIN\n\n" + label + ": " + _reason(out)
                       + " The account's number was NOT changed.")
    except Exception:
        pass
    return out


def _not_saved(rt, out: dict, label: str) -> dict:
    """Telegram changed the number, but the bot could not record it."""
    try:
        rt.store.queue("PHONE NUMBER CHANGED - NOT SAVED\n\n" + label + ": Telegram changed the number, but "
                       "the bot could not save it (" + str(out.get("error") or "unknown") + "). The saved "
                       "number is still the old one, so the bot's own checks will refuse this account until "
                       "you verify it again with /verify. No device was logged out.")
    except Exception:
        pass
    return out


def _flood(out: dict, error) -> None:
    seconds = getattr(error, "seconds", 0)
    if isinstance(error, SafeError) or not isinstance(seconds, int) or not 0 < seconds < 366 * 86400:
        return
    out["flood_wait_s"] = seconds


async def request_code(rt, key: str, phone, *, confirm, use_saved_password: bool = True,
                       prefer_sms: bool = True) -> dict:
    """Step 1: ask Telegram to send the confirmation code to a NEW number.

    Read-only for the account: the number changes only in confirm_code."""
    out = {"op": "change_phone_request", "key": key, "ok": False, "requested": False}
    if not _KEY.fullmatch(key):
        out["error"] = "InvalidKey"  # never fall back to whichever account is selected
        return out
    try:
        new_phone = normalize_phone(phone)
    except SafeError:
        out["error"] = "InvalidPhone"
        return out
    if confirm is not True:
        out["error"] = "ConfirmRequired"
        return out
    try:
        account = rt.registry.get(key)
    except Exception as error:
        out["error"] = _class(error)
        return out
    label = key
    stage = "session"
    try:
        label = account.label()
        async with account.engine.lock:  # this account's forwarder waits; every other account is free
            data = account.store.reload()
            if not data.get("session_name"):
                out["error"] = "NoSession"
                return _not_started(rt, out, label)
            state = phone_change_state(data)
            now = int(time.time())
            if state["status"] == "code_sent" and state["expires_at"] > now:
                out.update(error="AlreadyPending", pending_expires_at=state["expires_at"])
                return _not_started(rt, out, label)
            adapter = await asyncio.wait_for(account.sessions.ensure(), 90)
            me = account.sessions.me
            live = _digits_of(me)
            out["phone_tail"] = live[-4:]
            target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
            if not me or not target or int(getattr(me, "id", 0) or 0) != target:
                out["error"] = "SessionMismatch"  # never act on another account's session
                return _not_started(rt, out, label)
            if not live or live[-4:] != _saved_digits(data)[-4:]:
                out["error"] = "PhoneMismatch"  # never act on another account's session
                return _not_started(rt, out, label)
            if live == phone_digits(new_phone):
                out["error"] = "SameNumber"
                return _not_started(rt, out, label)
            if _number_in_roster(rt, key, new_phone):
                out["error"] = "NumberInRoster"
                return _not_started(rt, out, label)
            if getattr(adapter, "client", None) is None or getattr(adapter, "library", "") != "telethon":
                out["error"] = "UnsupportedLibrary"
                return _not_started(rt, out, label)
            sessions = await asyncio.wait_for(adapter.authorizations(), 40)
            current = next((item for item in sessions if getattr(item, "current", False)), None)
            created = int(getattr(current, "created_at", 0) or 0) if current else 0
            out.update(session_created_at=created, session_age_s=max(0, now - created) if created else 0,
                       other_devices=sum(1 for item in sessions if not getattr(item, "current", False)))
            info = await asyncio.wait_for(adapter.info(), 40)
            out["has_password"] = bool(info.has_password)
            out["reset_status"] = str(data.get("reset_status") or "")
            stage = "send"
            password_used = False
            try:
                sent = await _send_code(adapter, new_phone)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                if not _password_needed(error):
                    raise
                stage = "password"
                if not await _saved_password_check(rt, adapter, out, use_saved_password):
                    out["stage"] = stage
                    return _not_started(rt, out, label)
                stage = "resend"
                sent = await _send_code(adapter, new_phone)
                password_used = True
            if type(sent).__name__ != "SentCode" or not str(getattr(sent, "phone_code_hash", "") or ""):
                out["error"] = "UnexpectedCodeType"  # never store a request Telegram did not describe
                return _not_started(rt, out, label)
            code_type, next_type = _delivery(sent)
            state.update(status="code_sent", requested_at=now, expires_at=now + PENDING_TTL,
                         new_phone=rt.vault.seal(new_phone),
                         code_hash=rt.vault.seal(str(sent.phone_code_hash)),
                         code_type=code_type, next_type=next_type,
                         password_used=password_used, allow_password=bool(use_saved_password),
                         attempts=0, last_error="", done_at=0, old_tail=live[-4:], new_tail="")
            # v2.70: the first delivery went to the account's other devices; ask for the SMS at once.
            out["auto_sms"] = "not_needed"
            if code_type == "SentCodeTypeApp":
                out["auto_sms"] = "kept" if not prefer_sms else "unavailable"
                if prefer_sms and next_type in SMS_NEXT:
                    out["auto_sms"] = "asked"
                    try:
                        again = await _resend(adapter, new_phone, str(sent.phone_code_hash))
                    except asyncio.CancelledError:
                        raise
                    except Exception as error:
                        out["auto_sms"] = "failed"
                        out["auto_sms_error"] = _class(error)
                        _flood(out, error)
                    else:
                        if type(again).__name__ == "SentCode" and str(getattr(again, "phone_code_hash", "") or ""):
                            code_type, next_type = _delivery(again)
                            now = int(time.time())
                            state.update(code_hash=rt.vault.seal(str(again.phone_code_hash)), code_type=code_type,
                                         next_type=next_type, requested_at=now, expires_at=now + PENDING_TTL)
                            out["auto_sms"] = "sent" if code_type in _SENT_SMS else "failed"
                            if out["auto_sms"] == "failed":
                                out["auto_sms_error"] = code_type
                        else:
                            out["auto_sms"] = "failed"
                            out["auto_sms_error"] = "UnexpectedCodeType"
            account.store.update(**{STATE_KEY: state})
            out.update(ok=True, requested=True, code_type=state["code_type"], next_type=state["next_type"],
                       expires_at=state["expires_at"], password_used=password_used)
            rt.store.queue(
                "PHONE NUMBER CHANGE - CODE SENT\n\n" + label + ": Telegram sent a confirmation code to the "
                "NEW number (ending " + new_phone[-4:] + "). Delivery: " + state["code_type"] + ". "
                "The number is NOT changed yet - it changes only when that code is confirmed.\n\n"
                + ("Telegram required the 2FA cloud password and the saved universal password passed its "
                   "check. " if password_used else "No password was needed or used. ")
                + ("The first delivery went to the Telegram app on the account's other devices, so the bot asked "
                   "Telegram for the SMS at once. " if out["auto_sms"] == "sent" else "")
                + ("The bot asked Telegram for an SMS at once, but Telegram answered " + out["auto_sms_error"] +
                   "; the code is in the Telegram app on the account's other devices. "
                   if out["auto_sms"] == "failed" else "")
                + ("Telegram offers no SMS for this number; the code is in the Telegram app on the account's "
                   "other devices. " if out["auto_sms"] == "unavailable" else "")
                + ("The code is in the Telegram app on the account's other devices; the bot did not ask for an "
                   "SMS. " if out["auto_sms"] == "kept" else "")
                + "Confirm the code within 15 minutes."
                + ("\n\nThis account has a saved password-reset job (waiting). It was not changed; check it "
                   "after the number change." if out["reset_status"] == "waiting" else ""))
            log.info("Phone-change code requested for one account (delivery %s, auto SMS: %s, password used: %s)",
                     state["code_type"], out["auto_sms"], password_used)
    except asyncio.CancelledError:
        raise
    except Exception as error:
        out["error"] = "PasswordStillRequired" if _password_needed(error) else _class(error)
        out["stage"] = stage
        if isinstance(error, SafeError):
            out["detail"] = _one_line(str(error))
        _flood(out, error)
        return _not_started(rt, out, label)
    return out


async def resend_code(rt, key: str, *, confirm, allow_call: bool = False) -> dict:
    """Ask Telegram to send the pending code again (the official app's own "resend code" request).

    Read-only for the account: the number changes only in confirm_code."""
    out = {"op": "change_phone_resend", "key": key, "ok": False, "resent": False}
    if not _KEY.fullmatch(key):
        out["error"] = "InvalidKey"  # never fall back to whichever account is selected
        return out
    if confirm is not True:
        out["error"] = "ConfirmRequired"
        return out
    try:
        account = rt.registry.get(key)
    except Exception as error:
        out["error"] = _class(error)
        return out
    label = key
    stage = "session"
    try:
        label = account.label()
        async with account.engine.lock:  # this account's forwarder waits; every other account is free
            data = account.store.reload()
            if not data.get("session_name"):
                out["error"] = "NoSession"
                return _not_resent(rt, out, label)
            state = phone_change_state(data)
            now = int(time.time())
            if state["status"] != "code_sent" or not state["code_hash"] or not state["new_phone"]:
                out["error"] = "NoPendingRequest"
                return _not_resent(rt, out, label)
            try:
                new_phone = rt.vault.open(state["new_phone"])
                code_hash = rt.vault.open(state["code_hash"])
            except SafeError:
                out["error"] = "PendingUnreadable"
                return _not_resent(rt, out, label)
            adapter = await asyncio.wait_for(account.sessions.ensure(), 90)
            me = account.sessions.me
            live = _digits_of(me)
            out["phone_tail"] = live[-4:]
            target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
            if not me or not target or int(getattr(me, "id", 0) or 0) != target:
                out["error"] = "SessionMismatch"  # never act on another account's session
                return _not_resent(rt, out, label)
            if not live or live[-4:] != _saved_digits(data)[-4:]:
                out["error"] = "PhoneMismatch"  # never act on another account's session
                return _not_resent(rt, out, label)
            if getattr(adapter, "client", None) is None or getattr(adapter, "library", "") != "telethon":
                out["error"] = "UnsupportedLibrary"
                return _not_resent(rt, out, label)
            out["previous_type"] = state["code_type"]
            out["next_type"] = str(state["next_type"] or "")
            if not allow_call and out["next_type"] not in SMS_NEXT:
                # v2.70: the owner wants SMS only; a call is never requested.
                out["error"] = "CallNotAllowed" if out["next_type"] in CALL_NEXT else "NoSmsNext"
                return _not_resent(rt, out, label)
            stage = "resend"
            try:
                sent = await _resend(adapter, new_phone, code_hash)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                if _class(error) in ("PhoneCodeExpiredError", "PhoneCodeHashEmptyError"):
                    # Telegram no longer has this request: a new code must be requested.
                    state.update(status="failed", last_error=_class(error), new_phone="", code_hash="")
                    account.store.update(**{STATE_KEY: state})
                raise
            if type(sent).__name__ != "SentCode" or not str(getattr(sent, "phone_code_hash", "") or ""):
                out["error"] = "UnexpectedCodeType"  # never store a request Telegram did not describe
                return _not_resent(rt, out, label)
            state.update(code_hash=rt.vault.seal(str(sent.phone_code_hash)),
                         code_type=type(getattr(sent, "type", None)).__name__[:80],
                         next_type=(type(sent.next_type).__name__[:80]
                                    if getattr(sent, "next_type", None) is not None else ""),
                         requested_at=now, expires_at=now + PENDING_TTL, attempts=0, last_error="")
            account.store.update(**{STATE_KEY: state})
            out.update(ok=True, resent=True, code_type=state["code_type"], next_type=state["next_type"],
                       expires_at=state["expires_at"])
            rt.store.queue(
                "PHONE NUMBER CHANGE - CODE SENT AGAIN\n\n" + label + ": Telegram sent a new confirmation "
                "code to the NEW number (ending " + new_phone[-4:] + "). Delivery: " + state["code_type"]
                + ". The number is NOT changed yet - it changes only when that code is confirmed. "
                "Confirm the code within 15 minutes.")
            log.info("Phone-change code sent again for one account (delivery %s)", state["code_type"])
    except asyncio.CancelledError:
        raise
    except Exception as error:
        out["error"] = _class(error)
        out["stage"] = stage
        if isinstance(error, SafeError):
            out["detail"] = _one_line(str(error))
        _flood(out, error)
        return _not_resent(rt, out, label)
    return out


async def confirm_code(rt, key: str, code) -> dict:
    """Step 2: confirm the code. This is the only step that changes the number."""
    out = {"op": "change_phone_confirm", "key": key, "ok": False, "changed": False}
    if not _KEY.fullmatch(key):
        out["error"] = "InvalidKey"  # never fall back to whichever account is selected
        return out
    is_word, cleaned = _clean_code(code)
    if not cleaned:
        out["error"] = "InvalidCode"
        return out
    try:
        account = rt.registry.get(key)
    except Exception as error:
        out["error"] = _class(error)
        return out
    label = key
    stage = "session"
    try:
        label = account.label()
        async with account.engine.lock:  # this account's forwarder waits; every other account is free
            data = account.store.reload()
            if not data.get("session_name"):
                out["error"] = "NoSession"
                return _not_confirmed(rt, out, label, {})
            state = phone_change_state(data)
            now = int(time.time())
            if state["status"] != "code_sent" or not state["code_hash"] or not state["new_phone"]:
                out["error"] = "NoPendingRequest"
                return _not_confirmed(rt, out, label, state)
            if state["expires_at"] <= now:
                state.update(status="failed", last_error="RequestExpired", new_phone="", code_hash="")
                account.store.update(**{STATE_KEY: state})
                out["error"] = "RequestExpired"
                return _not_confirmed(rt, out, label, state)
            if state["attempts"] >= MAX_CODE_ATTEMPTS:
                state.update(status="failed", last_error="TooManyAttempts", new_phone="", code_hash="")
                account.store.update(**{STATE_KEY: state})
                out["error"] = "TooManyAttempts"
                return _not_confirmed(rt, out, label, state)
            if is_word and state["code_type"] not in _WORD_TYPES:
                out["error"] = "InvalidCode"  # this request's code is digits; nothing is sent
                return out
            try:
                new_phone = rt.vault.open(state["new_phone"])
                code_hash = rt.vault.open(state["code_hash"])
            except SafeError:
                out["error"] = "PendingUnreadable"
                return _not_confirmed(rt, out, label, state)
            adapter = await asyncio.wait_for(account.sessions.ensure(), 90)
            me = account.sessions.me
            live = _digits_of(me)
            out["phone_tail"] = live[-4:]
            target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
            if not me or not target or int(getattr(me, "id", 0) or 0) != target:
                out["error"] = "SessionMismatch"  # never act on another account's session
                return _not_confirmed(rt, out, label, state)
            if not live or live[-4:] != _saved_digits(data)[-4:]:
                out["error"] = "PhoneMismatch"  # never act on another account's session
                return _not_confirmed(rt, out, label, state)
            if getattr(adapter, "client", None) is None or getattr(adapter, "library", "") != "telethon":
                out["error"] = "UnsupportedLibrary"
                return _not_confirmed(rt, out, label, state)
            state["attempts"] = int(state["attempts"]) + 1
            account.store.update(**{STATE_KEY: state})  # the attempt is counted before the request
            stage = "confirm"
            password_used = bool(state["password_used"])
            user, failure, recovered = await _confirm(adapter, new_phone, code_hash, cleaned, target)
            if user is None and _password_needed_name(failure):
                stage = "password"
                if await _saved_password_check(rt, adapter, out, bool(state["allow_password"])):
                    stage = "confirm"
                    user, failure, recovered = await _confirm(adapter, new_phone, code_hash, cleaned, target)
                    password_used = True
                    if user is None and _password_needed_name(failure):
                        failure = "PasswordStillRequired"
                else:
                    failure = str(out.get("error") or failure)
            if user is None:
                out["error"] = failure
                out["stage"] = stage
                state["last_error"] = failure[:80]
                if failure in _FINAL or int(state["attempts"]) >= MAX_CODE_ATTEMPTS:
                    state.update(status="failed", new_phone="", code_hash="")
                account.store.update(**{STATE_KEY: state})
                return _not_confirmed(rt, out, label, state)
            out["changed"] = True  # Telegram's own answer shows the number changed
            fresh_phone = _digits_of(user)
            if not fresh_phone:
                try:
                    alt = await _fresh_self(adapter)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    alt = None
                if alt is not None and int(getattr(alt, "id", 0) or 0) == target:
                    user, fresh_phone = alt, _digits_of(alt)
            uid_now = int(getattr(user, "id", 0) or 0)
            if uid_now != target or not fresh_phone:
                # Telegram changed the number, but the bot cannot prove which one it is now.
                out["error"] = "UnverifiedResult"
                state.update(status="failed", last_error="UnverifiedResult", new_phone="", code_hash="")
                account.store.update(**{STATE_KEY: state})
                rt.store.queue("PHONE NUMBER CHANGED - NOT SAVED\n\n" + label + ": Telegram changed the number, "
                               "but the bot could not read the new number back from the session. The saved "
                               "number was left as it was, so the bot's own checks will refuse this account "
                               "until you verify it again with /verify. No device was logged out.")
                return out
            if fresh_phone == live:
                out["error"] = "NotChanged"
                out["changed"] = False
                state.update(status="failed", last_error="NotChanged", new_phone="", code_hash="")
                account.store.update(**{STATE_KEY: state})
                rt.store.queue("PHONE NUMBER CHANGE NOT CONFIRMED\n\n" + label + ": Telegram accepted the code "
                               "but the account still reports its old number. Nothing was saved and the "
                               "account's number was NOT changed.")
                return out
            state.update(status="done", done_at=now, new_phone="", code_hash="", last_error="",
                         new_tail=fresh_phone[-4:], password_used=password_used)
            account.sessions.me = user
            account.store.update(owner_phone="+" + fresh_phone, detected_phone="+" + fresh_phone,
                                 registered=True, account_user_id=uid_now, detected_user_id=uid_now,
                                 **{STATE_KEY: state})
            out.update(ok=True, new_tail=fresh_phone[-4:], old_tail=live[-4:], password_used=password_used,
                       recovered=recovered, normalized=fresh_phone != phone_digits(new_phone))
            if recovered:
                out["recovered_from"] = failure
            rt.store.queue(
                "PHONE NUMBER CHANGED\n\n" + label + ": Telegram confirmed the new number (ending "
                + fresh_phone[-4:] + ", was " + live[-4:] + "). The bot saved the new number, so every later "
                "check uses it. Telegram ID unchanged: " + str(uid_now) + ". "
                + ("Telegram required the 2FA cloud password and the saved universal password passed its "
                   "check. " if password_used else "No password was needed or used. ")
                + ("Telegram stored the number in a slightly different form than requested. " if out["normalized"] else "")
                + "The bot did not log out any device.")
            log.info("Phone number changed for one account (password used: %s, recovered: %s)",
                     password_used, recovered)
    except asyncio.CancelledError:
        raise
    except Exception as error:
        out["error"] = _class(error)
        out["stage"] = stage
        if isinstance(error, SafeError):
            out["detail"] = _one_line(str(error))
        _flood(out, error)
        if out.get("changed"):
            return _not_saved(rt, out, label)
        return _not_confirmed(rt, out, label, {})
    return out


async def cancel_pending(rt, key: str) -> dict:
    """Drop a pending code request. No Telegram request is made."""
    out = {"op": "change_phone_cancel", "key": key, "ok": False}
    if not _KEY.fullmatch(key):
        out["error"] = "InvalidKey"
        return out
    try:
        account = rt.registry.get(key)
        label = account.label()
        async with account.engine.lock:
            state = phone_change_state(account.store.reload())
            if state["status"] != "code_sent" or not state["code_hash"]:
                out["error"] = "NoPendingRequest"
                return out
            state.update(status="cancelled", new_phone="", code_hash="", last_error="CancelledByOwner")
            account.store.update(**{STATE_KEY: state})
    except asyncio.CancelledError:
        raise
    except Exception as error:
        out["error"] = _class(error)
        return out
    out["ok"] = True
    rt.store.queue("PHONE NUMBER CHANGE CANCELLED\n\n" + label + ": the pending code request was dropped. "
                   "The account's number was NOT changed and no Telegram request was made. A code Telegram "
                   "already sent to the new number can no longer be confirmed through this bot.")
    return out


async def status(rt, key: str) -> dict:
    """Read-only: can this account's number be changed right now, and what is pending?"""
    out = {"op": "change_phone_status", "key": key, "ok": False}
    if not _KEY.fullmatch(key):
        out["error"] = "InvalidKey"
        return out
    try:
        account = rt.registry.get(key)
    except Exception as error:
        out["error"] = _class(error)
        return out
    label = key
    try:
        label = account.label()
        data = account.store.reload()
        state = phone_change_state(data)
        now = int(time.time())
        out.update(state=state["status"], attempts=int(state["attempts"]), pending_expires_at=state["expires_at"],
                   old_tail=state["old_tail"], new_tail=state["new_tail"], last_error=state["last_error"],
                   done_at=state["done_at"], code_type=state["code_type"], next_type=state["next_type"],
                   sms_next=sms_next(state),
                   password_saved=bool(str(rt.store.reload().get("universal_password") or "").startswith("fernet:")))
        if not data.get("session_name"):
            out["error"] = "NoSession"
            return out
        async with account.engine.lock:
            adapter = await asyncio.wait_for(account.sessions.ensure(), 90)
            me = account.sessions.me
            live = _digits_of(me)
            out["phone_tail"] = live[-4:]
            target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
            if not me or not target or int(getattr(me, "id", 0) or 0) != target:
                out["error"] = "SessionMismatch"
                return out
            if not live or live[-4:] != _saved_digits(data)[-4:]:
                out["error"] = "PhoneMismatch"
                return out
            if getattr(adapter, "client", None) is None or getattr(adapter, "library", "") != "telethon":
                out["error"] = "UnsupportedLibrary"
                return out
            sessions = await asyncio.wait_for(adapter.authorizations(), 40)
            current = next((item for item in sessions if getattr(item, "current", False)), None)
            created = int(getattr(current, "created_at", 0) or 0) if current else 0
            info = await asyncio.wait_for(adapter.info(), 40)
            out.update(has_password=bool(info.has_password), session_created_at=created,
                       session_age_s=max(0, now - created) if created else 0,
                       other_devices=sum(1 for item in sessions if not getattr(item, "current", False)),
                       reset_status=str(data.get("reset_status") or ""))
        reason = "ok"
        if not created or out["session_age_s"] < FRESH_SECONDS:
            reason = "session_too_new"
        elif out["has_password"] and not out["password_saved"]:
            reason = "password_needed"
        out.update(ok=True, ready=reason == "ok", reason=reason)
        rt.store.queue(
            "NUMBER CHANGE CHECK (read-only)\n\n" + label + ": a number change is "
            + ("possible right now" if out["ready"] else "NOT possible right now (" + reason.replace("_", " ") + ")")
            + ". 2FA cloud password: " + ("ON - Telegram will ask for it" if out["has_password"] else "OFF - no password will be asked")
            + ". Saved universal password: " + ("YES" if out["password_saved"] else "NO")
            + ". This bot session's age: " + _span(out["session_age_s"])
            + " (Telegram asks for at least 24 hours). Other devices: " + str(out["other_devices"]) + "."
            + (" A code request is pending." if out["state"] == "code_sent" else ""))
    except asyncio.CancelledError:
        raise
    except Exception as error:
        out["error"] = _class(error)
        if isinstance(error, SafeError):
            out["detail"] = _one_line(str(error))
    return out
