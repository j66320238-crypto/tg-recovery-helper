"""v2.52: on-demand read of the LATEST official login code for one account.

Read-only, and only while that account's protection lock is OFF (owner's
rule): with the lock ON the forwarder owns the official 777000 chat. Nothing
is forwarded, deleted, queued or saved; no session is logged out or closed.
The code and the message text are shown in the owner chat only and never
enter durable state or the log.
"""
from __future__ import annotations

import asyncio
import logging
import re

from login_guard import locked
from otp_forward import RPC_TIMEOUT, unknown_object_id
from security_alerts import CODE_DIGITS, CODE_NEAR
from storage import SafeError

log = logging.getLogger(__name__)

# Newest official messages to read, widest first. A narrower page is tried
# when Telegram sends an object this build cannot decode in the wider one.
PAGE_SIZES = (20, 5, 1)
TEXT_LIMIT = 300

# Same precision rule as security_alerts.classify_service_text() - the digit
# run must follow a code word closely, so a security notice is never mistaken
# for a code - plus the plain "Telegram code: 12345" form of the official
# chat, which the forwarder's own label does not need to recognise.
FETCH_CODE_WORDS = re.compile(
    r"(?:your\s+)?telegram\s+code|login\s*code|log[ -]?in\s*code|verification\s*code|"
    r"confirmation\s*code|sign[ -]?in\s*code|your\s+code|password\s*reset\s*code|\botp\b|"
    r"код\s*(?:для\s*)?(?:входа|подтверждения)|c[oó]digo\s*(?:de\s*)?(?:inicio|acceso|verificaci[oó]n)|"
    r"code\s*(?:de\s*)?(?:connexion|v[eé]rification)|anmeldecode|登录验证码|登錄驗證碼|"
    r"लॉगिन\s*कोड|सत्यापन\s*कोड|رمز\s*(?:تسجيل\s*)?(?:الدخول|التحقق)", re.IGNORECASE)


def extract_code(text: str | None) -> str:
    """The login code in one official message, or "". Never stored or logged."""
    text = str(text or "")[:8192]
    for match in FETCH_CODE_WORDS.finditer(text):
        digits = CODE_DIGITS.search(text, match.end(), match.end() + CODE_NEAR)
        if digits:
            return digits.group(0)
    return ""


def age_text(date: int, now: float) -> str:
    seconds = max(0, int(now) - int(date or 0))
    if seconds < 60:
        return f"{seconds}s ago"
    minutes, seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {seconds}s ago"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {minutes}m ago"
    days, hours = divmod(hours, 24)
    return f"{days}d {hours}h ago"


async def _newest_events(adapter) -> list:
    """Newest official messages, or a controlled SafeError when none can be read."""
    undecodable = None
    for limit in PAGE_SIZES:
        try:
            page = await asyncio.wait_for(adapter.service_messages(limit=limit), RPC_TIMEOUT)
            return list(page or [])
        except asyncio.CancelledError:
            raise
        except SafeError:
            raise
        except Exception as error:
            if type(error).__name__ != "TypeNotFoundError":
                raise SafeError("The official chat could not be read (" + type(error).__name__
                                + "). Nothing was forwarded or deleted; try again.") from None
            undecodable = error
    detail = unknown_object_id(undecodable)
    raise SafeError("Telegram sent an object this build cannot decode"
                    + (f" ({detail})" if detail else "")
                    + ". Nothing was read, forwarded or deleted; try again in a few minutes.")


async def fetch_latest_otp(account) -> dict:
    """The newest official login code for ONE account, read-only.

    ``{"lock_on": True}`` when the protection lock is ON - nothing is read.
    Otherwise ``{"found": bool, "read": int, ...}``; a failure is a SafeError
    with a controlled message. The text of the newest official messages is
    read transiently to find the code; only the code message is returned.
    """
    data = account.store.reload()
    if locked(data):
        return {"lock_on": True}
    if not data.get("session_name"):
        raise SafeError("This account has no session file. Add one with /addaccount; nothing was read.")
    target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
    if not target:
        raise SafeError("This account is not verified yet. Use /verify first; nothing was read.")
    adapter = await account.sessions.ensure()
    me = getattr(account.sessions, "me", None)
    if not me or int(getattr(me, "id", 0) or 0) != target:
        raise SafeError("The live session does not belong to this account. Nothing was read.")
    events = await _newest_events(adapter)
    incoming = sorted((event for event in events if not getattr(event, "outgoing", False)),
                      key=lambda event: int(event.message_id), reverse=True)
    newest = incoming[0] if incoming else None
    if not incoming:
        log.info("Owner fetched the latest OTP for %s: the official chat is empty", account.key)
        return {"lock_on": False, "found": False, "read": 0, "newest_date": 0}
    ids = [int(event.message_id) for event in incoming]
    try:
        texts = await asyncio.wait_for(adapter.fetch_service_texts(ids), RPC_TIMEOUT)
    except asyncio.CancelledError:
        raise
    except SafeError:
        raise
    except Exception as error:
        raise SafeError("The newest official messages could not be read (" + type(error).__name__
                        + "). Nothing was shown, forwarded or deleted; try again.") from None
    texts = texts or {}
    for event in incoming:
        text = str(texts.get(int(event.message_id)) or "")
        code = extract_code(text)
        if code:
            log.info("Owner fetched the latest OTP for %s: found", account.key)
            return {"lock_on": False, "found": True, "read": len(incoming), "code": code,
                    "text": text[:TEXT_LIMIT], "message_id": int(event.message_id),
                    "date": int(getattr(event, "date", 0) or 0)}
    log.info("Owner fetched the latest OTP for %s: none in the newest %d message(s)", account.key, len(incoming))
    return {"lock_on": False, "found": False, "read": len(incoming),
            "newest_date": int(getattr(newest, "date", 0) or 0)}
