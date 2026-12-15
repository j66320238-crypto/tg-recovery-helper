"""v2.56: owner button "End other devices" with an automatic, timed retry.

The owner taps one button on one account; every OTHER device of that account
is logged out and the bot's own session is kept. When Telegram refuses because
the session is younger than 24 hours (FRESH_RESET_AUTHORISATION_FORBIDDEN), the
remaining wait is computed from the current authorization's creation time and
the attempt is repeated by itself when that wait ends; the owner is told at
once and again when the retry succeeds or finally fails.

No password, email, login code or recovery request is involved, and the bot's
own session is never a target. Durable state holds only timestamps, counters,
a status word and error classes.
"""
from __future__ import annotations

import asyncio
import copy
import logging
import re
import time
from dataclasses import dataclass

from telegram import InlineKeyboardButton as Button, InlineKeyboardMarkup as Markup

from recovery import remaining
from security_alerts import retry_delay, stamp
from sessions import session_is_dead
from storage import SafeError

log = logging.getLogger(__name__)

STATE_KEY = "device_reset_state"
RPC_TIMEOUT = 60
POLL_SECONDS = 60
START_DELAY = 45
FRESH_SECONDS = 86400        # Telegram's own limit for a session that ends other logins.
FRESH_MARGIN = 60            # Server/host clock difference safety.
FRESH_FALLBACK_WAIT = 3600   # Creation time unknown, or still refused after the limit.
MAX_FRESH_ATTEMPTS = 6
MAX_OTHER_ATTEMPTS = 5
MAX_OTHER_DELAY = 6 * 3600
STATUSES = ("idle", "waiting", "done", "failed")
_ERROR = re.compile(r"[A-Za-z0-9_]{0,80}\Z")


@dataclass(frozen=True)
class ResetOutcome:
    kind: str   # done | scheduled | failed | pending
    title: str
    text: str


def device_reset_state(data) -> dict:
    """The validated durable state of one account's end-other-devices request."""
    raw = data.get(STATE_KEY, {})
    state = {"status": "idle", "requested_at": 0, "retry_at": 0, "attempts": 0, "fresh_attempts": 0,
             "other_attempts": 0, "done_at": 0, "ended": 0, "last_error": "", "created_at": 0}
    if not isinstance(raw, dict) or set(raw) - set(state):
        raise SafeError("End-other-devices state needs private backup repair. No device was logged out.")
    state.update(copy.deepcopy(raw))
    if state["status"] not in STATUSES:
        raise SafeError("Invalid end-other-devices status word. No device was logged out.")
    for key in ("requested_at", "retry_at", "attempts", "fresh_attempts", "other_attempts",
                "done_at", "ended", "created_at"):
        value = state[key]
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**63:
            raise SafeError("Invalid end-other-devices counter or timestamp. No device was logged out.")
    if not isinstance(state["last_error"], str) or not _ERROR.fullmatch(state["last_error"]):
        raise SafeError("Invalid end-other-devices error class. No device was logged out.")
    return state


def is_fresh_refusal(error) -> bool:
    """True when Telegram refused only because this session is too new."""
    name = re.sub(r"[^a-z0-9]", "", type(error).__name__.lower())
    if name.startswith("freshresetauthori") or name.startswith("sessiontoofresh"):
        return True
    text = str(getattr(error, "message", "") or "").upper()
    return "FRESH_RESET_AUTHORI" in text or "SESSION_TOO_FRESH" in text


def fresh_wait(created_at: int, now: int) -> int:
    """Seconds to wait before the next attempt: the rest of Telegram's 24 hours."""
    if created_at:
        due = int(created_at) + FRESH_SECONDS + FRESH_MARGIN
        if due > now:
            return min(due - now, FRESH_SECONDS + FRESH_MARGIN)
    return FRESH_FALLBACK_WAIT


def other_wait(error, attempt: int) -> int:
    """Backoff for a refusal that is not about the session's age."""
    name = type(error).__name__.lower()
    if "flood" in name or "slowmode" in name:
        return min(max(retry_delay(error), 60), MAX_OTHER_DELAY)
    if isinstance(error, (TimeoutError, ConnectionError, OSError)) or any(
            word in name for word in ("timeout", "connection", "network", "servererror")):
        return 120
    return min(3600, 300 * max(1, int(attempt)))


def pending_line(data, now: int) -> str:
    """One dashboard line; empty while nothing was ever requested."""
    try:
        state = device_reset_state(data)
    except SafeError:
        return "End other devices: state needs attention"
    if state["status"] == "waiting":
        if state["retry_at"] > now:
            return ("End other devices: automatic retry " + stamp(state["retry_at"])
                    + " (in " + remaining(state["retry_at"], now) + ")")
        return "End other devices: automatic retry is due now"
    if state["status"] == "done" and state["done_at"]:
        return "End other devices: done " + stamp(state["done_at"]) + " (" + str(state["ended"]) + " ended)"
    if state["status"] == "failed":
        return ("End other devices: not completed (" + (state["last_error"] or "unknown")
                + "); press the button to try again")
    return ""


def confirm_screen(account, now: int) -> tuple[str, Markup]:
    """The confirmation step. The destructive action is never a single tap."""
    state = device_reset_state(account.store.reload())
    lines = ["END OTHER DEVICES", account.label(), "",
             "This logs out EVERY other device of this account (phone, PC, web, other apps). "
             "The bot's own session stays logged in. It cannot be undone.", "",
             "If Telegram refuses because this bot session is less than 24 hours old, the bot retries "
             "by itself when the wait ends and tells you the result."]
    if state["status"] == "waiting" and state["retry_at"] > now:
        lines += ["", "A retry is already scheduled: " + stamp(state["retry_at"])
                  + " (in " + remaining(state["retry_at"], now) + "). Last Telegram answer: "
                  + (state["last_error"] or "unknown") + "."]
    rows = [[Button("Yes, end other devices", callback_data=f"acct:{account.key}:devresetc")]]
    if state["status"] == "waiting":
        rows.append([Button("Cancel scheduled retry", callback_data=f"acct:{account.key}:devresetx")])
    rows.append([Button("Cancel", callback_data=f"acct:{account.key}:refresh")])
    return "\n".join(lines), Markup(rows)


class DeviceResetService:
    def __init__(self, registry, controller, clock=time.time):
        self.registry, self.controller, self.clock = registry, controller, clock

    def _save(self, account, state):
        account.store.update(**{STATE_KEY: state})

    async def _adapter(self, account):
        data = account.store.reload()
        target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
        adapter = await asyncio.wait_for(account.sessions.ensure(), 90)
        if not target or not account.sessions.me or int(account.sessions.me.id) != target:
            raise SafeError("This session does not belong to its saved account. Nothing was logged out.")
        return adapter

    async def _current_created(self, adapter) -> int:
        sessions = await asyncio.wait_for(adapter.authorizations(), RPC_TIMEOUT)
        for item in sessions:
            if getattr(item, "current", False):
                return int(getattr(item, "created_at", 0) or 0)
        return 0

    def _final(self, account, state, name, notify, reason=""):
        """Stop for good. `reason` is only ever a SafeError's own owner-safe text."""
        now = int(self.clock())
        state.update(status="failed", retry_at=0, last_error=name, done_at=now)
        self._save(account, state)
        title = "OTHER DEVICES COULD NOT BE ENDED"
        text = ("The last attempt failed (" + name + (": " + reason if reason else "")
                + "). No device was logged out and no further automatic attempt will be made. "
                "Open the account and press End other devices to try again.")
        if notify:
            account.store.queue(title + "\n" + account.label() + "\n\n" + text)
        log.warning("Other-devices reset gave up (%s); no values logged", name)
        return ResetOutcome("failed", title, text)

    async def _refused(self, account, state, error, adapter, notify):
        name = type(error).__name__[:80]
        now = int(self.clock())
        if session_is_dead(error) or (isinstance(error, SafeError) and "request failed" not in str(error).lower()):
            return self._final(account, state, name, notify,
                               str(error)[:160] if isinstance(error, SafeError) else "")
        title = "OTHER DEVICES NOT ENDED YET"
        if is_fresh_refusal(error):
            created = 0
            if adapter is not None:
                try:
                    created = await self._current_created(adapter)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    created = 0
            state["fresh_attempts"] += 1
            state["created_at"] = created
            if state["fresh_attempts"] > MAX_FRESH_ATTEMPTS:
                return self._final(account, state, name, notify)
            wait = fresh_wait(created, now)
            text = ("Telegram refused because this bot session is less than 24 hours old (" + name + "). "
                    "Nothing was logged out and no password was changed.\n"
                    "Automatic retry: " + stamp(now + wait) + " (in " + remaining(now + wait, now) + "). "
                    "You do not need to press anything. To stop it, open the account, press End other devices, "
                    "then Cancel scheduled retry.")
        else:
            state["other_attempts"] += 1
            if state["other_attempts"] > MAX_OTHER_ATTEMPTS:
                return self._final(account, state, name, notify)
            wait = other_wait(error, state["other_attempts"])
            text = ("Telegram did not accept the request (" + name + "). Nothing was logged out.\n"
                    "Automatic retry: " + stamp(now + wait) + " (in " + remaining(now + wait, now) + "), attempt "
                    + str(state["other_attempts"]) + " of " + str(MAX_OTHER_ATTEMPTS) + ".")
        state.update(status="waiting", retry_at=now + wait, last_error=name)
        self._save(account, state)
        if notify:
            account.store.queue(title + "\n" + account.label() + "\n\n" + text)
        log.info("Other-devices reset deferred (%s); next attempt in %ds", name, wait)
        return ResetOutcome("scheduled", title, text)

    async def _attempt(self, account, state, *, notify):
        """One attempt. The caller holds the account's engine lock."""
        state["attempts"] += 1
        if not account.store.reload().get("session_name"):
            return self._final(account, state, "NoSession", notify, "this account has no session attached")
        self._save(account, state)  # The attempt is durable before any request is sent.
        adapter = None
        try:
            adapter = await self._adapter(account)
            ended = await asyncio.wait_for(adapter.end_other_devices(), RPC_TIMEOUT)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            return await self._refused(account, state, error, adapter, notify)
        now = int(self.clock())
        ended = max(0, int(ended or 0))
        state.update(status="done", retry_at=0, done_at=now, ended=ended, last_error="")
        self._save(account, state)
        title = "OTHER DEVICES ENDED"
        text = (str(ended) + " other device(s) were logged out." if ended
                else "No other device was logged in, so there was nothing to end.")
        text += " The bot's own session was kept. No password was changed."
        if notify:
            account.store.queue(title + "\n" + account.label() + "\n\n" + text)
        log.info("Other-devices reset finished; %d other authorization(s) ended", ended)
        return ResetOutcome("done", title, text)

    def pending_text(self, state, now: int) -> str:
        return ("A retry is already scheduled: " + stamp(state["retry_at"]) + " (in "
                + remaining(state["retry_at"], now) + "). Last Telegram answer: "
                + (state["last_error"] or "unknown") + ". Nothing was logged out.")

    async def request(self, key) -> ResetOutcome:
        """Owner button: try now. A scheduled retry is never bypassed."""
        account = self.registry.get(key)  # A stale/removed account must never fall back.
        async with account.engine.lock:
            state = device_reset_state(account.store.reload())
            now = int(self.clock())
            if state["status"] == "waiting" and state["retry_at"] > now:
                return ResetOutcome("pending", "ALREADY SCHEDULED", self.pending_text(state, now))
            state.update(status="waiting", requested_at=now, retry_at=0, attempts=0, fresh_attempts=0,
                         other_attempts=0, done_at=0, ended=0, last_error="", created_at=0)
            return await self._attempt(account, state, notify=False)

    async def cancel(self, key) -> bool:
        """Owner button: forget a scheduled retry. Nothing is logged out."""
        account = self.registry.get(key)
        async with account.engine.lock:
            state = device_reset_state(account.store.reload())
            if state["status"] != "waiting":
                return False
            state.update(status="idle", retry_at=0)
            self._save(account, state)
            return True

    def _due(self, account, now: int) -> bool:
        try:
            state = device_reset_state(account.store.reload())
        except SafeError:
            return False
        return state["status"] == "waiting" and state["retry_at"] <= now

    async def poll_all(self) -> int:
        """Run every retry whose wait has ended. Returns how many accounts were attempted."""
        attempted = 0
        for key in self.registry.keys():
            try:
                account = self.registry.get(key)
                if not self._due(account, int(self.clock())):
                    continue
                async with account.engine.lock:
                    state = device_reset_state(account.store.reload())
                    if state["status"] != "waiting" or state["retry_at"] > int(self.clock()):
                        continue
                    await self._attempt(account, state, notify=True)
                    attempted += 1
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("Other-devices retry skipped for one account (%s); no values logged",
                            type(error).__name__)
        return attempted

    async def worker(self, flush):
        """Background loop: a due retry is attempted and the owner is told."""
        await asyncio.sleep(START_DELAY)
        while True:
            try:
                if await self.poll_all():
                    await flush()
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("Other-devices worker pass failed (%s); no values logged", type(error).__name__)
            await asyncio.sleep(POLL_SECONDS)
