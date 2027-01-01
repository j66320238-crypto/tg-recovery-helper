"""Official Telegram service-chat forwarding using each account's own session.

While an account's protection lock is ON, every newly seen incoming message
from the official service user (777000) is queued by message ID and forwarded
by that account's logged-in session to the saved @target. The bot controller
never forwards: it only tracks metadata and notifies the owner about limits,
queue overflow or failures.

Durable state contains only message IDs, timestamps, counters, flags and
controlled error classes. Message text, codes, links and media never enter
this module's state or its logs. Flood errors respect Telegram's own wait,
pause the queue and notify the owner once per error class. No session is
logged out and no Telegram limit is bypassed.
"""
from __future__ import annotations

import asyncio
import copy
import logging
import re
import time

from login_guard import locked
from security_alerts import retry_delay, stamp
from sessions import folder_word, session_is_dead
from storage import SafeError

IO_TIMEOUT = 15.0  # v2.45: one shared-disk state operation may never hang the loop.


def _facts_line(facts: dict) -> str:
    """v2.66.1: the folder facts as one short metadata line (never a value of
    the account: flags, a count and the folder number only)."""
    def number(name, default):
        value = facts.get(name, default)
        return value if isinstance(value, int) and not isinstance(value, bool) else default

    words = ["folder=" + str(number("folder", -1)), "unread=" + str(number("unread", 0)),
             "mentions=" + str(number("mentions", 0))]
    words += [name + "=" + ("1" if facts.get(name) else "0")
              for name in ("in_main", "in_archive", "pinned", "muted", "hash_known", "unread_mark")]
    return " ".join(words)[:150]


async def _io(fn, *args, timeout=IO_TIMEOUT, **kwargs):
    """v2.45: run a Store disk operation off the event loop, bounded.

    A stalled shared disk (NFS) used to freeze the whole bot whenever a state
    read or write landed inside a stall window. Off-loop + a timeout turns
    that into an ordinary SafeError the per-account workers already handle."""
    try:
        return await asyncio.wait_for(asyncio.to_thread(fn, *args, **kwargs), timeout)
    except asyncio.TimeoutError:
        raise SafeError("Shared-disk state operation timed out") from None

STATE_KEY = "otp_forward_state"
ENABLED_KEY = "otp_forward_enabled"
TARGET_KEY = "forward_target"
# 12s steady polling keeps official-service detection quick while staying far
# below Telegram's peer-flood thresholds (the old 3s loop earned PeerFloodError).
# Delivery still happens the moment a message is seen; only the read cadence changed.
INTERVAL = 12  # Near-instant detection: a new service message is seen within ~12s.
DISCOVERY_INTERVAL = 5
RPC_TIMEOUT = 25
FAST_PAGE = 10  # Steady-state check reads only the newest few messages.
PAGE_SIZE = 50
PAGES_PER_TICK = 4
BATCH = 20  # One forward call carries up to 20 IDs — no trickle, no gaps.
MAX_PENDING = 100
MAX_SCAN_IDS = 500
MAX_UNREADABLE = 50  # v2.45l: undecodable service messages remembered per account.
MAX_PROBE_IDS = 120  # v2.45l: most single-ID reads used to replace ONE failed paged read.
PROBE_BUDGET = 60  # v2.45l: wall-clock cap (seconds) for that recovery read.
UNREADABLE_TTL = 6 * 3600  # v2.45l: after this the normal paged read gets another chance.
MAX_KEPT = 50  # v2.46: official notices Telegram refuses to delete, remembered per account.
KEPT_RETRY_AFTER = 24 * 3600  # v2.46: one quiet retry a day, in case the protection is lifted.
TARGET_RE = re.compile(r"@[A-Za-z][A-Za-z0-9_]{4,31}\Z")
ERROR_CLASS = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,79}\Z")
# v2.49: the one 4-byte type ID this build could not decode, as unknown_object_id() prints it.
UNKNOWN_TYPE = re.compile(r"0x[0-9a-f]{8}\Z")
log = logging.getLogger(__name__)
_repeat_log = {}


def number(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**63:
        raise SafeError("OTP-forward metadata is invalid. No message was forwarded.")
    return value


def message_id(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 2**63:
        raise SafeError("OTP-forward message ID is invalid. No message was forwarded.")
    return value


def unknown_object_id(error) -> str:
    """v2.45l: the 4-byte TL type ID Telegram sent that this build cannot
    decode. It is a type identifier only - never message content, an ID of a
    person, or anything else from the account."""
    value = getattr(error, "invalid_constructor_id", None)
    if isinstance(value, int) and not isinstance(value, bool):
        return format(value & 0xFFFFFFFF, "#010x")
    return ""


def explain_error(name: str) -> str:
    """v2.47: one plain line for the owner - a bare class name is cryptic."""
    low = str(name or "").lower()
    if "blocked" in low:
        return ("A block between this account and the forward target stopped the forward. The bot "
                "lifts the block once through this account's own session and retries. If you "
                "blocked the target on purpose, turn this account's forwarding OFF in /otpfwd.")
    if "typenotfound" in low:
        return ("Telegram sent this data in a format this app does not know (an older or a "
                "newer API layer). It retries by itself; nothing is lost and nothing is deleted.")
    if "flood" in low or "slowmode" in low or "wait" in low:
        return "Telegram's rate limit is on; it retries by itself after the wait."
    if any(token in low for token in ("network", "timeout", "connection", "serverclosed",
                                      "oserror", "temporary", "brokenpipe", "reset")):
        return "Temporary connection problem; it retries by itself."
    if "authkey" in low or "sessionrevoked" in low or "sessionexpired" in low or "sessionnotloggedin" in low:
        return "This account's session is no longer valid; add a fresh session file with /addaccount."
    return ""


def forward_state(data: dict) -> dict:
    raw = data.get(STATE_KEY, {})
    allowed = {"initialized", "cursor", "scan", "pending", "last_check", "retry_at",
               "fwd_retry_at", "flood_strikes", "last_msg_at",
               "error", "error_notified", "notify_retry_at", "delivery_error",
               "forwarded", "dropped", "dropped_notified",
               "target_unblocked", "last_unblock_at", "otp_ids",
               "spam_hold", "spam_since", "spam_reason", "spam_reminded",
               "unreadable", "unreadable_since", "unreadable_notified",
               "kept", "kept_at", "kept_notified",
               "held", "held_notified",
               "unknown_type", "unknown_type_at"}
    if not isinstance(raw, dict) or set(raw) - allowed:
        raise SafeError("OTP-forward state is invalid. Restore its private backup.")
    state = {"initialized": False, "cursor": 0, "scan": {}, "pending": [], "last_check": 0,
             "retry_at": 0, "fwd_retry_at": 0, "flood_strikes": 0, "last_msg_at": 0,
             "error": "", "error_notified": "", "notify_retry_at": 0,
             "unknown_type": "", "unknown_type_at": 0,
             "delivery_error": "", "forwarded": 0, "dropped": 0, "dropped_notified": 0,
             "target_unblocked": 0, "last_unblock_at": 0, "otp_ids": [],
             "spam_hold": False, "spam_since": 0, "spam_reason": "", "spam_reminded": False,
             "unreadable": [], "unreadable_since": 0, "unreadable_notified": [],
             "kept": [], "kept_at": 0, "kept_notified": [],
             "held": [], "held_notified": False}
    state.update(copy.deepcopy(raw))
    if not isinstance(state["initialized"], bool):
        raise SafeError("Invalid OTP-forward baseline flag.")
    if not isinstance(state["spam_hold"], bool) or not isinstance(state["spam_reminded"], bool):
        raise SafeError("Invalid OTP-forward spam-hold flag.")
    if not isinstance(state["held_notified"], bool):
        raise SafeError("Invalid OTP-forward held flag.")
    for key in ("cursor", "last_check", "retry_at", "fwd_retry_at", "flood_strikes",
                "last_msg_at",
                "notify_retry_at", "forwarded", "dropped", "dropped_notified",
                "target_unblocked", "last_unblock_at", "spam_since", "unreadable_since",
                "kept_at", "unknown_type_at"):
        state[key] = number(state[key])
    for key in ("error", "error_notified", "delivery_error", "spam_reason"):
        value = state[key]
        if not isinstance(value, str) or (value and not ERROR_CLASS.match(value)):
            raise SafeError("Invalid OTP-forward error metadata.")
    # v2.49: last undecodable type ID (a type identifier only, never content).
    value = state["unknown_type"]
    if not isinstance(value, str) or (value and not UNKNOWN_TYPE.match(value)):
        raise SafeError("Invalid OTP-forward unknown-type metadata.")
    scan = state["scan"]
    if not isinstance(scan, dict) or set(scan) - {"offset", "high", "ids"}:
        raise SafeError("OTP-forward scan metadata is invalid.")
    for key in ("offset", "high"):
        if key in scan:
            scan[key] = number(scan[key])
    ids = scan.get("ids", [])
    if not isinstance(ids, list) or len(ids) > MAX_SCAN_IDS:
        raise SafeError("OTP-forward scan queue is invalid.")
    scan["ids"] = [message_id(v) for v in ids]
    pending = state["pending"]
    if not isinstance(pending, list) or len(pending) > MAX_PENDING:
        raise SafeError("OTP-forward pending queue is invalid.")
    state["pending"] = [message_id(v) for v in pending]
    otp_ids = state["otp_ids"]
    if not isinstance(otp_ids, list) or len(otp_ids) > MAX_SCAN_IDS:
        raise SafeError("OTP identifier list is invalid.")
    state["otp_ids"] = [message_id(v) for v in otp_ids]
    for key in ("unreadable", "unreadable_notified"):
        value = state[key]
        if not isinstance(value, list) or len(value) > MAX_UNREADABLE:
            raise SafeError("OTP-forward unreadable-message list is invalid.")
        state[key] = sorted({message_id(v) for v in value})
    for key in ("kept", "kept_notified"):
        value = state[key]
        if not isinstance(value, list) or len(value) > MAX_KEPT:
            raise SafeError("OTP-forward kept-message list is invalid.")
        state[key] = sorted({message_id(v) for v in value})
    held = state["held"]
    if not isinstance(held, list) or len(held) > MAX_PENDING:
        raise SafeError("OTP-forward held-message list is invalid.")
    state["held"] = sorted({message_id(v) for v in held})
    return state


def forward_target(controller_data: dict) -> str:
    value = str(controller_data.get(TARGET_KEY) or "")
    if not TARGET_RE.match(value):
        raise SafeError("The forward target must be a valid @username such as @tgidsel.")
    return value


class OtpForwarder:
    DELETE_AFTER = 3  # Seconds between a confirmed OTP forward and its deletion.
    SERVICE_SWEEP_SECONDS = 60  # Minimum spacing between per-account service-chat sweeps.
    SWEEP_MIN_AGE = 120  # v2.34: never sweep an arrival the forward check has not yet seen.
    ON_LOGIN_TIMEOUT = 240  # v2.34: a stuck follow-up must not freeze this worker forever.
    POLL_BUDGET = 120  # One poll_account call can never hang longer than this.
    FLUSH_BUDGET = 180  # One flush_account call can never hang longer than this.
    MAX_CYCLE_SECONDS = 900  # v2.45h: > worst legitimate cycle (POLL+FLUSH+ON_LOGIN = 540s).
    FWD_HB_EVERY = 6  # Supervisor passes (~30s) between forwarder-heartbeat touches.
    DEAD_SESSION_CLASSES = ("AuthKeyUnregisteredError", "SessionRevokedError",
                            "AuthKeyDuplicatedError", "AuthKeyUnregistered")
    RETRY_ATTEMPTS = 3  # v2.35: transient network errors no longer leave copies behind.
    RETRY_DELAY = 6  # Seconds between retry attempts of the delete tasks.
    LOCK_OFF_WAIT = 300  # v2.47: a scheduled cleanup waits this long for the lock to return ON.
    LOCK_OFF_POLL = 5  # v2.47: how often it re-reads the lock while waiting.
    MAX_KEPT = MAX_KEPT  # v2.46: Telegram-refused notices remembered per account.
    KEPT_RETRY_AFTER = KEPT_RETRY_AFTER  # v2.46: one quiet retry a day.
    ARCHIVE_CHECK_SECONDS = 60  # v2.66: spacing between folder checks of a keep-archived service chat.
    ARCHIVE_MAX_SECONDS = 900  # v2.66: longest spacing after an archive Telegram did not apply.
    ARCHIVE_SETTLE_SECONDS = 3  # v2.66: pause before the read-back, so the folder change has landed.
    ARCHIVE_REFUSED_SECONDS = 300  # v2.66.4: spacing of the quiet check after Telegram refused to archive.
    ARCHIVE_RETRY_SECONDS = 21600  # v2.66.4: how long a refusal is trusted before one new request goes out.
    ARCHIVE_BUDGET = 180  # v2.66: one check (connect + read + re-archive + read-back) can never hang a cycle.

    def __init__(self, registry, controller, clock=time.time):
        self._dead_notified = {}
        self.registry, self.controller, self.clock = registry, controller, clock
        self.on_login = None
        self._delete_tasks = set()
        self._sweep_at = {}
        self._archive_at = {}  # v2.66: per-account time of the next keep-archived check.
        self._archive_backoff = {}  # v2.66: consecutive archive attempts Telegram did not apply.
        self._archive_log_at = {}  # v2.66: repeat-suppression for the check's warning line.
        self._rearchive_notified = set()  # v2.66: one owner notice per account and process.
        self._unblock_notified = set()  # v2.47: one owner notice per account and process.

    def enabled(self, data=None) -> bool:
        return bool(self.controller.reload().get(ENABLED_KEY, True) and
                    (data is None or data.get(ENABLED_KEY, True)))

    def _save(self, account, state):
        account.store.update(**{STATE_KEY: forward_state({STATE_KEY: state})})

    async def _lock_on(self, account) -> bool:
        """v2.47: FRESH lock read. The owner can turn the lock OFF at any moment
        (the guard does not wait for a running cycle), so a switch read at the
        start of a cycle can be stale by the time anything is forwarded or
        deleted. An unreadable switch means "do nothing this cycle"."""
        try:
            return locked(await _io(account.store.reload))
        except (OSError, SafeError):
            return False

    async def _wait_for_lock(self, account) -> bool:
        """v2.47: a scheduled cleanup found the lock OFF. Nothing may be deleted
        while it is OFF, so wait (bounded) until the owner turns it ON again."""
        deadline = time.monotonic() + self.LOCK_OFF_WAIT
        while True:
            await asyncio.sleep(self.LOCK_OFF_POLL)
            if await self._lock_on(account):
                return True
            if time.monotonic() >= deadline:
                return False

    @staticmethod
    def _release_held(state) -> bool:
        """v2.47: the lock is ON again - what arrived while it was OFF joins the
        queue (oldest first). Anything that does not fit stays held, so it is
        never deleted before it was forwarded."""
        if not state["held"]:
            return False
        room = MAX_PENDING - len(state["pending"])
        if room > 0:
            state["pending"] = state["pending"] + state["held"][:room]
            state["held"] = state["held"][room:]
        if not state["held"]:
            state["held_notified"] = False
        return True

    @staticmethod
    def _calm_flood(error) -> bool:
        """A flood class Telegram gives no timer for (e.g. PeerFloodError)."""
        has_wait = any(getattr(error, key, None) is not None
                       for key in ("seconds", "value", "retry_after"))
        return not has_wait and "flood" in type(error).__name__.lower()

    async def _defer(self, account, error, *, delivery=False, forward=False):
        try:
            state = forward_state(await _io(account.store.reload))
            now = int(self.clock())
            detail = unknown_object_id(error)
            if detail:
                # v2.49: keep the EXACT 4-byte type ID (and when it was seen)
                # so the private status shows WHICH object this build could not
                # decode. The log tail masks digits; a type ID is not content.
                state["unknown_type"] = detail
                state["unknown_type_at"] = now
            if delivery:
                state["notify_retry_at"] = now + retry_delay(error)
                state["delivery_error"] = type(error).__name__[:80]
            else:
                delay = retry_delay(error)
                if self._calm_flood(error):
                    strikes = min(number(state.get("flood_strikes", 0)) + 1, 24)
                    state["flood_strikes"] = strikes
                    if forward:
                        # v2.45k: Telegram put a spam-limit on this account's
                        # session. The owner asked for NO forwarding attempts on
                        # such accounts: every attempt is a fresh risk for the
                        # session and keeps the limit alive. The queue is HELD
                        # (nothing lost, nothing deleted) until the owner resumes
                        # it with an explicit "Retry now".
                        state["spam_hold"] = True
                        state["spam_since"] = state["spam_since"] or now
                        state["spam_reason"] = type(error).__name__[:80]
                        state["spam_reminded"] = False
                        delay = 0
                    else:
                        # A read-side flood (no timer): back off quietly.
                        delay = self._flood_delay(strikes)
                state["fwd_retry_at" if forward else "retry_at"] = now + delay
                name = str(getattr(error, "dead_class", "") or type(error).__name__)[:80]  # v2.72
                if isinstance(error, SafeError) and "not logged in" in str(error).lower():
                    # v2.66.5: the real reason, not the wrapper class (the same
                    # rule as login_guard): the status must show a logged-out
                    # session as dead, not as an ordinary SafeError.
                    name = "SessionNotLoggedIn"
                state["error"] = name
                state["last_check"] = now
            await _io(self._save, account, state)
        except (OSError, SafeError) as io_error:
            log.warning("OTP-forward state save deferred (%s); no text or values logged",
                        type(io_error).__name__)
            return
        dead = str(getattr(error, "dead_class", "") or "")
        if dead or session_is_dead(error):
            # v2.72: poll_account swallows every error, so the dead-session
            # notice is queued here (once per session, also after a restart).
            name = dead or type(error).__name__[:80]
            self._dead_session_notice(account, "SessionNotLoggedIn" if name == "SafeError" else name)
        signature = (getattr(account, "key", ""), state.get("error", ""), bool(delivery))
        now = time.time()
        if len(_repeat_log) > 64:  # Keep the repeat-suppression map bounded.
            for stale_sig in [sig for sig, seen_at in _repeat_log.items() if now - seen_at > 7200]:
                _repeat_log.pop(stale_sig, None)
        if now - _repeat_log.get(signature, 0) >= 900:
            detail = unknown_object_id(error)  # v2.45l: type ID only, never content
            log.warning("OTP-forward %s deferred for %s (%s%s); no text or values logged",
                        "delivery" if delivery else "check", getattr(account, "key", "?"),
                        type(error).__name__, (" unknown_type=" + detail) if detail else "")
            _repeat_log[signature] = now

    async def _read_page(self, adapter, state, offset: int, limit: int):
        """One history page as (events, dialog_top, window_complete).

        v2.45l: Telegram sometimes sends an object this Telethon build cannot
        decode (a newer API layer rolled out server-side). A paged read then
        fails as a whole, and while that message sits among the newest few the
        account's forwarder would pause on EVERY poll. So the affected window
        is read one message ID at a time instead: the undecodable ID is
        remembered and left alone, everything else keeps flowing."""
        if state["unreadable"]:
            upper = offset or await asyncio.wait_for(adapter.top_service_message_id(), RPC_TIMEOUT)
            events, _ = await self._probe_window(adapter, state, state["cursor"], upper)
            return events, upper, True
        try:
            page = await asyncio.wait_for(
                adapter.service_messages(offset_id=offset, limit=limit), RPC_TIMEOUT)
            return page, 0, False
        except asyncio.CancelledError:
            raise
        except Exception as error:
            if type(error).__name__ != "TypeNotFoundError":
                raise
            top_reader = getattr(adapter, "top_service_message_id", None)
            if top_reader is None:
                raise
            upper = offset or await asyncio.wait_for(top_reader(), RPC_TIMEOUT)
            # The newest page failed: probe the new arrivals, or - when nothing
            # is new - the few messages below the cursor that page contained.
            low = state["cursor"] if upper > state["cursor"] else max(upper - MAX_PROBE_IDS, 0)
            events, found = await self._probe_window(adapter, state, low, upper)
            if not found:
                raise  # Not tied to one message: stay deferred, exactly as before.
            return events, upper, True

    async def _probe_window(self, adapter, state, low: int, high: int):
        """Read the ID window (low, high] one message at a time.

        Returns (events, undecodable_count). Every call is a plain read-only
        messages.getMessages; nothing is forwarded, edited or deleted here."""
        if high <= low:
            return [], 0
        if high - low > MAX_PROBE_IDS:
            raise SafeError("OTP-forward unreadable window is too large to read one by one.")
        probe = getattr(adapter, "service_message_by_id", None)
        if probe is None:
            raise SafeError("OTP-forward adapter cannot read a single service message.")
        known = set(state["unreadable"])
        found = 0
        parsed = 0
        events = []
        failed = []
        deadline = time.monotonic() + PROBE_BUDGET
        for mid in range(low + 1, high + 1):
            if time.monotonic() > deadline:
                raise SafeError("OTP-forward single-message read budget exceeded.")
            try:
                event = await asyncio.wait_for(probe(mid), RPC_TIMEOUT)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                if type(error).__name__ != "TypeNotFoundError":
                    raise
                failed.append((mid, error))
                continue
            parsed += 1
            if event is not None and event.message_id == mid and mid not in known:
                events.append(event)
        if failed and not parsed and len(failed) > 1:
            # v2.46: NOTHING in this window could be read. That is a failed read
            # (an unknown object outside the message bodies), not N bad messages:
            # marking every ID unreadable would skip them for good and look
            # healthy. Stay deferred, exactly as before v2.45l.
            raise failed[-1][1]
        for mid, error in failed:
            found += 1
            known.add(mid)
            log.warning("OTP-forward: one service message could not be decoded "
                        "(unknown_type=%s); it is kept in place - not forwarded, "
                        "not deleted", unknown_object_id(error) or "?")
        state["unreadable"] = sorted(known)[-MAX_UNREADABLE:]
        if found and not state["unreadable_since"]:
            state["unreadable_since"] = int(self.clock())
        return events, found

    async def poll_account(self, account):
        async with account.engine.lock:
            try:
                data = await _io(account.store.reload)
                target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
                if not self.enabled(data) or not target or not data.get("session_name"):
                    return
                state = forward_state(data)
            except (OSError, SafeError) as error:
                log.warning("OTP-forward state read deferred (%s); no values logged",
                            type(error).__name__)
                return
            now = int(self.clock())
            if state["retry_at"] > now:
                return
            try:
                lock_on = locked(data)
                adapter = await account.sessions.ensure()
                if not account.sessions.me or int(account.sessions.me.id) != target:
                    raise SafeError("OTP-forward session ID does not match this account.")
                if not state["initialized"]:
                    page = await asyncio.wait_for(adapter.service_messages(limit=1), RPC_TIMEOUT)
                    state.update(initialized=True,
                                 cursor=max((e.message_id for e in page), default=0),
                                 scan={}, pending=[], last_check=now, retry_at=0,
                                 error="", error_notified="")
                    await _io(self._save, account, state)
                    return  # Baseline only; never replay pre-enable history.
                scan = state["scan"]
                if state["unreadable"] and now - state["unreadable_since"] >= UNREADABLE_TTL:
                    # v2.45l: nothing stays quarantined forever. The normal
                    # paged read gets another chance; a message that is still
                    # undecodable is simply detected again.
                    state["unreadable"] = []
                for page_index in range(PAGES_PER_TICK):
                    offset = scan.get("offset", 0)
                    limit = FAST_PAGE if page_index == 0 and not offset else PAGE_SIZE
                    page, probed_top, complete = await self._read_page(adapter, state, offset, limit)
                    unique = {e.message_id: e for e in page
                              if e.message_id > 0 and (not offset or e.message_id < offset)
                              and e.message_id not in state["unreadable"]}
                    if page and not unique:
                        raise SafeError("OTP-forward history did not advance. No cursor was guessed.")
                    events = list(unique.values())
                    if not scan.get("high"):
                        scan["high"] = max((e.message_id for e in events), default=state["cursor"])
                    if probed_top > scan["high"]:
                        scan["high"] = probed_top
                    collected = scan.setdefault("ids", [])
                    otp_seen = list(state.get("otp_ids", []))
                    for e in events:
                        if state["cursor"] < e.message_id <= scan["high"] and not e.outgoing:
                            if e.message_id not in collected and len(collected) < MAX_SCAN_IDS:
                                collected.append(e.message_id)
                            if e.kind == "otp" and e.message_id not in otp_seen and len(otp_seen) < MAX_SCAN_IDS:
                                otp_seen.append(e.message_id)
                    state["otp_ids"] = otp_seen
                    done = (complete or not page or len(page) < limit
                            or any(e.message_id <= state["cursor"] for e in events))
                    if done:
                        new_ids = sorted(set(collected))
                        if new_ids:
                            # v2.45: remember when the newest 777000 message
                            # actually landed, for the owner dashboard.
                            state["last_msg_at"] = int(self.clock())
                        if lock_on and new_ids:
                            merged = list(state["pending"])
                            for mid in new_ids:
                                if mid not in merged:
                                    merged.append(mid)
                            if len(merged) > MAX_PENDING:
                                state["dropped"] += len(merged) - MAX_PENDING
                                merged = merged[-MAX_PENDING:]
                            state["pending"] = merged
                        elif new_ids:
                            # v2.47: the lock is OFF, so nothing is forwarded and
                            # nothing is deleted. These arrivals are HELD (never
                            # dropped) and join the queue when the lock is ON again.
                            merged = list(state["held"])
                            for mid in new_ids:
                                if mid not in merged and mid not in state["pending"]:
                                    merged.append(mid)
                            merged = sorted(set(merged))
                            if len(merged) > MAX_PENDING:
                                state["dropped"] += len(merged) - MAX_PENDING
                                merged = merged[-MAX_PENDING:]
                            state["held"] = merged
                        # A healthy read may clear a reported error, but the notified
                        # class stays: a still-failing flush must not re-notify every cycle.
                        self._clear_reported_error(state, now)
                        self._clear_unknown_type(state)
                        state.update(cursor=max(state["cursor"], scan.get("high", 0)),
                                     scan={}, last_check=now, retry_at=0)
                        await _io(self._save, account, state)  # Cursor AND queue durable before delivery.
                        return bool(lock_on and new_ids)
                    scan["offset"] = min(e.message_id for e in events)
                    self._clear_reported_error(state, now)
                    state.update(scan=scan, last_check=now, retry_at=0)
                    await _io(self._save, account, state)  # Restart resumes a long backlog page-by-page.
            except asyncio.CancelledError:
                raise
            except Exception as error:
                if isinstance(error, (TimeoutError, asyncio.TimeoutError, ConnectionError)):
                    await account.sessions.drop()  # v2.72: bounded, closes under the connect lock
                await self._defer(account, error)

    async def _poll_key(self, key):
        try:
            await self.poll_account(self.registry.get(key))
        except asyncio.CancelledError:
            raise
        except Exception as error:
            log.warning("OTP-forward account isolated (%s); no values logged", type(error).__name__)

    async def poll_all(self):
        if not self.enabled():
            return
        async def _budgeted(key):
            try:
                await asyncio.wait_for(self._poll_key(key), self.POLL_BUDGET)
            except asyncio.CancelledError:
                raise
            except asyncio.TimeoutError:
                log.warning("OTP-forward account poll exceeded its budget; it "
                            "stays skipped this pass; no values logged")
        await asyncio.gather(*(_budgeted(key) for key in self.registry.keys()))

    def has_pending(self) -> bool:
        if not self.enabled():
            return False
        for key in self.registry.keys():
            try:
                data = self.registry.get(key).store.reload()
                state = forward_state(data)
                if self.enabled(data) and (state["pending"] or
                                           (state["error"] and state["error"] != state["error_notified"]) or
                                           state["dropped"] != state["dropped_notified"] or
                                           not set(state["unreadable"]) <= set(state["unreadable_notified"]) or
                                           not set(state["kept"]) <= set(state["kept_notified"]) or
                                           (state["held"] and not state["held_notified"])):
                    return True
            except Exception:
                continue
        return False

    FLOOD_MAX_DELAY = 21600  # v2.45j: 6h cap (was 24h) - 4 quiet tries a day.
    SPAM_REMIND_AFTER = 86400  # v2.45k: one reminder a day into a spam hold.

    @classmethod
    def _flood_delay(cls, strikes: int) -> int:
        return min(900 * (2 ** (max(1, int(strikes)) - 1)), cls.FLOOD_MAX_DELAY)

    @staticmethod
    def _migrate_legacy_flood_hold(state, now) -> bool:
        """v2.45k: a state left behind by the OLD flood backoff (spam-limited,
        still waiting for its next automatic attempt) is put on the new hold
        instead of being retried. Returns True when the state was changed."""
        if state["spam_hold"] or not state["pending"] or state["fwd_retry_at"] <= now:
            return False
        reason = state["error"] or state["error_notified"]
        if state["flood_strikes"] < 1 or "flood" not in str(reason).lower():
            return False
        state["spam_hold"] = True
        state["spam_since"] = state["last_check"] or now
        state["spam_reason"] = str(reason)[:80]
        state["spam_reminded"] = False
        return True

    async def _spam_hold_reminder(self, account, app) -> bool:
        """One nudge per hold: how many messages wait and how to resume."""
        try:
            state = forward_state(await _io(account.store.reload))
            owner = int(self.controller.reload()["owner_id"])
            text = ("OTP FORWARDING STILL HELD\n" + account.label()
                    + "\n\nTelegram's spam-limit on this account is still on. "
                    + str(len(state["pending"])) + " official message(s) are waiting safely."
                    + "\nNothing is being forwarded or deleted for this account."
                    + "\n\nTry once: /otpfwd -> Retry now.")
            await app.bot.send_message(owner, text, disable_web_page_preview=True)
            state["spam_reminded"] = True
            await _io(self._save, account, state)
            return True
        except asyncio.CancelledError:
            raise
        except Exception as error:
            log.warning("Spam-hold reminder deferred (%s); no values logged", type(error).__name__)
            return False

    @staticmethod
    def _clear_reported_error(state, now) -> None:
        """A healthy read may clear an already-reported error - but NEVER while
        the forward queue is still paused behind it (v2.45j).

        A flood-limited account used to go completely silent here: the error
        was reported once, a later healthy poll wiped it, and the dashboard
        showed a full queue with no reason at all while its codes sat there
        for up to a day."""
        if not (state["error"] and state["error"] == state["error_notified"]):
            return
        if state["spam_hold"] or (state["pending"] and state["fwd_retry_at"] > now):
            return
        state["error"] = ""

    @staticmethod
    def _clear_unknown_type(state) -> None:
        """v2.55: a completed, healthy read means the last undecodable object is
        gone - it must not stay on the status screen for ever. A forward-side
        decode failure that is still open keeps its type ID."""
        if any("TypeNotFound" in str(value) for value in (state["error"], state["delivery_error"])):
            return
        state["unknown_type"] = ""
        state["unknown_type_at"] = 0

    @staticmethod
    def _heal(state):
        """Confirmed progress closes the incident without masking the next one.

        An already-reported error clears completely; an unreported one is kept
        so the owner still hears about it after the send.
        """
        if state["error"] and state["error"] == state["error_notified"]:
            state["error"] = state["error_notified"] = ""
        elif not state["error"]:
            state["error_notified"] = ""
        state["flood_strikes"] = 0  # Real progress: the ID is no longer limited.

    async def _sent(self, account, state, ids, now):
        """Confirmed forward: remove exactly these IDs, in order, with no gaps."""
        sent = set(ids)
        state["pending"] = [i for i in state["pending"] if i not in sent]
        state["otp_ids"] = [i for i in state.get("otp_ids", []) if i not in sent]
        state["forwarded"] += len(ids)
        self._heal(state)
        state.update(last_check=now, retry_at=0, fwd_retry_at=0)
        await _io(self._save, account, state)  # Queue shrinks only after a confirmed send.

    async def _drop(self, account, state, ids, now):
        """Telegram no longer has these messages; count them and keep moving."""
        gone = set(ids)
        state["pending"] = [i for i in state["pending"] if i not in gone]
        state["dropped"] += len(ids)
        self._heal(state)
        state.update(last_check=now, retry_at=0, fwd_retry_at=0)
        await _io(self._save, account, state)

    @staticmethod
    def _missing(name: str) -> bool:
        return any(token in name for token in
                   ("MessageIdInvalid", "MsgIdInvalid", "MessageIdsEmpty"))

    def _is_target_blocked(self, error) -> bool:
        """Either side blocked the other.

        v2.47: the old list held only bot-specific names that Telethon 1.46 does
        not even define, so a real block (YouBlockedUserError / UserIsBlockedError
        / UserBlockedError, Pyrogram USER_IS_BLOCKED / YOU_BLOCKED_USER) was never
        recognised and the queue just sat behind a cryptic error."""
        name = type(error).__name__.lower()
        return any(token in name for token in
                   ("userisblocked", "userbotblocked", "youblockeduser", "youblockedbot",
                    "userblocked"))

    async def _unblock_target(self, account, adapter, username, state, now):
        """A block stopped the forward: lift it once via this session, note it
        durably, tell the owner once, and keep the queue for the retry."""
        state["target_unblocked"] = state.get("target_unblocked", 0) + 1
        state["last_unblock_at"] = now
        await _io(self._save, account, state)
        if account.key not in self._unblock_notified:
            self._unblock_notified.add(account.key)
            try:
                label = account.label()
            except Exception:
                label = account.key
            try:
                await _io(account.store.queue,
                          "OTP FORWARDING - TARGET WAS BLOCKED\n" + label
                          + "\n\nA block between this account and the forward target stopped the "
                            "forward. The bot lifted the block through this account's own session and "
                            "retries; the message is still queued and nothing was lost. If you blocked "
                            "the target on purpose, turn this account's forwarding OFF in /otpfwd.")
            except (OSError, SafeError):
                pass
        lifted = await asyncio.wait_for(adapter.unblock_bot_target(username), RPC_TIMEOUT)
        log.info("Forward target was blocked for %s; unblock attempted (%s); queue kept",
                 account.key, bool(lifted))
        await asyncio.sleep(2)  # Give Telegram a moment to apply the change.

    def _flag(self, name: str) -> bool:
        return bool(self.controller.reload().get(name, True))

    def _schedule_otp_delete(self, account, adapter, username, target_ids, remove_chat=False):
        """v2.41: delete EVERY forwarded copy in the target chat after a short
        delay — login codes, password-reset notices, passkey alerts, every
        official service message type. Nothing stays behind in @tgidsel.

        v2.46: the chat itself is removed only AFTER the copies are verified
        gone, because a deleted dialog hides whatever the other side still has."""
        task = asyncio.create_task(self._auto_delete(account, adapter, username, target_ids, remove_chat),
                                   name="otp-forward-auto-delete")
        self._delete_tasks.add(task)
        task.add_done_callback(self._delete_tasks.discard)

    async def _purge_target(self, adapter, username, target_ids) -> int:
        """Delete the target copies for BOTH sides; return how many are left."""
        ids = [int(i) for i in target_ids]
        if not ids:
            return 0
        purge = getattr(adapter, "purge_target_messages", None)
        if callable(purge):
            left = await asyncio.wait_for(purge(username, ids), RPC_TIMEOUT)
            return len(left or [])
        await asyncio.wait_for(adapter.delete_target_messages(username, ids), RPC_TIMEOUT)
        return 0

    async def _auto_delete(self, account, adapter, username, target_ids, remove_chat=False):
        for attempt in range(1, self.RETRY_ATTEMPTS + 1):
            try:
                await asyncio.sleep(self.DELETE_AFTER if attempt == 1 else self.RETRY_DELAY)
                if not await self._lock_on(account) and not await self._wait_for_lock(account):
                    log.info("Forward-target cleanup skipped for %s: the protection lock stayed OFF; "
                             "the copy stays in the target chat", getattr(account, "key", "?"))
                    return
                # v2.72: use the profile's CURRENT client. The one captured when
                # this task was spawned may have been closed and replaced; a
                # request on the old client is a second connection on one auth key.
                adapter = await account.sessions.ensure()
                left = await self._purge_target(adapter, username, target_ids)
                if left:
                    # v2.46: Telegram kept a copy (or a "history cleared" marker)
                    # - never report a clean target chat that is not clean.
                    log.warning("Forward-target cleanup: Telegram kept %s copied message(s) "
                                "in the target chat", left)
                else:
                    log.info("Forwarded service-message copy deleted from the target chat; nothing stored")
                break
            except asyncio.CancelledError:
                raise
            except Exception as error:
                if attempt >= self.RETRY_ATTEMPTS:
                    log.warning("OTP copy auto-delete deferred for %s (%s); the copy stays in the target chat",
                                getattr(account, "key", "?"), type(error).__name__)
        if remove_chat:
            await self._auto_delete_chat(account, adapter, username)

    def _schedule_target_chat_delete(self, account, adapter, username):
        """Remove the forward-target chat itself, for BOTH sides, after a short delay."""
        task = asyncio.create_task(self._auto_delete_chat(account, adapter, username),
                                   name="otp-forward-chat-delete")
        self._delete_tasks.add(task)
        task.add_done_callback(self._delete_tasks.discard)

    async def _auto_delete_chat(self, account, adapter, username):
        for attempt in range(1, self.RETRY_ATTEMPTS + 1):
            try:
                await asyncio.sleep(self.DELETE_AFTER if attempt == 1 else self.RETRY_DELAY)
                if not await self._lock_on(account) and not await self._wait_for_lock(account):
                    log.info("Forward-target chat removal skipped for %s: the protection lock stayed OFF",
                             getattr(account, "key", "?"))
                    return
                adapter = await account.sessions.ensure()  # v2.72: the current client only
                await asyncio.wait_for(adapter.delete_target_chat(username), RPC_TIMEOUT)
                log.info("Forward-target chat removed from this account's chat list; "
                         "the owner's own chat is untouched")
                return
            except asyncio.CancelledError:
                raise
            except Exception as error:
                if attempt >= self.RETRY_ATTEMPTS:
                    log.warning("Forward-target chat removal deferred for %s (%s)",
                                getattr(account, "key", "?"), type(error).__name__)

    @staticmethod
    def _split_for_telegram(text: str, limit: int = 3800) -> list:
        """Split on lines so even a very long official text arrives in FULL."""
        chunks, current, size = [], [], 0
        for line in text.split("\n"):
            while len(line) > limit:
                if current:
                    chunks.append("\n".join(current))
                    current, size = [], 0
                chunks.append(line[:limit])
                line = line[limit:]
            if current and size + len(line) + 1 > limit:
                chunks.append("\n".join(current))
                current, size = [], 0
            current.append(line)
            size += len(line) + 1
        if current:
            chunks.append("\n".join(current))
        return chunks or [""]

    async def _owner_full_text(self, app, account, adapter, pairs, otp_src_ids=frozenset()):
        """Send the owner the FULL official message text — OTP or any other
        forwarded official message — transiently read and never stored."""
        try:
            texts = await asyncio.wait_for(
                adapter.fetch_service_texts([src for src, _tgt in pairs]), RPC_TIMEOUT)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            log.warning("Owner full-text fetch deferred (%s)", type(error).__name__)
            return
        try:
            data = await _io(account.store.reload)
            phone = re.sub(r"\D", "", str(data.get("owner_phone") or data.get("detected_phone") or ""))
            sources = {src for src, _tgt in pairs}
            lines = [("OTP MESSAGE (full text)" if sources <= otp_src_ids
                      else "FORWARDED MESSAGE (full text)"), account.label()]
            if 7 <= len(phone) <= 15:
                lines.append("Phone: +" + phone)
            lines.append("")
            for src_id, _tgt in pairs:
                text = (texts.get(src_id) or "").strip()
                lines.append(text if text else "(message " + str(src_id) + " had no readable text)")
            lines.append("")
            if sources & set(otp_src_ids):
                lines.append("OTP copies were deleted from the forward target after 3 seconds. "
                             "This chat copy stays; nothing is stored on disk.")
            else:
                lines.append("Copied to the forward target. This chat copy stays; "
                             "nothing is stored on disk.")
            full = "\n".join(lines)
            owner = int(self.controller.reload()["owner_id"])
            for part in self._split_for_telegram(full):
                await app.bot.send_message(owner, part)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            log.warning("Owner full-text delivery deferred (%s)", type(error).__name__)

    async def _drain(self, account, adapter, username, state, now):
        """Forward every pending ID immediately, oldest first, without gaps.

        Normal path: one forward call carries the whole queue. Only a
        deleted-message error splits the work so one dead ID cannot block
        or drop its healthy neighbours. Any other error pauses the queue.
        Returns (sent_pairs, otp_pairs): every delivered (source_id, target_id)
        pair in order plus its OTP subset — the caller handles the OTP
        auto-delete and the owner's full-text notice for all of them.
        """
        otp_pairs, sent_pairs = [], []
        unblocked = False  # v2.47: ONE unblock attempt per drain - never loop on a block.
        while state["pending"] and state["fwd_retry_at"] <= now and not state["spam_hold"]:
            batch = state["pending"][:BATCH]
            try:
                sent_ids = await asyncio.wait_for(
                    adapter.forward_service_messages(username, batch), RPC_TIMEOUT)
                if len(sent_ids) != len(batch):
                    raise SafeError("Telegram did not return every forwarded copy; the queue stays for a verified retry.")
                pairs = list(zip(batch, sent_ids))
                sent_pairs = sent_pairs + pairs
                otp_pairs = otp_pairs + [p for p in pairs if p[0] in state.get("otp_ids", [])]
            except asyncio.CancelledError:
                raise
            except Exception as error:
                if self._is_target_blocked(error) and not unblocked:
                    unblocked = True
                    try:
                        await self._unblock_target(account, adapter, username, state, now)
                        continue  # Retry this batch after unblocking.
                    except asyncio.CancelledError:
                        raise
                    except Exception as unblock_error:
                        state = forward_state(await _io(account.store.reload))
                        await self._defer(account, unblock_error, forward=True)
                        return otp_pairs, sent_pairs
                    # forward_state was reloaded inside the failure path only.
                if batch and (self._missing(type(error).__name__)
                              or (len(batch) > 1 and "TypeNotFound" in type(error).__name__)):
                    if len(batch) == 1:
                        await self._drop(account, state, batch, now)
                        continue
                    for mid in list(batch):  # Retry one by one; keep the healthy IDs.
                        try:
                            sent = await asyncio.wait_for(
                                adapter.forward_service_messages(username, [mid]), RPC_TIMEOUT)
                        except asyncio.CancelledError:
                            raise
                        except Exception as inner:
                            if self._missing(type(inner).__name__):
                                await self._drop(account, state, [mid], now)
                                continue
                            await self._defer(account, inner, forward=True)
                            return otp_pairs, sent_pairs
                        if len(sent):
                            sent_pairs.append((mid, sent[0]))
                            if mid in state.get("otp_ids", []):
                                otp_pairs.append((mid, sent[0]))
                        await self._sent(account, state, [mid], now)
                    continue
                await self._defer(account, error, forward=True)
                return otp_pairs, sent_pairs
            await self._sent(account, state, batch, now)
        return otp_pairs, sent_pairs

    async def _purge_service(self, adapter, ids, protect=()) -> list[int]:
        """Delete official-service messages for both sides; return what is left.

        ``protect`` = queued ids that were NOT forwarded yet: a history wipe
        takes everything up to the highest id, so it must never reach them.
        """
        ids = [int(i) for i in ids]
        if not ids:
            return []
        purge = getattr(adapter, "purge_service_messages", None)
        if callable(purge):
            left = await asyncio.wait_for(purge(ids, protect=list(protect)), RPC_TIMEOUT)
            return [int(i) for i in (left or [])]
        deleted = await asyncio.wait_for(adapter.delete_service_messages(ids), RPC_TIMEOUT)
        return [] if int(deleted or 0) >= len(ids) else list(ids)

    async def _sweep_service_chat(self, account):
        """v2.31: keep the service chat EMPTY while the protection lock is ON.

        Every handled message that is not queued for forwarding is deleted
        (queued ones are deleted by the confirmed-forward path after delivery)
        — Telegram's notices AND this account's own leftovers, such as the
        "history cleared" marker Telegram leaves when a delete empties the
        chat. Ids Telegram refuses to delete (official security notices) are
        remembered, reported once and not hammered again. The chat is muted
        and archived exactly once per account. Every step is best effort: a
        failure only logs and retries on a later sweep; forwarding, the queue
        and the owner notice are never touched.
        """
        now = int(self.clock())
        if self._sweep_at.get(account.key, 0) > now:
            return []
        self._sweep_at[account.key] = now + self.SERVICE_SWEEP_SECONDS
        state = forward_state(await _io(account.store.reload))
        if state["unreadable"]:
            # v2.45l: something in this chat could not be decoded, so it was
            # never queued or forwarded. Never delete what was not handled.
            return []
        if state["retry_at"] > now:
            # v2.34: the forward check is in retry backoff, so it has not yet
            # had its chance to queue this arrival. Deleting now could destroy
            # a message that was never forwarded. Try again after the backoff.
            return []
        kept = set(state["kept"])
        if kept and now - state["kept_at"] >= self.KEPT_RETRY_AFTER:
            kept = set()  # v2.46: Telegram may lift the protection; one quiet retry a day.
        try:
            adapter = await account.sessions.ensure()
            events = await asyncio.wait_for(adapter.service_messages(limit=50), RPC_TIMEOUT)
            # A long backlog scan keeps its collected IDs in scan["ids"] until
            # the scan completes; those arrivals are still waiting for their
            # forward and must survive the sweep exactly like queued ones.
            pending = set(state.get("pending", [])) | set(state.get("scan", {}).get("ids", []))
            held = set(state.get("held", []))
            # v2.47: never delete what was not handled. Ids above the cursor were
            # not seen by a completed forward check yet; held ids arrived while
            # the lock was OFF and are still waiting for it to return ON.
            ids = [e.message_id for e in events
                   if e.message_id not in pending and e.message_id not in kept
                   and e.message_id not in held and e.message_id <= state["cursor"]
                   and int(getattr(e, "date", 0)) <= now - self.SWEEP_MIN_AGE]
            kept_now = []
            if ids:
                if not await self._lock_on(account):
                    return []  # v2.47: the lock went OFF in the meantime - delete nothing.
                left = await self._purge_service(adapter, ids, protect=pending | held)
                if left:
                    # v2.47: only a NEW refusal is a warning. The once-a-day quiet
                    # retry of notices the owner already heard about is not an error.
                    fresh_kept = [i for i in left if i not in state["kept"]]
                    state["kept"] = sorted(set(state["kept"]) | set(left))[-MAX_KEPT:]
                    state["kept_at"] = now
                    await _io(self._save, account, state)
                    kept_now = list(left)
                    if fresh_kept:
                        log.warning("Service-chat sweep: Telegram kept %s official notice(s) in place "
                                    "for %s; they cannot be deleted and were already forwarded",
                                    len(left), getattr(account, "key", "?"))
                    else:
                        log.info("Service-chat sweep: Telegram still keeps %s already-reported "
                                 "notice(s) for %s; nothing new", len(left), getattr(account, "key", "?"))
            if not (await _io(account.store.reload)).get("service_chat_quieted"):
                await asyncio.wait_for(adapter.mute_service_chat(), RPC_TIMEOUT)
                await asyncio.wait_for(adapter.archive_service_chat(), RPC_TIMEOUT)
                account.store.update(service_chat_quieted=True)
            return kept_now
        except asyncio.CancelledError:
            raise
        except Exception as error:
            log.warning("Service-chat sweep deferred for %s (%s)",
                        getattr(account, "key", "?"), type(error).__name__)
            return []

    async def _cleanup_source(self, account, adapter, sent_pairs, state) -> None:
        """Delete the just-forwarded messages from THIS account's own service
        chat. v2.47: nothing is deleted once the lock is OFF; a failure here is
        warn-only and never touches the queue or the flags."""
        if not await self._lock_on(account):
            log.info("Service-chat source cleanup skipped for %s: the protection lock is OFF; "
                     "the messages stay in the service chat", getattr(account, "key", "?"))
            return
        try:
            left = await self._purge_service(
                adapter, [src for src, _tgt in sent_pairs],
                protect=set(state["pending"]) | set(state.get("scan", {}).get("ids", []))
                | set(state.get("held", [])))
            if left:
                # v2.46: official security notices Telegram does not let a user
                # delete; the sweep remembers them.
                log.info("Service-chat source cleanup: Telegram kept %s "
                         "official notice(s) in place", len(left))
        except asyncio.CancelledError:
            raise
        except Exception as cleanup_error:
            log.warning("Service-chat source cleanup deferred (%s)", type(cleanup_error).__name__)

    async def flush_account(self, account, app):
        from telegram import InlineKeyboardButton as Button, InlineKeyboardMarkup as Markup
        async with account.engine.lock:
            try:
                data = await _io(account.store.reload)
                if not self.enabled(data):
                    return
                state = forward_state(data)
            except (OSError, SafeError) as error:
                log.warning("OTP-forward flush read deferred (%s); no values logged",
                            type(error).__name__)
                return
            now = int(self.clock())
            if self._migrate_legacy_flood_hold(state, now):
                await _io(self._save, account, state)
            lock_on = await self._lock_on(account)  # v2.47: fresh - never act on a stale switch.
            if lock_on and self._release_held(state):
                await _io(self._save, account, state)
            if state["pending"] and state["fwd_retry_at"] <= now and not state["spam_hold"]:
                try:
                    if lock_on:
                        target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
                        adapter = await account.sessions.ensure()
                        if not account.sessions.me or int(account.sessions.me.id) != target:
                            raise SafeError("OTP-forward session ID does not match this account.")
                        username = forward_target(self.controller.reload())
                        otp_pairs, sent_pairs = await self._drain(account, adapter, username, state, now)
                        state = forward_state(await _io(account.store.reload))
                        if sent_pairs and self._flag("otp_owner_full_text"):
                            await self._owner_full_text(app, account, adapter, sent_pairs,
                                                        frozenset(src for src, _tgt in otp_pairs))
                        if sent_pairs and self._flag("otp_delete_source_after_forward"):
                            # v2.28: the handled message is deleted from THIS
                            # account's own service chat; a failure here is
                            # warn-only and never touches the queue or the flags.
                            # v2.47: skipped the moment the lock is OFF.
                            await self._cleanup_source(account, adapter, sent_pairs, state)
                        chat_cleanup = getattr(adapter, "delete_target_chat", None)
                        remove_chat = bool(sent_pairs and callable(chat_cleanup)
                                           and self._flag("otp_delete_target_chat_after_forward"))
                        if sent_pairs and self._flag("otp_delete_after_forward"):
                            # v2.41: the owner wants ZERO trace in the target chat,
                            # so every delivered copy is deleted, not just the OTP
                            # subset. v2.33/v2.46: a few seconds later the copies are
                            # deleted for both sides and only THEN the forward-target
                            # chat is removed from THIS account's own chat list — the
                            # owner's own chat and its history stay untouched.
                            self._schedule_otp_delete(account, adapter, username,
                                                      [tgt for _src, tgt in sent_pairs],
                                                      remove_chat=remove_chat)
                        elif remove_chat:
                            self._schedule_target_chat_delete(account, adapter, username)
                        if not (await _io(account.store.reload)).get("target_chat_quieted"):
                            # v2.42: whenever the target chat reappears (a new forward
                            # re-creates the dialog), it must sit ARCHIVED and MUTED so
                            # it never surfaces in the chat list or rings. Peer settings
                            # survive dialog removal, so once per account is enough.
                            mute_chat = getattr(adapter, "mute_chat", None)
                            archive_chat = getattr(adapter, "archive_chat", None)
                            if callable(mute_chat) and callable(archive_chat):
                                try:
                                    await asyncio.wait_for(mute_chat(username), RPC_TIMEOUT)
                                    await asyncio.wait_for(archive_chat(username), RPC_TIMEOUT)
                                    account.store.update(target_chat_quieted=True)
                                    log.info("Forward-target chat muted and archived; it stays in the archive")
                                except asyncio.CancelledError:
                                    raise
                                except Exception as quiet_error:
                                    log.warning("Forward-target chat quieting deferred (%s)",
                                                type(quiet_error).__name__)
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    if isinstance(error, (TimeoutError, asyncio.TimeoutError, ConnectionError)):
                        await account.sessions.drop()  # v2.72: bounded, closes under the connect lock
                    await self._defer(account, error, forward=True)
                    state = forward_state(await _io(account.store.reload))
            if state["spam_hold"] and not state["spam_reminded"] \
                    and now - state["spam_since"] >= self.SPAM_REMIND_AFTER:
                if await self._spam_hold_reminder(account, app):
                    state["spam_reminded"] = True
            # v2.54: a profile whose bot session was logged out has no chat to sweep.
            if data.get("session_name") and self._flag("service_auto_delete_when_locked") and await self._lock_on(account):
                # v2.31: while the protection lock is ON, the account's own
                # service chat stays empty and Telegram is muted+archived once.
                if await self._sweep_service_chat(account):
                    # v2.46: Telegram kept notices - the owner must be told.
                    state = forward_state(await _io(account.store.reload))
            if state["notify_retry_at"] > int(self.clock()):
                return
            fresh_unreadable = [i for i in state["unreadable"]
                                if i not in set(state["unreadable_notified"])]
            fresh_kept = [i for i in state["kept"] if i not in set(state["kept_notified"])]
            attention = bool((state["error"] and state["error"] != state["error_notified"]) or
                             state["dropped"] != state["dropped_notified"] or fresh_unreadable
                             or fresh_kept or (state["held"] and not state["held_notified"]))
            if not attention:
                return
            lines = ["OTP FORWARDING UPDATE", account.label()]
            phone = re.sub(r"\D", "", str(data.get("owner_phone") or data.get("detected_phone") or ""))
            if 7 <= len(phone) <= 15:
                lines.append("Phone: +" + phone)
            if state["error"] and state["error"] != state["error_notified"]:
                if state["spam_hold"]:
                    lines.append("Telegram spam-limit (" + (state["spam_reason"] or state["error"])
                                 + ") on THIS account's session.")
                    lines.append("Forwarding is HELD for this account: no further attempts are made "
                                 "automatically, so the session is not hammered.")
                    lines.append("The queue is saved locally — nothing was lost or deleted.")
                    lines.append("To try once: /otpfwd → Retry now. To keep it off: turn this account OFF below.")
                elif "flood" in state["error"].lower() or "wait" in state["error"].lower():
                    lines.append("Paused by a Telegram limit (" + state["error"] + ").")
                else:
                    lines.append("Forwarding paused (" + state["error"] + ").")
                # v2.47: what it means, in plain words. A spam hold never retries
                # by itself, so it gets no "it retries" hint.
                hint = "" if state["spam_hold"] else explain_error(state["error"])
                if hint:
                    lines.append(hint)
                later = max(state["retry_at"], state["fwd_retry_at"])
                if not state["spam_hold"] and later > int(self.clock()):
                    lines.append("Auto-retry no earlier than: " + stamp(later))
            if state["dropped"] != state["dropped_notified"]:
                lines.append("Messages dropped after the queue limit: " + str(state["dropped"]))
            if fresh_unreadable:
                # v2.45l: say exactly which service messages could not be read.
                lines.append("Service messages Telegram sent in a format this app cannot read yet "
                             "(kept in place - not forwarded, not deleted): "
                             + ", ".join(str(i) for i in fresh_unreadable[-10:]))
            if fresh_kept:
                # v2.46: the truth about leftovers - Telegram itself keeps these.
                lines.append("Telegram does not allow deleting these official notices in the "
                             "service chat (already forwarded to you; they stay in place): "
                             + ", ".join(str(i) for i in fresh_kept[-10:]))
            if state["held"] and not state["held_notified"]:
                lines.append("The protection lock was OFF, so " + str(len(state["held"]))
                             + " official message(s) that arrived were kept in place: "
                               "not forwarded, not deleted.")
                lines.append("They are forwarded automatically when the lock is ON again "
                             "(it returns ON by itself after the auto-relock timer, or with /lock).")
            lines.append("Official messages waiting: " + str(len(state["pending"])))
            lines.append("Forwarded total: " + str(state["forwarded"]))
            lines.append("No message text, codes or links are stored or shown.")
            keyboard = Markup([[Button("Open this account", callback_data="account:" + account.key),
                                Button("My IDs", callback_data="myids")]])
            try:
                await app.bot.send_message(int(self.controller.reload()["owner_id"]), "\n".join(lines),
                                           reply_markup=keyboard, disable_web_page_preview=True)
                state.update(error_notified=state["error"], dropped_notified=state["dropped"],
                             notify_retry_at=0, delivery_error="",
                             unreadable_notified=sorted(set(state["unreadable_notified"])
                                                        | set(state["unreadable"]))[-MAX_UNREADABLE:],
                             kept_notified=sorted(set(state["kept_notified"])
                                                  | set(state["kept"]))[-MAX_KEPT:],
                             held_notified=bool(state["held"]))
                await _io(self._save, account, state)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                await self._defer(account, error, delivery=True)

    async def flush_all(self, app):
        for key in self.registry.keys():
            try:
                await self.flush_account(self.registry.get(key), app)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("OTP-forward delivery isolated (%s)", type(error).__name__)

    def _dead_session_notice(self, account, error_class: str) -> None:
        """Tell the owner once per process that this account's session died.

        The session was revoked or logged out on Telegram's side; forwarding
        for this one account is paused until a fresh session file arrives."""
        if self._dead_notified.get(account.key) == error_class:
            return
        self._dead_notified[account.key] = error_class
        try:
            # v2.72: one notice per dead session, also across restarts.
            if str(account.store.reload().get("session_dead_notified_class") or "") == error_class:
                return
            label = account.label()
        except Exception:
            label = account.key
        why = ""
        if "duplicated" in error_class.lower():
            why = (" Telegram ended it because the same session was used from two connections at the same time. "
                   "That happens when one .session file is opened twice - for example uploaded here again while "
                   "the bot was already using it, or opened on another device or server. The old file cannot "
                   "be reused.")
        account.store.queue(
            "OTP FORWARDING PAUSED FOR THIS ACCOUNT\n" + label
            + "\n\nTelegram no longer accepts this account's session (" + error_class + ")." + why
            + " The bot has stopped using this session file. No OTP copy is lost: messages that arrive while "
            "the session is down are forwarded as soon as a fresh session is added with /addid or a new "
            ".session file. Forwarding for every other account continues.")
        try:
            account.store.update(session_dead_notified_class=error_class)
        except (OSError, SafeError):
            pass

    def _archive_interval(self, misses: int) -> int:
        """v2.66: seconds before the next folder check; longer after every miss."""
        return min(self.ARCHIVE_CHECK_SECONDS * (2 ** max(0, misses)), self.ARCHIVE_MAX_SECONDS)

    async def _rearchive_notice(self, account) -> None:
        """v2.66: tell the owner once per process that the OTP chat had left the archive.

        Only after the read-back confirms the chat is back in the archive."""
        if account.key in self._rearchive_notified:
            return
        self._rearchive_notified.add(account.key)
        try:
            label = account.label()
        except Exception:
            label = account.key
        try:
            await _io(account.store.queue,
                      "OTP CHAT ARCHIVED AGAIN\n" + label
                      + "\n\nThis account's official Telegram (777000) chat was found outside the archive and has "
                      "been put back. Keep-archived is ON, so this repeats automatically whenever the chat is "
                      "unarchived. No message was read, forwarded or deleted.")
        except (OSError, SafeError):
            pass

    async def _refused_notice(self, account, data) -> None:
        """v2.66.4: tell the owner once that Telegram does not move this account's
        official chat into the archive."""
        if data.get("service_chat_archive_refused_notified"):
            return
        try:
            label = account.label()
        except Exception:
            label = account.key
        hours = max(1, int(self.ARCHIVE_RETRY_SECONDS) // 3600)
        try:
            await _io(account.store.update, service_chat_archive_refused_notified=True)
            await _io(account.store.queue,
                      "OTP CHAT STAYS IN THE MAIN LIST\n" + label
                      + "\n\nTelegram did not move this account's official Telegram (777000) chat into the "
                      "archive: its answer to the archive request names no folder change. The chat stays in "
                      "the main chat list. Keep-archived is ON, so the bot keeps the chat muted, marks it "
                      "read and asks Telegram again every " + str(hours) + " hours. No message text was "
                      "read, nothing was forwarded or deleted.")
        except (OSError, SafeError):
            pass

    async def keep_service_chat_archived(self, account, *, force: bool = False) -> dict:
        """v2.66: the owner's per-account switch "keep the OTP chat archived".

        While the switch is ON, this account's own official service chat
        (777000) is checked at most once per ARCHIVE_CHECK_SECONDS: Telegram's
        folder for that dialog is read (no message body), and when the chat is
        found in the main chat list it is muted (once) and archived again.
        v2.66.4: when Telegram's own answer to the archive request names no
        folder change, the chat is reported as "refused" (it stays in the main
        list), it is kept read, no new request goes out for
        ARCHIVE_RETRY_SECONDS and the owner is told once. Nothing else is
        touched: no message text is read, nothing is forwarded or deleted, no
        other chat, no other account.

        Returns small metadata only. An ordinary failure (dead session, flood
        wait, full disk) is recorded and never raised, so it can never stop the
        forwarder.
        """
        out = {"checked": False, "state": "", "action": "", "error": ""}
        now = int(self.clock())
        try:
            data = await _io(account.store.reload)
        except (OSError, SafeError) as error:
            out["error"] = type(error).__name__[:80]
            return out
        if not data.get("service_chat_keep_archived") or not data.get("session_name"):
            return out
        if not force and self._archive_at.get(account.key, 0) > now:
            return out
        misses = self._archive_backoff.get(account.key, 0)
        self._archive_at[account.key] = now + self._archive_interval(misses)
        target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
        refused_at = data.get("service_chat_archive_refused_at")
        refused_at = refused_at if isinstance(refused_at, int) and not isinstance(refused_at, bool) else 0
        refusal_holds = refused_at > 0 and abs(now - refused_at) < self.ARCHIVE_RETRY_SECONDS

        async def folder(adapter):
            """The chat's folder, plus the row facts when the adapter can read them."""
            facts_fn = getattr(adapter, "service_chat_folder_facts", None)
            if callable(facts_fn):
                facts = await asyncio.wait_for(facts_fn(), RPC_TIMEOUT)
                return folder_word(facts), _facts_line(facts), facts
            return await asyncio.wait_for(adapter.service_chat_archived(), RPC_TIMEOUT), "", {}

        async def archive(adapter) -> str:
            """Ask Telegram to archive the chat; "1" when its answer names the move."""
            moved = await asyncio.wait_for(adapter.archive_service_chat(), RPC_TIMEOUT)
            return "0" if moved is False else "1"

        try:
            async with account.engine.lock:
                adapter = await account.sessions.ensure()
                me = account.sessions.me
                if not target or not me or int(getattr(me, "id", 0) or 0) != target:
                    raise SafeError("The session ID does not match this account.")
                state, detail, facts = await folder(adapter)
                action = "none"
                applied = ""
                requested = False
                read_done = False
                read = getattr(adapter, "read_service_chat", None)
                if state is False:
                    # In the main chat list: keep it quiet, and archive it again when allowed.
                    if not data.get("service_chat_quieted"):
                        await asyncio.wait_for(adapter.mute_service_chat(), RPC_TIMEOUT)
                    if refusal_holds and not force:
                        # Telegram already refused to move this chat: no new request.
                        applied = "0"
                        action = "refused"
                    else:
                        requested = True
                        applied = await archive(adapter)
                        await asyncio.sleep(self.ARCHIVE_SETTLE_SECONDS)
                        state, detail, facts = await folder(adapter)
                        if state is False and applied == "1" and callable(read) and facts.get("unread"):
                            # Telegram named the move but an unread chat stayed:
                            # read it once (no body is read) and ask again.
                            await asyncio.wait_for(read(), RPC_TIMEOUT)
                            read_done = True
                            applied = await archive(adapter)
                            await asyncio.sleep(self.ARCHIVE_SETTLE_SECONDS)
                            state, detail, facts = await folder(adapter)
                        action = "refused" if (state is False and applied == "0") else "archived"
                    if action == "refused" and callable(read) and facts.get("unread"):
                        # A chat that stays in the main list shows no unread badge
                        # (no message text is read, nothing is sent or deleted).
                        await asyncio.wait_for(read(), RPC_TIMEOUT)
                        read_done = True
                    detail = (detail + " applied=" + applied + (" read=1" if read_done else ""))[:160]
                if action == "refused":
                    self._archive_backoff[account.key] = 0
                    self._archive_at[account.key] = now + self.ARCHIVE_REFUSED_SECONDS
                else:
                    # Telegram accepted the request but still shows the main list:
                    # report it as it is and wait longer before the next attempt.
                    self._archive_backoff[account.key] = (min(misses + 1, 8)
                                                          if state is False and action == "archived" else 0)
                    self._archive_at[account.key] = now + self._archive_interval(self._archive_backoff[account.key])
                word = "archived" if state is True else ("main" if state is False else "absent")
                changes = {"service_chat_archive_state": word,
                           "service_chat_archive_checked_at": now,
                           "service_chat_archive_detail": detail,
                           "service_chat_archive_error": ""}
                if action == "refused" and requested:
                    changes["service_chat_archive_refused_at"] = now
                elif state is True:
                    changes["service_chat_archive_refused_at"] = 0
                if action == "archived":
                    count = data.get("service_chat_rearchived_count")
                    count = count if isinstance(count, int) and not isinstance(count, bool) and count >= 0 else 0
                    changes["service_chat_rearchived_at"] = now
                    changes["service_chat_rearchived_count"] = count + 1
                    if not data.get("service_chat_quieted"):
                        changes["service_chat_quieted"] = True
                await _io(account.store.update, **changes)
                out.update(checked=True, state=word, action=action)
                if action == "archived" and state is True:
                    log.info("Service chat was outside the archive for %s; it has been archived again",
                             getattr(account, "key", "?"))
                    await self._rearchive_notice(account)
                elif action == "refused":
                    if requested and now - self._archive_log_at.get(account.key, 0) >= 900:
                        self._archive_log_at[account.key] = now
                        log.info("Telegram did not archive the service chat of %s (its answer names no folder "
                                 "change); the chat stays muted and is kept read", getattr(account, "key", "?"))
                    await self._refused_notice(account, data)
                elif action == "archived":
                    if now - self._archive_log_at.get(account.key, 0) >= 900:
                        self._archive_log_at[account.key] = now
                        log.warning("Service chat of %s is still in the main chat list after an archive "
                                    "request; the next attempt waits longer", getattr(account, "key", "?"))
        except asyncio.CancelledError:
            raise
        except Exception as error:
            name = str(getattr(error, "dead_class", "") or type(error).__name__)[:80]  # v2.72
            out.update(state="error", error=name)
            try:
                await _io(account.store.update, service_chat_archive_state="error",
                          service_chat_archive_checked_at=now, service_chat_archive_error=name)
            except (OSError, SafeError):
                pass
            if now - self._archive_log_at.get(account.key, 0) >= 900:
                self._archive_log_at[account.key] = now
                log.warning("Keep-archived check deferred for %s (%s); no values logged",
                            getattr(account, "key", "?"), name)
        return out

    async def _account_worker(self, key, app):
        while key in self.registry.keys():
            started = asyncio.get_running_loop().time()
            # v2.45h: publish the CURRENT cycle start to the supervisor. The
            # reaper used to age a worker from its spawn time, so every healthy
            # forever-looping worker was cancelled every MAX_CYCLE_SECONDS and
            # the supervisor then died on the cancelled task (see below).
            times = getattr(self, "_cycle_times", None)
            if times is not None:
                times[key] = started
            account = None
            token = None
            try:
                account = self.registry.get(key)
                # Mark this worker, not just a boolean: an abandoned/reaped
                # older worker must never clear a newer worker's priority.
                token = object()
                account.engine.forwarding_token = token
                # v2.40: every step has a hard budget. A hanging RPC, connect or
                # lock wait can delay one cycle but can never freeze the worker.
                seen = await asyncio.wait_for(self.poll_account(account), self.POLL_BUDGET)
                await asyncio.wait_for(self.flush_account(account, app), self.FLUSH_BUDGET)
                # v2.66: independent of forwarding, the queue and the lock.
                await asyncio.wait_for(self.keep_service_chat_archived(account), self.ARCHIVE_BUDGET)
                if seen and self.on_login:
                    await asyncio.wait_for(self.on_login(account), self.ON_LOGIN_TIMEOUT)
            except asyncio.CancelledError:
                raise
            except asyncio.TimeoutError:
                log.warning("OTP-forward account cycle exceeded its budget; the next "
                            "cycle retries; no values logged")
                if account is not None:
                    # A cancelled mid-flight RPC can leave the client socket half-open
                    # while is_connected() still reports True. Drop it so the next
                    # cycle reconnects cleanly instead of timing out repeatedly.
                    await account.sessions.drop()  # v2.72: bounded, closes under the connect lock
            except Exception as error:
                # v2.72: a quarantined key (SessionQuarantined) names Telegram's own class.
                error_class = str(getattr(error, "dead_class", "") or type(error).__name__)
                if (session_is_dead(error) or error_class in self.DEAD_SESSION_CLASSES) and account is not None:
                    self._dead_session_notice(account, error_class)
                    log.warning("OTP-forward paused for one account (%s); no values logged",
                                error_class)
                else:
                    log.warning("OTP-forward account worker deferred (%s); no values logged",
                                error_class)
            finally:
                if (account is not None and token is not None
                        and getattr(account.engine, "forwarding_token", None) is token):
                    account.engine.forwarding_token = None
            # A slow/revoked account cannot delay another account's loop.
            elapsed = asyncio.get_running_loop().time() - started
            await asyncio.sleep(max(1, INTERVAL - elapsed))

    def _reap_stuck(self, tasks, spawn_times):
        """v2.40: cancel a per-account worker stuck longer than MAX_CYCLE_SECONDS.

        v2.44: a worker inside an uninterruptible syscall (NFS D-state) never
        acknowledges the cancel, so it never reaches done() and the old respawn
        rule waited forever — every account whose worker was reaped once stayed
        silent until a restart. After a second full budget the zombie is
        abandoned instead: it is dropped from the task dict (the kernel reaps
        it whenever its syscall returns) and the supervisor's spawn pass below
        starts a fresh worker for the account. The per-account engine lock and
        the per-step budgets keep any overlap from racing on real work."""
        now = asyncio.get_running_loop().time()
        for key, task in list(tasks.items()):
            if task.done():
                continue
            age = now - spawn_times.get(key, now)
            if age <= self.MAX_CYCLE_SECONDS:
                continue
            if age <= self.MAX_CYCLE_SECONDS * 2:
                if task.cancelling() == 0:
                    task.add_done_callback(lambda t: t.cancelled() or t.exception())
                    task.cancel()
            else:
                tasks.pop(key, None)
                spawn_times.pop(key, None)
                log.warning("OTP-forward stuck worker abandoned; a fresh worker "
                            "takes over; the old one is left to the kernel")

    def _touch_fwd_heartbeat(self, hb):
        """v2.44.1: external forwarder-liveness stamp for the host watchdog.

        The bot-wide .heartbeat keeps beating while only the forwarder is
        frozen, so the watchdog cannot see that failure mode. This file is
        touched by the forwarder supervisor itself; its staleness means the
        forwarder stopped polling. Atomic replace: NFS readers never see a
        half-written stamp."""
        import os
        tmp = hb.parent / ".otp_heartbeat.tmp"
        tmp.write_text(str(int(self.clock())))
        os.replace(tmp, hb)

    async def worker(self, app):
        tasks = {}
        spawn_times = {}
        self._cycle_times = spawn_times  # v2.45h: workers publish each cycle start here
        hb_passes = 0
        try:
            while True:
                try:
                    keys = set(self.registry.keys())
                    removed = [tasks.pop(key) for key in set(tasks) - keys]
                    if removed:
                        # v2.43: a reaped task can be stuck in an uninterruptible
                        # syscall (NFS D-state) and never acknowledge cancel —
                        # gathering on it unbounded would freeze the whole
                        # supervisor silently. Bound it and move on; the kernel
                        # reaps the zombie whenever the syscall returns.
                        try:
                            await asyncio.wait_for(
                                asyncio.gather(*removed, return_exceptions=True), 30)
                        except asyncio.TimeoutError:
                            log.warning("OTP-forward reap gather timed out; zombie "
                                        "left to the kernel; supervisor continues")
                        except asyncio.CancelledError:
                            raise
                    self._reap_stuck(tasks, spawn_times)
                    for key in keys:
                        if key not in tasks or tasks[key].done():
                            if key in tasks and not tasks[key].cancelled():
                                # v2.45h: .exception() on a CANCELLED task raises
                                # CancelledError (BaseException) — it escaped both
                                # except-clauses and killed this supervisor in
                                # silence: forwarding stopped with no error at all.
                                try:
                                    tasks[key].exception()  # Retrieve an isolated failure, never its text.
                                except BaseException:
                                    pass
                            spawn_times[key] = asyncio.get_running_loop().time()
                            tasks[key] = asyncio.create_task(self._account_worker(key, app),
                                                             name="otp-forward-account")
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    log.warning("OTP-forward supervisor deferred (%s); no values logged",
                                type(error).__name__)
                hb_passes += 1
                if hb_passes == 1 or hb_passes % self.FWD_HB_EVERY == 0:
                    # v2.44.2: the await itself must be bounded — one D-state
                    # executor thread otherwise hangs this loop forever and the
                    # stamp silently stops (freeze #4, 14:05 UTC). A timed-out
                    # touch leaves the stamp stale ON PURPOSE: that is exactly
                    # the signal the watchdog restarts on.
                    try:
                        await asyncio.wait_for(
                            asyncio.to_thread(self._touch_fwd_heartbeat,
                                              self.controller.root / ".otp_heartbeat"), 15)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        pass  # A missing stamp may over-trigger the watchdog once; never worth crashing the supervisor.
                await asyncio.sleep(DISCOVERY_INTERVAL)  # Discover new imports without changing recovery scheduling.
        finally:
            for task in tasks.values():
                task.cancel()
            await asyncio.gather(*tasks.values(), return_exceptions=True)


def otp_screen(registry, controller, *, key=None, page=0):
    """Metadata-only per-account forwarding switches. No session RPC is made here."""
    from telegram import InlineKeyboardButton as Button, InlineKeyboardMarkup as Markup
    master = bool(controller.reload().get(ENABLED_KEY, True))
    keys = [registry.get(key).key] if key is not None else registry.keys()
    pages = max(1, (len(keys) + 4) // 5)
    page = max(0, min(int(page), pages - 1))
    lines = ["OTP FORWARDING",
             "All-account switch: " + ("ON" if master else "OFF"),
             "While an account's protection lock is ON, its own session forwards new official Telegram (777000) messages to the saved target.",
             "A spam-limited (PeerFlood) account is HELD automatically: no forwarding attempt is made and the queue stays saved locally. Resume it with Retry now.", ""]
    rows = []
    for account_key in keys[page * 5:page * 5 + 5]:
        try:
            account = registry.get(account_key)
            data = account.store.reload()  # v2.45: rare read-only diag screen stays synchronous.
            try:
                state = forward_state(data)
                stats = ("Pending: " + str(len(state["pending"])) + " | Forwarded: " + str(state["forwarded"])
                         + " | Dropped: " + str(state["dropped"]))
                if int(state.get("target_unblocked") or 0):
                    stats += " | Auto-unblocks: " + str(state["target_unblocked"])
                if state.get("held"):
                    stats += " | Held (lock was OFF): " + str(len(state["held"]))
                if state["error"]:
                    stats += " | Last pause: " + state["error"]
                if state["unknown_type"]:
                    stats += " | Last undecodable object: " + state["unknown_type"]
                if state["spam_hold"]:
                    stats += " | SPAM HOLD (no forwarding)"
            except SafeError:
                stats = "State needs attention"
            on = bool(data.get(ENABLED_KEY, True))
            lines += [account.label(),
                      "Forwarding: " + ("ON" if (on and master) else "OFF — paused by owner"),
                      stats, ""]
            row = [Button(("Turn OFF: " if on else "Turn ON: ") + str(data.get("label") or "Account")[:30],
                          callback_data=f"acct:{account_key}:otpfwd_{'off' if on else 'on'}")]
            try:
                now_ts = int(time.time())
                paused = bool(state["error"] or state["retry_at"] > now_ts
                              or state["fwd_retry_at"] > now_ts or state["spam_hold"])
                if on and paused:
                    row.append(Button("Retry now", callback_data=f"acct:{account_key}:otpfwd_retry"))
                row.append(Button("Spam hold: ON" if state["spam_hold"] else "Spam hold: OFF",
                                  callback_data=f"acct:{account_key}:otpfwd_hold"))
            except Exception:
                pass
            rows.append(row)
        except SafeError:
            lines += ["Profile unavailable — its other saved jobs were not changed.", ""]
    nav = []
    if page:
        nav.append(Button("Previous", callback_data=f"otpfwd:page:{page - 1}"))
    if page + 1 < pages:
        nav.append(Button("Next", callback_data=f"otpfwd:page:{page + 1}"))
    if nav:
        rows.append(nav)
    rows += [[Button("Enable all accounts", callback_data="otpfwd:all_on"),
              Button("Pause all accounts", callback_data="otpfwd:all_off")],
             [Button("Retry all paused", callback_data="otpfwd:retry_all")],
             [Button("Refresh", callback_data=(f"acct:{key}:otpfwd" if key else f"otpfwd:page:{page}")),
              Button("My IDs", callback_data="myids")],
             [Button("Protection lock", callback_data="protection")]]
    lines.append("If either side ever blocks the other, forwarding lifts the block once through that account's own session and retries — the counter above shows how often it happened.")
    lines.append("While an account's lock is OFF nothing is forwarded and nothing is deleted; messages that arrive are held and forwarded when the lock is ON again.")
    lines.append("Retry all paused skips spam-held accounts: those need the per-account Retry now.")
    lines.append("Changing these switches never touches saved reset jobs, sessions or the protection lock.")
    return "\n".join(lines), Markup(rows)
