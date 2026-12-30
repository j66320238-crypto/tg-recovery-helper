"""One-shot, owner-authorised checks for a profile, read once per boot.

`OWNER_OPS_ONCE` holds one JSON object:

    {"id": "v256-a",
     "ops": [{"op": "probe", "keys": ["<profile key>"]},
             {"op": "try_universal", "key": "<profile key>", "password": "<2FA password>"},
             {"op": "try_universal", "tail": "1234", "password": "<2FA password>"}]}

`probe` is read-only: it connects the profile's own session and reports
booleans, counts, timestamps, the last four phone digits and error classes
(never a full phone number, ID, message, code or device description).
`clear_service_chat` empties the profile's official service chat (777000) and
removes that chat from the account's list; only messages the forwarder has
already handled are deleted, and nothing else (no logout, no password, no other
chat, no other account) is touched. The profile is named by its exact key.
`premium_info` is read-only: it reports whether the profile has Telegram
Premium, Telegram's own premium status line and the subscription period options
(the `current` one marks the active plan). Nothing is bought, changed or
started, and the profile is named by its exact key.
`boost_survey` is read-only: for every profile it reports the Premium flag,
the boost slots and where they are. `boost_chat` boosts ONE chat named by its
link (t.me/+invite, t.me/joinchat/..., t.me/boost/name or @name) with every
profile: join -> boost -> leave, never removing an account that was already a
member; `move: true` also shifts slots that are still on another chat (the
owner's word), and `leave_keys: [exact profile keys]` allows exactly those
accounts to leave the target even when they were already members. Both run
beside the workers and write their result into this id's record when they
finish (`pending` turns false).
`premium_all` is read-only and covers EVERY profile: the premium flag,
Telegram's own status line, the current plan and the expiry date of the
account's boost slots. It runs beside the workers and writes one row per
profile into this id's record when it finishes (`pending` turns false).
`detach_shared_session` (v2.72) deletes the SHARED (@local/) session file that
the old auto-attach put on a profile whose own bot session was logged out on the
owner's order, and detaches it. It makes NO Telegram request and touches no
other file; it refuses unless the profile is in exactly that state and no other
profile points at the same file.
`reset_report` is read-only and makes NO Telegram request: it reads the saved
reset state of every profile folder on the disk (the roster first, then
profiles that were removed from the bot, marked `in_roster: false`) and the
reset monitor's own record - status words, timestamps, the last four digits of
the saved number and of the Telegram id, error classes and the short reset
event history. No session is opened and nothing is changed.
`login_email_temp` changes the LOGIN email of the profiles named by their exact
keys to a NEW disposable mailbox: the bot creates the mailbox, asks Telegram to
email the verification code there, reads the code once, confirms it and then
reads the login-email status back. Only the login email changes - no 2FA
password, no 2FA recovery email, no session, no other account. An account
without a login email is refused by Telegram's own status and reported as
unchanged, and a confirmation the status does not show is never called success.
It runs beside the workers and writes one row per profile into this id's record
when it finishes (`pending` turns false).
`tempmail_probe` is read-only and touches no account and no Telegram: for every
disposable-mailbox provider the bot knows it reports whether the service answers
from this host and a short fixed detail (its current domains, or the service's
own reason). It runs beside the workers and writes one row per provider into
this id's record.
`try_universal` checks ONE password against the profile's current 2FA password
(read-only) and saves it as the encrypted universal password only when
Telegram confirms it. The profile is named by its key or by the last four
digits of its saved phone number (`tail`); with `tail` the live session must
report the same last four digits, and an ambiguous or unknown tail is refused
before any password is sent.
`archive_always` turns the per-account switch "keep this account's own official
service (OTP) chat archived at all times" ON or OFF for the profiles named by
their exact keys (`on` defaults to true) and, when ON, performs one immediate
folder check, so the record shows what Telegram reports right now. While the
switch is ON the forwarder archives that chat again whenever it finds it back
in the main chat list. No message is read, forwarded or deleted; no other chat
and no other account is touched.
`archive_probe` is read-only: for the profiles named by their exact keys it
reports where the account's own service (OTP) chat sits right now - the dialog
row's folder, pinned and unread flags (count, mentions, manual "unread" mark),
whether it is muted, whether the chat appears in the main or the archive
folder listing, and whether this account has an access hash for the service
user (a yes/no, never the value). No message body is read and nothing is
changed.
`reset_start` starts a password reset for ONE profile named by its exact key
that is NOT running at Telegram, with `"confirm": true` and the SAVED universal
password only (no password is ever read from the environment, shown or logged).
It acts only when a read-only audit proves the saved job is stale - Telegram
has no active reset while 2FA is still ON (it was cancelled outside the bot) -
or when no job is waiting; the stale job is then closed with the engine's own
cancel and a new reset is requested. An active reset, a cooldown, 2FA OFF or an
account that cannot be read is reported and left exactly as it was.
`change_phone_status` is read-only: for ONE profile named by its exact key it
reports whether a number change is possible right now (live session, the
session's age against Telegram's 24-hour minimum, 2FA on/off, whether a
universal password is saved) and what is pending. `change_phone_request` asks
Telegram to send the confirmation code to a NEW number
(`"phone": "+<country><number>", "confirm": true`); the number itself is NOT
changed by this step. `change_phone_confirm` confirms that code
(`"code": "<digits>"`) - the only step that changes the number - and then saves
the number Telegram reports. `change_phone_resend` asks Telegram to send a
pending code again (`"confirm": true`) the way the official app does, when the
first delivery went to the Telegram app on the account's other devices instead
of the new number. `change_phone_cancel` drops a pending code request
without any Telegram request. The code is delivered to the NEW number only. When
the account has a 2FA cloud password Telegram demands it at the request step;
the bot then checks the SAVED universal password (`"use_saved_password": false`
forbids that) - there is no way around the password.

Every op is recorded under its `id` in the controller state, so the same env
value on a later boot can never repeat a password attempt. The password is
never written to state, logs or notices.
"""
from __future__ import annotations

import asyncio
import datetime
import json
import logging
import os
import re
import time

from accounts import PROFILE_KEY
from login_guard import guard_state
from phone_change import (cancel_pending as _phone_cancel, confirm_code as _phone_confirm,
                          request_code as _phone_request, resend_code as _phone_resend,
                          status as _phone_status)
from sessions import call_once, folder_word, phone_digits
from storage import SafeError

log = logging.getLogger(__name__)

ENV_KEY = "OWNER_OPS_ONCE"
STATE_KEY = "owner_ops_once"
MAX_IDS = 20
MAX_OPS = 10
MAX_KEYS = 10
_ID = re.compile(r"[A-Za-z0-9_.-]{1,40}\Z")
_KEY = re.compile(r"(?:main|[a-f0-9]{12})\Z")
_PASSWORD_MAX = 128
_TASKS: set = set()  # deferred one-shot jobs (kept referenced so they are never collected)
_BOOST_TASKS: set = set()  # v2.62: boost runs in progress (owner command or one-shot)


def _class(error) -> str:
    if isinstance(error, SafeError) and "not logged in" in str(error).lower():
        return "SessionNotLoggedIn"  # v2.66.5: the real reason, not the wrapper class
    return type(error).__name__[:80]


def _one_line(text, limit: int = 200) -> str:
    """A server status line as ONE bounded line (no newlines, no long text)."""
    return " ".join(str(text or "").split())[:limit]


async def _probe(rt, key: str) -> dict:
    out = {"op": "probe", "key": key, "ok": False}
    try:
        account = rt.registry.get(key)
    except Exception as error:
        out["error"] = _class(error)
        return out
    try:
        data = account.store.reload()
        out.update(session=bool(data.get("session_name")), library=str(data.get("library") or ""),
                   registered=bool(data.get("registered")),
                   reset_status=str(data.get("reset_status") or ""), phase=str(data.get("phase") or ""),
                   last_error_code=str(data.get("last_error_code") or "")[:80],
                   has_pending_password=bool(data.get("pending_new_password")),
                   password_apply=str(data.get("password_apply_status") or ""),
                   lock=bool(data.get("protection_lock_enabled", True)))
        forward = data.get("otp_forward_state") or {}
        if isinstance(forward, dict):
            out.update(fwd_error=str(forward.get("error") or "")[:80],
                       spam_hold=bool(forward.get("spam_hold")),
                       fwd_enabled=bool(data.get("otp_forward_enabled", True)))
        try:
            guard = guard_state(data)
            out.update(guard_error=str(guard["error"]), guard_retry_at=int(guard["retry_at"]),
                       guard_initialized=bool(guard["initialized"]), guard_armed_at=int(guard["armed_at"]),
                       guard_other_devices=int(guard["other_devices"]))
        except SafeError:
            out["guard_error"] = "InvalidState"
        async with account.engine.lock:
            adapter = await asyncio.wait_for(account.sessions.ensure(), 90)
            me = account.sessions.me
            out["me_ok"] = bool(me)
            # v2.69.1: the copy cached at connect time is stale after a number change made in
            # the official app, so read the account again (read-only users.getUsers).
            out["phone_live"] = False
            try:
                fresh = await asyncio.wait_for(adapter.client.get_me(), 30)
                if fresh is not None and int(getattr(fresh, "id", 0) or 0) == int(getattr(me, "id", 0) or 0):
                    me = account.sessions.me = fresh
                    out["phone_live"] = True
            except asyncio.CancelledError:
                raise
            except Exception as error:
                out["phone_live_error"] = _class(error)
            out["phone_tail"] = phone_digits(str(getattr(me, "phone", "") or ""))[-4:] if me else ""
            target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
            out["id_match"] = bool(target and me and int(me.id) == target)
            info = await asyncio.wait_for(adapter.info(), 40)
            out.update(has_password=bool(info.has_password), has_recovery=bool(info.has_recovery),
                       pending_reset_date=int(info.pending_reset_date or 0),
                       recovery_email_unconfirmed=bool(info.recovery_email_unconfirmed),
                       login_email_supported=bool(info.login_email_supported))
            sessions = await asyncio.wait_for(adapter.authorizations(), 40)
            others = [item for item in sessions if not getattr(item, "current", False)]
            current = next((item for item in sessions if getattr(item, "current", False)), None)
            now = int(time.time())
            created = int(getattr(current, "created_at", 0) or 0) if current else 0
            out.update(other_devices=len(others), current_created_at=created,
                       current_age_s=max(0, now - created) if created else 0)
        out["ok"] = True
    except asyncio.CancelledError:
        raise
    except Exception as error:
        out["error"] = _class(error)
    return out


async def _clear_service_chat(rt, key: str) -> dict:
    """v2.57 one-shot: empty the official service chat (777000) of ONE profile
    and remove that chat from the account's list.

    Only messages the forwarder has already handled are deleted (ids up to its
    cursor that are not queued, held or mid-scan), so an arrival that was not
    forwarded yet is never destroyed. Nothing else is touched: no logout, no
    password, no other chat, no other account."""
    out = {"op": "clear_service_chat", "key": key, "ok": False}
    if not _KEY.fullmatch(key):
        out["error"] = "InvalidKey"  # never fall back to whichever account is selected
        return out
    try:
        account = rt.registry.get(key)
    except Exception as error:
        out["error"] = _class(error)
        return out
    try:
        async with account.engine.lock:  # this account's forwarder waits; every other account is free
            data = account.store.reload()
            if not data.get("session_name"):
                out["error"] = "NoSession"
                return out
            forward = data.get("otp_forward_state")
            forward = forward if isinstance(forward, dict) else {}
            if forward.get("unreadable"):
                out["error"] = "UnreadableChat"  # never delete what could not be read
                return out
            scan = forward.get("scan") if isinstance(forward.get("scan"), dict) else {}
            protect = set()
            for value in (forward.get("pending"), forward.get("held"), scan.get("ids")):
                if isinstance(value, list):
                    protect.update(int(item) for item in value if str(item).lstrip("-").isdigit())
            cursor = int(forward.get("cursor") or 0)
            if cursor <= 0:
                out["error"] = "NothingHandledYet"
                return out
            adapter = await asyncio.wait_for(account.sessions.ensure(), 90)
            me = account.sessions.me
            live_tail = phone_digits(str(getattr(me, "phone", "") or ""))[-4:] if me else ""
            out["phone_tail"] = live_tail
            target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
            if not me or (target and int(getattr(me, "id", 0) or 0) != target):
                out["error"] = "SessionMismatch"  # never act on another account's session
                return out
            saved_tail = phone_digits(str(data.get("owner_phone") or data.get("detected_phone") or ""))[-4:]
            if not live_tail or live_tail != saved_tail:
                out["error"] = "PhoneMismatch"  # never act on another account's session
                return out
            clear = getattr(adapter, "clear_service_chat", None)
            if clear is None:
                out["error"] = "UnsupportedLibrary"
                return out
            result = await asyncio.wait_for(clear(cursor, sorted(protect)), 180)
        out.update(found=int(result.get("found", 0)), deleted=int(result.get("deleted", 0)),
                   cleared_only=int(result.get("cleared_only", 0)),
                   left=int(result.get("left", 0)), untouched=int(result.get("untouched", 0)),
                   chat_removed=bool(result.get("chat_removed")))
        if result.get("clear_error"):
            out["clear_error"] = str(result.get("clear_error"))[:80]
        # Nothing else is written: the forwarder's own state (cursor, kept
        # notices, quieting) stays exactly as it was.
        out["ok"] = True
        rt.store.queue("OTP SERVICE CHAT CLEAR\n\n" + account.label() + ": official Telegram (777000) chat - "
                       + str(out["found"]) + " message(s) found, " + str(out["deleted"]) + " deleted, "
                       + (str(out["cleared_only"]) + " official notice(s) Telegram does not allow deleting were "
                          "removed from this account's chat only, " if out["cleared_only"] else "")
                       + str(out["left"]) + " still visible, " + str(out["untouched"])
                       + " not handled yet and left alone; chat removed from the account's list: "
                       + ("yes" if out["chat_removed"] else "no")
                       + ". Nothing else was changed: no logout, no password, no other chat.")
        log.info("One-shot service-chat clear finished for one account (%s found, %s deleted, %s cleared only, "
                 "%s left, %s untouched)", out["found"], out["deleted"], out["cleared_only"], out["left"],
                 out["untouched"])
    except asyncio.CancelledError:
        raise
    except Exception as error:
        out["error"] = _class(error)
    return out


def _unix(value) -> int:
    """Unix time from a datetime (Telethon) or an int; 0 when absent."""
    if isinstance(value, datetime.datetime):
        try:
            return int(value.timestamp())
        except (OverflowError, OSError, ValueError):
            return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _day(stamp: int) -> str:
    try:
        return datetime.datetime.fromtimestamp(int(stamp), datetime.timezone.utc).strftime("%d %b %Y")
    except (OverflowError, OSError, ValueError):
        return "?"


async def _premium_info(rt, key: str, *, notice: bool = True, boosts: bool = False) -> dict:
    """v2.58 one-shot (read-only): how much Telegram Premium ONE profile has.

    Reads the session's own premium flag, Telegram's own description of the
    subscription state (help.getPremiumPromo status text) and the subscription
    period options (the one Telegram marks `current` is the active plan).
    With `boosts=True` (v2.61) the account's own boost slots are read too and
    their expiry dates are returned; nothing is joined, boosted or moved.
    Nothing is bought, changed or started; no chat message, code or full phone
    number is read or stored."""
    out = {"op": "premium_info", "key": key, "ok": False}
    if not _KEY.fullmatch(key):
        out["error"] = "InvalidKey"  # never fall back to whichever account is selected
        return out
    try:
        account = rt.registry.get(key)
        out["label"] = str(account.store.reload().get("label") or key)  # the saved name only, never the id
    except Exception as error:
        out["error"] = _class(error)
        return out
    try:
        async with account.engine.lock:  # this account's forwarder waits; every other account is free
            data = account.store.reload()
            if not data.get("session_name"):
                out["error"] = "NoSession"
                return out
            adapter = await asyncio.wait_for(account.sessions.ensure(), 90)
            me = account.sessions.me
            live_tail = phone_digits(str(getattr(me, "phone", "") or ""))[-4:] if me else ""
            out["phone_tail"] = live_tail
            target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
            if not me or (target and int(getattr(me, "id", 0) or 0) != target):
                out["error"] = "SessionMismatch"  # never read another account's session
                return out
            saved_tail = phone_digits(str(data.get("owner_phone") or data.get("detected_phone") or ""))[-4:]
            if not live_tail or live_tail != saved_tail:
                out["error"] = "PhoneMismatch"  # never read another account's session
                return out
            out["premium"] = bool(getattr(me, "premium", False))
            client = getattr(adapter, "client", None)
            if client is None or str(data.get("library") or "") != "telethon":
                out["error"] = "UnsupportedLibrary"
                return out
            from telethon import functions
            try:
                promo = await asyncio.wait_for(
                    call_once(adapter, client, functions.help.GetPremiumPromoRequest()), 60)
                out["status_text"] = _one_line(getattr(promo, "status_text", ""))
                options = []
                for item in (getattr(promo, "period_options", None) or [])[:12]:
                    options.append({"months": int(getattr(item, "months", 0) or 0),
                                    "currency": str(getattr(item, "currency", ""))[:8],
                                    "amount": int(getattr(item, "amount", 0) or 0),
                                    "current": bool(getattr(item, "current", False))})
                out["period_options"] = options
            except asyncio.CancelledError:
                raise
            except Exception as error:
                out["promo_error"] = _class(error)
            if boosts and out["premium"]:
                try:
                    mine = await asyncio.wait_for(
                        call_once(adapter, client, functions.premium.GetMyBoostsRequest()), 60)
                    slots = list(getattr(mine, "my_boosts", None) or [])
                    out["slots"] = len(slots)
                    out["boost_expires"] = sorted({_unix(getattr(item, "expires", None)) for item in slots} - {0})[:8]
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    out["boosts_error"] = _class(error)
        out["ok"] = True
        if notice:
            lines = ["PREMIUM STATUS", "", account.label() + ": premium " + ("yes" if out["premium"] else "no") + "."]
            if out.get("status_text"):
                lines.append("Telegram says: " + out["status_text"])
            current = [item for item in out.get("period_options", []) if item.get("current")]
            if current:
                lines.append("Current plan: " + str(current[0]["months"]) + " month(s).")
            lines.append("Read-only check: nothing was bought, changed or started.")
            rt.store.queue("\n".join(lines))
        log.info("One-shot premium check finished for one account (premium=%s)", out["premium"])
    except asyncio.CancelledError:
        raise
    except Exception as error:
        out["error"] = _class(error)
    return out


def _saved_tail(account) -> str:
    data = account.store.reload()
    return phone_digits(str(data.get("owner_phone") or data.get("detected_phone") or ""))[-4:]


def _resolve_tail(rt, tail: str) -> str:
    matches = []
    for key in rt.registry.keys():
        try:
            if _saved_tail(rt.registry.get(key)) == tail:
                matches.append(key)
        except Exception:
            continue
    if len(matches) != 1:
        raise SafeError("NoSuchAccount" if not matches else "AmbiguousTail")
    return matches[0]


async def drain() -> None:
    """Wait for the deferred one-shot jobs (tests and orderly shutdown)."""
    while _TASKS:
        await asyncio.gather(*list(_TASKS), return_exceptions=True)


def _finish_record(store, op_id: str, kind: str, rows: list) -> None:
    """Replace this id's pending entry for `kind` with the finished job."""
    record = store.reload().get(STATE_KEY)
    record = dict(record) if isinstance(record, dict) else {}
    entry = dict(record.get(op_id) or {})
    results = [dict(item) if isinstance(item, dict) else item for item in entry.get("results") or []]
    done = {"op": kind, "ok": True, "pending": False, "finished_at": int(time.time()), "accounts": rows}
    for index, item in enumerate(results):
        if isinstance(item, dict) and item.get("op") == kind and item.get("pending"):
            results[index] = done
            break
    else:
        results.append(done)
    entry["results"] = results
    entry["pending"] = any(isinstance(item, dict) and item.get("pending") for item in results)
    record[op_id] = entry
    store.update(**{STATE_KEY: record})


def _spawn_boost_job(rt, kind: str, target, move: bool, op_id: str, app=None, leave_keys=frozenset()):
    """Start one deferred boost job. The task is tracked in _BOOST_TASKS until
    it has really finished (also when it is cancelled before its first step),
    so a second run can never overlap the first one."""
    task = asyncio.create_task(_boost_job(rt, kind, target, move, op_id, app, leave_keys))
    _BOOST_TASKS.add(task)
    _TASKS.add(task)

    def _done(finished):
        _BOOST_TASKS.discard(finished)
        _TASKS.discard(finished)

    task.add_done_callback(_done)
    return task


def start_boost_job(rt, target, *, move: bool, app=None, leave_keys=frozenset()):
    """v2.62: the owner-only /boost command. Starts the same deferred job the
    one-shot uses (each account under its own lock, beside the workers) and
    returns (started, reply text)."""
    kind, value = target
    shown = "@" + value if kind == "username" else "the invite link"
    if _BOOST_TASKS:
        return False, ("A boost run is already in progress. Its report arrives when it finishes; "
                       "wait for it before starting another one.")
    _spawn_boost_job(rt, "boost_chat", target, move, "", app, leave_keys)
    return True, ("Boosting " + shown + " with every Premium account (move: " + ("ON" if move else "off") + "). "
                  "Each account joins, boosts and leaves; the run continues in the background and the "
                  "report arrives when it finishes.")


async def _boost_job(rt, kind: str, target, move: bool, op_id: str, app=None,
                     leave_keys=frozenset()) -> None:
    """v2.59 deferred job: survey (read-only) or boost ONE chat, account by account.

    It runs beside the workers, so no account's forwarding stops for the whole
    run; each account waits only while its own turn lasts. With an empty
    `op_id` (the /boost command) nothing is written to the one-shot record."""
    from chat_boost import (ACCOUNT_TIMEOUT, PACING_SECONDS, BoostResult, boost_account, format_report,
                            result_dict, survey_dict)
    survey = kind == "boost_survey"
    results, rows = [], []
    try:
        for key in list(rt.registry.keys()):
            label = key
            try:
                account = rt.registry.get(key)
                label = str(account.store.reload().get("label") or key)

                async def _one(account=account, key=key):
                    async with account.engine.lock:  # this account's forwarder waits; every other is free
                        return await boost_account(account, target, move=True if survey else move, survey=survey,
                                                   leave_members=key in leave_keys)

                # The cap covers the wait for the forwarder plus the account's own run.
                res = await asyncio.wait_for(_one(), 120 if survey else ACCOUNT_TIMEOUT + 60)
                results.append(res)
                rows.append((survey_dict if survey else result_dict)(key, res))
            except asyncio.CancelledError:
                raise
            except Exception as error:
                results.append(BoostResult(label=label, status="error", detail=_class(error)))
                rows.append({"key": key, "label": label, "status": "error", "detail": _class(error)})
            await asyncio.sleep(2 if survey else PACING_SECONDS)
        if not survey:
            rt.store.queue(format_report(target, results, move=move))
        if op_id:
            try:
                _finish_record(rt.store, op_id, kind, rows)
            except Exception as error:
                log.warning("One-shot %s result could not be recorded (%s)", kind, type(error).__name__)
        name = ("One-shot " + kind) if op_id else "Boost run"
        log.info("%s finished for %s account(s)", name, len(rows))
        if not survey and app is not None:
            try:
                await rt.flush(app)
            except Exception as error:
                log.warning("Boost report could not be delivered (%s)", type(error).__name__)
    except asyncio.CancelledError:
        raise
    except Exception as error:
        log.warning("%s stopped (%s)", ("One-shot " + kind) if op_id else "Boost run", type(error).__name__)


def _login_email_summary(rows: list) -> str:
    """One bounded notice for the owner (masked addresses only)."""
    lines = ["LOGIN EMAIL — temporary mailbox", ""]
    for row in rows:
        who = str(row.get("label") or row.get("key") or "?")
        if row.get("ok"):
            lines.append(who + ": changed to " + str(row.get("pattern") or "?") + " (" + str(row.get("provider") or "") + ").")
        else:
            lines.append(who + ": NOT changed — " + str(row.get("error") or "error"))
    lines += ["", "Only the login email changed. The full address is on the account's Email screen (Temp mailbox address)."]
    return "\n".join(lines)


async def _login_email_temp_job(rt, op_id: str, keys, app=None) -> None:
    """v2.64 deferred job: LOGIN email of the named profiles -> a new temporary mailbox."""
    rows = []
    try:
        for key in keys:
            row = {"key": key, "ok": False}
            try:
                account = rt.registry.get(key)
                row["label"] = str(account.store.reload().get("label") or key)
                result = await asyncio.wait_for(rt.email.change_to_tempmail(key, rt.tempmail), 900)
                row.update(ok=True, provider=result["provider"], pattern=result["pattern"], before=result["before"],
                           changed_at=result["changed_at"], readback=result["readback"])
            except asyncio.CancelledError:
                raise
            except SafeError as error:
                row["error"] = _one_line(str(error), 240)
            except Exception as error:
                row["error"] = _class(error)
            rows.append(row)
            await asyncio.sleep(3)
        try:
            _finish_record(rt.store, op_id, "login_email_temp", rows)
        except Exception as error:
            log.warning("One-shot login_email_temp result could not be recorded (%s)", type(error).__name__)
        rt.store.queue(_login_email_summary(rows))
        log.info("One-shot login_email_temp finished for %s account(s)", len(rows))
        if app is not None:
            try:
                await rt.flush(app)
            except Exception as error:
                log.warning("Login-email summary could not be delivered (%s)", type(error).__name__)
    except asyncio.CancelledError:
        raise
    except Exception as error:
        log.warning("One-shot login_email_temp stopped (%s)", type(error).__name__)


async def _tempmail_probe_job(rt, op_id: str) -> None:
    """v2.65 read-only: which disposable-mailbox providers answer from this host."""
    try:
        rows = await asyncio.wait_for(rt.tempmail.probe(), 240)
    except asyncio.CancelledError:
        raise
    except Exception as error:
        rows = [{"provider": "all", "ok": False, "detail": _class(error)}]
    try:
        _finish_record(rt.store, op_id, "tempmail_probe", rows)
    except Exception as error:
        log.warning("One-shot tempmail_probe result could not be recorded (%s)", type(error).__name__)
    log.info("One-shot tempmail_probe finished for %s provider(s)", len(rows))


def _int0(value) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _reset_row(key: str, data: dict, in_roster: bool) -> dict:
    """One profile's saved reset state as plain data (no session, no password)."""
    events = []
    for item in (data.get("reset_events") or [])[-30:]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("event") or "")
        if not re.fullmatch(r"[a-z_]{1,40}", name):
            continue
        row = {"at": _int0(item.get("at")), "event": name}
        if _int0(item.get("until")):
            row["until"] = _int0(item.get("until"))
        events.append(row)
    user_id = _int0(data.get("account_user_id") or data.get("detected_user_id"))
    return {
        "key": key, "in_roster": in_roster,
        "label": " ".join(str(data.get("label") or "").split())[:60],
        "phone_tail": phone_digits(str(data.get("owner_phone") or data.get("detected_phone") or ""))[-4:],
        "user_id_tail": str(user_id)[-4:] if user_id else "",
        "registered": bool(data.get("registered")),
        "session": bool(data.get("session_name")),
        "reset_status": str(data.get("reset_status") or "")[:24],
        "phase": str(data.get("phase") or "")[:24],
        "wait_kind": str(data.get("wait_kind") or "")[:24],
        "reset_started_at": _int0(data.get("reset_started_at")),
        "reset_until_date": _int0(data.get("reset_until_date")),
        "retry_at": _int0(data.get("retry_at")),
        "next_attempt_at": _int0(data.get("next_attempt_at")),
        "password_apply": str(data.get("password_apply_status") or "")[:32],
        "has_pending_password": bool(data.get("pending_new_password")),
        "last_error_code": str(data.get("last_error_code") or "")[:80],
        "cancel_detected_for": _int0(data.get("cancel_detected_for")),
        "last_audit_at": _int0(data.get("last_audit_at")),
        "last_audit_error": str(data.get("last_audit_error") or "")[:80],
        "last_audit_kind": str(data.get("last_audit_kind") or "")[:12],
        "events": events,
    }


async def _reset_report(rt) -> dict:
    """v2.62 read-only (no Telegram request at all): the saved reset state of
    every profile folder on the disk - the roster first, then profiles that
    were removed from the bot (`in_roster` false) - and the reset monitor's own
    record. Only config.json is read; no session is opened."""
    folder = rt.registry.folder
    roster = list(rt.registry.keys())
    rows, seen = [], set()
    for key in roster:
        seen.add(key)
        cfg = folder / key / "config.json"
        if cfg.is_symlink() or not cfg.is_file():
            rows.append({"key": key, "in_roster": True, "error": "Unreadable"})
            continue
        try:
            data = json.loads(cfg.read_text(encoding="utf-8"))
            rows.append(_reset_row(key, data if isinstance(data, dict) else {}, True))
        except (OSError, ValueError):
            rows.append({"key": key, "in_roster": True, "error": "Unreadable"})
    try:
        extra = sorted(path.name for path in folder.iterdir()
                       if path.is_dir() and not path.is_symlink() and path.name not in seen
                       and PROFILE_KEY.fullmatch(path.name))
    except OSError:
        extra = []
    for key in extra:
        cfg = folder / key / "config.json"
        if cfg.is_symlink() or not cfg.is_file():
            continue
        try:
            data = json.loads(cfg.read_text(encoding="utf-8"))
            rows.append(_reset_row(key, data if isinstance(data, dict) else {}, False))
        except (OSError, ValueError):
            rows.append({"key": key, "in_roster": False, "error": "Unreadable"})
    config = rt.store.reload()
    monitor = config.get("reset_monitor") if isinstance(config.get("reset_monitor"), dict) else {}
    return {"op": "reset_report", "ok": True, "accounts": rows,
            "monitor": {"last_pass_at": _int0(monitor.get("last_pass_at")),
                        "waiting": _int0(monitor.get("waiting")),
                        "checked": _int0(monitor.get("checked")),
                        "failed": _int0(monitor.get("failed"))},
            "monitor_max_seconds": _int0(config.get("reset_monitor_max_seconds"))}


def _premium_summary(rows: list) -> str:
    """One bounded notice for every profile (no full phone number, no values)."""
    lines = ["PREMIUM STATUS — every account", ""]
    for row in rows:
        who = str(row.get("label") or row.get("key") or "?")
        if row.get("phone_tail"):
            who += " (…" + str(row["phone_tail"]) + ")"
        if not row.get("ok"):
            lines.append(who + ": could not be read (" + str(row.get("error") or "error") + ").")
            continue
        if not row.get("premium"):
            lines.append(who + ": premium no.")
            continue
        text = "premium yes"
        current = [item for item in row.get("period_options", []) if item.get("current")]
        if current:
            text += "; current plan " + str(current[0]["months"]) + " month(s)"
        if row.get("boost_expires"):
            text += "; boosts expire " + _day(max(row["boost_expires"]))
        lines.append(who + ": " + text + ".")
        if row.get("status_text"):
            lines.append("  Telegram says: " + str(row["status_text"])[:160])
    lines.append("")
    lines.append("Read-only check: nothing was bought, changed or started.")
    return "\n".join(lines)


async def _premium_all_job(rt, op_id: str, app=None) -> None:
    """v2.61 deferred job (read-only): Telegram Premium of EVERY profile.

    It runs beside the workers under each account's own lock, so the start of
    the bot is not delayed and only the account being read waits."""
    rows = []
    try:
        for key in list(rt.registry.keys()):
            try:
                row = await asyncio.wait_for(_premium_info(rt, key, notice=False, boosts=True), 240)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                row = {"op": "premium_info", "key": key, "ok": False, "error": _class(error)}
            if not row.get("phone_tail"):
                try:  # no live session answered: name the profile by its own saved number
                    row["phone_tail"] = _saved_tail(rt.registry.get(key))
                except Exception:
                    pass
            rows.append(row)
            await asyncio.sleep(2)
        try:
            _finish_record(rt.store, op_id, "premium_all", rows)
        except Exception as error:
            log.warning("One-shot premium_all result could not be recorded (%s)", type(error).__name__)
        rt.store.queue(_premium_summary(rows))
        log.info("One-shot premium_all finished for %s account(s)", len(rows))
        if app is not None:
            try:
                await rt.flush(app)
            except Exception as error:
                log.warning("Premium summary could not be delivered (%s)", type(error).__name__)
    except asyncio.CancelledError:
        raise
    except Exception as error:
        log.warning("One-shot premium_all stopped (%s)", type(error).__name__)


async def _try_universal(rt, key: str, password: str, tail: str = "") -> dict:
    out = {"op": "try_universal", "key": key, "ok": False, "saved": False}
    if (not password or "\n" in password or "\r" in password or "\x00" in password
            or len(password) > _PASSWORD_MAX):
        out["error"] = "InvalidPasswordInput"
        return out
    if tail:
        if not re.fullmatch(r"\d{4}", tail):
            out["error"] = "InvalidTail"
            return out
        try:
            key = _resolve_tail(rt, tail)
        except SafeError as error:
            out["error"] = str(error)
            return out
        out["key"] = key
    account = None
    try:
        account = rt.registry.get(key)
        async with account.engine.lock:
            adapter = await asyncio.wait_for(account.sessions.ensure(), 90)
            me = account.sessions.me
            live_tail = phone_digits(str(getattr(me, "phone", "") or ""))[-4:] if me else ""
            out["phone_tail"] = live_tail
            if tail and live_tail != tail:
                out["error"] = "PhoneMismatch"  # Never send the password to another account.
                return out
            correct = bool(await asyncio.wait_for(adapter.check_password(password), 60))
    except asyncio.CancelledError:
        raise
    except Exception as error:
        out["error"] = _class(error)
        rt.store.queue("UNIVERSAL PASSWORD NOT SAVED\n\nThe password check for one account could not be "
                       "completed (" + _class(error) + "). Nothing was changed and no password was saved.")
        return out
    out["ok"] = correct
    if correct:
        rt.store.update(universal_password=rt.vault.seal(password))
        password = ""  # Best effort only; Python cannot guarantee memory erasure.
        out["saved"] = True
        rt.store.queue("UNIVERSAL PASSWORD SAVED\n\nThe password was confirmed on " + account.label()
                       + " and is now the saved universal password (encrypted). Reset uses it; /autopass off "
                       "keeps each job's own password. The password is never shown.")
        log.info("One-shot password check succeeded; the universal password was saved")
    else:
        rt.store.queue("UNIVERSAL PASSWORD NOT SAVED\n\nThat password is not the 2FA password of "
                       + account.label() + ". Nothing was saved and nothing was changed.")
        log.info("One-shot password check failed; nothing was saved")
    return out


def _utc(stamp: int) -> str:
    """A saved deadline as a short UTC string (metadata only)."""
    if stamp <= 0:
        return "-"
    return datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).strftime("%d %b %Y %H:%M:%S UTC")


async def _archive_always(rt, keys: list, on: bool) -> dict:
    """v2.66 one-shot: the per-account switch "keep the OTP chat archived".

    ON: the forwarder checks this account's own official service chat (777000),
    keeps it muted and read, and archives it again whenever it is found outside
    the archive. The op turns the switch on and performs one immediate check, so
    the record shows what Telegram reports right now (Telegram does not move the
    official chat into the archive: the row then says "refused"). OFF: the switch
    is cleared and nothing else changes (the chat is not unarchived). No message
    text is read, nothing is forwarded or deleted; no other chat and no other
    account is touched.
    """
    out = {"op": "archive_always", "ok": False, "on": on, "accounts": []}
    lines = []
    for key in keys:
        row = {"key": key, "ok": False}
        if not _KEY.fullmatch(key):
            row["error"] = "InvalidKey"  # never fall back to whichever account is selected
            out["accounts"].append(row)
            continue
        try:
            account = rt.registry.get(key)
            account.store.update(service_chat_keep_archived=on)
            row["ok"] = True
            if on:
                result = await rt.otp_forward.keep_service_chat_archived(account, force=True)
                row.update(checked=bool(result.get("checked")),
                           state=str(result.get("state") or ""),
                           action=str(result.get("action") or ""),
                           error=str(result.get("error") or "")[:80],
                           refused=bool(_int0(account.store.reload().get("service_chat_archive_refused_at"))),
                           rearchived_count=_int0(account.store.reload().get("service_chat_rearchived_count")))
            else:
                row["state"] = str(account.store.reload().get("service_chat_archive_state") or "")
            line = account.label() + ": " + ("ON" if on else "OFF")
            if on:
                line += " - right now: " + (row.get("state") or "not checked")
                if row.get("action") == "archived":
                    line += ", archived by this check"
                if row.get("action") == "refused":
                    line += ", Telegram did not move it into the archive (it stays in the main list, muted and read)"
                if row.get("error"):
                    line += ", error " + row["error"]
            lines.append(line)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            row["error"] = _class(error)
        out["accounts"].append(row)
    out["ok"] = bool(out["accounts"]) and all(row["ok"] for row in out["accounts"])
    if lines:
        rt.store.queue(("KEEP OTP CHAT ARCHIVED: " + ("ON" if on else "OFF") + "\n\n" + "\n".join(lines)
                        + ("\n\nWhile ON, the bot checks the account's own official Telegram (777000) chat: it is "
                           "kept muted and marked read, and it is archived again whenever Telegram allows it. "
                           "Telegram does not archive the official chat, so it normally stays in the main chat "
                           "list. No message text is read, nothing is forwarded or deleted."
                           if on else "\n\nThe chat was left exactly as it is; nothing was unarchived.")))
    log.info("One-shot keep-archived switch set to %s for %s profile(s)", "ON" if on else "OFF", len(keys))
    return out


def _fact_int(value, default: int = 0) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


async def _archive_probe(rt, keys: list) -> dict:
    """v2.66 one-shot, read-only: where the OTP chat of the named profiles sits."""
    out = {"op": "archive_probe", "ok": False, "accounts": []}
    for key in keys:
        row = {"key": key, "ok": False}
        if not _KEY.fullmatch(key):
            row["error"] = "InvalidKey"  # never fall back to whichever account is selected
            out["accounts"].append(row)
            continue
        try:
            account = rt.registry.get(key)
            data = account.store.reload()
            async with account.engine.lock:
                adapter = await asyncio.wait_for(account.sessions.ensure(), 90)
                me = account.sessions.me
                target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
                if not target or not me or int(getattr(me, "id", 0) or 0) != target:
                    row["error"] = "SessionMismatch"  # never read another account's session
                    out["accounts"].append(row)
                    continue
                facts = await asyncio.wait_for(adapter.service_chat_folder_facts(), 120)
            row.update(ok=True, present=bool(facts.get("present")),
                       folder=_fact_int(facts.get("folder"), -1), pinned=bool(facts.get("pinned")),
                       unread=_fact_int(facts.get("unread")), muted=bool(facts.get("muted")),
                       mentions=_fact_int(facts.get("mentions")), unread_mark=bool(facts.get("unread_mark")),
                       in_main=bool(facts.get("in_main")), in_archive=bool(facts.get("in_archive")),
                       hash_known=bool(facts.get("hash_known")), archived=folder_word(facts),
                       quieted=bool(data.get("service_chat_quieted")))
        except asyncio.CancelledError:
            raise
        except Exception as error:
            row["error"] = _class(error)
        out["accounts"].append(row)
    out["ok"] = bool(out["accounts"]) and all(item["ok"] for item in out["accounts"])
    log.info("One-shot archive probe finished for %s profile(s)", len(keys))
    return out


async def _reset_start(rt, key: str, confirm) -> dict:
    """v2.66 one-shot: start a password reset that is NOT running at Telegram.

    Only for a saved job that is provably stale: a read-only audit must show
    that Telegram has NO active reset while 2FA is still ON (it was cancelled
    outside the bot), or there must be no waiting job at all. The stale job is
    closed with the engine's own cancel (nothing is pending at Telegram, so
    nothing is declined there) and a new reset is requested with the SAVED
    universal password - no password is ever read from the environment, shown
    or logged. Any other state (active reset, cooldown, 2FA OFF, unreadable
    account, another account's session) is reported and left exactly as it was.
    """
    out = {"op": "reset_start", "key": key, "ok": False, "started": False}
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
    try:
        label = account.label()
        saved = str(rt.store.reload().get("universal_password") or "")
        if not saved.startswith("fernet:"):
            out["error"] = "NoUniversalPassword"  # a password is never accepted here
            return out
        rt.vault.open(saved)  # fail closed before any account change
        engine = account.engine
        data = account.store.reload()
        out.update(before_status=str(data.get("reset_status") or ""),
                   before_until=_int0(data.get("reset_until_date")))
        stage = "session"
        async with engine.lock:
            await asyncio.wait_for(account.sessions.ensure(), 90)
            me = account.sessions.me
            live_tail = phone_digits(str(getattr(me, "phone", "") or ""))[-4:] if me else ""
            target = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
            id_match = bool(target and me and int(getattr(me, "id", 0) or 0) == target)
        out["phone_tail"] = live_tail
        if not id_match:
            out["error"] = "SessionMismatch"  # never act on another account's session
            return out
        if not live_tail or live_tail != _saved_tail(account):
            out["error"] = "PhoneMismatch"  # never act on another account's session
            return out
        if data.get("reset_status") == "waiting":
            stage = "audit"
            kind, _text = await engine.audit()  # read-only: what does Telegram say?
            out["audit"] = kind
            if kind != "cancelled":
                out["error"] = "NotStopped" if kind in ("ok", "changed") else "StateUnclear"
                return out
            stage = "cancel"
            out["cancel"] = _one_line(await engine.cancel())
        stage = "start"
        await engine.start(saved, "")
        after = account.store.reload()
        out.update(ok=True, started=True,
                   reset_status=str(after.get("reset_status") or ""),
                   phase=str(after.get("phase") or ""),
                   wait_kind=str(after.get("wait_kind") or ""),
                   reset_until=_int0(after.get("reset_until_date")),
                   retry_at=_int0(after.get("retry_at")),
                   last_error_code=str(after.get("last_error_code") or "")[:80])
        if out["wait_kind"] == "reset" and out["reset_until"] > 0:
            out["result"] = "timer_started"
            summary = ("Telegram accepted a new reset. The bot's timer now ends " + _utc(out["reset_until"])
                       + ". The saved universal password is applied at the deadline while the bot is online.")
        elif out["wait_kind"] == "cooldown":
            out["result"] = "cooldown"
            summary = ("Telegram requires an eligibility cooldown until " + _utc(out["retry_at"])
                       + ". The seven-day reset has NOT started; the bot retries the request then.")
        else:
            out["result"] = "other"
            summary = ("Telegram answered without a timer (status " + out["reset_status"] + ", phase "
                       + out["phase"] + "). Check the account's status.")
        rt.store.queue("RESET STARTED\n\n" + label + ": " + summary
                       + ("\n\nThe stale saved job was closed first: " + out["cancel"] if out.get("cancel") else "")
                       + "\n\nNo password is included in this message.")
        log.info("One-shot reset start for one account: %s", out["result"])
    except asyncio.CancelledError:
        raise
    except Exception as error:
        out["error"] = _class(error)
        out["stage"] = stage
        if isinstance(error, SafeError):
            out["detail"] = _one_line(str(error))
        try:
            if stage == "start":
                # start() persists the confirmed job BEFORE the request, so a refusal
                # leaves a saved job that the engine retries on its own schedule.
                tail = ("The confirmed job stays saved and the bot retries the request automatically. "
                        "The account's own notice says when.")
            else:
                tail = "Nothing was requested and no timer was started."
            rt.store.queue("RESET NOT STARTED YET\n\n" + label + ": the reset could not be started ("
                           + _class(error) + "). " + (out.get("detail", "") + " " if out.get("detail") else "")
                           + tail + " No password is included in this message.")
        except Exception:
            pass
    return out


async def _detach_shared_session(rt, key: str) -> dict:
    """v2.72 owner order: delete the SHARED (@local/) session file that the old
    auto-attach put on a profile whose own bot session was logged out, and
    detach it. No Telegram request, no logout, no other file is touched.

    Refused unless the profile really is in that state: the attached file is a
    shared one, the profile's own session was logged out on the owner's order,
    and no other profile points at the same file.
    """
    name = str(key or "")
    if not _KEY.fullmatch(name):
        return {"op": "detach_shared_session", "ok": False, "error": "BadKey"}
    try:
        account = rt.registry.get(name)
    except Exception as error:
        return {"op": "detach_shared_session", "key": name, "ok": False, "error": _class(error)}
    async with account.engine.lock:
        data = account.store.reload()
        attached = str(data.get("session_name") or "")
        if not attached.startswith("@local/"):
            return {"op": "detach_shared_session", "key": account.key, "ok": False, "error": "NotShared",
                    "detail": "no shared session file is attached; nothing was touched"}
        if not int(data.get("bot_session_logout_at") or 0):
            return {"op": "detach_shared_session", "key": account.key, "ok": False, "error": "NotLoggedOut",
                    "detail": "this profile's own session was not logged out; nothing was touched"}
        try:
            path = account.sessions.checked_path(attached)
        except Exception as error:
            return {"op": "detach_shared_session", "key": account.key, "ok": False, "error": _class(error)}
        for other_key in rt.registry.keys():
            if other_key == account.key:
                continue
            try:
                other = rt.registry.get(other_key)
                other_name = str(other.store.reload().get("session_name") or "")
                if other_name and other.sessions.checked_path(other_name) == path:
                    return {"op": "detach_shared_session", "key": account.key, "ok": False,
                            "error": "SharedWithOtherProfile"}
            except Exception:
                continue
        await account.sessions.close()  # no connection may stay on a file that is about to go
        try:
            size = int(path.stat().st_size)
            path.unlink()
        except OSError as error:
            return {"op": "detach_shared_session", "key": account.key, "ok": False, "error": _class(error)}
        account.store.update(session_name="", library="", session_dead_class="", session_dead_at=0,
                             session_dead_key="", session_dead_notified_class="")
        log.info("One shared session file was detached and deleted for one profile (%d bytes); "
                 "no Telegram request was made", size)
        return {"op": "detach_shared_session", "key": account.key, "ok": True, "bytes": size}


async def run_one_shot_ops(rt, app=None) -> bool:
    """Run the owner-authorised ops of one env value once, before any worker starts.

    True when something ran, so the caller can deliver the queued notices at once."""
    raw = os.environ.get(ENV_KEY, "").strip()
    if not raw:
        return False
    try:
        spec = json.loads(raw)
    except ValueError:
        log.warning("One-shot owner ops ignored: the env value is not valid JSON")
        return False
    if not isinstance(spec, dict):
        log.warning("One-shot owner ops ignored: the env value is not a JSON object")
        return False
    op_id = str(spec.get("id") or "")
    ops = spec.get("ops")
    if not _ID.fullmatch(op_id) or not isinstance(ops, list) or not ops:
        log.warning("One-shot owner ops ignored: the env value has no usable id or ops")
        return False
    store = rt.store
    record = store.reload().get(STATE_KEY)
    record = dict(record) if isinstance(record, dict) else {}
    if op_id in record:
        log.info("One-shot owner ops already handled for this id; skipped")
        return False
    results = []
    deferred = []
    email_keys = []
    probe = False
    for op in ops[:MAX_OPS]:
        if not isinstance(op, dict):
            continue
        kind = str(op.get("op") or "")
        if kind == "probe":
            keys = op.get("keys") if isinstance(op.get("keys"), list) else ([op.get("key")] if op.get("key") else [])
            for key in keys[:MAX_KEYS]:
                results.append(await _probe(rt, str(key)))
        elif kind == "clear_service_chat":
            results.append(await _clear_service_chat(rt, str(op.get("key") or "")))
        elif kind == "premium_info":
            results.append(await _premium_info(rt, str(op.get("key") or "")))
        elif kind == "reset_report":
            results.append(await _reset_report(rt))
        elif kind == "tempmail_probe":
            probe = True
            results.append({"op": kind, "ok": True, "pending": True})
        elif kind == "login_email_temp":
            raw_keys = op.get("keys") if isinstance(op.get("keys"), list) else ([op.get("key")] if op.get("key") else [])
            keys = [str(item) for item in raw_keys[:MAX_KEYS] if isinstance(item, str) and _KEY.fullmatch(item)]
            if not keys:
                results.append({"op": kind, "ok": False, "error": "NoKeys"})
                continue
            email_keys = keys
            results.append({"op": kind, "ok": True, "pending": True, "accounts": len(keys)})
        elif kind == "premium_all":
            deferred.append(("premium_all", None, False, frozenset()))
            results.append({"op": kind, "ok": True, "pending": True, "accounts": len(rt.registry.keys())})
        elif kind in ("boost_survey", "boost_chat"):
            from chat_boost import parse_target
            move = bool(op.get("move"))
            raw_keys = op.get("leave_keys")
            leave_keys = frozenset(str(item) for item in raw_keys
                                   if isinstance(item, str) and _KEY.fullmatch(item)) if isinstance(raw_keys, list) else frozenset()
            try:
                target = parse_target(str(op.get("link") or ""))
            except Exception:
                results.append({"op": kind, "ok": False, "error": "InvalidTarget"})
                continue
            deferred.append((kind, target, move, leave_keys))
            results.append({"op": kind, "ok": True, "pending": True, "accounts": len(rt.registry.keys()),
                            "move": move, "leave_keys": len(leave_keys)})
        elif kind == "try_universal":
            results.append(await _try_universal(rt, str(op.get("key") or ""), str(op.get("password") or ""),
                                               str(op.get("tail") or "")))
        elif kind == "archive_always":
            raw_keys = op.get("keys") if isinstance(op.get("keys"), list) else ([op.get("key")] if op.get("key") else [])
            keys = [str(item) for item in raw_keys[:MAX_KEYS] if isinstance(item, str) and _KEY.fullmatch(item)]
            if not keys:
                results.append({"op": kind, "ok": False, "error": "NoKeys"})
                continue
            results.append(await _archive_always(rt, keys, bool(op.get("on", True))))
        elif kind == "archive_probe":
            raw_keys = op.get("keys") if isinstance(op.get("keys"), list) else ([op.get("key")] if op.get("key") else [])
            keys = [str(item) for item in raw_keys[:MAX_KEYS] if isinstance(item, str) and _KEY.fullmatch(item)]
            if not keys:
                results.append({"op": kind, "ok": False, "error": "NoKeys"})
                continue
            results.append(await _archive_probe(rt, keys))
        elif kind == "reset_start":
            results.append(await _reset_start(rt, str(op.get("key") or ""), op.get("confirm")))
        elif kind == "detach_shared_session":
            results.append(await _detach_shared_session(rt, str(op.get("key") or "")))
        elif kind == "change_phone_request":
            results.append(await _phone_request(rt, str(op.get("key") or ""), str(op.get("phone") or ""),
                                               confirm=op.get("confirm"),
                                               use_saved_password=op.get("use_saved_password") is not False,
                                               prefer_sms=op.get("prefer_sms") is not False))
        elif kind == "change_phone_resend":
            results.append(await _phone_resend(rt, str(op.get("key") or ""), confirm=op.get("confirm"),
                                               allow_call=op.get("allow_call") is True))
        elif kind == "change_phone_confirm":
            results.append(await _phone_confirm(rt, str(op.get("key") or ""), str(op.get("code") or "")))
        elif kind == "change_phone_status":
            results.append(await _phone_status(rt, str(op.get("key") or "")))
        elif kind == "change_phone_cancel":
            results.append(await _phone_cancel(rt, str(op.get("key") or "")))
        else:
            results.append({"op": kind[:20], "error": "UnknownOp"})
    record[op_id] = {"at": int(time.time()), "results": results,
                     "pending": any(isinstance(item, dict) and item.get("pending") for item in results)}
    if len(record) > MAX_IDS:
        for old in sorted(record, key=lambda item: int((record[item] or {}).get("at") or 0))[:len(record) - MAX_IDS]:
            del record[old]
    store.update(**{STATE_KEY: record})
    # Deferred jobs start only now, so the pending record already exists when they finish.
    if email_keys:
        task = asyncio.create_task(_login_email_temp_job(rt, op_id, email_keys, app))
        _TASKS.add(task)
        task.add_done_callback(_TASKS.discard)
    if probe:
        task = asyncio.create_task(_tempmail_probe_job(rt, op_id))
        _TASKS.add(task)
        task.add_done_callback(_TASKS.discard)
    for kind, target, move, leave_keys in deferred:
        if kind == "premium_all":
            task = asyncio.create_task(_premium_all_job(rt, op_id, app))
            _TASKS.add(task)
            task.add_done_callback(_TASKS.discard)
        else:
            _spawn_boost_job(rt, kind, target, move, op_id, app, leave_keys)
    return True
