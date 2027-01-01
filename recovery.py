"""Durable, conservative recovery state machine. Telegram supplies every deadline.

This module does not know bot tokens and never sends passwords to the UI.
A restart can resume a pending operation, but cannot make an offline host run.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

from sessions import account_identity, public_error, retry_seconds, session_is_dead
from storage import SafeError, Store, Vault

log = logging.getLogger(__name__)


IST = timezone(timedelta(hours=5, minutes=30))
EVENTS_MAX = 30  # v2.62: the saved reset history keeps the newest events only


def _event(name: str, at: int, until: int = 0) -> dict:
    item = {"at": int(at), "event": str(name)[:40]}
    if until:
        item["until"] = int(until)
    return item


def when(value: int) -> str:
    if not value:
        return "not scheduled"
    return datetime.fromtimestamp(int(value), IST).strftime("%d %b %Y, %H:%M:%S IST")


def remaining(value: int, now: int) -> str:
    seconds = max(0, int(value) - int(now))
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes = seconds // 60
    return f"{days}d {hours}h {minutes}m"


class RecoveryEngine:
    def __init__(self, store: Store, sessions, vault: Vault, clock: Callable = time.time,
                 universal_provider: Callable | None = None):
        self.store, self.sessions, self.vault, self.clock = store, sessions, vault, clock
        # v2.51: optional () -> (encrypted universal password, switch ON?) reader.
        # Without a provider the engine behaves exactly as before.
        self.universal_provider = universal_provider
        self.lock = asyncio.Lock()
        # In-memory only: the current OTP-forward worker token. Guard/security
        # workers use it to yield at safe checkpoints instead of holding the
        # account lock while an OTP poll/flush is waiting. Never persisted.
        self.forwarding_token = None

    def now(self) -> int:
        return int(self.clock())

    def _key(self) -> str:
        """v2.62: this profile's key (its folder name) for the log line; "" when
        the store is not an account profile."""
        name = str(getattr(self.store.root, "name", "") or "")
        return name if re.fullmatch(r"[a-f0-9]{12}", name) else ""

    def _record(self, event: str, until: int = 0) -> None:
        """v2.62: append one reset event (timestamp and fixed name only), so
        "which reset was cancelled, and when" survives a restart."""
        data = self.store.reload()
        events = [item for item in (data.get("reset_events") or []) if isinstance(item, dict)]
        events.append(_event(event, self.now(), until))
        self.store.update(reset_events=events[-EVENTS_MAX:])

    def _auto_universal(self) -> str:
        """v2.51: the encrypted universal password when the owner's switch is ON.

        Returns "" (feature off, nothing saved, or unreadable) so every caller
        falls back to the previous behaviour without an exception."""
        if not self.universal_provider:
            return ""
        try:
            saved, enabled = self.universal_provider()
        except Exception as error:
            log.warning("Auto universal password could not be read (%s)", type(error).__name__)
            return ""
        saved = str(saved or "")
        return saved if enabled and saved.startswith("fernet:") else ""

    def _notice(self, text: str) -> None:
        self.store.queue(text)

    def summary(self) -> str:
        data = self.store.reload()
        status = data["reset_status"]
        lines = [f"Reset state: {status}", f"Phase: {data['phase']}"]
        if status == "waiting":
            if data["wait_kind"] == "cooldown":
                deadline = int(data["retry_at"] or 0)
                lines += [
                    "Eligibility cooldown: the seven-day reset timer has NOT started yet.",
                    f"Telegram allows another request at: {when(deadline)}",
                ]
            elif data["reset_until_date"]:
                deadline = int(data["reset_until_date"])
                lines += [
                    f"Telegram's reset deadline: {when(deadline)}",
                    f"Remaining: {remaining(deadline, self.now())}",
                    "Do not start another reset. The saved job will resume after a restart.",
                ]
            else:
                lines.append("A confirmed operation is being reconciled with Telegram.")
            lines.append("Automatic action requires this program to be running and online.")
        if data["password_apply_status"] == "manual_required":
            lines.append("IMPORTANT: new 2FA was NOT confirmed. Set it in Telegram settings or use /setpassword.")
        if data["password_apply_status"] == "enabled_unconfirmed":
            lines.append("2FA is ON, but the bot cannot confirm which password was applied. Verify it in the Telegram app.")
        if data["last_error_code"]:
            lines.append(f"Last error class: {data['last_error_code']}")
        return "\n".join(lines)

    async def start(self, encrypted_password: str, hint: str, set_only: bool = False):
        """Called only after an owner-only explicit confirmation in the UI."""
        async with self.lock:
            data = self.store.reload()
            if data["reset_status"] == "waiting":
                raise SafeError("A reset is already in progress. Use /status or /cancel; its timer was not restarted.")
            self.vault.open(encrypted_password)  # Fail closed before any account change.
            if not data["registered"] or not int(data.get("account_user_id") or 0):
                raise SafeError("Verify this account's session and phone with /resetpassword or /verify first.")
            adapter = await self.sessions.ensure()
            info = await adapter.info()
            if set_only and info.has_password:
                raise SafeError("2FA is already ON. /setpassword will not change an existing password or start a reset.")
            self.store.update(
                pending_new_password=encrypted_password, pending_hint=hint,
                reset_status="waiting", phase="requesting", wait_kind="",
                reset_started_at=0, reset_until_date=0, retry_at=0,
                next_attempt_at=0, password_apply_status="pending", last_error_code="",
                cancel_detected_for=0, password_action="set" if set_only else "reset",
            )
            log.info("Owner confirmed a recovery operation for %s", self._key() or "the selected profile")
            self._record("owner_confirmed")
            try:
                if not info.has_password:
                    self.store.update(phase="old_removed", password_apply_status="pending")
                    self._notice("Telegram reports that 2FA is already OFF. No reset wait is needed; applying your confirmed new password.")
                    await self._apply(adapter)
                elif info.pending_reset_date:
                    self._waiting(int(info.pending_reset_date), existing=True)
                    if info.pending_reset_date <= self.now():
                        await self._request(adapter)
                else:
                    await self._request(adapter)
            except Exception as error:
                self._defer(error)
                raise SafeError(public_error(error)) from None

    def _waiting(self, date: int, existing: bool = False, event: str = ""):
        if date <= 0:
            raise SafeError("Telegram returned an invalid deadline. No deadline was guessed locally.")
        self._record(event or ("attached" if existing else "reset_requested"), until=date)
        self.store.update(
            reset_status="waiting", phase="waiting", wait_kind="reset",
            reset_started_at=self.store.data["reset_started_at"] or self.now(),
            reset_until_date=date, retry_at=0, next_attempt_at=date, last_error_code="",
        )
        self._notice(
            ("Attached to Telegram's existing reset timer. " if existing else "Telegram accepted the reset request (normally a seven-day timer). ")
            + f"Deadline: {when(date)}. I will check automatically while running, and reconcile saved state after a restart. "
            "This is a password reset, not account deletion."
        )

    def _finish_raw_removal(self):
        """A removal-only (raw) job finished: the 2FA password is gone.

        Jobs started without a pending password have nothing to apply; the
        confirmation that Telegram removed the password IS the completion.
        """
        self.store.update(
            reset_status="done", phase="done", wait_kind="", reset_until_date=0,
            reset_started_at=0, retry_at=0, next_attempt_at=0,
            password_apply_status="not_started", last_error_code="",
        )
        self._record("password_removed")
        self._notice(
            account_identity(self.store.reload()) + "\n\n"
            "PASSWORD REMOVED: Telegram confirmed the 2FA password reset. "
            "No new password was pending for this job, so nothing was applied. "
            "This bot session was not logged out."
        )

    async def _request(self, adapter):
        # Persist BEFORE calling a state-changing RPC. A crash must not lose intent.
        if self.store.data.get("pending_new_password"):
            self.vault.open(self.store.data["pending_new_password"])
        self.store.update(phase="requesting")
        result = await asyncio.wait_for(adapter.reset(), timeout=60)
        if result.kind == "wait":
            self._waiting(result.date)
        elif result.kind == "cooldown":
            if result.date <= self.now():
                raise SafeError("Telegram returned a cooldown without a future date. State was preserved.")
            self.store.update(
                reset_status="waiting", phase="cooldown", wait_kind="cooldown",
                retry_at=result.date, reset_until_date=0, next_attempt_at=result.date,
                last_error_code="",
            )
            self._notice(
                f"Telegram requires an eligibility cooldown until {when(result.date)}. "
                "The seven-day reset has NOT started. The confirmed request will be retried then while the bot is online."
            )
        elif result.kind == "ok":
            if not self.store.data.get("pending_new_password") and not self._auto_universal():
                self._finish_raw_removal()  # Removal-only job: the password is gone, nothing to apply.
            else:
                self.store.update(
                    phase="old_removed", wait_kind="", reset_until_date=0,
                    retry_at=0, next_attempt_at=0, password_apply_status="pending",
                )
                self._notice("Telegram confirmed removal of the old 2FA password. Applying the new password now.")
                await self._apply(adapter)
        else:
            raise SafeError("An unknown reset response was received. No further account change was attempted.")

    async def _apply(self, adapter):
        """Never initiate another reset after the old password has been removed."""
        data = self.store.reload()
        # v2.51: the password is about to be disabled. With the owner's switch
        # ON the saved universal password is the one that gets applied - also
        # for a job that saved its own password. An explicit /setpassword job
        # keeps the password the owner just confirmed for this account.
        universal = ""
        if data.get("password_action") != "set":
            universal = self._auto_universal()
            if universal:
                try:
                    self.vault.open(universal)  # Fail closed before any account change.
                except SafeError:
                    universal = ""
                    self._notice(
                        "AUTO UNIVERSAL PASSWORD is ON, but the saved universal password could not be opened. "
                        "Nothing was changed for this account. Save it again with /universal.")
        if universal and data.get("pending_new_password") != universal:
            self.store.update(pending_new_password=universal, pending_hint="")
            data = self.store.reload()
        if not data.get("pending_new_password"):
            self._finish_raw_removal()  # Defensive: a raw job has no password to apply.
            return
        plaintext = self.vault.open(data["pending_new_password"])
        info = await asyncio.wait_for(adapter.info(), timeout=40)
        if info.has_password:
            # It may have succeeded immediately before a crash, or the owner may
            # have set a different password elsewhere. Do not overwrite or reset it.
            self.store.update(
                reset_status="done", phase="done", password_apply_status="enabled_unconfirmed",
                pending_new_password="", pending_hint="", next_attempt_at=0, last_error_code="",
            )
            self._record("password_already_on")
            self._notice(
                account_identity(self.store.reload()) + "\n\n"
                "2FA is ON. This may be a successful password update from before a restart, "
                "or a change you made in another app. I did not change or reset it again, and no email was requested. "
                "Verify the password in Telegram. No password is sent in chat. This bot session was not logged out."
            )
            return
        self.store.update(phase="applying", password_apply_status="applying")
        try:
            success = await asyncio.wait_for(adapter.set_password(plaintext, data["pending_hint"]), timeout=90)
            if success is False:
                raise SafeError("Telegram did not confirm the new password. Check 2FA in the Telegram app.")
        finally:
            plaintext = ""  # Best effort only; Python cannot guarantee memory erasure.
        self.store.update(
            reset_status="done", phase="done", password_apply_status="applied",
            pending_new_password="", pending_hint="", next_attempt_at=0,
            reset_until_date=0, retry_at=0, wait_kind="", last_error_code="",
        )
        names = []
        try:
            labels = await asyncio.wait_for(adapter.device_labels(), timeout=60)
            names = [str((label.device or label.app) or "Unknown device") for label in labels
                     if not getattr(label, "current", False)]
        except asyncio.CancelledError:
            raise
        except Exception:
            names = []  # Device labels are display-only; the logout continues without them.
        logged_out = ""
        try:
            logged = await asyncio.wait_for(adapter.reset_other_sessions(), timeout=90)
            if logged:
                listing = ", ".join(names[:8]) + (" …" if len(names) > 8 else "")
                logged_out = (" All " + str(logged) + " other devices were logged out"
                              + (": " + listing + "." if names else "."))
                log.info("Password change: %d other sessions were logged out", logged)
            else:
                logged_out = " No other device was active; nothing needed a logout."
        except asyncio.CancelledError:
            raise
        except Exception as error:
            log.warning("Other-device logout deferred (%s)", type(error).__name__)
            logged_out = (" Other-device logout could not be confirmed (" + type(error).__name__
                          + "); open the Other devices report to verify.")
            # v2.56: a session younger than 24 hours cannot end other logins yet.
            # The same timed retry as the "End other devices" button takes over, so
            # a new password is never left with the old devices still logged in.
            try:
                from device_reset import (STATE_KEY as DEVICE_RESET_KEY, device_reset_state,
                                          fresh_wait, is_fresh_refusal)
                if is_fresh_refusal(error):
                    now = self.now()
                    state = device_reset_state(self.store.reload())
                    if not (state["status"] == "waiting" and state["retry_at"] > now):
                        created = 0
                        try:
                            for item in await asyncio.wait_for(adapter.authorizations(), 40):
                                if getattr(item, "current", False):
                                    created = int(getattr(item, "created_at", 0) or 0)
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            created = 0
                        wait = fresh_wait(created, now)
                        state.update(status="waiting", requested_at=now, retry_at=now + wait, attempts=1,
                                     fresh_attempts=1, other_attempts=0, done_at=0, ended=0,
                                     last_error=type(error).__name__[:80], created_at=created)
                        self.store.update(**{DEVICE_RESET_KEY: state})
                        logged_out = (" Telegram will not log out the other devices yet because this bot session "
                                      "is less than 24 hours old. The bot will do it automatically at "
                                      + when(now + wait) + " (in " + remaining(now + wait, now)
                                      + ") and tell you the result.")
            except asyncio.CancelledError:
                raise
            except Exception as schedule_error:
                log.warning("Other-device retry could not be scheduled (%s)", type(schedule_error).__name__)
        title = "PASSWORD SET DONE" if data.get("password_action") == "set" else "PASSWORD RESET DONE"
        source = (" Applied: your saved UNIVERSAL password (auto-apply is ON; /autopass off keeps a job's own password)."
                  if universal else "")
        self._record("password_applied")
        log.info("New 2FA password confirmed by Telegram for %s; encrypted pending value cleared",
                 self._key() or "the selected profile")
        self._notice(
            "PIN\n" + title + "\n" + account_identity(data) + "\n\n"
            "Telegram confirmed the new 2FA password is ON." + source + logged_out + " "
            "No recovery email was requested or changed. The saved copy was cleared after confirmation and is not included here. "
            "This bot session was not logged out."
        )

    def _defer(self, error: Exception):
        seconds = retry_seconds(error)
        code = type(error).__name__[:80]
        data = self.store.reload()
        fields = {"next_attempt_at": self.now() + seconds, "last_error_code": code}
        if data["phase"] == "applying":
            fields["password_apply_status"] = "not_confirmed"
        self.store.update(**fields)
        log.warning("Recovery deferred (%s), no exception values logged", code)
        self._notice(
            public_error(error) + " State is preserved. "
            + ("IMPORTANT: the old password is already removed; the new password is not yet confirmed. Check 2FA in the app. "
               if data["phase"] in ("old_removed", "applying") else "")
            + f"Next automatic attempt no earlier than {when(self.now() + seconds)}."
        )

    async def audit(self, adapter=None) -> tuple[str, str]:
        """Passive real-time reconciliation with Telegram (read-only).

        Detects and reports: a deadline Telegram changed (saved state is
        reconciled), a reset cancelled outside this bot (owner informed once
        per deadline), and 2FA unexpectedly OFF. Never starts a request and
        never applies a password; the hourly tick keeps that authority.
        """
        async with self.lock:
            data = self.store.reload()
            if data["reset_status"] != "waiting":
                return ("idle", "No saved job to monitor.")
            adapter = adapter or await self.sessions.ensure()
            info = await asyncio.wait_for(adapter.info(), timeout=40)
            now = self.now()
            lines = []
            if info.pending_reset_date:
                if int(info.pending_reset_date) != int(data.get("reset_until_date") or 0):
                    self._waiting(int(info.pending_reset_date), existing=True, event="deadline_changed")
                    kind = "changed"
                    lines.append("Telegram's deadline CHANGED to " + when(info.pending_reset_date)
                                 + " (saved state updated). Remaining: "
                                 + remaining(info.pending_reset_date, now) + ".")
                else:
                    kind = "ok"
                    lines.append("Reset is ACTIVE at Telegram and matches the saved state. Deadline: "
                                 + when(info.pending_reset_date) + " (remaining "
                                 + remaining(info.pending_reset_date, now) + ").")
            elif data.get("phase") == "cooldown":
                kind = "ok"
                lines.append("Eligibility cooldown is ON (Telegram decides). Next permitted request: "
                             + when(int(data.get("retry_at") or 0)) + ".")
            elif not info.has_password:
                kind = "off"
                lines.append("IMPORTANT: 2FA is currently OFF at Telegram — the old password was removed and "
                             "the new one is not applied yet. The saved job applies it at the next automatic check.")
            elif data.get("phase") == "waiting":
                deadline = int(data.get("reset_until_date") or 0)
                kind = "cancelled"
                if int(data.get("cancel_detected_for") or 0) != deadline:
                    self.store.update(cancel_detected_for=deadline)
                    self._record("cancelled_outside", until=deadline)
                    self._notice(
                        "RESET WAS STOPPED (daily monitor)\n" + account_identity(self.store.reload()) + "\n\n"
                        "Telegram reports NO active reset while 2FA is still ON: someone cancelled it outside this bot. "
                        "The saved job stays only until its saved deadline (" + when(deadline) + "); the bot then closes it "
                        "and will NOT request the reset again. To clear it now use /cancel; to start again, confirm a new "
                        "reset yourself. No waiting period is skipped. No password is included. "
                        "This bot session was not logged out.")
                lines.append("Reset request NOT found at Telegram (2FA still ON) — it was cancelled outside "
                             "this bot. The owner has been informed.")
            else:
                kind = "ok"
                lines.append("A confirmed operation is being reconciled with Telegram; no deadline is guessed.")
            lines.append("2FA password: " + ("ON" if info.has_password else "OFF") + ".")
            self.store.update(last_audit_at=now, last_audit_error="", last_audit_kind=kind)
            return (kind, "\n".join(lines))

    def audit_failed(self, code: str) -> None:
        """v2.62: the monitor could not read Telegram for this waiting job.

        The saved job and its deadline are untouched. The owner is told at
        most once a day, so a check that cannot run is never mistaken for
        "everything is fine"."""
        now = self.now()
        data = self.store.reload()
        if data.get("reset_status") != "waiting":
            return
        self.store.update(last_audit_error=str(code)[:80], last_audit_kind="failed")
        if now - int(data.get("audit_fail_notified_at") or 0) < 86400:
            return
        self.store.update(audit_fail_notified_at=now)
        self._notice(
            "RESET CHECK FAILED\n" + account_identity(self.store.reload()) + "\n\n"
            "The bot could not check this account's pending password reset against Telegram (" + str(code)[:80] + "). "
            "The saved job and its deadline are unchanged; nothing was requested or cancelled. The bot tries again at "
            "its next check. If this keeps failing, the session may have been logged out elsewhere and a fresh login "
            "may be needed.")

    async def tick(self, manual: bool = False) -> str:
        """Run on startup, hourly, and on /check. Never execute before server time."""
        async with self.lock:
            data = self.store.reload()
            if data["reset_status"] != "waiting":
                return self.summary()
            # Manual checks also respect rate limits and server-controlled dates.
            if data["next_attempt_at"] and self.now() < int(data["next_attempt_at"]):
                return self.summary()
            try:
                if not data["registered"] or not int(data.get("account_user_id") or 0):
                    raise SafeError("This account is not phone-verified. Automatic work is paused; use /verify for this profile.")
                if data.get("pending_new_password"):
                    self.vault.open(data["pending_new_password"])  # Fail closed before any account change.
                adapter = await self.sessions.ensure()
                if data["phase"] in ("old_removed", "applying"):
                    await self._apply(adapter)
                    return self.summary()
                info = await asyncio.wait_for(adapter.info(), timeout=40)
                if not info.has_password:
                    if not data.get("pending_new_password") and not self._auto_universal():
                        self._finish_raw_removal()  # The removal-only job is already complete.
                        return self.summary()
                    self.store.update(phase="old_removed")
                    await self._apply(adapter)
                elif info.pending_reset_date and info.pending_reset_date > self.now():
                    if info.pending_reset_date != data["reset_until_date"]:
                        self._waiting(int(info.pending_reset_date), existing=True)
                elif data["phase"] == "waiting" and not info.pending_reset_date:
                    # Someone cancelled it outside this bot. The owner's rule
                    # (v2.30): a cancelled reset is NEVER requested again
                    # automatically — the saved job simply closes and the owner
                    # is informed once. Restarting is always a manual decision.
                    if int(data.get("cancel_detected_for") or 0) != int(data.get("reset_until_date") or 0):
                        self._record("cancelled_outside", until=int(data.get("reset_until_date") or 0))
                    self.store.update(
                        reset_status="cancelled", phase="cancelled", wait_kind="",
                        reset_until_date=0, reset_started_at=0, retry_at=0,
                        next_attempt_at=0, password_apply_status="not_started",
                        pending_new_password="", pending_hint="", last_error_code="",
                    )
                    self._notice(
                        "RESET WAS STOPPED\n" + account_identity(self.store.reload()) + "\n\n"
                        "Telegram reports no active reset while 2FA is still ON — the reset "
                        "was stopped outside this bot. The saved job is now closed. "
                        "This reset will NOT be requested again automatically; start it "
                        "yourself if you want it. No password is included. This bot session was not logged out."
                    )
                    log.info("Reset job closed for %s: it was cancelled outside this bot",
                             self._key() or "the selected profile")
                else:
                    self._notice("Telegram's saved deadline is due. Checking the official reset request now; no waiting period is skipped.")
                    await self._request(adapter)
            except Exception as error:
                self._defer(error)
            return self.summary()

    async def cancel(self) -> str:
        async with self.lock:
            data = self.store.reload()
            # v2.51: only a job that was actually active can have had its
            # password disabled by this bot's reset flow.
            was_active = data["reset_status"] == "waiting" and data.get("password_action") != "set"
            if not data["registered"] or not int(data.get("account_user_id") or 0):
                raise SafeError("Verify this account with /verify before cancelling a Telegram reset.")
            try:
                adapter = await self.sessions.ensure()
            except Exception as error:
                if not session_is_dead(error):
                    raise
                # v2.48: a session Telegram refuses can never decline its pending reset, so
                # /cancel failed forever and the profile could not be removed. Only the LOCAL
                # job is cleared; the server side is reported as untouched, never as cancelled.
                until = int(data.get("reset_until_date") or 0)
                self.store.update(
                    reset_status="cancelled", phase="cancelled", reset_until_date=0,
                    reset_started_at=0, retry_at=0, next_attempt_at=0, wait_kind="",
                    pending_new_password="", pending_hint="", password_apply_status="not_started", last_error_code="",
                )
                self._record("cancelled_by_owner_local_only")
                log.info("Owner cancelled local recovery work for %s; the session is not logged in, so any Telegram "
                         "reset was NOT declined", self._key() or "the selected profile")
                return ("Local job cancelled. IMPORTANT: this session is not logged in, so Telegram's pending password "
                        "reset could NOT be declined" + (f" - Telegram will still finish it around {when(until)}" if until else "")
                        + ". This bot will not manage this account's password any more.")
            info = await asyncio.wait_for(adapter.info(), timeout=40)
            if info.pending_reset_date:
                try:
                    declined = await asyncio.wait_for(adapter.decline(), timeout=40)
                    if declined is False:
                        raise SafeError("Telegram did not confirm server cancellation.")
                except Exception as error:
                    # Never claim server cancellation if it actually failed.
                    raise SafeError(public_error(error) + " Cancellation was NOT confirmed; the saved job remains active.") from None
            self.store.update(
                reset_status="cancelled", phase="cancelled", reset_until_date=0,
                reset_started_at=0, retry_at=0, next_attempt_at=0, wait_kind="",
                pending_new_password="", pending_hint="", password_apply_status="not_started", last_error_code="",
            )
            self._record("cancelled_by_owner")
            log.info("Owner cancelled local recovery work for %s; any active Telegram reset was declined",
                     self._key() or "the selected profile")
            if not info.has_password:
                if was_active:
                    try:
                        if await self._apply_universal_after_cancel(adapter):
                            return ("Automatic work cancelled. 2FA was OFF, so AUTO UNIVERSAL PASSWORD applied your saved "
                                    "universal password now. No device was logged out. /autopass off disables this.")
                    except Exception as error:
                        log.warning("Auto universal password after cancel deferred (%s)", type(error).__name__)
                return "Automatic work cancelled and pending password cleared. IMPORTANT: 2FA is currently OFF; set it in Telegram or use /setpassword. An already-removed password cannot be restored by cancellation."
            return "Cancellation confirmed. Saved automatic work and pending password were cleared. Cancelling may cause a Telegram cooldown before another reset."

    async def _apply_universal_after_cancel(self, adapter) -> bool:
        """v2.51: a cancel left 2FA OFF. With the switch ON the saved universal
        password is applied. The job stays cancelled and NO device is logged out."""
        universal = self._auto_universal()
        if not universal:
            return False
        try:
            plaintext = self.vault.open(universal)
        except SafeError:
            self._notice("AUTO UNIVERSAL PASSWORD is ON, but the saved universal password could not be opened. "
                         "Nothing was changed for this account.")
            return False
        info = await asyncio.wait_for(adapter.info(), timeout=40)
        if info.has_password:
            return False  # Someone set a password meanwhile; never overwrite it.
        self.store.update(password_apply_status="applying")
        try:
            applied = await asyncio.wait_for(adapter.set_password(plaintext, ""), timeout=90)
            if applied is False:
                raise SafeError("Telegram did not confirm the universal password.")
        except Exception:
            self.store.update(password_apply_status="not_confirmed")
            raise
        finally:
            plaintext = ""  # Best effort only; Python cannot guarantee memory erasure.
        self.store.update(password_apply_status="applied")
        self._record("universal_password_applied")
        log.info("Auto universal password applied after a cancel that left 2FA OFF")
        self._notice(account_identity(self.store.reload()) + "\n\n"
                     "AUTO UNIVERSAL PASSWORD: 2FA was OFF after the cancel, so your saved universal password is now ON. "
                     "No device was logged out and the cancelled job was not restarted. /autopass off disables this.")
        return True

    async def spamcheck(self) -> str:
        async with self.lock:
            if not self.store.data["registered"] or not int(self.store.data.get("account_user_id") or 0):
                raise SafeError("Verify the selected account with /verify before contacting @SpamBot.")
            now = self.now()
            if now - int(self.store.data["last_spamcheck_at"] or 0) < 60:
                raise SafeError("Wait at least 60 seconds between /spamcheck requests.")
            adapter = await self.sessions.ensure()
            self.store.update(last_spamcheck_at=now)
            log.info("Owner requested a single /start message to official @SpamBot")
            result = await asyncio.wait_for(adapter.spamcheck(), timeout=45)
            try:
                cleaned = await asyncio.wait_for(adapter.clear_spambot_chat(), timeout=90)
                result += ("\n\nSpamBot chat fully cleared: " + str(cleaned)
                           + " messages deleted — nothing is left in @SpamBot.")
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("SpamBot chat cleanup deferred (%s)", type(error).__name__)
            return result
