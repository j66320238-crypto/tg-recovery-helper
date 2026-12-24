#!/usr/bin/env python3
"""Private multi-account Telegram recovery UI (English).

owner_id controls WHO may operate the bot. account_user_id identifies WHICH
verified account a profile manages. They are deliberately independent.
Only the owner's own accounts may be enrolled. No bulk reset or wait bypass.
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import hmac
import logging
import os
import queue
import re
import secrets
import shutil
import signal
import socket
import time
from logging.handlers import QueueHandler, QueueListener, RotatingFileHandler
from pathlib import Path

from telegram import BotCommand, InlineKeyboardButton as Button, InlineKeyboardMarkup as Markup, Update
from telegram.constants import ChatType
from telegram.error import BadRequest
from telegram.ext import Application, CallbackQueryHandler, CommandHandler, ContextTypes, MessageHandler, filters

from accounts import AccountRegistry, scheduler_delay
from dashboard import account_keyboard, account_screen, accounts_screen, import_screen
from ingest import SessionRouter, ImportResult
from security_alerts import SecurityMonitor, alerts_screen, ENABLED_KEY
from login_guard import LoginGuard, autolock_screen, parse_duration, protection_screen, stamp
from otp_forward import ENABLED_KEY as OTP_ENABLED_KEY, OtpForwarder, otp_screen
from login_email import (CACHE_KEY, LoginEmailService, change_state, email_lines, email_screen,
                         info_cache, masked_email)
from tempmail import TempMail
from ui_state import pin_owner_message, restore as restore_ui, save as save_ui, durable_handler
from backup import AutoBackup
from host_switch import (current_host_key, current_host_label, load_hosts, perform_switch,
                         save_hosts, switch_screen, sync_standby)
from sessions import MAX_SESSION_BYTES, account_identity, client_is_up, phone_digits, public_error
from storage import ProcessLock, SafeError, Store, private_mode, write_stats
from chat_boost import USAGE as BOOST_USAGE, parse_target
from otp_fetch import age_text, fetch_latest_otp
from add_id import AddIdService, AddIdStopped
from device_reset import DeviceResetService, confirm_screen
import phone_change

ROOT = Path(__file__).resolve().parent
VERSION = "2.68"
AUDIT_TIMEOUT = 120            # v2.62: one account's reset check, including the wait for its own lock
RESET_MONITOR_MIN = 3600       # v2.62: never poll faster than hourly
RESET_MONITOR_MAX = 21600      # v2.62: never wait longer than six hours between two passes
RESET_MONITOR_STALE = 43200    # v2.62: the hourly scheduler warns when no pass completed for 12 h
SHUTDOWN_MARKER = ".shutdown_requested"
STANDBY_MARKER = ".host_standby"


def reset_monitor_delay(config: dict) -> int:
    """v2.62: seconds until the next reset-monitor pass.

    The configured interval, kept between one hour and reset_monitor_max_seconds
    (six hours by default). A reset cancelled outside the bot is therefore
    reported well within 24 hours, with room for a failed check to be retried."""
    def _int(value, fallback):
        try:
            return int(value)
        except (TypeError, ValueError):
            return fallback
    wanted = _int(config.get("daily_audit_seconds", 86400), 86400)
    cap = _int(config.get("reset_monitor_max_seconds", RESET_MONITOR_MAX), RESET_MONITOR_MAX)
    cap = max(RESET_MONITOR_MIN, min(cap, RESET_MONITOR_MAX))
    return max(RESET_MONITOR_MIN, min(wanted, cap))


def shutdown_requested(root: Path | None = None) -> bool:
    """v2.43: True once the owner stopped the bot with /shutdown on THIS host.

    The marker blocks every automatic start path here (the phone watchdog's
    remote start-try included): manage.py start spawns this process, which
    exits immediately while the marker is present."""
    return ((root or ROOT) / SHUTDOWN_MARKER).is_file()


def standby_requested(root: Path | None = None) -> bool:
    """True when this host is in standby because another server is hosting."""
    return ((root or ROOT) / STANDBY_MARKER).is_file()


def write_shutdown_marker(root: Path | None = None) -> None:
    """Durably record the owner's stop intent BEFORE the process stops."""
    path = (root or ROOT) / SHUTDOWN_MARKER
    path.write_text("requested=%d by=owner\n" % int(time.time()))
    private_mode(path)
log = logging.getLogger(__name__)
FOOTER = "\n\nTelegram controls the required wait; it cannot be skipped."
INPUT_DELETE_TIMEOUT = 2


def menu() -> Markup:
    return Markup([
        [Button("My IDs", callback_data="myids"), Button("Current account", callback_data="dashboard")],
        [Button("Reset password", callback_data="reset"), Button("Universal password", callback_data="universal")],
        [Button("Live status", callback_data="status"), Button("Protection lock", callback_data="protection")],
        [Button("Add my account", callback_data="addaccount"), Button("SpamBot check", callback_data="spamcheck")],
        [Button("Add ID (number + OTP)", callback_data="addid")],
        [Button("Change number", callback_data="changenumber")],
        [Button("Check saved job", callback_data="check"), Button("Cancel THIS reset", callback_data="cancel")],
        [Button("Security alerts", callback_data="alerts"), Button("Session setup", callback_data="session")],
        [Button("Email", callback_data="email"), Button("OTP forward", callback_data="otpfwd")],
        [Button("Fetch latest OTP", callback_data="fetchotp"), Button("Auto-pass", callback_data="autopass")],
        [Button("Switch server", callback_data="switch"), Button("Help", callback_data="help")],
    ])


def owner_allowed(user_id: int | None, chat_type: str | None, owner_id: int) -> bool:
    return bool(owner_id and user_id == owner_id and chat_type == ChatType.PRIVATE)


def runtime_of(context):
    return context.application.bot_data["runtime"]


async def allowed(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    rt = runtime_of(context)
    uid = update.effective_user.id if update.effective_user else None
    chat_type = update.effective_chat.type if update.effective_chat else None
    if owner_allowed(uid, chat_type, int(rt.store.data["owner_id"])):
        restore_ui(context)
        return True
    if update.callback_query:
        with contextlib.suppress(Exception):
            await update.callback_query.answer("Access denied.", show_alert=True)
    elif update.effective_message:
        with contextlib.suppress(Exception):
            await update.effective_message.reply_text("Access denied.")
    return False


async def reply(update: Update, context, text: str, keyboard: Markup | None = None, *, edit=False, show_active=True, wait_notice=True):
    if not update.effective_message:
        return
    save_ui(context)  # Save the next input step BEFORE displaying its prompt.
    try:
        label = runtime_of(context).current.label()
    except Exception:
        label = "Account setup — use /accounts"
    body = (("ACTIVE: " + label + "\n\n" if show_active else "") + text)[:3600] + (FOOTER if wait_notice else "")
    options = {"reply_markup": keyboard or menu(), "disable_web_page_preview": True}
    query = update.callback_query
    if edit and query and callable(getattr(query, "edit_message_text", None)):
        try:
            await query.edit_message_text(body, **options)
            return
        except BadRequest as error:
            if "message is not modified" in str(error).lower():
                return
            # An old/non-editable message gets a fresh screen instead.
    await update.effective_message.reply_text(body, **options)


async def erase_input(update: Update):
    # Best effort only; deleting a cloud-chat message is not secure erasure.
    if update.effective_message:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(update.effective_message.delete(), timeout=INPUT_DELETE_TIMEOUT)


def clear_draft(context):
    draft = context.user_data.get("draft")
    if isinstance(draft, dict) and draft.get("mode") == "addid":
        with contextlib.suppress(Exception):
            runtime_of(context).add_id.abandon_later(str(draft.get("nonce") or ""))  # v2.54: no half-open login
    for key in ("flow", "draft", "after_session", "session_choices", "session_account", "session_intent_at",
                "cancel_nonce", "cancel_account", "remove_nonce", "remove_account",
                "upload_nonce", "upload_account", "upload_until",
                "email_account", "email_nonce", "email_created",
                "phone_account", "phone_created",
                "shutdown_nonce", "shutdown_created"):
        context.user_data.pop(key, None)
    save_ui(context)


def same_account(context, key: str) -> bool:
    return bool(key and key == runtime_of(context).registry.active_key)


class Runtime:
    def __init__(self, store: Store):
        self.store = store  # Controller secrets + owner_id, never an active account state.
        self.registry = AccountRegistry(store)
        self.vault = self.registry.vault
        self.router = SessionRouter(self.registry)
        self.add_id = AddIdService(self.registry, self.router)  # v2.54: number + code + 2FA password
        self.notice_lock = asyncio.Lock()
        self.task = None
        self.security = SecurityMonitor(self.registry, self.store)
        self.security_task = None
        self.guard = LoginGuard(self.registry, self.store)
        self.guard_task = None
        self.email = LoginEmailService(self.registry, self.store)
        self.tempmail = TempMail()  # v2.64: disposable mailbox for the one-tap login-email change
        self.otp_forward = OtpForwarder(self.registry, self.store)
        self.device_reset = DeviceResetService(self.registry, self.store)  # v2.56: End other devices + retry
        self.device_reset_task = None
        self.backup = AutoBackup(self.registry, self.store)

        async def _official_message_seen(account):
            # The forwarder is the only reader of the official chat: a new
            # message asks the login guard and the security monitor once.
            # Idle workers otherwise only deliver what is already saved.
            for check in (self.guard.poll_account, self.security.poll_account):
                try:
                    # v2.34: a stuck guard/monitor poll must never freeze the
                    # forwarder's worker; each follow-up gets its own deadline.
                    await asyncio.wait_for(check(account), 180)
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    if isinstance(error, (TimeoutError, asyncio.TimeoutError, ConnectionError)):
                        try:
                            await asyncio.wait_for(account.sessions._drop_cached(), 10)
                        except Exception:
                            pass
                    log.warning("Official-message follow-up deferred (%s); no values logged",
                                type(error).__name__)

        self.otp_forward.on_login = _official_message_seen
        self.otp_forward_task = None
        self.backup_task = None
        self.maintenance_task = None
        self.heartbeat_task = None
        self.audit_task = None
        # v2.43: uptime for the read-only /diag screen, plus the two new
        # background workers (server-time probe, daily WARNING digest).
        self.started_at = int(time.time())
        self.time_task = None
        self.digest_task = None

    @property
    def current(self):
        return self.registry.get()

    @property
    def account_store(self):
        return self.current.store

    @property
    def sessions(self):
        return self.current.sessions

    @property
    def engine(self):
        return self.current.engine

    async def flush(self, app: Application):
        async with self.notice_lock:
            sources = [(None, self.store, "Controller notice")]
            for key in self.registry.keys():
                try:
                    account = self.registry.get(key)
                    sources.append((key, account.store, account.label()))
                except Exception as error:
                    log.warning("Skipped unreadable account notice queue (%s)", type(error).__name__)
            for key, store, label in sources:
                while store.reload()["notices"]:
                    text = store.data["notices"][0]
                    keyboard = Markup([[Button("Open this account", callback_data="account:" + key)],
                                       [Button("My IDs", callback_data="myids")]]) if key else menu()
                    pin = text.startswith("PIN\n")
                    body = text[4:] if pin else text
                    try:
                        sent = await app.bot.send_message(
                            int(self.store.data["owner_id"]),
                            ("UPDATE FOR: " + label + "\n\n" + body)[:3600] + FOOTER,
                            reply_markup=keyboard, disable_web_page_preview=True,
                        )
                    except Exception as error:
                        log.warning("Owner notification retained (%s)", type(error).__name__)
                        break
                    notices = list(store.reload()["notices"])
                    if text in notices:
                        notices.remove(text)
                    store.update(notices=notices)
                    if pin:
                        await pin_owner_message(app.bot, int(self.store.data["owner_id"]), sent)

    async def email_status_baseline(self):
        """Read-only login-email status fill; failures stay per-account and silent."""
        try:
            await asyncio.sleep(5)  # Startup does not contact account sessions.
        except asyncio.CancelledError:
            raise
        except Exception as error:
            log.warning("Login-email status baseline skipped (%s); no values logged", type(error).__name__)

    async def worker(self, app: Application):
        while True:
            try:
                await self.registry.tick_all()
                self.reset_monitor_watchdog()
                await self.flush(app)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                # v2.45i: the interval/delay computation used to sit OUTSIDE
                # this guard, so one failing config read or next_due() killed
                # the scheduler task in silence - no saved reset would ever be
                # applied again. Now a failure only delays the next pass.
                log.warning("Scheduler iteration failed (%s); no raw values logged", type(error).__name__)
                delay = 60
            else:
                interval = int(self.store.data.get("scheduler_interval_seconds", 3600))
                delay = scheduler_delay(int(time.time()), interval, self.registry.next_due())
            await asyncio.sleep(delay)

    @staticmethod
    def _touch_heartbeat(hb: Path):
        # v2.42 audit fix: atomic tmp+rename (the external watchdog never
        # reads a half-written stamp) and always called off the event loop.
        tmp = hb.parent / ".heartbeat.tmp"
        tmp.write_text(str(int(time.time())))
        os.replace(tmp, hb)

    async def heartbeat(self):
        """v2.42: touch a timestamp file every minute so an EXTERNAL watchdog can
        tell a frozen event loop (NFS/IO stall, D-state) from a healthy one."""
        hb = self.store.root / ".heartbeat"
        while True:
            try:
                # Off the loop: a stalled shared disk no longer freezes every
                # other task with this write; the stamp still goes stale, so
                # the external watchdog keeps detecting true freezes.
                await asyncio.wait_for(asyncio.to_thread(self._touch_heartbeat, hb), 15)
            except asyncio.CancelledError:
                raise
            except Exception:
                # v2.45i: a stamp write failing with any other type used to
                # end the heartbeat task silently.
                pass
            await asyncio.sleep(60)

    async def maintenance(self):
        """One local housekeeping pass: stale auto-imported session copies and
        old .runtime databases. Saved jobs, sessions in use and owner files in
        the shared sessions/ folder are never touched."""
        try:
            await asyncio.sleep(15)  # Let startup sessions settle first.
        except asyncio.CancelledError:
            raise
        now = int(time.time())
        removed = 0
        for key in self.registry.keys():
            try:
                account = self.registry.get(key)
                data = account.store.reload()
                current = str(data.get("session_name") or "").rsplit("/", 1)[-1]
                folder = account.store.root / "sessions"
                if folder.is_dir():
                    for path in folder.glob("auto_*.session"):
                        if path.name == current or path.is_symlink() or not path.is_file():
                            continue
                        if now - int(path.stat().st_mtime) > 30 * 86400:
                            path.unlink(missing_ok=True)
                            removed += 1
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("Maintenance skipped one profile item (%s)", type(error).__name__)
        runtime_root = self.registry.root / ".runtime"
        if runtime_root.is_dir():
            for entry in list(runtime_root.iterdir()):
                try:
                    # v2.42 audit fix: a directory's own mtime ignores rewrites
                    # INSIDE it, so a live adapter's runtime database could sit
                    # in a folder whose mtime is weeks old and be deleted under
                    # it. Judge staleness by the newest thing in the entry.
                    if now - self._newest_mtime(entry) > 14 * 86400:
                        if entry.is_dir():
                            shutil.rmtree(entry, ignore_errors=True)
                        else:
                            entry.unlink(missing_ok=True)
                        removed += 1
                except asyncio.CancelledError:
                    raise
                except Exception as error:
                    log.warning("Maintenance skipped one runtime item (%s)", type(error).__name__)
        if removed:
            log.info("Local maintenance removed %d stale copies; sessions and saved jobs untouched", removed)

    @staticmethod
    def _newest_mtime(entry: Path) -> int:
        """Newest mtime of the entry itself or anything inside it."""
        newest = entry.stat().st_mtime
        if entry.is_dir():
            for child in entry.rglob("*"):
                try:
                    newest = max(newest, child.stat().st_mtime)
                except OSError:
                    continue
        return int(newest)

    async def daily_audit_all(self, app: Application):
        """One passive real-time pass over every waiting job; notices flush after.

        v2.62: every account has its own deadline, so one account that cannot
        be read (busy or dead session) no longer holds up the accounts behind
        it. The pass records when it ran, and an account it could not check is
        reported to the owner once a day instead of staying silent."""
        waiting = checked = failed = 0
        for key in self.registry.keys():
            account = None
            counted = False
            try:
                account = self.registry.get(key)
                data = account.store.reload()
                if data.get("reset_status") != "waiting":
                    continue
                waiting += 1
                counted = True
                await asyncio.wait_for(account.engine.audit(), AUDIT_TIMEOUT)
                checked += 1
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("Reset monitor could not check one account (%s)", type(error).__name__)
                if not counted:
                    continue  # not a waiting job: nothing to report
                failed += 1
                try:
                    account.engine.audit_failed(type(error).__name__)
                except Exception as failure:
                    log.warning("Reset-check failure could not be recorded (%s)", type(failure).__name__)
        try:
            self.store.update(reset_monitor={"last_pass_at": int(time.time()), "waiting": waiting,
                                             "checked": checked, "failed": failed})
        except Exception as error:
            log.warning("Reset monitor state could not be saved (%s)", type(error).__name__)
        try:
            await asyncio.wait_for(self.flush(app), 180)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            log.warning("Reset monitor notices stay queued (%s)", type(error).__name__)
        if waiting:
            log.info("Reset monitor pass finished: %s waiting, %s checked, %s not checked",
                     waiting, checked, failed)

    async def audit_worker(self, app: Application):
        """Every waiting reset is checked against Telegram several times a day
        (v2.62: at most six hours apart, the first pass five minutes after start)."""
        try:
            await asyncio.sleep(300)  # First audit shortly after startup.
        except asyncio.CancelledError:
            raise
        while True:
            try:
                await self.daily_audit_all(app)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("Daily audit iteration failed (%s); no raw values logged", type(error).__name__)
                delay = 3600
            else:
                # v2.45i: reload() sat outside the guard - one disk error ended
                # the daily reset audit for the rest of the process life.
                # v2.62: at most reset_monitor_max_seconds (six hours), so a
                # reset cancelled outside the bot is reported well within 24 h.
                delay = reset_monitor_delay(self.store.reload())
            await asyncio.sleep(delay)

    def reset_monitor_watchdog(self) -> None:
        """v2.62: the hourly scheduler checks that the reset monitor still runs.

        A monitor pass stuck on one account would leave every waiting reset
        unchecked in silence. This only warns (log line and one notice a day);
        it never changes a job and never contacts Telegram."""
        try:
            config = self.store.reload()
            waiting = False
            for key in self.registry.keys():
                try:
                    if self.registry.get(key).store.reload().get("reset_status") == "waiting":
                        waiting = True
                        break
                except Exception:
                    continue
            if not waiting:
                return
            state = config.get("reset_monitor")
            state = state if isinstance(state, dict) else {}
            recorded = int(state.get("last_pass_at") or 0)
            last = recorded or int(self.started_at)
            now = int(time.time())
            if now - last <= RESET_MONITOR_STALE:
                return
            if now - int(config.get("reset_monitor_warned_at") or 0) < 86400:
                return
            self.store.update(reset_monitor_warned_at=now)
            log.warning("Reset monitor has not completed a pass for %s s while a reset is waiting", now - last)
            since = (time.strftime("%d %b %Y, %H:%M UTC", time.gmtime(recorded)) if recorded
                     else "this bot started")
            self.store.queue(
                "RESET MONITOR CHECK\n\n"
                "A password reset is waiting, but the bot's automatic reset check has not completed since "
                + since + ". The bot is running and no job was changed. Open the waiting account and press "
                "Refresh to read Telegram now.")
        except Exception as error:
            log.warning("Reset monitor watchdog skipped (%s)", type(error).__name__)

    async def probe_time_offset(self):
        """v2.43: compare THIS host's clock with Telegram's own server time.

        A wrong clock (a phone failover host can drift) would silently move
        every reset deadline. Telethon's MTProto layer already maintains the
        server-clock correction from every connect (and message exchange), so
        reading it needs NO request at all; adapters without it fall back to
        ONE read-only updates.GetState call — only through an
        already-connected adapter. No clock is ever set; the offset is only
        reported (store + /diag) and warned about.
        """
        for key in self.registry.keys():
            try:
                account = self.registry.get(key)
                adapter = getattr(account.sessions, "adapter", None)
                client = getattr(adapter, "client", None)
                if adapter is None or client is None or not client_is_up(client):
                    continue
                state = getattr(getattr(client, "_sender", None), "_state", None)
                mtproto = getattr(state, "time_offset", None)
                if isinstance(mtproto, (int, float)):
                    # MTProto offset = server - local; report local - server.
                    offset = -int(mtproto)
                else:
                    server = int(await asyncio.wait_for(adapter.server_now(), 25))
                    if server <= 0:
                        continue
                    offset = int(time.time()) - server
                now = int(time.time())
                self.store.update(time_offset_seconds=offset, time_offset_at=now,
                                  time_offset_source=account.label())
                if abs(offset) > 120 and now - int(self.store.reload().get("time_offset_warned_at") or 0) >= 86400:
                    self.store.update(time_offset_warned_at=now)
                    log.warning("Host clock differs from Telegram by %ds; fix the host time source", offset)
                return offset
            except asyncio.CancelledError:
                raise
            except Exception as error:
                # The traceback makes the next skip diagnosable in one look;
                # it carries code paths only, never any private values.
                log.info("Server-time probe skipped one account (%s)", type(error).__name__, exc_info=True)
        return None

    async def time_worker(self):
        """v2.43: server-time check at startup and then every 6 hours."""
        await asyncio.sleep(90)
        while True:
            try:
                await self.probe_time_offset()
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("Server-time probe deferred (%s)", type(error).__name__)
            await asyncio.sleep(6 * 3600)

    async def host_worker(self, app: Application):
        """Sync standby server every 24h and auto-rotate active server every 48h."""
        await asyncio.sleep(300)
        while True:
            try:
                cfg = load_hosts(self.store.root)
                cur = current_host_key(self.store.root, cfg)
                hosts = cfg.get("hosts", {})
                peers = [k for k in hosts if k != cur]
                if cur in hosts and peers:
                    peer = peers[0]
                    now = int(time.time())
                    last_sync = int(cfg.get("last_sync_at") or 0)
                    last_sw = int(cfg.get("last_switch_at") or 0)
                    sync_int = max(3600, int(cfg.get("auto_sync_seconds") or 86400))
                    sw_int = max(3600, int(cfg.get("auto_switch_seconds") or 172800))
                    if not last_sw:
                        cfg["last_switch_at"] = now
                        save_hosts(self.store.root, cfg)
                        last_sw = now
                    if bool(cfg.get("auto_switch_enabled", True)) and now - last_sw >= sw_int:
                        import threading
                        msg = await perform_switch(self.store.root, peer)
                        await app_notify(app, int(self.store.reload()["owner_id"]),
                                         "AUTO-SWITCH (2-day rotation)\n" + msg)
                        threading.Timer(8.0, lambda: os._exit(0)).start()
                        os.kill(os.getpid(), signal.SIGTERM)
                        return
                    if now - last_sync >= sync_int:
                        await sync_standby(self.store.root, peer)
                        log.info("Standby server (%s) synced (24h keep-fresh)", peer)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("Host sync/switch deferred (%s)", type(error).__name__)
            await asyncio.sleep(3600)

    def _digest_lines(self, path: Path, offset: int):
        """v2.43: count WARNING records since the last digest offset.

        Only fixed message heads are kept as keys (classes + counts); a line
        body could hold private values and is never copied. Returns
        (counts, new_offset) or None when the log cannot be read.
        """
        try:
            size = path.stat().st_size
        except OSError:
            return None
        if offset > size:  # The log rotated; start over from the fresh file.
            offset = 0
        counts: dict[str, int] = {}
        try:
            with path.open("rb") as handle:
                handle.seek(offset)
                while True:
                    line = handle.readline()
                    if not line:
                        break
                    text = line.decode("utf-8", "replace")
                    if " WARNING " in text:
                        head = text.split(" WARNING ", 1)[1].split(" (")[0][:60].strip()
                        if head:
                            counts[head] = counts.get(head, 0) + 1
                end = handle.tell()
        except OSError:
            return None
        return counts, end

    async def digest_worker(self, app: Application):
        """v2.43: one daily WARNING summary notice to the owner — counts only."""
        await asyncio.sleep(300)
        while True:
            try:
                result = await asyncio.to_thread(
                    self._digest_lines, ROOT / "bot.log",
                    int(self.store.reload().get("log_digest_offset") or 0))
                if result is not None:
                    counts, end = result
                    lines = ["DAILY LOG DIGEST — last 24h",
                             "Total WARNING records: " + str(sum(counts.values()))]
                    for head, count in sorted(counts.items(), key=lambda item: -item[1])[:12]:
                        lines.append(str(count) + "x " + head)
                    self.store.queue("\n".join(lines)[:1200])
                    self.store.update(log_digest_offset=end, log_digest_at=int(time.time()))
                    await self.flush(app)
            except asyncio.CancelledError:
                raise
            except Exception as error:
                log.warning("Daily digest deferred (%s)", type(error).__name__)
                delay = 3600
            else:
                delay = max(3600, int(self.store.reload().get("log_digest_seconds", 86400)))
            await asyncio.sleep(delay)


WELCOME = (
    "Private Multi-Account Recovery Bot\n\n"
    "Send your OWN logged-in Telethon/Pyrogram session file. Any filename is fine. "
    "I will add/select its account and show a short account card, without phone/password questions just to add it.\n\n"
    "/resetpassword — recover the selected account\n"
    "/myids — phone numbers, IDs, timers and account options\n"
    "/spamcheck — official SpamBot reply for the selected account\n"
    "/alerts — code-free Telegram and new-login alerts\n"
    "/protection — per-account new-login protection lock (default ON)\n"
    "/email — login-email status and change for the selected account\n"
    "/cancel — stop current input / confirm cancellation of a saved job\n\n"
    "Only the configured owner may operate this bot. Account IDs may differ from the owner's ID. "
    "Uploads and typed passwords pass through Telegram cloud chats. No reset starts without the final account-specific confirmation."
)
HELP = (
    "QUICK FLOW\n"
    "1. Send your OWN logged-in SQLite session file. Filename/extension do not matter.\n"
    "2. The account is added/selected and shown in a short card; no phone/password input is needed.\n"
    "3. Set /universal once. Reset uses that saved password. Session phone and ID are taken automatically. No email.\n"
    "4. Press the final confirmation for the displayed account. Telegram supplies the reset/cooldown date.\n"
    "5. Saved jobs are checked on startup, hourly and daily against Telegram: a reset cancelled outside the bot is reported to you. When the password is applied, every OTHER device of that account is logged out automatically.\n\n"
    "COMMANDS\n"
    "/protection, /lock, /unlock, /autolock, /alerts, /otpfwd, /email, /myids (also /accounts), /timer, /resetpassword (also /reset), "
    "/addaccount, /addid, /session, /verify, /status, /check, /cancel, /setpassword, /universal, /autopass, /fetchotp, /removeid, /removesession, "
    "/spamcheck, /backup, /diag (health), /shutdown (stop), /boost <link> [free] (boost + move, then leave), /changenumber.\n"
    "Commands affect only the displayed account; switching never stops other timers.\n\n"
    "AUTO-BACKUPS\n"
    "Every few hours this chat gets a full-folder zip (code, config, account states, sessions — never the virtualenv) with a "
    "session status list. /backup builds one now; only the last few zips stay on the server, so download the latest somewhere "
    "safe: it is the complete restore package. Each zip is CRC-tested before it is mailed.\n\n"
    "My IDs lists saved numbers and IDs; tap one for its timer and options. Refresh only recalculates the snapshot and sends "
    "no reset. Times are IST and UTC; offline time counts, and a due job completes when the bot is back.\n\n"
    "SECURITY ALERTS\n"
    "Official service-chat arrivals are checked about every 30 seconds while online. New valid accounts default ON. Alerts contain "
    "only category, account and time — never OTP digits, message text, media or login links. Unrecognized types are generic alerts. "
    "First enable sets a baseline without replaying old messages; later downtime is caught up while Telegram retains them. "
    "/alerts sets all-account or per-account ON/OFF.\n\n"
    "END OTHER DEVICES\n"
    "Each account dashboard has this button: it logs out all OTHER devices and keeps the bot session. If Telegram refuses "
    "because the session is under 24 hours old, the bot retries by itself when the wait ends and tells you; the same screen "
    "cancels the retry. No password changes.\n\n"
    "PROTECTION LOCK\n"
    "Default ON for every own-account profile; stays ON until manually OFF, including after seven days. Existing sessions at enable "
    "time and this bot session stay trusted and are never logged out. New active sessions are individually revoked while ON, and new "
    "passkeys are auto-removed while ON. Not a pre-login block; Telegram limits apply and failure is never called success. Your own "
    "NEW login is also a target: /unlock first, then /lock after; /autolock re-arms by itself after your set time (default 60s). "
    "Fetch OTP works only while the lock is OFF. Alert switches never disable the lock.\n\n"
    "LOGIN EMAIL\n"
    "/email (and dashboards) show Login email plus a separate 2FA recovery-email status. Only an EXISTING login email can be "
    "changed: type the new address and the code EMAILED to it, or use Change LOGIN mail (temp mail) - one button that creates "
    "a disposable mailbox, reads the code there and confirms it. NOT SET starts no sign-in/SMS setup. Login email is NOT the "
    "2FA recovery email and never bypasses password recovery. Codes are never saved.\n\n"
    "CHANGE NUMBER\n"
    "/changenumber: type the new number, confirm, then type the code Telegram sends to it. ID, chats and sessions stay.\n"
)
@durable_handler
async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    clear_draft(context)
    await reply(update, context, WELCOME)
    await runtime_of(context).flush(context.application)


@durable_handler
async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context):
        await reply(update, context, HELP, show_active=False)  # v2.54: the whole screen fits the 3600-char cap


async def accounts_action(update, context, page=0):
    rt = runtime_of(context)
    clear_draft(context)  # Confirmed profile jobs are not UI drafts.
    text, keyboard = accounts_screen(rt.registry, int(time.time()), page)
    await reply(update, context, text, keyboard, edit=True, show_active=False, wait_notice=False)


@durable_handler
async def accounts_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await accounts_action(update, context)


async def dashboard_action(update, context, key=None, *, more=False, check=False):
    rt = runtime_of(context)
    if key is not None:
        rt.registry.select(key)  # Reject removed/invalid profiles; never fall back.
        clear_draft(context)  # A selection invalidates unfinished confirmations.
    notice = ""
    if check:
        try:
            count = await rt.guard.refresh_devices(rt.current)
            notice = f"Checked once. Other devices: {count}. The bot session was not logged out.\n\n"
        except Exception as error:
            notice = "Device check did not finish (" + type(error).__name__ + "). Last saved count is shown. The session was not logged out.\n\n"
        try:
            _kind, audit_text = await rt.engine.audit()
            notice += "LIVE RESET CHECK\n" + audit_text + "\n\n"
        except Exception as error:
            notice += ("LIVE RESET CHECK did not finish (" + type(error).__name__ + "). Saved state is shown "
                       "below; the daily monitor keeps watching in the background.\n\n")
    text, keyboard = account_screen(rt.current, int(time.time()), more=more,
                                    master_enabled=rt.store.reload().get(ENABLED_KEY, True),
                                    universal_set=str(rt.store.reload().get("universal_password") or "").startswith("fernet:"))
    await reply(update, context, notice + text, keyboard, edit=True, show_active=False, wait_notice=False)


@durable_handler
async def timer_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await dashboard_action(update, context)


async def alerts_action(update, context, key=None, page=0):
    rt = runtime_of(context)
    clear_draft(context)
    text, keyboard = alerts_screen(rt.registry, rt.store, key=key, page=page)
    await reply(update, context, text, keyboard, edit=True, show_active=False, wait_notice=False)


@durable_handler
async def alerts_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await alerts_action(update, context)


async def devices_action(update, context, key):
    rt = runtime_of(context)
    account = rt.registry.get(key)
    text = await rt.guard.device_report(account)
    rows = await rt.guard.passkey_snapshot(account)
    buttons = [[Button("Refresh devices", callback_data=f"acct:{key}:devices"),
                Button("Protection lock", callback_data=f"acct:{key}:guard")],
               [Button("End ALL other devices", callback_data=f"acct:{key}:devreset")]]
    for index, (_kid, name, _created) in enumerate((rows or [])[:6], 1):
        buttons.append([Button("Remove passkey: " + name,
                               callback_data=f"acct:{key}:pkr:{index}")])
    if len(rows or []) > 1:
        buttons.append([Button("Remove ALL passkeys (" + str(len(rows)) + ")",
                               callback_data=f"acct:{key}:pkr:all")])
    buttons.append([Button("Back to account", callback_data=f"acct:{key}:refresh")])
    await reply(update, context, text, Markup(buttons), edit=True, show_active=False, wait_notice=False)


async def passkey_action(update, context, key, kind, arg):
    """v2.37: owner buttons to remove pre-arming (trusted) passkeys, with a
    confirm step; `pkr` asks, `pkrc` performs. Index acts on a FRESH list."""
    rt = runtime_of(context)
    account = rt.registry.get(key)  # A stale/removed account must never fall back.
    if kind == "pkr":
        rows = await rt.guard.passkey_snapshot(account)
        if rows is None:
            raise SafeError("This client library cannot read passkeys here.")
        if arg != "all" and not arg.isdigit():
            raise SafeError("This passkey button has expired. Open Other devices again.")
        if arg == "all":
            if not rows:
                raise SafeError("There is no passkey attached to this account.")
            text = ("Remove ALL " + str(len(rows)) + " passkeys of " + str(account.label())
                    + "?\n\nThey will no longer be able to approve any login.")
        else:
            index = int(arg)
            if index < 1 or index > len(rows):
                raise SafeError("That passkey is no longer in the list. Open Other devices again.")
            _kid, name, created = rows[index - 1]
            text = ("Remove passkey '" + name + "' of " + str(account.label()) + "?"
                    + ("\nCreated: " + stamp(created) if created else "")
                    + "\n\nIt will no longer be able to approve any login.")
        keyboard = Markup([
            [Button("Yes, remove", callback_data=f"acct:{key}:pkrc:{arg}"),
             Button("Cancel", callback_data=f"acct:{key}:devices")],
        ])
        await reply(update, context, text, keyboard, edit=True, show_active=False, wait_notice=False)
        return
    if arg == "all":
        count = await rt.guard.remove_all_passkeys(account)
        await reply(update, context, "Removed " + str(count) + " passkey(s). "
                    "New ones are auto-removed while the lock is ON.",
                    edit=True, show_active=False, wait_notice=False)
    else:
        if not arg.isdigit():
            raise SafeError("This passkey button has expired. Open Other devices again.")
        name, _created = await rt.guard.remove_passkey_at(account, int(arg))
        await reply(update, context, "Removed passkey '" + name + "'. "
                    "New ones are auto-removed while the lock is ON.",
                    edit=True, show_active=False, wait_notice=False)
    await devices_action(update, context, key)


async def device_reset_action(update, context, key, action):
    """v2.56: the per-account "End other devices" button.

    `devreset` only shows the confirmation; `devresetc` performs one attempt;
    `devresetx` forgets a scheduled retry. Every path acts on the key carried
    by the button, never on whichever account happens to be selected."""
    rt = runtime_of(context)
    account = rt.registry.get(key)  # A stale/removed account must never fall back.
    if action == "devreset":
        text, keyboard = confirm_screen(account, int(time.time()))
        await reply(update, context, text, keyboard, edit=True, show_active=False, wait_notice=False)
        return
    if action == "devresetx":
        stopped = await rt.device_reset.cancel(key)
        text = ("The scheduled retry was cancelled. No device was logged out."
                if stopped else "There was no scheduled retry. Nothing was changed.")
        await reply(update, context, text, edit=True, show_active=False, wait_notice=False)
        return
    outcome = await rt.device_reset.request(key)
    await reply(update, context, outcome.title + "\n" + account.label() + "\n\n" + outcome.text,
                edit=True, show_active=False, wait_notice=False)


async def protection_action(update, context, key=None, page=0):
    rt = runtime_of(context)
    clear_draft(context)
    text, keyboard = protection_screen(rt.registry, rt.store, key=key, page=page)
    await reply(update, context, text, keyboard, edit=True, show_active=False, wait_notice=False)


@durable_handler
async def protection_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await protection_action(update, context)


async def otpfwd_action(update, context, key=None, page=0):
    rt = runtime_of(context)
    clear_draft(context)
    text, keyboard = otp_screen(rt.registry, rt.store, key=key, page=page)
    await reply(update, context, text, keyboard, edit=True, show_active=False, wait_notice=False)


@durable_handler
async def otpfwd_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await otpfwd_action(update, context)


async def fetchotp_action(update, context, key=None):
    """v2.52: show the latest official login code for ONE account. Read-only,
    and only while that account's protection lock is OFF (owner's rule)."""
    rt = runtime_of(context)
    account = rt.registry.get(key)  # A stale/removed account never falls back silently.
    result = await fetch_latest_otp(account)
    if result.get("lock_on"):
        await reply(update, context,
            "FETCH OTP - NOT AVAILABLE\n" + account.label() + "\n\n"
            "The protection lock is ON for this account, so the bot already handles its official messages. "
            "Fetch works only while the lock is OFF. Turn it OFF with /unlock (it re-arms by itself after the "
            "auto-relock time; /autolock 0 keeps it OFF until /lock), then press Fetch latest OTP again.\n"
            "Nothing was read, forwarded or deleted.", show_active=False, wait_notice=False)
        return
    if not result.get("found"):
        newest = (" The newest official message arrived " + stamp(result["newest_date"]) + "."
                  if result.get("newest_date") else "")
        await reply(update, context,
            "NO OTP FOUND\n" + account.label() + "\n\n"
            "No login code in the newest " + str(result.get("read", 0)) + " official message(s) of this account."
            + newest + "\nNothing was forwarded, deleted or saved.", show_active=False, wait_notice=False)
        return
    lines = ["LATEST OTP", account.label(), "", "Code: " + result["code"],
             "Received: " + (stamp(result["date"]) if result.get("date") else "time unavailable")
             + " (" + age_text(result["date"], time.time()) + ")"]
    if rt.store.reload().get("otp_owner_full_text", True):
        lines += ["", "Message text:", result["text"]]
    lines += ["", "Read-only: nothing was forwarded, deleted or saved. The session was not changed."]
    await reply(update, context, "\n".join(lines), show_active=False, wait_notice=False)


@durable_handler
async def fetchotp_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await fetchotp_action(update, context)


async def autolock_action(update, context, key):
    rt = runtime_of(context)
    rt.registry.get(key)  # A stale/removed account never falls back silently.
    text, keyboard = autolock_screen(rt.registry, key)
    await reply(update, context, text, keyboard, edit=True, show_active=False, wait_notice=False)


@durable_handler
async def autolock_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    rt = runtime_of(context)
    key = rt.registry.active_key
    raw = " ".join(context.args) if context.args else ""
    if not raw:
        await autolock_action(update, context, key)
        return
    seconds = parse_duration(raw)
    if seconds is None or not 0 <= seconds <= 30 * 86400:
        await reply(update, context,
                    "Use /autolock 90m (also 45s, 2h, 1d, or plain seconds; 0 disables). Maximum 30 days.")
        return
    account = rt.registry.get(key)
    async with account.engine.lock:
        data = account.store.reload()
        changes = {"auto_relock_seconds": seconds}
        deadline = int(data.get("unlock_deadline") or 0)
        if not bool(data.get("protection_lock_enabled", True)) and deadline:
            changes["unlock_deadline"] = (int(time.time()) + seconds) if seconds else 0
        account.store.update(**changes)
    await autolock_action(update, context, key)


@durable_handler
async def lock_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    rt = runtime_of(context)
    await rt.guard.set_lock(rt.registry.active_key, True)
    await protection_action(update, context, key=rt.registry.active_key)


@durable_handler
async def unlock_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    rt = runtime_of(context)
    await rt.guard.set_lock(rt.registry.active_key, False)
    await protection_action(update, context, key=rt.registry.active_key)


EMAIL_STEPS = ("email_new", "email_code", "email_confirm")
PHONE_STEPS = ("phone_new", "phone_confirm", "phone_code")
EMAIL_RESUME = ("sending", "send_uncertain", "awaiting_code", "verifying", "verify_uncertain")


async def email_action(update, context, key=None, *, refresh=False, notice=""):
    rt = runtime_of(context)
    if key is not None:
        rt.registry.select(key)  # Stale/removed profiles never fall back silently.
    account = rt.current
    prefix = ""
    if refresh:
        try:
            await rt.email.refresh(account.key)
        except SafeError as error:
            prefix = str(error) + "\n\n"
    text, keyboard = email_screen(account)
    await reply(update, context, ((notice + "\n\n") if notice else "") + prefix + text, keyboard,
                edit=True, show_active=False, wait_notice=False)


@durable_handler
async def email_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await email_action(update, context)


def email_binding(context) -> bool:
    account = context.user_data.get("email_account", "")
    created = context.user_data.get("email_created", 0)
    return (same_account(context, account) and isinstance(created, (int, float))
            and 0 <= int(time.time()) - int(created) <= 600)


async def email_change_action(update, context, key):
    rt = runtime_of(context)
    rt.registry.select(key)
    account = rt.current
    state = await rt.email.begin(account.key)  # Fresh official status; refuses NOT SET/unsupported.
    if state["stage"] in EMAIL_RESUME:
        await email_action(update, context, key=account.key,
                           notice="A saved login-email step already exists for this account. Nothing was resent. "
                                  "Use Resume or Stop LOCAL input on the screen below.")
        return
    context.user_data.update(flow="email_new", email_account=account.key, email_nonce="", email_created=int(time.time()))
    await reply(update, context,
        "Send the NEW login email for this account, for example name@example.com. "
        "Nothing is sent to Telegram until you confirm after typing, and no code is requested yet. "
        "This changes the LOGIN email only; it is not the 2FA recovery email. /cancel stops input.",
        Markup([[Button("Stop input", callback_data=f"acct:{account.key}:emailcancel")],
                [Button("Back to Email", callback_data=f"acct:{account.key}:email")]]))


async def email_resume_action(update, context, key):
    rt = runtime_of(context)
    rt.registry.select(key)
    account = rt.current
    state = change_state(account.store.reload())
    if state["stage"] in ("awaiting_code", "send_uncertain", "sending") and state["nonce"]:
        context.user_data.update(flow="email_code", email_account=account.key,
                                 email_nonce=state["nonce"], email_created=int(time.time()))
        await reply(update, context,
            "RESUME SAVED LOGIN-EMAIL STEP\nNew login email: " + (state["new_pattern"] or "configured (hidden)") +
            "\n\nEnter the verification code that Telegram emailed to that address. Only that emailed code — never a Telegram login code. "
            "It is deleted from this chat best-effort and never stored or echoed. No resend happens automatically. /cancel stops input.",
            Markup([[Button("Stop input", callback_data=f"acct:{account.key}:emailcancel")],
                    [Button("Back to Email", callback_data=f"acct:{account.key}:email")]]))
        return
    await email_action(update, context, key=account.key,
                       notice="This saved email step cannot continue automatically. Review the status below; "
                              "a new request is only started when you explicitly choose Change LOGIN email.")


async def email_cancel_action(update, context, key):
    rt = runtime_of(context)
    rt.registry.select(key)
    clear_draft(context)
    await rt.email.cancel_local(rt.current.key)
    await email_action(update, context, key=rt.current.key,
                       notice="Local email input stopped. No Telegram call was made, no code was replayed, "
                              "and a code already emailed can still be used from Resume until it expires.")


async def email_temp_action(update, context, key, *, go=False):
    """v2.64: one-tap LOGIN-email change through a new disposable mailbox."""
    rt = runtime_of(context)
    rt.registry.select(key)
    account = rt.current
    clear_draft(context)
    if not go:
        state = await rt.email.begin(account.key)  # Fresh official status; refuses NOT SET/unsupported.
        if state["stage"] in EMAIL_RESUME:
            await email_action(update, context, key=account.key,
                               notice="A saved login-email step already exists for this account. Nothing was resent. "
                                      "Use Resume or Stop LOCAL input on the screen below.")
            return
        await reply(update, context,
            "CHANGE LOGIN EMAIL TO A TEMPORARY MAILBOX\n" + account.label() + "\n" +
            "\n".join(email_lines(account.store.reload())) +
            "\n\nThe bot creates a new disposable mailbox, asks Telegram to email the verification code to it, reads that code "
            "once, confirms the change and then reads the status back. Only the LOGIN email changes: the 2FA password, the 2FA "
            "recovery email, saved jobs and protection lock stay as they are, and no session is logged out. Sign-in codes for "
            "this account will go to the new mailbox.\n\nStart it now?",
            Markup([[Button("Yes, change it now", callback_data=f"acct:{account.key}:emailtempgo")],
                    [Button("Back to Email", callback_data=f"acct:{account.key}:email")]]),
            show_active=False, wait_notice=False)
        return
    await reply(update, context, "Creating a temporary mailbox and asking Telegram for the verification code. "
                                 "This can take up to two minutes; nothing else is needed from you.",
                show_active=False, wait_notice=False)
    try:
        result = await rt.email.change_to_tempmail(account.key, rt.tempmail)
    except SafeError as error:
        await email_action(update, context, key=account.key, notice="LOGIN EMAIL NOT CHANGED\n\n" + str(error))
        return
    except Exception as error:  # An unexpected failure is never reported as a change.
        await email_action(update, context, key=account.key,
                           notice="LOGIN EMAIL NOT CHANGED\n\nUnexpected error (" + type(error).__name__ +
                                  "). Check the Email screen before trying again.")
        return
    await email_action(update, context, key=account.key,
                       notice="LOGIN EMAIL UPDATED\n\nTelegram confirmed the new login email " + result["pattern"] +
                              " (" + result["provider"] + " temporary mailbox)" +
                              ("" if result["readback"] == 1 else "; the status read-back did not answer, so refresh it later") +
                              ". Your 2FA password, 2FA recovery email, saved jobs and protection lock were not changed, and no "
                              "session was logged out. The mailbox stays readable from this screen.")


async def email_box_action(update, context, key, *, address=False):
    """v2.64: the disposable mailbox saved for one account (address, or its latest mail)."""
    rt = runtime_of(context)
    rt.registry.get(key)  # A stale/removed account must never fall back.
    try:
        box = rt.email.open_box(key)
        if address:
            await reply(update, context, "TEMPORARY MAILBOX\n" + box.address + "\nProvider: " + box.provider +
                        "\n\nSign-in codes for this account are emailed here. The mailbox credentials stay sealed in this bot.",
                        show_active=False, wait_notice=False)
            return
        messages = await rt.tempmail.latest(box)
    except SafeError as error:
        await email_action(update, context, key=key, notice=str(error))
        return
    lines = ["TEMPORARY MAILBOX — latest mail", box.address, ""]
    if not messages:
        lines.append("No mail has arrived yet.")
    for item in messages:
        lines.append(stamp(item["at"]) + " — " + (item["sender"] or "unknown sender") + "\n" +
                     (item["subject"] or "(no subject)") + (("\nCode: " + item["code"]) if item["code"] else ""))
    lines += ["", "Only you see this; the mailbox is disposable."]
    await reply(update, context, "\n".join(lines), show_active=False, wait_notice=False)


def phone_binding(context) -> bool:
    """True while a number-change step is open for the account that is still selected (15 minutes)."""
    account = context.user_data.get("phone_account", "")
    created = context.user_data.get("phone_created", 0)
    return (same_account(context, account) and isinstance(created, (int, float))
            and 0 <= int(time.time()) - int(created) <= 900)


def phone_keyboard(stage: str) -> Markup:
    stop = Button("Stop input", callback_data="phone:stop")
    if stage == "new":
        return Markup([[stop]])
    if stage == "confirm":
        return Markup([[Button("Send the code", callback_data="phone:send")], [stop]])
    return Markup([[Button("Send the code again", callback_data="phone:resend")],
                   [Button("Drop this request", callback_data="phone:drop")], [stop]])


def phone_delivery(code_type) -> str:
    """How Telegram said it delivered the code, in the owner's words."""
    return {
        "SentCodeTypeSms": "SMS",
        "SentCodeTypeApp": "the Telegram app on this account's OTHER devices (NOT the new number)",
        "SentCodeTypeCall": "a phone call",
        "SentCodeTypeFlashCall": "a flash call",
        "SentCodeTypeMissedCall": "a missed call",
        "SentCodeTypeSmsWord": "SMS (the code is one word inside the message)",
        "SentCodeTypeSmsPhrase": "SMS (the code is the first word of the message)",
        "SentCodeTypeFragmentSms": "Fragment SMS",
    }.get(str(code_type or ""), str(code_type or "unknown"))


def pending_phone_tail(rt, account) -> str:
    """Last four digits of the number a pending request was made for ("" when there is none or it cannot be opened)."""
    try:
        state = phone_change.phone_change_state(account.store.reload())
        if state["status"] == "code_sent" and state["new_phone"]:
            return phone_digits(rt.vault.open(state["new_phone"]))[-4:]
    except Exception:
        pass
    return ""


async def _phone_reply(update, context, text: str, keyboard: Markup | None = None, *, edit=False):
    await reply(update, context, text, keyboard, edit=edit, show_active=False, wait_notice=False)


def _phone_sent_text(account, tail: str, out: dict) -> str:
    text = ("CODE SENT\n" + account.label() + ": Telegram sent a confirmation code for the NEW number (ending " + tail +
            "). Delivery: " + phone_delivery(out.get("code_type")) + ".\n\nThe number is NOT changed yet. ")
    if out.get("code_type") == "SentCodeTypeApp":
        text += "Telegram delivered it inside the Telegram app on this account's OTHER devices, not to the new number. "
    return text + ("Enter the code here within 15 minutes. It is deleted from this chat best-effort and never stored. "
                   "If nothing arrives, Send the code again asks Telegram for the next delivery (SMS or call). "
                   "/cancel stops input.")


async def changenumber_action(update, context, key=None):
    """v2.68: guided change of ONE account's own phone number (request code -> confirm code)."""
    rt = runtime_of(context)
    if key is not None:
        rt.registry.select(key)
    account = rt.current
    clear_draft(context)
    try:
        state = phone_change.phone_change_state(account.store.reload())
    except SafeError as error:
        await _phone_reply(update, context, str(error) + " Nothing was sent to Telegram.", edit=True)
        return
    if state["status"] == "code_sent" and state["code_hash"]:
        left = max(0, int(state["expires_at"]) - int(time.time()))
        context.user_data.update(flow="phone_code", phone_account=account.key, phone_created=int(time.time()))
        await _phone_reply(update, context,
            "A CODE REQUEST IS ALREADY PENDING FOR THIS ACCOUNT\n" + account.label() +
            "\nNew number: ending " + (pending_phone_tail(rt, account) or "????") +
            ". The bot can confirm that code for about " + str(max(1, left // 60)) + " more minute(s).\n\n"
            "Enter the code Telegram sent to that number. It is deleted from this chat best-effort and never stored. "
            "Send the code again asks Telegram for the next delivery (SMS or call). Drop this request stops it. "
            "/cancel stops input.",
            phone_keyboard("code"), edit=True)
        return
    context.user_data.update(flow="phone_new", phone_account=account.key, phone_created=int(time.time()))
    await _phone_reply(update, context,
        "CHANGE THIS ACCOUNT'S PHONE NUMBER\n" + account.label() +
        "\n\nSend the NEW number with its country code, for example +919876543210. Nothing is sent to Telegram until "
        "you confirm after typing. The number changes only when the code Telegram sends to the NEW number is "
        "confirmed. No session is logged out. /cancel stops input.",
        phone_keyboard("new"), edit=True)


@durable_handler
async def changenumber_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context):
        await changenumber_action(update, context)


async def _phone_input(update, context, rt, step: str, text: str):
    """The owner's typed answer in a number-change step: the new number, or the code."""
    if not phone_binding(context):
        clear_draft(context)
        await _phone_reply(update, context, "Number-change input expired or the selected account changed. Nothing was "
                                            "sent to Telegram. Run /changenumber on the intended account.")
        return
    account = rt.current
    if step == "phone_new":
        try:
            new_phone = phone_change.normalize_phone(text)
        except SafeError as error:
            await _phone_reply(update, context, str(error) + " Send the new number again, or /cancel.", phone_keyboard("new"))
            return
        data = account.store.reload()
        saved = phone_digits(str(data.get("owner_phone") or data.get("detected_phone") or ""))
        if saved and phone_digits(new_phone) == saved:
            await _phone_reply(update, context, "That is already this account's number. Send a different number, or /cancel.",
                               phone_keyboard("new"))
            return
        context.user_data.update(draft={"account_key": account.key, "new_phone": rt.vault.seal(new_phone),
                                        "created": int(time.time())},
                                 flow="phone_confirm", phone_created=int(time.time()))
        await _phone_reply(update, context,
            "CONFIRM NUMBER CHANGE FOR THIS ACCOUNT\n" + account.label() + "\nNew number: " + new_phone +
            "\n\nTelegram will send a confirmation code to the NEW number. The account keeps its ID, chats and "
            "contacts; the number changes only when that code is confirmed. If the account has a 2FA cloud "
            "password, Telegram may ask for it and the bot can answer only with the saved universal password. "
            "No session is logged out.",
            phone_keyboard("confirm"))
        return
    if step == "phone_confirm":
        await _phone_reply(update, context, "Use the button on the confirmation card above to send the code, or /cancel "
                                            "to stop. Nothing was sent.", phone_keyboard("confirm"))
        return
    out = await phone_change.confirm_code(rt, account.key, text)
    if out.get("ok"):
        clear_draft(context)
        await _phone_reply(update, context,
            "NUMBER CHANGED\n" + account.label() + ": the number now ends " + str(out.get("new_tail")) +
            " (was " + str(out.get("old_tail")) + "). The bot saved the new number, so every later check uses it. "
            "Telegram ID unchanged. No device was logged out.")
        return
    try:
        state = phone_change.phone_change_state(account.store.reload())
    except SafeError:
        state = {"status": "failed", "attempts": 0}
    if state["status"] != "code_sent":
        clear_draft(context)
        await _phone_reply(update, context, "NUMBER NOT CHANGED\n\n" + phone_change.explain(out) +
                           " The account's number was NOT changed. Run /changenumber to start again.")
        return
    left = max(0, phone_change.MAX_CODE_ATTEMPTS - int(state["attempts"]))
    await _phone_reply(update, context, "CODE NOT ACCEPTED\n\n" + phone_change.explain(out) +
                       " The account's number was NOT changed." +
                       ((" " + str(left) + " attempt(s) left for this code.") if left else ""), phone_keyboard("code"))


async def _cb_changenumber(update, context, rt):
    await changenumber_action(update, context)


async def _cb_phone(update, context, rt):
    action = (update.callback_query.data or "")[len("phone:"):]
    if action == "stop":
        clear_draft(context)
        await _phone_reply(update, context, "Number-change input stopped. Nothing was sent to Telegram. A code request "
                                            "that was already sent stays pending until it expires; /changenumber continues it.",
                           edit=True)
        return
    if not phone_binding(context):
        clear_draft(context)
        await _phone_reply(update, context, "This number-change step expired or the selected account changed. Nothing "
                                            "was sent. Run /changenumber on the intended account.", edit=True)
        return
    account = rt.current
    if action == "send":
        draft = context.user_data.get("draft")
        if (not isinstance(draft, dict) or draft.get("account_key") != account.key
                or context.user_data.get("flow") != "phone_confirm"):
            clear_draft(context)
            await _phone_reply(update, context, "This number-change step expired. Nothing was sent. Run /changenumber again.",
                               edit=True)
            return
        try:
            new_phone = rt.vault.open(str(draft.get("new_phone") or ""))
        except SafeError:
            clear_draft(context)
            await _phone_reply(update, context, "This number-change step could not be opened. Nothing was sent. Run "
                                                "/changenumber again.", edit=True)
            return
        out = await phone_change.request_code(rt, account.key, new_phone, confirm=True)
        if out.get("ok"):
            context.user_data.update(flow="phone_code", phone_created=int(time.time()), draft={})
            await _phone_reply(update, context, _phone_sent_text(account, new_phone[-4:], out), phone_keyboard("code"), edit=True)
            return
        if out.get("error") == "AlreadyPending":
            context.user_data.update(flow="phone_code", phone_created=int(time.time()), draft={})
            await _phone_reply(update, context,
                "A CODE REQUEST IS ALREADY PENDING FOR THIS ACCOUNT\nNew number: ending " +
                (pending_phone_tail(rt, account) or "????") +
                ".\n\nEnter the code Telegram sent to that number, or drop the request. Nothing was sent again.",
                phone_keyboard("code"), edit=True)
            return
        clear_draft(context)
        await _phone_reply(update, context, "NUMBER CHANGE NOT STARTED\n\n" + phone_change.explain(out) +
                           " The account's number was NOT changed.", edit=True)
        return
    if action == "resend":
        out = await phone_change.resend_code(rt, account.key, confirm=True)
        if out.get("ok"):
            context.user_data.update(flow="phone_code", phone_created=int(time.time()))
            await _phone_reply(update, context,
                "CODE SENT AGAIN\n" + account.label() + ": Telegram sent a new code to the NEW number. Delivery: " +
                phone_delivery(out.get("code_type")) + ".\n\nEnter the NEW code here within 15 minutes; the previous "
                "code no longer works. It is deleted from this chat best-effort and never stored. /cancel stops input.",
                phone_keyboard("code"), edit=True)
            return
        if out.get("error") == "NoPendingRequest":
            clear_draft(context)
            await _phone_reply(update, context, "There is no pending code request for this account. The number was NOT "
                                                "changed. Run /changenumber to start again.", edit=True)
            return
        await _phone_reply(update, context, "CODE NOT SENT AGAIN\n\n" + phone_change.explain(out) +
                           " The account's number was NOT changed. A code that was already sent is unchanged.",
                           phone_keyboard("code"), edit=True)
        return
    if action == "drop":
        out = await phone_change.cancel_pending(rt, account.key)
        clear_draft(context)
        if out.get("ok"):
            await _phone_reply(update, context, "PENDING REQUEST DROPPED\n" + account.label() + ": the account's number "
                                                "was NOT changed and no Telegram request was made. A code Telegram already "
                                                "sent can no longer be confirmed through this bot.", edit=True)
        else:
            await _phone_reply(update, context, "There is no pending code request for this account. The number was NOT "
                                                "changed.", edit=True)
        return
    await _phone_reply(update, context, "This button is no longer valid. Choose a menu action.", edit=True)


async def account_option(update, context, key, action):
    actions = {"refresh", "more", "reset", "live", "check", "cancel", "spam", "verify", "session", "remove", "set",
               "alerts", "alerts_on", "alerts_off", "guard", "guard_on", "guard_off", "devices",
               "autolock", "otpfwd", "otpfwd_on", "otpfwd_off", "otpfwd_retry", "otpfwd_hold",
               "email", "emailrefresh", "emailchange", "emailresume", "emailcancel", "fetchotp",
               "emailtemp", "emailtempgo", "emailbox", "emailaddr",
               "devreset", "devresetc", "devresetx"}
    if action not in actions:
        raise SafeError("This account option has expired. Open My IDs again.")
    rt = runtime_of(context)
    if action == "autolock":
        await autolock_action(update, context, key)
        return
    if action == "fetchotp":
        await fetchotp_action(update, context, key)  # Read-only: the selected account is not switched.
        return
    if action in ("devreset", "devresetc", "devresetx"):
        await device_reset_action(update, context, key, action)  # Per-key; the selection is not switched.
        return
    if action in ("otpfwd", "otpfwd_on", "otpfwd_off", "otpfwd_retry", "otpfwd_hold"):
        rt.registry.get(key)  # A stale/removed account must never fall back.
        if action in ("otpfwd_retry", "otpfwd_hold"):
            from otp_forward import STATE_KEY, forward_state
            account = rt.registry.get(key)
            async with account.engine.lock:
                st = forward_state(account.store.reload())
                if action == "otpfwd_retry":
                    # v2.45k: one explicit attempt; a new spam-limit puts the hold back.
                    st.update(retry_at=0, fwd_retry_at=0, flood_strikes=0, error="", error_notified="",
                              spam_hold=False, spam_since=0, spam_reason="", spam_reminded=False)
                elif st["spam_hold"]:
                    st.update(spam_hold=False, spam_since=0, spam_reason="", spam_reminded=False)
                else:
                    # Owner hold: no forwarding for an account known to be spam-limited.
                    st.update(spam_hold=True, spam_since=int(time.time()), spam_reason="OwnerHold",
                              spam_reminded=False, fwd_retry_at=0)
                account.store.update(**{STATE_KEY: st})
        elif action != "otpfwd":
            account = rt.registry.get(key)
            async with account.engine.lock:
                account.store.update(**{OTP_ENABLED_KEY: action == "otpfwd_on"})
        await otpfwd_action(update, context, key=key)
        return
    if action in ("guard", "guard_on", "guard_off"):
        rt.registry.get(key)
        if action != "guard": await rt.guard.set_lock(key, action == "guard_on")
        await protection_action(update, context, key=key)
        return
    if action in ("email", "emailrefresh", "emailchange", "emailresume", "emailcancel",
                  "emailtemp", "emailtempgo", "emailbox", "emailaddr"):
        rt.registry.get(key)  # A stale/removed account must never fall back.
        if action == "email": await email_action(update, context, key=key)
        elif action == "emailrefresh": await email_action(update, context, key=key, refresh=True)
        elif action == "emailchange": await email_change_action(update, context, key)
        elif action == "emailresume": await email_resume_action(update, context, key)
        elif action == "emailtemp": await email_temp_action(update, context, key)
        elif action == "emailtempgo": await email_temp_action(update, context, key, go=True)
        elif action == "emailbox": await email_box_action(update, context, key)
        elif action == "emailaddr": await email_box_action(update, context, key, address=True)
        else: await email_cancel_action(update, context, key)
        return
    if action in ("alerts", "alerts_on", "alerts_off"):
        rt.registry.get(key)  # A stale/removed account must never fall back.
        if action != "alerts":
            await rt.security.set_enabled(key, action == "alerts_on")
        await alerts_action(update, context, key=key)
        return
    if action in ("refresh", "more"):
        if key != rt.registry.active_key:
            rt.registry.select(key)
            clear_draft(context)
        else:
            rt.registry.get(key)  # Validate even same-account stale callbacks.
        await dashboard_action(update, context, more=(action == "more"), check=(action == "refresh"))
        return
    # The key is carried by EVERY account-screen action. A button from an older
    # screen cannot accidentally act on whichever other account is selected now.
    rt.registry.select(key)
    clear_draft(context)
    if action == "reset": await begin_reset(update, context)
    elif action == "devices": await devices_action(update, context, key)
    elif action == "live": await status_action(update, context)
    elif action == "check": await check_action(update, context)
    elif action == "cancel": await cancel_action(update, context)
    elif action == "spam": await spamcheck_action(update, context)
    elif action == "verify": await ask_phone(update, context, "verify")
    elif action == "session": await show_sessions(update, context)
    elif action == "remove": await remove_action(update, context)
    elif action == "set": await setpassword_command(update, context)


async def addaccount_action(update, context):
    # Do not consume a blank profile slot merely because Add was tapped.
    # The identity-based importer creates/reuses a profile only after validation.
    clear_draft(context)
    await show_sessions(update, context)


@durable_handler
async def addaccount_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await addaccount_action(update, context)


ADDID_STEPS = ("addid_phone", "addid_code", "addid_password")


async def addid_action(update, context):
    """v2.54: sign in to one of the owner's own accounts with number, login code and 2FA password."""
    rt = runtime_of(context)
    clear_draft(context)
    await rt.add_id.cancel()  # An unfinished earlier login never blocks a new one.
    context.user_data["flow"] = "addid_phone"
    context.user_data["draft"] = {"mode": "addid", "created": int(time.time()), "nonce": ""}
    await reply(update, context,
        "ADD ID — sign in to one of your own Telegram accounts\n\n"
        "1. Send the phone number with country code, e.g. +919876543210.\n"
        "2. Telegram sends a login code to that account; send the code here.\n"
        "3. If the account has 2FA, send its password.\n\n"
        "The code and the password are used once, are never saved or shown, and your messages are deleted from this chat. "
        "The new ID keeps the protection lock ON, security alerts ON and OTP forward ON. "
        "No other device is logged out and no other account is changed. /cancel stops.",
        wait_notice=False)


@durable_handler
async def addid_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await addid_action(update, context)


async def addid_input(update, context, step, text):
    """One Add ID step. The owner's message is already deleted; nothing typed here is stored."""
    rt = runtime_of(context)
    draft = context.user_data.get("draft")
    if not isinstance(draft, dict) or draft.get("mode") != "addid":
        clear_draft(context)
        await reply(update, context, "This Add ID step is no longer valid. Start Add ID again.", wait_notice=False)
        return
    if step == "addid_phone":
        try:
            pending = await rt.add_id.start(text)
        except SafeError as error:
            await reply(update, context, str(error) + " Nothing was added.", wait_notice=False)
            return
        context.user_data.update(flow="addid_code",
                                 draft={"mode": "addid", "created": int(time.time()), "nonce": pending.nonce})
        await reply(update, context,
            "Telegram has sent a login code to " + pending.phone + ". Check the Telegram app's official \"Telegram\" chat, "
            "an SMS, or the account's login email.\n\nSend the code here (digits only). It is used once, is never saved "
            "or shown, and your message is deleted. /cancel stops.", wait_notice=False)
        return
    if int(time.time()) - int(draft.get("created") or 0) > 600:
        await rt.add_id.cancel()
        clear_draft(context)
        await reply(update, context, "This Add ID step expired after 10 minutes. Nothing was added. Start Add ID again.",
                    wait_notice=False)
        return
    nonce = str(draft.get("nonce") or "")
    try:
        if step == "addid_code":
            outcome = await rt.add_id.submit_code(nonce, text)
        else:
            outcome = await rt.add_id.submit_password(nonce, text)
    except AddIdStopped as error:
        await rt.add_id.cancel()
        clear_draft(context)
        await reply(update, context, str(error) + " Nothing was added.", wait_notice=False)
        return
    except SafeError as error:
        await reply(update, context, str(error), wait_notice=False)
        return
    if outcome == "password":
        context.user_data.update(flow="addid_password",
                                 draft={"mode": "addid", "created": int(time.time()), "nonce": nonce})
        await reply(update, context,
            "This account has 2FA. Send its 2FA password as one message.\n\n"
            "It is used once to sign in, is never saved or shown, and your message is deleted. /cancel stops.",
            wait_notice=False)
        return
    account = outcome["account"]
    data = account.store.reload()
    clear_draft(context)
    if outcome["kept_active_job"]:
        body = ("SIGNED IN, BUT NOT ATTACHED\n" + account_identity(data) + "\n\n"
                "This account already has a saved job, so its existing session was kept and the new login was discarded. "
                "Cancel that job first, then add the ID again. No other device was logged out.")
    else:
        body = ("ID ADDED\n" + account_identity(data) + "\n\n"
                "Protection lock: " + ("ON" if data.get("protection_lock_enabled", True) else "OFF") + "\n"
                "Security alerts: " + ("ON" if data.get("security_alerts_enabled", True) else "OFF") + "\n"
                "OTP forward: " + ("ON" if data.get("otp_forward_enabled", True) else "OFF") + "\n\n"
                "The 2FA password was not saved. No other device was logged out and no other account was changed.")
    await reply(update, context, body, account_keyboard(account.key, data), show_active=False, wait_notice=False)


async def ask_phone(update, context, mode="reset"):
    rt = runtime_of(context)
    await rt.sessions.ensure()
    rt.registry.assert_unique()
    context.user_data["flow"] = "phone"
    context.user_data["draft"] = {"mode": mode, "created": int(time.time()), "account_key": rt.registry.active_key}
    await reply(update, context,
        "Enter THIS session account's phone number with country code, e.g. +919876543210. "
        "This check does not start a reset.")



def acceptable_password(text: str) -> bool:
    return isinstance(text, str) and 10 <= len(text) <= 128 and "\x00" not in text and "\n" not in text and "\r" not in text


def password_confirm_text(draft: dict, data: dict) -> str:
    if draft.get("mode") == "set":
        action = "If 2FA is OFF, this saved password is applied now. No email is requested or set. "
    else:
        action = ("No email is requested. If 2FA is already OFF, this saved password is applied now. "
                  "If 2FA is ON, Telegram's official timer still applies; the saved password is applied "
                  "as soon as Telegram removes the old one. No waiting period is skipped. ")
    source = "The saved universal password will be used. It is not shown. " if draft.get("universal") else "Password saved for this account only. It is not shown again. "
    return ("CONFIRM THIS ACCOUNT\n" + account_identity(data) + "\n\n" + source + action
            + "This bot session is not logged out. Once the password is set, every OTHER device of "
            "this account is logged out automatically. Other accounts are not changed.")


def password_confirm_markup(draft: dict):
    label = "Use universal password on THIS account" if draft.get("universal") else "Apply saved password for THIS account"
    return Markup([[Button(label, callback_data="begin:" + draft["nonce"])],
                   [Button("Cancel input", callback_data="cancel")]])


async def ask_password(update, context, mode="reset"):
    rt = runtime_of(context)
    context.user_data["flow"] = "password"
    context.user_data["draft"] = {
        "mode": mode, "created": int(time.time()), "account_key": rt.registry.active_key,
        "account_user_id": int(rt.account_store.data["account_user_id"]),
    }
    auto = bool(rt.store.reload().get("auto_universal_when_2fa_off", True))
    note = (" Auto-apply is ON but no universal password is saved, so this job keeps the password you enter; "
            "save one with /universal to have it applied automatically." if auto else "")
    await reply(update, context,
        "No universal password is saved yet. Send a password for THIS account only (10-128 characters)." + note +
        " No email is asked. It is saved privately and applied with no email step. "
        "Next I will ask you to enter it again; /cancel stops input.")


async def offer_saved_password(update, context, mode="reset"):
    rt = runtime_of(context)
    saved = str(rt.store.reload().get("universal_password") or "")
    if saved.startswith("fernet:"):
        rt.vault.open(saved)  # Fail closed before showing a confirm card.
        draft = {
            "mode": mode, "created": int(time.time()), "account_key": rt.registry.active_key,
            "account_user_id": int(rt.account_store.data["account_user_id"]),
            "encrypted": saved, "hint": "", "nonce": secrets.token_hex(8), "universal": True,
        }
        context.user_data.update(draft=draft, flow="confirm")
        await reply(update, context, password_confirm_text(draft, rt.account_store.reload()), password_confirm_markup(draft))
        return
    await ask_password(update, context, mode)


async def ensure_registered(update, context, mode) -> bool:
    """Use the live session phone. Ask for a number only if Telegram did not provide one."""
    rt = runtime_of(context)
    data = rt.account_store.reload()
    if data.get("registered") and int(data.get("account_user_id") or 0):
        return True
    await rt.sessions.ensure()
    if rt.sessions.adopt_live_identity():
        return True
    await ask_phone(update, context, mode)
    return False


async def begin_reset(update: Update, context: ContextTypes.DEFAULT_TYPE, mode="reset"):
    rt = runtime_of(context)
    data = rt.account_store.reload()
    if data["reset_status"] == "waiting":
        await reply(update, context, "This account already has a saved job; no new timer was started.\n\n" + rt.engine.summary())
        return
    choices = rt.sessions.candidates()
    if not data["session_name"] and len(choices) != 1:
        context.user_data.update(after_session=mode, session_intent_at=int(time.time()))
        await show_sessions(update, context)
        return
    await rt.sessions.ensure()
    rt.registry.assert_unique()
    if not await ensure_registered(update, context, mode):
        return
    await offer_saved_password(update, context, mode)


async def universal_action(update, context):
    rt = runtime_of(context)
    saved = str(rt.store.reload().get("universal_password") or "")
    status = "SET" if saved.startswith("fernet:") else "NOT SET"
    auto = "ON" if bool(rt.store.reload().get("auto_universal_when_2fa_off", True)) else "OFF"
    await reply(update, context,
        "UNIVERSAL PASSWORD\nStatus: " + status + "\nAuto-apply when 2FA is OFF: " + auto + "\n\n"
        "One encrypted password is used when you press Reset or Enable 2FA. It is never shown, logged or included in the done message. "
        "With auto-apply ON, a waiting reset job applies this password as soon as its old one is removed. "
        "No session is logged out by saving this.",
        Markup([[Button("Set universal password", callback_data="universal:set")],
                [Button("Clear universal password", callback_data="universal:clear")],
                [Button("Auto-apply: " + auto + " (change)", callback_data="autopass")],
                [Button("Main menu", callback_data="home")]]))


async def universal_set_action(update, context):
    clear_draft(context)
    context.user_data["flow"] = "universal_new"
    context.user_data["draft"] = {"created": int(time.time())}
    await reply(update, context, "Send the universal 2FA password (10-128 characters). You will enter it again. No email is asked. /cancel stops.")


async def universal_clear_action(update, context):
    rt = runtime_of(context)
    if not str(rt.store.reload().get("universal_password") or "").startswith("fernet:"):
        await reply(update, context, "No universal password is saved. Waiting jobs were not changed.")
        return
    nonce = secrets.token_hex(6)
    context.user_data.update(flow="universal_clear", draft={"nonce": nonce, "created": int(time.time())})
    await reply(update, context,
        "Clear the saved universal password? Waiting jobs keep their own saved password. Nothing is sent to Telegram.",
        Markup([[Button("Clear universal password", callback_data="univclear:" + nonce)],
                [Button("Keep it", callback_data="universal")]]))


@durable_handler
async def universal_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await universal_action(update, context)


def autopass_text(rt) -> str:
    data = rt.store.reload()
    on = bool(data.get("auto_universal_when_2fa_off", True))
    saved = str(data.get("universal_password") or "").startswith("fernet:")
    return ("AUTO UNIVERSAL PASSWORD\nStatus: " + ("ON" if on else "OFF")
            + "\nUniversal password saved: " + ("YES" if saved else "NO")
            + "\n\nON: whenever a reset ends with 2FA OFF (the password is disabled), the bot applies your saved "
              "universal password — also for a job that saved its own password, and after a cancel that left 2FA OFF "
              "(no device is logged out in that case).\n"
              "OFF: every job uses its own saved password and a removal-only job applies nothing.\n"
              "Use /autopass on or /autopass off.")


def autopass_markup(on: bool):
    return Markup([[Button("Turn ON", callback_data="autopass:on"), Button("Turn OFF", callback_data="autopass:off")],
                   [Button("Universal password", callback_data="universal"), Button("Main menu", callback_data="home")]])


async def autopass_action(update, context, value=None):
    """v2.51: the owner's switch for applying the universal password whenever
    a reset leaves 2FA OFF. Default ON; the value is never secret."""
    rt = runtime_of(context)
    if value in ("on", "off"):
        rt.store.update(auto_universal_when_2fa_off=(value == "on"))
        log.info("Auto universal password switched %s", value.upper())
    on = bool(rt.store.reload().get("auto_universal_when_2fa_off", True))
    await reply(update, context, autopass_text(rt), autopass_markup(on), show_active=False)


@durable_handler
async def autopass_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context):
        return
    raw = " ".join(context.args or []).strip().lower()
    if raw and raw not in ("on", "off"):
        await reply(update, context, "Use /autopass on or /autopass off.", show_active=False)
        return
    await autopass_action(update, context, raw or None)


@durable_handler
async def reset_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await begin_reset(update, context)


@durable_handler
async def verify_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    if await ensure_registered(update, context, "verify"):
        data = runtime_of(context).account_store.reload()
        await reply(update, context, "Verified from the live session. No number needed.\n\n" + account_identity(data) + "\nNo reset was started.")


@durable_handler
async def setpassword_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    rt = runtime_of(context)
    adapter = await rt.sessions.ensure()
    if (await adapter.info()).has_password:
        await reply(update, context, "2FA is already ON for this account. /setpassword will not change it. Use /resetpassword for official recovery.")
        return
    await begin_reset(update, context, mode="set")


async def status_action(update, context):
    rt = runtime_of(context)
    if not await ensure_registered(update, context, "status"):
        return
    adapter = await rt.sessions.ensure()
    info = await adapter.info()
    rt.account_store.update(**{CACHE_KEY: info_cache(info, int(time.time()))})
    login_email = ("SET (" + masked_email(info.login_email_pattern) + ")") if info.login_email_pattern else "NOT SET"
    if not getattr(info, "login_email_supported", False):
        login_email = "UNKNOWN — adapter unavailable"
    recovery_email = "UNCONFIRMED" if getattr(info, "recovery_email_unconfirmed", False) else ("SET" if info.has_recovery else "NOT SET")
    lines = ["LIVE STATUS FOR THE SELECTED ACCOUNT",
             f"Login email: {login_email}",
             f"2FA password: {'ON' if info.has_password else 'OFF'}",
             f"2FA recovery email: {recovery_email}",
             f"Hint: {info.hint or '(none)'}", f"Adapter: {rt.account_store.data['library']}"]
    if info.pending_reset_date:
        from recovery import when
        lines.append("Server pending-reset date: " + when(info.pending_reset_date))
    await reply(update, context, "\n".join(lines) + "\n\n" + rt.engine.summary(),
                account_keyboard(rt.registry.active_key, rt.account_store.reload()))


@durable_handler
async def backup_action(update, context):
    """v2.38: build the whole-folder zip on demand; the document IS the answer."""
    rt = runtime_of(context)
    await reply(update, context, "Building the full-folder backup zip…",
                show_active=False, wait_notice=False)
    await rt.backup.send_backup(context.application)


async def backup_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await backup_action(update, context)


def _uptime_line(started_at: int) -> str:
    seconds = max(0, int(time.time()) - int(started_at or 0))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    return ((str(days) + "d " if days else "") + str(hours) + "h " + str(minutes) + "m")


def _diag_screen(rt, offset_line: str) -> str:
    """v2.43: one read-only health screen over every profile. Stores and the
    in-memory adapter flags are read; apart from the one optional server-time
    call (see diag_action) no RPC is made and nothing is changed."""
    now = int(time.time())
    try:
        stamp = int((rt.store.root / ".heartbeat").stat().st_mtime)
        heartbeat = ("fresh " + str(now - stamp) + "s ago") if now - stamp <= 300 else ("STALE " + str(now - stamp) + "s ago")
    except OSError:
        heartbeat = "missing"
    try:
        otp_stamp = int((rt.store.root / ".otp_heartbeat").stat().st_mtime)
        otp_heartbeat = ("fresh " + str(now - otp_stamp) + "s ago") if now - otp_stamp <= 300 else ("STALE " + str(now - otp_stamp) + "s ago")
    except OSError:
        otp_heartbeat = "missing"
    stats = write_stats()
    data = rt.store.reload()
    backup_at = int(data.get("backup_last_at") or 0)
    if backup_at:
        backup = (time.strftime("%d %b %H:%M UTC", time.gmtime(backup_at)) + " · "
                  + str(data.get("backup_last_kb") or "?") + " KB · "
                  + str(data.get("backup_last_files") or "?") + " files")
    else:
        backup = "none yet this run"
    if data.get("backup_last_error"):
        backup += " — LAST CHECK FAILED: " + str(data.get("backup_last_error"))
    lines = [
        "DIAGNOSTICS (read-only) — v" + VERSION,
        "Host: " + current_host_label(rt.store.root) + " · uptime " + _uptime_line(rt.started_at),
        "Heartbeat: " + heartbeat,
        "OTP heartbeat: " + otp_heartbeat,
        "State writes: " + str(stats["writes"]) + " (last "
        + ("%.2f" % stats["last_seconds"]) + "s, worst " + ("%.2f" % stats["worst_seconds"])
        + "s, slow " + str(stats["slow_writes"]) + ")",
        "Backup: " + backup,
        "Time: " + offset_line,
        "Shutdown marker: " + ("PRESENT — auto-start blocked until removed" if shutdown_requested() else "none"),
        "",
    ]
    for key in rt.registry.keys():
        try:
            account = rt.registry.get(key)
            state = account.store.reload()
        except Exception:
            lines.append("-- " + key[:8] + ": store unreadable")
            continue
        label = str(state.get("label") or ("Account " + key[:8]))
        adapter = getattr(account.sessions, "adapter", None)
        up = adapter is not None and client_is_up(getattr(adapter, "client", None))
        forward = state.get("otp_forward_state") or {}
        checked = int(forward.get("last_check") or 0)
        if checked and now - checked <= 120:
            otp = "OTP " + str(now - checked) + "s"
        elif checked:
            otp = "OTP stale " + str(now - checked) + "s"
        else:
            otp = "OTP never"
        pending = len(forward.get("pending") or [])
        if pending:
            otp += ", queued " + str(pending)
        if forward.get("error"):
            otp += ", " + str(forward.get("error"))
        guard = "lock " + ("ON" if state.get("protection_lock_enabled", True) else "OFF")
        job = ""
        if state.get("reset_status") == "waiting":
            from recovery import when
            job = " · reset until " + when(int(state.get("reset_until_date") or 0))
        lines.append(("OK " if up else "-- ") + label + ": " + guard + " · " + otp + job)
    lines.append("")
    lines.append("OK = adapter connected · -- = not connected. No session was changed for this screen.")
    return "\n".join(lines)


async def diag_action(update, context):
    rt = runtime_of(context)
    # One optional read-only server-time call, only through an already
    # connected adapter; the screen itself touches nothing.
    offset = await rt.probe_time_offset()
    if offset is None:
        data = rt.store.reload()
        had = int(data.get("time_offset_at") or 0)
        offset_line = ("last known " + str(int(data.get("time_offset_seconds") or 0))
                       + "s (from an earlier check)") if had else "no connected adapter yet"
    else:
        offset_line = str(offset) + "s vs Telegram" + (" — CLOCK PROBLEM: fix the host time"
                                                       if abs(offset) > 120 else " — ok")
    await reply(update, context, _diag_screen(rt, offset_line),
                Markup([[Button("Refresh", callback_data="diag"), Button("My IDs", callback_data="myids")],
                        [Button("Home", callback_data="home")]]),
                show_active=False, wait_notice=False)


@durable_handler
async def diag_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await diag_action(update, context)


async def shutdown_action(update, context):
    rt = runtime_of(context)
    clear_draft(context)
    nonce = secrets.token_hex(6)
    context.user_data.update(shutdown_nonce=nonce, shutdown_created=int(time.time()))
    await reply(update, context,
        "SHUTDOWN REQUEST\n"
        "This stops THIS bot process cleanly, wherever it is running right now (server or phone). "
        "A shutdown marker is written first, so the phone watchdog's automatic start tries stay "
        "blocked on this host until you remove it.\n"
        "Restart later on the host you want: rm " + SHUTDOWN_MARKER + " && python manage.py start",
        Markup([[Button("Stop the bot now", callback_data="shutdown_yes:" + nonce)],
                [Button("Keep running", callback_data="home")]]))


@durable_handler
async def shutdown_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await shutdown_action(update, context)


async def _cb_shutdown_yes(update, context, rt):
    action = update.callback_query.data or ""
    created = int(context.user_data.get("shutdown_created") or 0)
    nonce = str(context.user_data.get("shutdown_nonce") or "")
    if (not nonce or int(time.time()) - created > 600
            or not hmac.compare_digest(action.split(":", 1)[1] if ":" in action else "", nonce)):
        raise SafeError("That shutdown confirmation expired. Run /shutdown again.")
    context.user_data.pop("shutdown_nonce", None)
    context.user_data.pop("shutdown_created", None)
    write_shutdown_marker()
    log.info("Owner requested shutdown; a clean stop follows")
    await reply(update, context,
        "Shutdown marker written. This bot is stopping now; every account state was already saved. "
        "Auto-restart stays blocked until the marker is removed.",
        Markup([[Button("Home", callback_data="home")]]), show_active=False, wait_notice=False)
    await asyncio.sleep(1.0)  # Let the final notice reach Telegram before the stop.
    # The same clean path manage.py stop uses; no forced kill is involved.
    signal.raise_signal(signal.SIGTERM)


async def status_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await status_action(update, context)


async def check_action(update, context):
    rt = runtime_of(context)
    await reply(update, context, await rt.engine.tick(manual=True),
                account_keyboard(rt.registry.active_key, rt.account_store.reload()))
    await rt.flush(context.application)


@durable_handler
async def check_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await check_action(update, context)


async def cancel_action(update, context):
    rt = runtime_of(context)
    clear_draft(context)
    data = rt.account_store.reload()
    if data["reset_status"] != "waiting":
        await reply(update, context, "Input cancelled for this profile. No saved reset is active for it. Other accounts were not changed.")
        return
    context.user_data.update(cancel_nonce=secrets.token_hex(6), cancel_account=rt.registry.active_key)
    deadline = int(data.get("reset_until_date") or 0)
    when_line = ""
    if deadline:
        from recovery import when
        when_line = " Saved deadline: " + when(deadline) + "."
    await reply(update, context,
        "Cancel ONLY the displayed account's saved job and active Telegram reset?" + when_line +
        " Other accounts will continue. "
        "Telegram may impose a cooldown. An already-removed password cannot be restored by cancellation.",
        Markup([[Button("Yes, cancel THIS account's reset", callback_data="cancel_yes:" + context.user_data["cancel_nonce"])],
                [Button("Keep waiting", callback_data="status")]]))


@durable_handler
async def cancel_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await cancel_action(update, context)


async def remove_action(update, context):
    rt = runtime_of(context)
    clear_draft(context)
    if rt.account_store.data["reset_status"] == "waiting":
        raise SafeError("This profile has an active saved job. Use /cancel for THIS account first; other profiles are unaffected.")
    key = rt.registry.active_key
    nonce = secrets.token_hex(6)
    context.user_data.update(remove_nonce=nonce, remove_account=key,
                             remove_pending={"key": key, "nonce": nonce, "created": int(time.time())})
    await reply(update, context,
        "Remove ONLY this local profile, its private runtime and uploaded local copies? "
        "This does not log out the Telegram account, delete chats, or remove original files in the shared sessions/ folder. "
        "Other profiles are not touched.",
        Markup([[Button("Remove this local profile", callback_data=f"remove_yes:{key}:{nonce}")],
                [Button("Keep profile", callback_data="accounts")]]))


@durable_handler
async def removeaccount_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await remove_action(update, context)


REMOVE_TTL = 600  # The typed confirmation must follow within 10 minutes.


def _removal_help(kind: str) -> str:
    if kind == "removeid":
        return ("REMOVE ID ONLY\n"
                "The profile disappears from My IDs and every bot list. Its session FILE stays saved "
                "in the shared sessions folder and can be re-imported later. No Telegram logout.\n\n"
                "Step 1: /removeid <phone or Telegram ID> — several numbers in one command are fine.\n"
                "Step 2: /removeid yes <the SAME numbers> — within 10 minutes.\n\n"
                "An account with an active saved job is refused; run /cancel for that one first.")
    return ("REMOVE ID + SESSION\n"
            "The profile AND its session file(s) are deleted. The Telegram account itself is NOT logged out.\n\n"
            "Step 1: /removesession <phone or Telegram ID> — several numbers in one command are fine.\n"
            "Step 2: /removesession yes <the SAME numbers> — within 10 minutes.\n\n"
            "An account with an active saved job is refused; run /cancel for that one first.")


def _match_profiles(rt, tokens):
    """Map requested phone/Telegram-ID tokens to profile keys. (matches, not_found)"""
    entries = []
    for key in rt.registry.keys():
        try:
            data = rt.registry.get(key).store.reload()
        except Exception:
            continue
        entries.append((key, data,
                        phone_digits(str(data.get("owner_phone") or data.get("detected_phone") or "")),
                        str(int(data.get("account_user_id") or data.get("detected_user_id") or 0))))
    matches, not_found = [], []
    seen = set()
    for token in tokens:
        ident = re.sub(r"\D", "", str(token or ""))
        hit = None
        if ident:
            for key, data, phone, uid in entries:
                if ident in (phone, uid):
                    hit = (key, data)
                    break
        if hit is None:
            not_found.append(str(token)[:24])
        elif hit[0] not in seen:
            seen.add(hit[0])
            matches.append(hit)
    return matches, not_found


async def _removal_request(update, context, kind, tokens):
    rt = runtime_of(context)
    matches, not_found = _match_profiles(rt, tokens)
    lines, eligible = [], []
    for key, data in matches:
        label = str(data.get("label") or key)
        digits = phone_digits(str(data.get("owner_phone") or data.get("detected_phone") or ""))
        phone = "+" + digits if digits else "no phone"
        uid = int(data.get("account_user_id") or data.get("detected_user_id") or 0)
        if data.get("reset_status") == "waiting":
            lines.append(f"SKIP — active saved job: {label} | {phone} | ID {uid}. Run /cancel for it first.")
        else:
            eligible.append(key)
            lines.append(f"WILL REMOVE: {label} | {phone} | ID {uid}")
    for token in not_found:
        lines.append(f"NOT FOUND: {token}")
    if not eligible:
        await reply(update, context, "Nothing eligible to remove.\n\n" + "\n".join(lines)
                    + "\n\n" + _removal_help(kind), wait_notice=False)
        return
    context.user_data.update(flow=kind, draft={"mode": kind, "keys": eligible, "created": int(time.time())})
    verb = ("IDs ONLY — session files stay saved" if kind == "removeid"
            else "IDs AND their session file(s)")
    echo = " ".join(str(token) for token in tokens if str(token).lower() != "yes")
    await reply(update, context,
        f"STEP 1 OF 2 — ABOUT TO REMOVE ({verb})\n\n" + "\n".join(lines) +
        "\n\nNothing is removed yet. Confirm by typing the command and the SAME numbers together:\n"
        f"/{kind} yes {echo}", wait_notice=False)


async def _removal_confirm(update, context, kind, tokens):
    rt = runtime_of(context)
    draft = context.user_data.get("draft") or {}
    pending = (context.user_data.get("flow") == kind and isinstance(draft, dict)
               and 0 <= int(time.time()) - int(draft.get("created") or 0) <= REMOVE_TTL
               and list(draft.get("keys") or []))
    if not pending:
        await reply(update, context,
                    "No pending removal (or it expired after 10 minutes). Nothing was removed.\n"
                    "Start again: /" + kind + " <numbers>", wait_notice=False)
        return
    matches, not_found = _match_profiles(rt, tokens)
    requested = [key for key, _data in matches]
    if not_found or not requested or any(key not in pending for key in requested):
        await reply(update, context,
                    "The confirmation does not match the pending list. Nothing was removed.\n"
                    "Start again: /" + kind + " <numbers>", wait_notice=False)
        return
    done, problems, kept_files, deleted_files = [], [], [], []
    for key in requested:
        try:
            account = rt.registry.get(key)
            label = account.label()
            data = account.store.reload()
            name = str(data.get("session_name") or "")
            if kind == "removeid":
                # Preserve the profile's own session copy in the shared folder.
                if name.startswith("sessions/") and not name.startswith("@local/"):
                    src = account.store.root / name
                    if src.is_file() and not src.is_symlink():
                        target_dir = rt.registry.root / "sessions"
                        target_dir.mkdir(exist_ok=True)
                        digits = phone_digits(str(data.get("owner_phone") or data.get("detected_phone") or "")) or key
                        target = target_dir / ("saved_" + digits + "_" + secrets.token_hex(4) + ".session")
                        shutil.move(str(src), str(target))
                        private_mode(Path(target))
                        kept_files.append(target.name)
                elif name.startswith("@local/"):
                    kept_files.append(name[7:])
                await rt.registry.remove(key)
                done.append(label + " (" + kind.replace("remove", "") + " only)")
            else:
                if name.startswith("@local/"):
                    still_used = False
                    for other in rt.registry.keys():
                        if other == key:
                            continue
                        if str(rt.registry.get(other).store.reload().get("session_name") or "") == name:
                            still_used = True
                            break
                    if not still_used:
                        path = (rt.registry.root / name[7:]).resolve()
                        root = rt.registry.root.resolve()
                        if (not path.is_symlink() and path.is_file()
                                and path.parent in (root, root / "sessions")):
                            path.unlink()
                            deleted_files.append(path.name)
                await rt.registry.remove(key)
                done.append(label + " (ID + session)")
        except asyncio.CancelledError:
            raise
        except Exception as error:
            try:
                problems.append(rt.registry.get(key).label() + ": " + type(error).__name__)
            except Exception:
                problems.append(key + ": " + type(error).__name__)
    clear_draft(context)
    lines = []
    if done:
        lines.append("DONE — removed from the bot:")
        lines += ["- " + item for item in done]
    if kept_files:
        lines.append("Session files kept safe: " + ", ".join(kept_files))
    if deleted_files:
        lines.append("Session files deleted: " + ", ".join(deleted_files))
    if problems:
        lines.append("NOT removed (need attention): " + "; ".join(problems))
    if not done and not problems:
        lines.append("Nothing was removed.")
    lines.append("No Telegram session was logged out. Other accounts were not changed.")
    await reply(update, context, "\n".join(lines), wait_notice=False)


@durable_handler
async def removeid_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    tokens = [str(token).strip() for token in (context.args or []) if str(token).strip()]
    if not tokens:
        await reply(update, context, _removal_help("removeid"), wait_notice=False)
        return
    if tokens[0].lower() == "yes":
        await _removal_confirm(update, context, "removeid", tokens[1:])
    else:
        await _removal_request(update, context, "removeid", tokens)


@durable_handler
async def removesession_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    tokens = [str(token).strip() for token in (context.args or []) if str(token).strip()]
    if not tokens:
        await reply(update, context, _removal_help("removesession"), wait_notice=False)
        return
    if tokens[0].lower() == "yes":
        await _removal_confirm(update, context, "removesession", tokens[1:])
    else:
        await _removal_request(update, context, "removesession", tokens)


async def show_sessions(update, context):
    rt = runtime_of(context)
    choices = rt.sessions.candidates()
    context.user_data.update(session_choices=choices, session_account=rt.registry.active_key)
    buttons = [[Button(f"{i+1}. {name[:50]}", callback_data=f"sess:{i}")] for i, name in enumerate(choices[:30])]
    buttons += [[Button("Accounts", callback_data="accounts")], [Button("Main menu", callback_data="home")]]
    await reply(update, context,
        "Send your OWN logged-in Telethon/Pyrogram session file, or choose one below. "
        "Any filename is fine; SQLite format, up to 5 MB. Adding a session does not start recovery.",
        Markup(buttons), wait_notice=False)


@durable_handler
async def session_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    clear_draft(context)
    await show_sessions(update, context)


async def after_import(update, context, result: ImportResult):
    # Plain imports end at a short card, not a phone/password conversation.
    # Only a recent explicit /resetpassword prompt for this same profile may
    # continue the guided workflow after its missing session arrives.
    now = int(time.time())
    mode = context.user_data.get("after_session")
    started = context.user_data.get("session_intent_at", 0)
    continue_requested = (
        mode in ("reset", "set")
        and isinstance(started, (int, float)) and 0 <= now - started <= 600
        and context.user_data.get("session_account") == result.account.key
        and not result.kept_active_job
    )
    clear_draft(context)
    text, keyboard = import_screen(result, now)
    await reply(update, context, text, keyboard, show_active=False, wait_notice=False)
    if continue_requested:
        await begin_reset(update, context, mode=mode)


async def spamcheck_action(update, context):
    rt = runtime_of(context)
    if not await ensure_registered(update, context, "spamcheck"):
        return
    await reply(update, context, "Sending ONE /start to official @SpamBot through the SELECTED account. Waiting up to 24 seconds...")
    await reply(update, context, "OFFICIAL @SpamBot REPLY\n\n" + await rt.engine.spamcheck())


@durable_handler
async def spamcheck_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await spamcheck_action(update, context)


@durable_handler
async def boost_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """v2.50: owner-only. Every Premium account joins ONE chat, boosts it and
    leaves again. v2.62 (owner request): slots that are still assigned to
    another chat are MOVED too; the word `free` keeps the old free-slots-only
    run. The run happens beside the workers (each account under its own lock)
    and its report arrives when it finishes. Nothing else on any account is
    touched."""
    if not await allowed(update, context):
        return
    rt = runtime_of(context)
    args = [a for a in (context.args or []) if a]
    words = {a.lower() for a in args}
    move = not (words & {"free", "nomove", "no-move"})
    targets = [a for a in args if a.lower() not in {"move", "free", "nomove", "no-move"}]
    if len(targets) != 1:
        await reply(update, context, BOOST_USAGE, show_active=False)
        return
    try:
        target = parse_target(targets[0])
    except SafeError as error:
        await reply(update, context, str(error), show_active=False)
        return
    from owner_ops import start_boost_job
    _started, message = start_boost_job(rt, target, move=move, app=getattr(context, "application", None))
    await reply(update, context, message, show_active=False)


async def _cb_home(update, context, rt):
    clear_draft(context)
    await reply(update, context, WELCOME)


async def _cb_help(update, context, rt):
    await reply(update, context, HELP)


async def _cb_diag(update, context, rt):
    # v2.43: the Refresh button re-reads the same read-only screen.
    await diag_action(update, context)


async def _cb_alerts(update, context, rt):
    await alerts_action(update, context)


async def _cb_email(update, context, rt):
    await email_action(update, context)


async def _cb_protection(update, context, rt):
    await protection_action(update, context)


async def _cb_otpfwd(update, context, rt):
    await otpfwd_action(update, context)


async def _cb_otpfwd_page(update, context, rt):
    action = update.callback_query.data or ""
    try: page = int(action.rsplit(":", 1)[1])
    except ValueError: raise SafeError("This forwarding list has expired. Use /otpfwd.") from None
    await otpfwd_action(update, context, page=page)


async def _cb_otpfwd_all(update, context, rt):
    action = update.callback_query.data or ""
    if action == "otpfwd:retry_all":
        from otp_forward import STATE_KEY, forward_state
        for account_key in rt.registry.keys():
            try:
                account = rt.registry.get(account_key)
                async with account.engine.lock:
                    st = forward_state(account.store.reload())
                    # v2.45k: spam-held accounts are skipped here on purpose -
                    # they need the per-account "Retry now".
                    if st["spam_hold"]:
                        continue
                    if st["error"] or st["retry_at"] or st["fwd_retry_at"] or st["flood_strikes"]:
                        st.update(retry_at=0, fwd_retry_at=0, flood_strikes=0, error="", error_notified="")
                        account.store.update(**{STATE_KEY: st})
            except Exception:
                continue
    else:
        rt.store.update(**{OTP_ENABLED_KEY: action == "otpfwd:all_on"})
    await otpfwd_action(update, context)


async def _cb_autolockset(update, context, rt):
    action = update.callback_query.data or ""
    parts = action.split(":")
    if len(parts) != 3 or not re.fullmatch(r"\d+", parts[2]):
        raise SafeError("This auto-relock option has expired. Use /autolock.")
    seconds = int(parts[2])
    if not 0 <= seconds <= 30 * 86400:
        raise SafeError("Auto-relock must be 0 (disabled) up to 30 days.")
    account = rt.registry.get(parts[1])
    async with account.engine.lock:
        data = account.store.reload()
        changes = {"auto_relock_seconds": seconds}
        deadline = int(data.get("unlock_deadline") or 0)
        if not bool(data.get("protection_lock_enabled", True)) and deadline:
            changes["unlock_deadline"] = (int(time.time()) + seconds) if seconds else 0
        account.store.update(**changes)
    await autolock_action(update, context, parts[1])


async def _cb_protection_page(update, context, rt):
    action = update.callback_query.data or ""
    try: page = int(action.rsplit(":", 1)[1])
    except ValueError: raise SafeError("This protection list has expired. Use /protection.") from None
    await protection_action(update, context, page=page)


async def _cb_alerts_all(update, context, rt):
    action = update.callback_query.data or ""
    await rt.security.set_all(action == "alerts:all_on")
    await alerts_action(update, context)


async def _cb_alerts_page(update, context, rt):
    action = update.callback_query.data or ""
    try: page = int(action.rsplit(":", 1)[1])
    except ValueError: raise SafeError("This alerts list has expired. Use /alerts.") from None
    await alerts_action(update, context, page=page)


async def _cb_myids(update, context, rt):
    await accounts_action(update, context)


async def _cb_myids_page(update, context, rt):
    action = update.callback_query.data or ""
    try: page = int(action.split(":", 1)[1])
    except ValueError: raise SafeError("This account list has expired. Use /myids.") from None
    await accounts_action(update, context, page)


async def _cb_dashboard(update, context, rt):
    await dashboard_action(update, context)


async def _cb_acct(update, context, rt):
    action = update.callback_query.data or ""
    parts = action.split(":")
    if len(parts) == 4 and parts[2] in ("pkr", "pkrc"):
        await passkey_action(update, context, parts[1], parts[2], parts[3])
        return
    if len(parts) != 3: raise SafeError("This account option has expired. Use /myids.")
    await account_option(update, context, parts[1], parts[2])


async def _cb_addid(update, context, rt):
    await addid_action(update, context)


async def _cb_addaccount(update, context, rt):
    await addaccount_action(update, context)


async def _cb_removeaccount(update, context, rt):
    await remove_action(update, context)


async def _cb_verify(update, context, rt):
    await verify_command(update, context)


async def _cb_universal(update, context, rt):
    await universal_action(update, context)


async def _cb_universal_set(update, context, rt):
    await universal_set_action(update, context)


async def _cb_universal_clear(update, context, rt):
    await universal_clear_action(update, context)


async def _cb_autopass(update, context, rt):
    await autopass_action(update, context)


async def _cb_autopass_on(update, context, rt):
    await autopass_action(update, context, "on")


async def _cb_autopass_off(update, context, rt):
    await autopass_action(update, context, "off")


async def _cb_fetchotp(update, context, rt):
    await fetchotp_action(update, context)


async def _cb_univclear(update, context, rt):
    action = update.callback_query.data or ""
    draft = context.user_data.get("draft") or {}
    nonce = str(draft.get("nonce") or "")
    given = action.split(":", 1)[1]
    if context.user_data.get("flow") != "universal_clear" or not nonce or len(nonce) != len(given) or not hmac.compare_digest(given, nonce):
        raise SafeError("That confirmation expired. Open Universal password again. Nothing was cleared.")
    rt.store.update(universal_password="")
    clear_draft(context)
    await reply(update, context, "Universal password cleared. It was not shown. Waiting jobs were not changed. No session was logged out.")


async def _cb_reset(update, context, rt):
    await begin_reset(update, context)


async def _cb_status(update, context, rt):
    await status_action(update, context)


async def _cb_check(update, context, rt):
    await check_action(update, context)


async def _cb_cancel(update, context, rt):
    await cancel_action(update, context)


async def _cb_spamcheck(update, context, rt):
    await spamcheck_action(update, context)


async def _cb_emailsend(update, context, rt):
    action = update.callback_query.data or ""
    nonce = action.split(":", 1)[1]
    if not email_binding(context) or not hmac.compare_digest(str(context.user_data.get("email_nonce", "")), str(nonce)):
        raise SafeError("That email confirmation expired or belongs to another account. Open /email on the intended account.")
    account = rt.current
    await reply(update, context, "Requesting ONE verification email from Telegram for the saved new login email...",
                show_active=False, wait_notice=False)
    state = await rt.email.send(account.key, nonce)
    context.user_data.update(flow="email_code", email_created=int(time.time()))
    await reply(update, context,
        "Telegram accepted the request.\nNew login email: " + (state["new_pattern"] or "configured (hidden)") +
        "\nEmailed code length reported by Telegram: " + str(state["code_length"] or "unknown") +
        "\n\nEnter ONLY the code emailed for this request (never a Telegram login code). It is deleted from this chat best-effort, "
        "never stored or echoed, and up to 3 attempts are allowed. No automatic resend occurs. /cancel stops input.",
        Markup([[Button("Stop input", callback_data=f"acct:{account.key}:emailcancel")],
                [Button("Back to Email", callback_data=f"acct:{account.key}:email")]]))


async def _cb_session(update, context, rt):
    await session_command(update, context)


async def _cb_account_open(update, context, rt):
    action = update.callback_query.data or ""
    await dashboard_action(update, context, action.split(":", 1)[1])


async def _cb_cancel_yes(update, context, rt):
    action = update.callback_query.data or ""
    valid = (same_account(context, context.user_data.get("cancel_account", ""))
             and hmac.compare_digest(action.split(":", 1)[1], context.user_data.get("cancel_nonce", "")))
    context.user_data.pop("cancel_nonce", None)
    if not valid: raise SafeError("That cancellation belongs to another account or has expired. Run /cancel again.")
    await reply(update, context, await rt.engine.cancel())


async def _cb_remove_yes(update, context, rt):
    action = update.callback_query.data or ""
    parts = action.split(":")
    # New-style carries the target key in the callback itself, so browsing
    # other screens in between can never invalidate a pending confirmation
    # (remove_pending survives navigation; clear_draft does not touch it).
    if len(parts) == 3 and re.fullmatch(r"main|[a-f0-9]{12}", parts[1]):
        key, nonce = parts[1], parts[2]
    else:
        key = context.user_data.get("remove_account", "")
        nonce = parts[1] if len(parts) == 2 else ""
    if key not in rt.registry.keys():
        raise SafeError("That profile was already removed. Use /myids to refresh.")
    pending = context.user_data.get("remove_pending") or {}
    saved_nonce = str(pending.get("nonce") or context.user_data.get("remove_nonce") or "")
    pending_key = str(pending.get("key") or context.user_data.get("remove_account") or "")
    fresh = 0 <= int(time.time()) - int(pending.get("created") or 0) <= REMOVE_TTL if pending.get("created") else bool(saved_nonce)
    if key != pending_key or not saved_nonce or not fresh or not hmac.compare_digest(nonce, saved_nonce):
        raise SafeError("That removal confirmation is expired or belongs to another profile. Use /removeaccount again.")
    context.user_data.pop("remove_pending", None)
    context.user_data.pop("remove_nonce", None)
    clear_draft(context)
    await rt.registry.remove(key)
    await accounts_action(update, context)


async def _cb_sess(update, context, rt):
    action = update.callback_query.data or ""
    if not same_account(context, context.user_data.get("session_account", "")):
        raise SafeError("This file list expired. Use /session again, or simply send a .session document.")
    choices = context.user_data.get("session_choices", [])
    try:
        index = int(action.split(":", 1)[1])
        if not 0 <= index < len(choices): raise ValueError()
        source = rt.sessions.checked_path(choices[index])
    except (IndexError, ValueError):
        raise SafeError("The file list expired. Use /session again.") from None
    await reply(update, context, "Checking the session format and account...")
    await after_import(update, context, await rt.router.import_file(source))


async def _cb_upload_compat(update, context, rt):
    # Compatibility with old keyboards: no repeated consent round-trip.
    if not rt.store.data["allow_session_upload"]: raise SafeError("Session upload is disabled in local configuration.")
    await reply(update, context, "Send your OWN .session document directly. Its account will be detected and selected automatically.")


async def _cb_begin(update, context, rt):
    action = update.callback_query.data or ""
    draft = context.user_data.get("draft", {})
    valid = (context.user_data.get("flow") == "confirm" and same_account(context, draft.get("account_key", ""))
             and int(time.time()) - draft.get("created", 0) <= 600
             and int(draft.get("account_user_id", 0)) == int(rt.account_store.data["account_user_id"])
             and hmac.compare_digest(action.split(":", 1)[1], draft.get("nonce", "")))
    if not valid:
        clear_draft(context)
        raise SafeError("That confirmation expired or belongs to another account. Run /resetpassword on the intended profile.")
    encrypted, hint, mode = draft["encrypted"], draft["hint"], draft["mode"]
    rt.registry.assert_unique()
    clear_draft(context)
    await rt.engine.start(encrypted, hint, set_only=(mode == "set"))
    await reply(update, context, rt.engine.summary())
    await rt.flush(context.application)


# Dispatch tables. Exact matches first, then ordered prefix routes — the same
# priority the old elif chain used, now in one reviewable place.
async def switch_action(update, context, *, check_live=False):
    rt = runtime_of(context)
    text, keyboard = await switch_screen(rt.store.root, check_live=check_live)
    await reply(update, context, text, keyboard)


async def switch_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if await allowed(update, context): await switch_action(update, context)


async def sync_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context):
        return
    rt = runtime_of(context)
    cfg = load_hosts(rt.store.root)
    cur = current_host_key(rt.store.root, cfg)
    peers = [k for k in cfg.get("hosts", {}) if k != cur]
    if not peers:
        await reply(update, context, "No standby servers configured in hosts.json.")
        return
    await reply(update, context, f"Syncing {len(peers)} standby server(s) from {current_host_label(rt.store.root, cfg)}...")
    results = []
    for peer in peers:
        try:
            results.append(await sync_standby(rt.store.root, peer))
        except Exception as error:
            results.append(f"{peer}: sync failed ({public_error(error)})")
    await reply(update, context, "SERVER SYNC COMPLETE\n\n" + "\n".join(results))


async def _cb_switch(update, context, rt):
    await switch_action(update, context, check_live=False)


async def _cb_switch_probe(update, context, rt):
    await switch_action(update, context, check_live=True)


async def _cb_switch_sync(update, context, rt):
    cfg = load_hosts(rt.store.root)
    cur = current_host_key(rt.store.root, cfg)
    peers = [k for k in cfg.get("hosts", {}) if k != cur]
    if not peers:
        raise SafeError("No standby server configured.")
    msg = await sync_standby(rt.store.root, peers[0])
    await reply(update, context, msg)
    await switch_action(update, context, check_live=False)


async def _cb_switch_auto_toggle(update, context, rt):
    cfg = load_hosts(rt.store.root)
    cfg["auto_switch_enabled"] = not bool(cfg.get("auto_switch_enabled", True))
    save_hosts(rt.store.root, cfg)
    await switch_action(update, context, check_live=False)


async def _cb_switch_route(update, context, rt):
    action = update.callback_query.data or ""
    parts = action.split(":", 2)
    if len(parts) != 3 or not parts[2]:
        raise SafeError("This switch option has expired. Use /switch.")
    mode, target_key = parts[1], parts[2]
    cfg = load_hosts(rt.store.root)
    info = cfg.get("hosts", {}).get(target_key)
    if not info:
        raise SafeError("Unknown server target. Use /switch.")
    label = str(info.get("label") or target_key)
    if mode == "ask":
        kb = Markup([
            [Button(f"Confirm switch to {label}", callback_data=f"switch:go:{target_key}")],
            [Button("Cancel", callback_data="switch")],
        ])
        await reply(
            update, context,
            f"CONFIRM SERVER SWITCH\n\n"
            f"Current: {current_host_label(rt.store.root, cfg)}\n"
            f"Target: {label} ({info.get('host')})\n\n"
            f"This syncs all accounts & sessions, puts this server on standby, starts {label}, and then stops this process.",
            kb,
        )
        return
    if mode == "go":
        import threading
        await reply(update, context, f"Switching to {label} ({info.get('host')})... syncing state and starting target.")
        msg = await perform_switch(rt.store.root, target_key)
        await app_notify(context.application, int(rt.store.data["owner_id"]), msg)
        threading.Timer(8.0, lambda: os._exit(0)).start()
        asyncio.get_running_loop().call_later(1.0, lambda: os.kill(os.getpid(), signal.SIGTERM))
        return
    raise SafeError("This switch option has expired. Use /switch.")


async def app_notify(app: Application, owner_id: int, text: str):
    try:
        await app.bot.send_message(owner_id, text[:3600], disable_web_page_preview=True)
    except Exception:
        pass


async def _cb_changenumber(update, context, rt):
    await changenumber_action(update, context)


async def _cb_phone(update, context, rt):
    action = (update.callback_query.data or "")[len("phone:"):]
    if action == "stop":
        clear_draft(context)
        await _phone_reply(update, context, "Number-change input stopped. Nothing was sent to Telegram. A code request "
                                            "that was already sent stays pending until it expires; /changenumber continues it.",
                           edit=True)
        return
    if not phone_binding(context):
        clear_draft(context)
        await _phone_reply(update, context, "This number-change step expired or the selected account changed. Nothing "
                                            "was sent. Run /changenumber on the intended account.", edit=True)
        return
    account = rt.current
    if action == "send":
        draft = context.user_data.get("draft")
        if (not isinstance(draft, dict) or draft.get("account_key") != account.key
                or context.user_data.get("flow") != "phone_confirm"):
            clear_draft(context)
            await _phone_reply(update, context, "This number-change step expired. Nothing was sent. Run /changenumber again.",
                               edit=True)
            return
        try:
            new_phone = rt.vault.open(str(draft.get("new_phone") or ""))
        except SafeError:
            clear_draft(context)
            await _phone_reply(update, context, "This number-change step could not be opened. Nothing was sent. Run "
                                                "/changenumber again.", edit=True)
            return
        out = await phone_change.request_code(rt, account.key, new_phone, confirm=True)
        if out.get("ok"):
            context.user_data.update(flow="phone_code", phone_created=int(time.time()), draft={})
            await _phone_reply(update, context, _phone_sent_text(account, new_phone[-4:], out), phone_keyboard("code"), edit=True)
            return
        if out.get("error") == "AlreadyPending":
            context.user_data.update(flow="phone_code", phone_created=int(time.time()), draft={})
            await _phone_reply(update, context,
                "A CODE REQUEST IS ALREADY PENDING FOR THIS ACCOUNT\nNew number: ending " +
                (pending_phone_tail(rt, account) or "????") +
                ".\n\nEnter the code Telegram sent to that number, or drop the request. Nothing was sent again.",
                phone_keyboard("code"), edit=True)
            return
        clear_draft(context)
        await _phone_reply(update, context, "NUMBER CHANGE NOT STARTED\n\n" + phone_change.explain(out) +
                           " The account's number was NOT changed.", edit=True)
        return
    if action == "resend":
        out = await phone_change.resend_code(rt, account.key, confirm=True)
        if out.get("ok"):
            context.user_data.update(flow="phone_code", phone_created=int(time.time()))
            await _phone_reply(update, context,
                "CODE SENT AGAIN\n" + account.label() + ": Telegram sent a new code to the NEW number. Delivery: " +
                phone_delivery(out.get("code_type")) + ".\n\nEnter the NEW code here within 15 minutes; the previous "
                "code no longer works. It is deleted from this chat best-effort and never stored. /cancel stops input.",
                phone_keyboard("code"), edit=True)
            return
        if out.get("error") == "NoPendingRequest":
            clear_draft(context)
            await _phone_reply(update, context, "There is no pending code request for this account. The number was NOT "
                                                "changed. Run /changenumber to start again.", edit=True)
            return
        await _phone_reply(update, context, "CODE NOT SENT AGAIN\n\n" + phone_change.explain(out) +
                           " The account's number was NOT changed. A code that was already sent is unchanged.",
                           phone_keyboard("code"), edit=True)
        return
    if action == "drop":
        out = await phone_change.cancel_pending(rt, account.key)
        clear_draft(context)
        if out.get("ok"):
            await _phone_reply(update, context, "PENDING REQUEST DROPPED\n" + account.label() + ": the account's number "
                                                "was NOT changed and no Telegram request was made. A code Telegram already "
                                                "sent can no longer be confirmed through this bot.", edit=True)
        else:
            await _phone_reply(update, context, "There is no pending code request for this account. The number was NOT "
                                                "changed.", edit=True)
        return
    await _phone_reply(update, context, "This button is no longer valid. Choose a menu action.", edit=True)


EXACT_CALLBACKS = {
    "home": _cb_home, "help": _cb_help, "diag": _cb_diag,
    "switch": _cb_switch, "switch:probe": _cb_switch_probe,
    "switch:sync_now": _cb_switch_sync, "switch:auto_toggle": _cb_switch_auto_toggle,
    "alerts": _cb_alerts, "email": _cb_email, "protection": _cb_protection, "otpfwd": _cb_otpfwd,
    "otpfwd:all_on": _cb_otpfwd_all, "otpfwd:all_off": _cb_otpfwd_all, "otpfwd:retry_all": _cb_otpfwd_all,
    "alerts:all_on": _cb_alerts_all, "alerts:all_off": _cb_alerts_all,
    "accounts": _cb_myids, "myids": _cb_myids,
    "dashboard": _cb_dashboard, "addaccount": _cb_addaccount, "removeaccount": _cb_removeaccount,
    "verify": _cb_verify, "universal": _cb_universal, "addid": _cb_addid,
    "universal:set": _cb_universal_set, "universal:clear": _cb_universal_clear,
    "autopass": _cb_autopass, "autopass:on": _cb_autopass_on, "autopass:off": _cb_autopass_off,
    "fetchotp": _cb_fetchotp,
    "reset": _cb_reset, "status": _cb_status, "check": _cb_check, "cancel": _cb_cancel,
    "spamcheck": _cb_spamcheck, "session": _cb_session, "changenumber": _cb_changenumber,
    "upload_warn": _cb_upload_compat, "upload_now": _cb_upload_compat,
}

PREFIX_CALLBACKS = (
    ("switch:", _cb_switch_route),
    ("otpfwd:page:", _cb_otpfwd_page),
    ("autolockset:", _cb_autolockset),
    ("protection:page:", _cb_protection_page),
    ("alerts:page:", _cb_alerts_page),
    ("myids:", _cb_myids_page),
    ("acct:", _cb_acct),
    ("univclear:", _cb_univclear),
    ("emailsend:", _cb_emailsend),
    ("account:", _cb_account_open),
    ("cancel_yes:", _cb_cancel_yes),
    ("remove_yes:", _cb_remove_yes),
    ("sess:", _cb_sess),
    ("upload_ok:", _cb_upload_compat),
    ("begin:", _cb_begin),
    ("shutdown_yes:", _cb_shutdown_yes),
    ("phone:", _cb_phone),
)


@durable_handler
async def callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    query = update.callback_query
    await query.answer()
    action = query.data or ""
    rt = runtime_of(context)
    exact = EXACT_CALLBACKS.get(action)
    if exact is not None:
        await exact(update, context, rt)
        return
    for prefix, handler in PREFIX_CALLBACKS:
        if action.startswith(prefix):
            await handler(update, context, rt)
            return
    await reply(update, context, "This button is no longer valid. Choose a menu action.")


@durable_handler
async def text_input(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    rt = runtime_of(context)
    step = context.user_data.get("flow")
    log.info("Owner input step: %s", step if step in ("phone", "password", "password_confirm", "confirm", *ADDID_STEPS, *PHONE_STEPS) else "none")
    text = update.effective_message.text or ""
    draft = context.user_data.get("draft", {})
    if step in ADDID_STEPS:
        await erase_input(update)
        await addid_input(update, context, step, text)
        return
    if step in ("universal_new", "universal_confirm"):
        await erase_input(update)
        if int(time.time()) - int((draft or {}).get("created") or 0) > 600:
            clear_draft(context)
            await reply(update, context, "Input expired. Nothing was saved. Open Universal password again.")
            return
        if step == "universal_new":
            if not acceptable_password(text):
                await reply(update, context, "Use a single-line password of 10-128 characters. Enter it again.")
                return
            draft["encrypted"] = rt.vault.seal(text)
            draft["created"] = int(time.time())
            context.user_data.update(draft=draft, flow="universal_confirm")
            await reply(update, context, "Re-enter the universal password. It will not be echoed or shown again.")
            return
        if not hmac.compare_digest(rt.vault.open(draft["encrypted"]).encode(), text.encode()):
            await reply(update, context, "The entries do not match. Enter the same universal password again, or /cancel.")
            return
        rt.store.update(universal_password=draft["encrypted"])
        clear_draft(context)
        await reply(update, context, "Universal password saved. It is encrypted and will not be shown. Press Reset on an account to use it. Waiting jobs were not changed. No session was logged out.")
        return
    if step in EMAIL_STEPS:
        await erase_input(update)
        if not email_binding(context):
            clear_draft(context)
            await reply(update, context, "Email input expired or the selected account changed. Nothing was sent to Telegram. Open /email on the intended account.")
            return
        if step == "email_new":
            account = rt.current
            state = await rt.email.prepare(account.key, text)
            context.user_data.update(flow="email_confirm", email_nonce=state["nonce"], email_created=int(time.time()))
            await reply(update, context,
                "CONFIRM LOGIN-EMAIL CHANGE FOR THIS ACCOUNT\nCurrent login email: " + (state["before_pattern"] or "configured (hidden)") +
                "\nNew login email: " + state["new_pattern"] +
                "\n\nTelegram will email a verification code to the NEW address. Only the login email changes: the 2FA password, "
                "the 2FA recovery email, saved jobs, protection lock and other accounts stay as they are, and no session is logged out. "
                "Send the code request for this account?",
                Markup([[Button("Send code to the new address", callback_data="emailsend:" + state["nonce"])],
                        [Button("Stop input", callback_data=f"acct:{account.key}:emailcancel")]]))
            return
        if step == "email_confirm":
            await reply(update, context, "Use the button on the confirmation card above to send the code, or /cancel to stop. Nothing was sent.")
            return
        account = rt.current
        state = await rt.email.verify(account.key, context.user_data.get("email_nonce", ""), text)
        clear_draft(context)
        await reply(update, context,
            "LOGIN EMAIL UPDATED\nTelegram confirmed the new login email for this account: " + (state["new_pattern"] or "configured (hidden)") +
            "\n\nYour 2FA password, 2FA recovery email, saved jobs and protection lock were not changed, and no session was logged out. "
            "Sign-in codes for this account now go to the new address.",
            account_keyboard(rt.registry.active_key, account.store.reload()))
        return
    if step in PHONE_STEPS:
        await erase_input(update)
        await _phone_input(update, context, rt, step, text)
        return
    if step in ("phone", "password", "password_confirm", "hint", "confirm"):
        await erase_input(update)
        if not same_account(context, draft.get("account_key", "")) or int(time.time()) - draft.get("created", 0) > 600:
            clear_draft(context)
            await reply(update, context, "Input expired or the selected account changed. No reset was started. Run /resetpassword for the intended account.")
            return
    if step == "phone":
        rt.registry.assert_unique()
        await rt.sessions.verify_phone(text)
        await reply(update, context, "This account's phone and session ID were verified. The BOT OWNER ID was not changed.")
        mode = draft.get("mode", "reset")
        if mode in ("verify", "status", "spamcheck"):
            clear_draft(context)
            if mode == "status": await status_action(update, context)
            elif mode == "spamcheck": await spamcheck_action(update, context)
            else: await reply(update, context, "Verification saved for this profile. No password reset started. Use /resetpassword when you intend to recover it.")
        else:
            await offer_saved_password(update, context, mode)
    elif step == "password":
        if not 10 <= len(text) <= 128 or "\x00" in text or "\n" in text:
            await reply(update, context, "Use a unique single-line password of 10-128 characters. Enter it again.")
            return
        draft["encrypted"] = rt.vault.seal(text)
        context.user_data.update(draft=draft, flow="password_confirm")
        await reply(update, context, "Re-enter this account's NEW password. It will not be echoed and no email is requested.")
    elif step == "password_confirm":
        if not hmac.compare_digest(rt.vault.open(draft["encrypted"]).encode(), text.encode()):
            await reply(update, context, "The entries do not match. Enter the same new password again, or /cancel.")
            return
        draft.update(hint="", nonce=secrets.token_hex(8))
        context.user_data.update(draft=draft, flow="confirm")
        await reply(update, context, password_confirm_text(draft, rt.account_store.reload()), password_confirm_markup(draft))
    else:
        await reply(update, context, "Use /accounts to choose an account, /addaccount for another of your own accounts, or /resetpassword to start. Never paste session strings, tokens, OTPs, or old passwords.")


@durable_handler
async def document_input(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    rt = runtime_of(context)
    if context.user_data.get("flow") in EMAIL_STEPS:
        await erase_input(update)
        await reply(update, context, "An email step is open for this account. Enter the email or code as text, or /cancel first. No session file was read.")
        return
    if context.user_data.get("flow") in ADDID_STEPS:
        await erase_input(update)
        await reply(update, context, "An Add ID step is open. Send the number, login code or 2FA password as text, or /cancel first. No session file was read.",
                    wait_notice=False)
        return
    if context.user_data.get("flow") in PHONE_STEPS:
        await reply(update, context, "A number-change step is open. Send the new number or the code as text, or /cancel first. No session file was read.",
                    wait_notice=False)
        return
    if not rt.store.data["allow_session_upload"]:
        await reply(update, context, "Session upload is disabled. Use a local file with /session.")
        return
    doc = update.effective_message.document
    remote = None
    size = getattr(doc, "file_size", None)
    if size is None:
        remote = await doc.get_file()
        size = getattr(remote, "file_size", None)
    if not isinstance(size, int) or not 16 <= size <= MAX_SESSION_BYTES:
        await reply(update, context, "Send a logged-in Telethon/Pyrogram SQLite session file up to 5 MB.", wait_notice=False)
        return
    # Ignore the public filename entirely. Use a private random path and verify
    # the real SQLite database/library/account, never a filename guess.
    incoming = rt.router.incoming / ("incoming_" + secrets.token_hex(12) + ".session")
    await reply(update, context, "Reading session...", show_active=False, wait_notice=False)
    try:
        if remote is None:
            remote = await doc.get_file()
        actual_size = getattr(remote, "file_size", size)
        if actual_size is not None and (not isinstance(actual_size, int) or not 16 <= actual_size <= MAX_SESSION_BYTES):
            raise SafeError("The session file must be between 16 bytes and 5 MB.")
        await asyncio.wait_for(remote.download_to_drive(incoming), timeout=45)
        private_mode(incoming)
        if not 16 <= incoming.stat().st_size <= MAX_SESSION_BYTES:
            raise SafeError("The downloaded session is empty or larger than 5 MB.")
        result = await rt.router.import_file(incoming)
    finally:
        incoming.unlink(missing_ok=True)
        await erase_input(update)
    await after_import(update, context, result)


@durable_handler
async def unknown_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not await allowed(update, context): return
    if context.user_data.get("flow") in PHONE_STEPS:
        await reply(update, context, "A number-change step is open. Send the new number or the code as text, or /cancel first.")
    elif context.user_data.get("flow") in ("password", "password_confirm", "universal_new", "universal_confirm", "addid_password", *EMAIL_STEPS):
        await text_input(update, context)  # A password may legitimately start with /.
    else:
        await reply(update, context, "Use /resetpassword or send your own .session document directly.")


async def error_handler(update: object, context: ContextTypes.DEFAULT_TYPE):
    kind = "callback" if getattr(update, "callback_query", None) else "message"
    log.warning("Handler failed (%s.%s) while handling a %s; no raw input or exception values logged",
                type(context.error).__module__, type(context.error).__name__, kind)
    if isinstance(update, Update):
        try:
            if await allowed(update, context): await reply(update, context, public_error(context.error))
        except Exception as error:
            log.warning("Error notice could not be delivered (%s)", type(error).__name__)


async def on_startup(app: Application):
    rt = app.bot_data["runtime"]
    if (await app.bot.get_webhook_info()).url:
        raise SafeError("An existing webhook was found. Stop the old deployment and intentionally remove its webhook before polling. No webhook was deleted.")
    try:
        await app.bot.set_my_commands([
            BotCommand("resetpassword", "Official recovery for the selected own account"),
            BotCommand("myids", "My phone numbers, IDs, timers and account options"),
            BotCommand("timer", "Current account dashboard and remaining time"),
            BotCommand("alerts", "Code-free Telegram/login alerts: status and ON/OFF"),
            BotCommand("protection", "New-login lock status and per-account ON/OFF"),
            BotCommand("autolock", "Auto-relock timer: lock ON again after unlock"),
            BotCommand("email", "Login-email status and guided change for selected account"),
            BotCommand("lock", "Turn ON selected account new-login lock"),
            BotCommand("unlock", "Turn OFF selected account lock BEFORE your new login"),
            BotCommand("otpfwd", "Official-message forwarding switches per account"),
            BotCommand("accounts", "Alias for My IDs"),
            BotCommand("addaccount", "Add another account I own"),
            BotCommand("addid", "Add an ID with number, login code and 2FA password"),
            BotCommand("verify", "Verify selected account without a reset"),
            BotCommand("status", "Live status for selected account"),
            BotCommand("check", "Check selected account's saved job"),
            BotCommand("cancel", "Cancel ONLY selected account's job"),
            BotCommand("session", "Selected profile's session setup"),
            BotCommand("spamcheck", "SpamBot reply for selected account"),
            BotCommand("setpassword", "Enable 2FA only when already off"),
            BotCommand("universal", "Save one password used by Reset"),
            BotCommand("autopass", "Auto-apply the universal password when 2FA is OFF"),
            BotCommand("fetchotp", "Latest login code for the selected account (lock OFF only)"),
            BotCommand("removeaccount", "Remove an inactive local profile"),
            BotCommand("removeid", "Remove a profile by number: ID only, session kept"),
            BotCommand("removesession", "Remove a profile by number: ID and session"),
            BotCommand("help", "Flow, availability and safety"),
            BotCommand("backup", "Zip the whole folder now and send it here"),
            BotCommand("diag", "Read-only health screen: every account, backup, clocks"),
            BotCommand("switch", "Switch hosting between configured servers"),
            BotCommand("sync", "Sync all standby servers now"),
            BotCommand("boost", "Premium boost for one chat: join, boost, leave"),
            BotCommand("changenumber", "Change the selected account's own phone number"),
            BotCommand("shutdown", "Stop this bot cleanly; auto-restart stays blocked"),
        ])
    except Exception as error:
        log.warning("Bot command menu sync deferred (%s)", type(error).__name__)
    # v2.45i: a bigger default IO pool. The stock pool is ~5 threads on a
    # 1-CPU instance; a few threads stuck on a disk stall used to starve every
    # other to_thread() caller (state reads, session copies, backups).
    try:
        from concurrent.futures import ThreadPoolExecutor
        asyncio.get_running_loop().set_default_executor(
            ThreadPoolExecutor(max_workers=24, thread_name_prefix="trh-io"))
    except Exception as error:
        log.warning("IO pool resize deferred (%s)", type(error).__name__)
    # v2.54: a login that was open when the process stopped can never be resumed.
    try:
        rt.add_id.sweep_orphans()
    except Exception as error:
        log.warning("Add ID startup sweep skipped (%s)", type(error).__name__)
    # v2.45i: no background task may stay dead. Each one is re-entered by
    # supervisor.supervised() after any death; restarts are counted in
    # task_health.json (class names only) and shown in the private status.
    # v2.53: owner-authorised one-shot logout of this bot's OWN session for the
    # profile keys in LOGOUT_BOT_SESSIONS. It runs before any worker starts, so no
    # other task can be using that session. Other devices are never touched.
    try:
        from session_logout import run_one_shot_logouts
        await run_one_shot_logouts(rt)
    except Exception as error:
        log.warning("One-shot bot-session logout could not run (%s)", type(error).__name__)
    # v2.56: owner-authorised one-shot ops (OWNER_OPS_ONCE). v2.59/v2.61 boost and
    # premium jobs do not block the start: they continue beside the workers, one account at a time.
    try:
        from owner_ops import run_one_shot_ops
        if await run_one_shot_ops(rt, app):
            await rt.flush(app)
    except Exception as error:
        log.warning("One-shot owner ops could not run (%s)", type(error).__name__)
    from supervisor import supervised
    _health = rt.store.root / "task_health.json"

    def _spawn(name, factory, *, forever=True):
        return asyncio.create_task(
            supervised(name, factory, forever=forever, health_path=_health, log=log), name=name)

    rt.task = _spawn("multi-account-recovery-scheduler", lambda: rt.worker(app))
    rt.maintenance_task = _spawn("local-file-maintenance", rt.maintenance, forever=False)
    rt.heartbeat_task = _spawn("event-loop-heartbeat", rt.heartbeat)
    rt.audit_task = _spawn("daily-reset-monitor", lambda: rt.audit_worker(app))
    rt.security_task = _spawn("code-free-security-alert-supervisor", lambda: rt.security.worker(app))
    rt.guard_task = _spawn("new-login-protection-supervisor", lambda: rt.guard.worker(app))
    rt.otp_forward_task = _spawn("otp-forward-supervisor", lambda: rt.otp_forward.worker(app))
    rt.device_reset_task = _spawn("other-devices-reset-worker",
                                  lambda: rt.device_reset.worker(lambda: rt.flush(app)))
    rt.backup_task = _spawn("auto-backup-zip-mailer", lambda: rt.backup.worker(app))
    rt.time_task = _spawn("server-time-check", rt.time_worker)
    rt.digest_task = _spawn("daily-warning-digest", lambda: rt.digest_worker(app))
    rt.host_task = _spawn("host-sync-and-rotation", lambda: rt.host_worker(app))
    rt.email_task = _spawn("login-email-status-baseline", rt.email_status_baseline, forever=False)
    log.info("Multi-account bot v%s initialized; a due reset is applied on time; this session is kept", VERSION)
    try:
        # v2.49: Telegram sometimes answers with OLD-layer constructors; the
        # shim must be active in THIS process or every read fails to decode.
        import tlcompat

        log.info("Legacy Telegram constructor shim: %s", tlcompat.summary())
    except Exception as error:
        log.warning("Legacy constructor shim status unavailable (%s)", type(error).__name__)


async def on_stop(app: Application):
    rt = app.bot_data["runtime"]
    tasks = [task for task in (rt.task, rt.security_task, rt.guard_task, getattr(rt, "otp_forward_task", None),
                               getattr(rt, "email_task", None), getattr(rt, "maintenance_task", None),
                               getattr(rt, "audit_task", None), getattr(rt, "backup_task", None),
                               getattr(rt, "heartbeat_task", None), getattr(rt, "time_task", None),
                               getattr(rt, "digest_task", None), getattr(rt, "host_task", None)) if task]
    for task in tasks:
        task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)
    await rt.registry.close()
    log.info("Stopped; separate durable account states remain on disk")


def setup_wizard(store: Store):
    print("PRIVATE TERMINAL SETUP — do not paste secrets into an AI chat.")
    print("owner_id is the BOT CONTROLLER, not the session account. Enter keeps an existing value.")
    token = getpass.getpass("BotFather token (hidden): ").strip()
    api_id = input("Telegram API ID (number): ").strip()
    api_hash = getpass.getpass("Telegram API hash (hidden): ").strip()
    owner_id = input("Bot controller Telegram ID (keep existing with Enter): ").strip()
    changes = {}
    if token: changes["bot_token"] = token
    if api_id:
        if not api_id.isdigit(): raise SafeError("API ID must be a number.")
        changes["api_id"] = int(api_id)
    if api_hash: changes["api_hash"] = api_hash
    if owner_id:
        if not owner_id.isdigit() or not int(owner_id): raise SafeError("Controller ID must be a positive number.")
        if int(store.data["owner_id"] or 0) not in (0, int(owner_id)):
            raise SafeError("The existing fixed controller ID was not replaced. Keep its value; target accounts are managed separately.")
        changes["owner_id"] = int(owner_id)
    store.update(**changes)
    if not int(store.data["owner_id"] or 0):
        raise SafeError("Set the bot controller ID through this private setup. It must not be inferred from a target session.")
    print("Controller setup saved. Run python bot.py, then use /addaccount and /session. No account reset was requested.")


def configure_from_environment(store: Store):
    changes = {}
    for env, key in (("TG_BOT_TOKEN", "bot_token"), ("TG_API_HASH", "api_hash"),
                     ("TG_API_ID", "api_id"), ("TG_OWNER_ID", "owner_id")):
        value = os.environ.get(env)
        if value:
            if key in ("api_id", "owner_id"):
                if not value.isdigit(): raise SafeError(f"{env} must be a number.")
                value = int(value)
            if key == "owner_id" and store.data["owner_id"] not in (0, value):
                raise SafeError("TG_OWNER_ID conflicts with the fixed controller ID; no controller was changed.")
            changes[key] = value
    if changes: store.update(**changes)


class _TrimmedFormatter(logging.Formatter):
    """Cap each record so a chatty library (e.g. Telethon binary dumps) cannot
    balloon bot.log; the head of the line always survives."""
    LIMIT = 1500

    def format(self, record):
        text = super().format(record)
        if len(text) <= self.LIMIT:
            return text
        return text[:self.LIMIT - 40] + " …[trimmed; total " + str(len(text)) + " chars]"


def _log_handler(root: Path | None = None) -> logging.Handler:
    """v2.43: the running process rotates its own bot.log at 50 MB and keeps
    two generations. A plain StreamHandler could not rotate anything: the
    file belongs to manage.py's stdout redirection, and renaming it under
    that fd would strand the writer on the old file."""
    return RotatingFileHandler((root or ROOT) / "bot.log",
                               maxBytes=50 * 1024 * 1024, backupCount=2, encoding="utf-8")


class _DedupeFilter(logging.Filter):
    """v2.45: identical warnings (same logger + same line) used to repeat every
    cycle while a session stays terminated ("… deferred (SafeError)"). The state
    handling is unchanged; only the repeat noise inside a 120s window is
    suppressed so real changes stay visible.

    v2.46: the key is the RENDERED line, not the message template. Keying on the
    template hid every account after the first one when several accounts produced
    the same warning in the same window (e.g. "Service-chat sweep: Telegram kept
    N notice(s) in place for <account>"), which made the log look like only one
    account was affected."""

    WINDOW = 120.0
    MAX_KEYS = 2000  # rendered lines include ids/class names; keep the map bounded

    def __init__(self) -> None:
        super().__init__()
        self._last: dict = {}

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno < logging.WARNING:
            return True
        try:
            line = record.getMessage()
        except Exception:  # a malformed record must never break the caller
            line = str(record.msg)
        key = (record.name, record.levelno, line)
        now = time.monotonic()
        if len(self._last) >= self.MAX_KEYS:
            self._last.clear()
        last = self._last.get(key)
        self._last[key] = now
        return last is None or (now - last) >= self.WINDOW


def main():
    parser = argparse.ArgumentParser(description="Owner-only multi-account official Telegram recovery helper")
    parser.add_argument("--setup", action="store_true", help="Private terminal configuration / token rotation")
    parser.add_argument("--init-config", action="store_true", help="Create blank configuration if absent")
    parser.add_argument("--check-config", action="store_true", help="Validate controller configuration, no reset")
    parser.add_argument("--run-once", action="store_true", help="Check ALL saved profiles once, for an hourly hosted task")
    args = parser.parse_args()
    # Distinct name: the command-registration loop below rebinds `handler`,
    # and the finally that closes this file handler must keep its own name.
    log_handler = _log_handler()
    log_handler.setFormatter(_TrimmedFormatter("%(asctime)s UTC %(levelname)s %(name)s: %(message)s"))
    # v2.45: a queue thread writes bot.log, so a stalled shared disk can never
    # block the event loop through a log call. The listener is a daemon thread
    # and is intentionally never stopped: its stop() join could hang on the
    # shared disk, and a lost trailing line at exit is acceptable.
    class _RawQueueHandler(QueueHandler):
        # QueueHandler.prepare() bakes one formatting into record.msg; the file
        # handler would then format that prefix a second time ("INFO:__main__:"
        # doubled). Keep the raw record; the listener's handler formats once.
        def prepare(self, record):
            return record

    log_queue = queue.Queue()
    log_listener = QueueListener(log_queue, log_handler, respect_handler_level=False)
    log_listener.start()
    queue_handler = _RawQueueHandler(log_queue)
    queue_handler.addFilter(_DedupeFilter())
    logging.basicConfig(level=logging.INFO, handlers=[queue_handler])
    logging.Formatter.converter = time.gmtime
    for name in ("httpx", "httpcore", "telegram", "telethon", "pyrogram"):
        logging.getLogger(name).setLevel(logging.WARNING)
    logging.getLogger("telethon.client.updates").setLevel(logging.ERROR)
    try:
        store = Store(ROOT)
        configure_from_environment(store)
        if args.init_config:
            print("Private blank configuration created; existing values preserved.")
            return
        with ProcessLock(ROOT / "bot.lock"):
            if shutdown_requested():
                # v2.43: the owner stopped the bot with /shutdown; the phone
                # watchdog's remote start-try lands here and must stay off.
                print("Owner shutdown marker present (" + SHUTDOWN_MARKER + "): no start, automatic or manual. "
                      "To run this bot again on this host: rm " + SHUTDOWN_MARKER + " && python manage.py start")
                return
            if standby_requested():
                print("Host standby marker present (" + STANDBY_MARKER + "): another server is active. Exiting.")
                return
            if args.setup:
                setup_wizard(store)
                return
            data = store.data
            if not re.fullmatch(r"\d+:[A-Za-z0-9_-]{25,}", str(data["bot_token"])):
                raise SafeError("A valid bot token is required. Run python bot.py --setup privately.")
            if not int(data["api_id"] or 0) or not re.fullmatch(r"[a-fA-F0-9]{32}", str(data["api_hash"])):
                raise SafeError("Valid API ID/hash are required. Run --setup privately.")
            if not int(data["owner_id"] or 0):
                raise SafeError("Set the fixed BOT CONTROLLER ID with --setup. It is independent of target-session IDs.")
            if args.check_config:
                print("Controller configuration structure valid. Account IDs are independent. No reset or password change was made.")
                print("Saved profile count:", len(store.data.get("profiles", [])))
                return
            rt = Runtime(store)
            if args.run_once:
                async def scheduled_once():
                    try:
                        await rt.registry.tick_all()
                        await rt.security.poll_all()
                        await rt.guard.poll_all()
                        await rt.otp_forward.poll_all()
                        await rt.device_reset.poll_all()
                        if (rt.registry.has_notices() or rt.security.has_pending() or rt.guard.has_pending()
                                or rt.otp_forward.has_pending()):
                            from types import SimpleNamespace
                            from telegram import Bot
                            async with Bot(store.data["bot_token"]) as bot:
                                app = SimpleNamespace(bot=bot)
                                await rt.flush(app)
                                await rt.security.flush_all(app)
                                await rt.guard.flush_all(app)
                                await rt.otp_forward.flush_all(app)
                    finally:
                        await rt.registry.close()
                asyncio.run(scheduled_once())
                print("Scheduled check complete for all profiles. Idle profiles do not start resets.")
                return
            async def detect_library():
                try:
                    if rt.account_store.data["session_name"] or len(rt.sessions.candidates()) == 1:
                        await rt.sessions.ensure()
                        rt.registry.assert_unique()
                except Exception as error:
                    log.warning("Selected-profile startup check: %s", public_error(error))
                finally:
                    await rt.registry.close()
            asyncio.run(detect_library())
            asyncio.set_event_loop(asyncio.new_event_loop())
            app = (Application.builder().token(store.data["bot_token"]).concurrent_updates(True)
                   .connect_timeout(20).read_timeout(30).write_timeout(30)
                   .get_updates_connect_timeout(20).get_updates_read_timeout(40)
                   .post_init(on_startup).post_stop(on_stop).build())
            app.bot_data["runtime"] = rt
            for command, handler in (
                ("start", start_command), (["resetpassword", "reset", "reset_start"], reset_command),
                (["myids", "accounts"], accounts_command), ("timer", timer_command), ("alerts", alerts_command),
                ("protection", protection_command), ("lock", lock_command), ("unlock", unlock_command),
                ("autolock", autolock_command), ("otpfwd", otpfwd_command),
                ("email", email_command),
                ("addaccount", addaccount_command), ("addid", addid_command), ("verify", verify_command),
                ("removeaccount", removeaccount_command), ("setpassword", setpassword_command),
                ("removeid", removeid_command), ("removesession", removesession_command),
                ("universal", universal_command), ("autopass", autopass_command),
                ("fetchotp", fetchotp_command),
                ("status", status_command), ("check", check_command), ("cancel", cancel_command),
                ("help", help_command), ("session", session_command), ("spamcheck", spamcheck_command),
                ("backup", backup_command),
                ("diag", diag_command), ("switch", switch_command), (["sync", "syncall"], sync_command), ("shutdown", shutdown_command),
                ("boost", boost_command), ("changenumber", changenumber_command),
            ):
                app.add_handler(CommandHandler(command, handler))
            app.add_handler(CallbackQueryHandler(callback))
            app.add_handler(MessageHandler(filters.Document.ALL, document_input))
            app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, text_input))
            app.add_handler(MessageHandler(filters.COMMAND, unknown_command))
            app.add_error_handler(error_handler)
            app.run_polling(drop_pending_updates=False, allowed_updates=["message", "callback_query"], bootstrap_retries=3)
    except KeyboardInterrupt:
        print("Stopped. All saved profile states remain on disk.")
    except Exception as error:
        if args.run_once and isinstance(error, SafeError) and str(error).startswith("Another copy is already running"):
            print("The running owner-only bot already owns scheduled checks. No second process was started.")
            return
        print("STARTUP ERROR:", public_error(error))
        print("Error class:", type(error).__name__)
        raise SystemExit(1) from None
    finally:
        # v2.43: never leave the log file open when main() ends. An in-process
        # caller (tests, --run-once) otherwise keeps an fd on a folder that is
        # about to be removed: on NFS an open file survives as .nfs* and its
        # parent directory then cannot be deleted at all.
        logging.getLogger().removeHandler(log_handler)
        log_handler.close()


if __name__ == "__main__":
    main()
