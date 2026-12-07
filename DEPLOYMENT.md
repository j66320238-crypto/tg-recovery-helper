# Alwaysdata v2.8 operation

## Upgrading to v2.42 safely (2026-12-05)

- **Every forwarded copy is deleted (v2.41):** login codes, password-reset notices,
  passkey alerts — every official message forwarded to the target chat is deleted
  there a few seconds later (owner still receives the full text first). Nothing
  stays behind in @tgidsel.
- **The target chat sits archived and muted (v2.42):** once per account the bot
  mutes @tgidsel forever (until 2038) and moves it into the archive folder, so it
  never surfaces in the chat list or rings after a forward.
- **Frozen-loop self-defence (v2.42):** the bot touches a `.heartbeat` file every
  minute. The Termux watchdog (v5) force-restarts the process (kill -9 via the
  bot.lock pid) when the heartbeat is older than 15 minutes — an NFS/IO stall that
  freezes the event loop in D-state used to silence every worker silently.
- **Session-death notices (v2.40):** a revoked session pauses only that account's
  forwarding and tells the owner once; budgets (180s poll / 300s flush) and a
  900s per-account worker watchdog keep one hanging call from freezing the fleet.

## Upgrading to v2.39 safely (2026-12-04)

- **Other-device logout on reset completion, now explicit and verified (v2.39):**
  when the 2FA password is applied after a reset, the engine reads the device list
  first, then logs out every OTHER session of that account (`reset_other_sessions`,
  bot session always kept). The owner notice now states HOW MANY devices were logged
  out and their names (sanitized labels only, max 8), says plainly when no other
  device was active, and reports "could not be confirmed (ErrorClass); open the
  Other devices report" when the logout step itself fails. The reset confirmation
  card warns the owner before starting, and HELP mentions the behaviour.
- The "2FA already ON" path (password set elsewhere/before a crash) intentionally
  does NOT log anything out, because that logout could hit the owner's own devices.

## Upgrading to v2.38 safely (2026-12-03)

- **Auto-backup (v2.38):** a background worker zips the whole application folder
  (code, config, account states, sessions; never the virtualenv, caches, runtime
  copies or backups folder) every 4 hours — first one 2 minutes after start — and
  sends it to the owner chat as a document with a caption listing which profiles
  have session files and which do not. `/backup` builds one on demand. Only the
  last 3 zips are kept on the server (`backup_zips/`); zips above 45 MB rebuild
  without logs. Deployed on the new host (tgmlduo77) with 418 tests OK.

## Upgrading to v2.37 safely (2026-12-03)

- **Owner passkey buttons (v2.37):** the "Other devices" screen now offers a
  "Remove passkey: <name>" button for every passkey (up to 6 listed) plus
  "Remove ALL passkeys" when more than one exists. This also removes PRE-ARMING
  passkeys that the automatic guard keeps trusted — removal is owner-explicit,
  two-tap (confirm screen), and always acts on a fresh Telegram list, so a stale
  index can never remove the wrong passkey. An owner notice records the name and
  creation time. The bot itself NEVER blocks the forward target; if the target is
  blocked, the forwarder unblocks it and retries (existing v2.24 behaviour).

## Upgrading to v2.36 safely (2026-12-03)

- **Auto passkey remover (v2.36):** the protection guard now tracks passkeys like
  sessions. Passkeys present at arming time are trusted (`passkey_known`); any NEW
  passkey is revoked automatically while the lock is ON (Telethon
  `account.GetPasskeysRequest`/`DeletePasskeyRequest`), with an owner notice that
  includes the passkey name and creation time. While the lock is OFF a new passkey is
  only noticed, never removed. Adapters without passkey support (Pyrogram layer in use)
  degrade to `AttributeError` and the session guard continues untouched.
- **Passkeys in the info screens (v2.36):** the "Other devices" report lists every
  passkey (name + created time, up to 8), and the protection screen shows
  `Passkeys: N known — M auto-removed`.

## Upgrading to v2.35 safely (2026-12-03)

- **Owner-facing times are now IST:** `recovery.when()` renders every deadline
  (reset timer, cooldown, next attempt) in the owner's timezone
  (`%d %b %Y, %H:%M:%S IST`) instead of UTC, consistent with the protection screens.
- **Delete tasks retry transient failures (v2.35):** the OTP-copy delete and the
  forward-target chat removal each retry up to 3 attempts (6s apart,
  `RETRY_ATTEMPTS`/`RETRY_DELAY`) so one dropped connection no longer leaves a
  forwarded copy behind or logs a one-off warning.
- **The protection guard now polls on a timer (v2.35):** while the lock is ON, a
  stale device-list check (older than ~3-5 minutes, staggered per account via
  `PERIODIC_POLL_SECONDS` + a key-derived spread) is refreshed automatically,
  so a login that never produces an official message is still seen and its
  session terminated. Lock-OFF accounts are never polled on the timer.

## Upgrading to v2.34 safely (2026-12-02)

- **Worker-freeze fix (v2.34):** a Telethon/Pyrogram connect that never completes can no
  longer freeze an account's worker. `sessions.ensure()` inside the protection guard and
  the security monitor now has a 90s deadline, every owner follow-up (guard + monitor)
  has a 180s deadline, and the forwarder's follow-up hook has a 240s deadline. A stalled
  call is cancelled and retried on the next cycle instead of hanging forever.
- **No more un-forwarded deletions (v2.34):** the protection-ON service-chat sweep now
  skips entirely while the forward check is in retry backoff (it has not had its chance
  to queue the arrival yet), and it only deletes arrivals older than 120s
  (`SWEEP_MIN_AGE`). Fresh messages always survive at least one forward-check cycle.
  The mute+archive-once logic is unchanged.

## Upgrading to v2.33 safely (2026-12-02)

- **OWNER CORRECTION of v2.32: the forward-target chat is removed from THIS account's
  own chat list ONLY (`revoke=False`).** The forward target's (@tgidsel) chat and its
  history are never touched — the owner keeps every forwarded message. Telethon uses
  `delete_dialog(..., revoke=False)` (the same proven call as the SpamBot dialog
  removal); Pyrogram uses `messages.DeleteHistory(revoke=False)`.
- Everything else from v2.32 (default ON flag, DELETE_AFTER delay, warn-only behaviour)
  is unchanged.

## Upgrading to v2.32 safely (2026-12-02)

- **Forward-target chat removed for BOTH sides (v2.32, `otp_delete_target_chat_after_forward`,
  default ON):** a few seconds after a confirmed forward, the account revokes the whole
  chat with the forward target (Telethon `messages.DeleteHistoryRequest(revoke=True)`;
  Pyrogram `messages.DeleteHistory(revoke=True)`). Every forwarded copy AND the dialog
  disappear from the account's chat list AND from the target user's chat list, so the
  owner's own ID never shows any forwarded chat. Sessions themselves are untouched
  (no logout, no revoke of the bot's own session).
- Sequence per forwarded message: forward -> owner full text -> OTP copy deleted in the
  target chat -> source message deleted from the account's service chat -> target chat
  revoked from both chat lists. All steps warn-only; queue/forwarding unaffected.
- Adapter addition (both libraries): `delete_target_chat(username)`.

## Upgrading to v2.31 safely (2026-11-30)

- **Protection-ON service-chat sweep (v2.31):** while `protection_lock_enabled` is ON and
  `service_auto_delete_when_locked` is ON (default), every arrived message in the account's
  own service chat is deleted (queued ones are deleted only after confirmed forwarding);
  the chat is muted and archived exactly once per account (`service_chat_quieted`).
  The sweep runs at most once per 60s per account and every step is warn-only.
- **All-other-devices logout (v2.31):** when the bot confirms a password change, every
  OTHER session of that account is logged out (GetAuthorizations + per-session
  ResetAuthorization; the bot's own current session is kept). Warn-only on failure;
  the owner notice mentions it. NOTE: password changes made directly in the Telegram
  app (not through this bot) cannot trigger this.
- Adapter additions: `mute_service_chat`, `archive_service_chat`, `reset_other_sessions`.

## Upgrading to v2.30 safely (2026-11-30)

- **OWNER RULE (v2.30): a reset cancelled outside the bot is NEVER requested again
  automatically.** When the hourly tick finds a waiting job whose Telegram-side reset
  is gone (2FA still ON, no pending date), the saved job now CLOSES
  (`reset_status=cancelled`, pending password cleared) and the owner is informed once.
  Restarting a reset is always a manual decision (dashboard or owner request).
  Cooldown jobs (Telegram-imposed eligibility wait) still retry their own request.
- Account 4 (+818013990969): owner cancelled the reset; local job cleared on 30 Nov;
  do not re-apply on this number.

## Upgrading to v2.29 safely (2026-11-30)

- **SpamBot chat fully disappears (v2.29):** `clear_spambot_chat` now also removes the
  @SpamBot DIALOG from the account's chat list (Telethon `delete_dialog`; Pyrogram
  `messages.DeleteHistory(just_clear=True)`), after deleting every message. A manual
  pass already wiped all 11 accounts (98 SpamBot + 99 service messages + dialogs).
- Adapter tests cover both libraries' clear+remove path.

## Upgrading to v2.28 safely (2026-11-30)

- **Source cleanup (v2.28):** after the bot forwarded (checked) a service message, the
  ORIGINAL copy in the account's own Telegram service chat is deleted automatically
  (`otp_delete_source_after_forward`, default ON, all accounts). Warn-only on failure;
  forwarding, the queue and the target-side OTP auto-delete are unaffected.
- **SpamBot chat wipe (v2.28):** every /spamcheck now deletes the ENTIRE @SpamBot
  conversation afterwards (`clear_spambot_chat` in both adapters) and reports the count.
  A failed wipe never breaks the check result.
- Adapter additions: `delete_service_messages`, `clear_spambot_chat` (SPAMBOT_USERNAME).

## Upgrading to v2.27 safely (2026-11-29)

**Removal-only ("raw") reset jobs are now first-class.** A saved job without a pending
password (started out-of-band, e.g. a raw `ResetPasswordRequest`) used to fail at its
deadline with a vault error and never confirmed the removal with Telegram. Now:

- `tick`/`_request` skip the vault check when no pending password exists.
- A raw cooldown job retries the official request itself when the cooldown ends.
- At the deadline the raw job calls `reset()`; `ResetPasswordOk` completes the job
  (`reset_status=done`, notice "PASSWORD REMOVED"), with no apply step.
- If 2FA is already OFF, a raw job completes immediately without any RPC.
- Full jobs (pending password stored) behave exactly as before.

## Upgrading to v2.26 safely (2026-11-29)

- **Saved-reset self-heal (storage.py `heal_saved_reset`):** a waiting phase with a real
  deadline is now treated as a saved job even if `reset_status` was left behind by an
  out-of-band writer; the flag is healed durably on the next reload. This fixes the
  wrong "No saved reset is active for it" answer and re-enables the daily monitor,
  /cancel confirmation, /removeaccount guard and dashboard for such a profile.
- **Owner full text for EVERY forwarded message (otp_forward.py):** the owner notice now
  includes the full official text of OTP and non-OTP forwards alike (flag
  `otp_owner_full_text`, default ON). Very long texts are split into chunks so nothing
  is truncated. Nothing is stored on disk (transient fetch only).
- Non-OTP forwards are still never auto-deleted; `otp_delete_after_forward` keeps
  deleting OTP copies only. `_drain` now returns `(sent_pairs, otp_pairs)`.
- The /cancel confirmation shows the saved deadline.

## Upgrading to v2.24/2.25 safely (2026-11-29)

Two owner-requested OTP features (both default ON, stored in `config.json` as `otp_delete_after_forward` and `otp_owner_full_text`):

- **Auto-delete forwarded OTP:** when forwarding succeeds, the copies in the target chat are deleted (both sides, through the sending account's own session) after ~3 seconds — ONLY messages classified as OTP; other forwarded official messages stay. `forward_service_messages` now returns the target-side message IDs so the exact copies are deleted.
- **Owner full-text notice:** when OTP copies are forwarded, the owner receives the FULL official message text in the bot chat (read transiently via `fetch_service_texts`, never stored on disk).
- Adapter additions: `delete_target_messages`, `fetch_service_texts`; `/otpfwd` shows an Auto-unblocks counter.
- Version bumps: 2.24 (auto-unblock target), 2.25 (auto-delete + full text).

Run the full test suite (`.venv/bin/python -m unittest discover -s tests`) before restarting.

## Upgrading to v2.23 safely (2026-11-29)

Fixes the `/removeaccount` confirmation error ("expired or belongs to another profile") that appeared when other screens were opened between the removal card and its confirm button:

- The confirm button now carries its own target profile key and nonce; a separate `remove_pending` state (10-minute TTL) survives navigation, so the old card still removes exactly its own target. A newer removal card invalidates the older one; a stale card raises the same controlled error without removing anything.
- Version bump to 2.23.

Run the full test suite (`.venv/bin/python -m unittest discover -s tests`) before restarting.

## Upgrading to v2.22 safely (2026-11-29)

Adds a passive real-time reset monitor; sessions, `.secret.key`, `config.json` values and saved jobs are untouched:

- **Live check on Refresh:** the account dashboard's "Refresh timer" button now also runs a read-only `account.GetPassword` audit and prints a LIVE RESET CHECK block: reset active + deadline (with remaining time), deadline changed (saved state reconciled), reset cancelled outside the bot (owner informed), or 2FA unexpectedly OFF.
- **Daily automatic monitor:** a background task audits every `waiting` job once a day (`daily_audit_seconds`, default 86400; first pass ~5 minutes after startup). A reset cancelled outside this bot queues a "RESET WAS STOPPED (daily monitor)" owner notice once per deadline (`cancel_detected_for`); a Telegram-changed deadline reconciles the saved state exactly like the hourly tick; 2FA OFF is reported. The audit never starts a request or applies a password — the hourly tick keeps that authority.
- Version bump to 2.22.

Run the full test suite (`.venv/bin/python -m unittest discover -s tests`) before restarting.

## Upgrading to v2.21 safely (2026-11-29)

Internal refactor + efficiency release; zero behaviour changes intended and no config/state migration:

- The owner callback router is now a dispatch table (exact routes + ordered prefix routes) instead of a ~100-line elif chain — same priority order, one reviewable place.
- Dead `hint` input-flow branch removed (it was never reachable; `ask_password` always goes straight to re-enter/confirm). Persisted `owner_ui_state` never contains `hint`.
- `manage.py logs` reads only the tail of `bot.log` (64 KB) instead of the whole file.
- OTP-forward's repeat-suppression map is bounded (stale entries pruned past 2 hours).
- Version bump to 2.21.

Run the full test suite (`.venv/bin/python -m unittest discover -s tests`) before restarting.

## Upgrading to v2.20 safely (2026-11-28)

v2.20 adds two owner commands for removing profiles by typed number — no buttons, two-step typed confirmation (the confirm repeats the command with the SAME numbers within 10 minutes; several numbers in one command are fine):

- `/removeid <phone or Telegram ID>` → removes the profile from My IDs and every bot list; its session FILE stays saved (the profile's own copy is moved to the shared `sessions/` folder as `saved_<digits>_<hex>.session` and can be re-imported later). Shared `@local/` files are never touched.
- `/removesession <phone or Telegram ID>` → removes the profile AND its session file(s): the shared `@local/` file is deleted when no other profile references it, and the profile's own copies die with its folder. No Telegram logout happens in either command.
- An account with an active saved job (`waiting`) is refused until `/cancel` runs for it. Unknown numbers are reported and removed nothing. A stale/mismatched confirmation removes nothing.
- Internal: version bump to 2.20; HELP mentions both commands; both are registered in `set_my_commands`.

Run the full test suite (`.venv/bin/python -m unittest discover -s tests`) before restarting. Sessions, `.secret.key`, `config.json` values and other saved jobs are untouched.

## Upgrading to v2.19 safely (2026-11-26)

v2.19 adds two features and several local-efficiency fixes; sessions, `.secret.key`, `config.json` values and saved jobs are untouched:

- **Auto-relock (new):** after `/unlock`, the protection lock turns ON again by itself after a per-account timer (default **60 seconds**). `/autolock 90m` (also 45s, 2h, 1d, plain seconds; 0 disables; max 30 days) changes it, or use the Protection screen button. A manual `/lock` cancels the pending timer and takes a fresh baseline. The old instant re-arm (a deliberate OFF quietly flipping back ON within ~30s) is removed — a deliberate unlock now lasts until the timer or a manual `/lock`.
- **OTP-forwarding control (new):** `/otpfwd` shows per-account ON/OFF switches plus pending/forwarded/dropped counters. A PeerFlood (spam-limited) account now backs off up to a quiet once-a-day retry instead of short retries, with one clear owner notice.
- Local efficiency: config reads are cached by size+mtime, transient config read errors retry, log lines are trimmed to 1500 chars and `bot.log` rotates at 10 MB on a fresh start, service-chat polling interval is 12s, a one-pass cleanup removes auto-imported session copies older than 30 days and `.runtime` copies older than 14 days (current sessions and shared/owner files are never removed), and owner buttons process concurrently.

Run the full test suite (`.venv/bin/python -m unittest discover -s tests`) before restarting. No Telegram call in this upgrade touches a session; nothing is logged out.

## Upgrading to v2.8 safely

v2.8 does not replace sessions, keys, or saved recovery jobs. A live session phone is accepted as verification, so the owner no longer retypes the number after upload. `/universal` stores one encrypted password used by later Reset and Enable 2FA clicks. Jobs already waiting keep the password they already saved.

When Telegram confirms the new 2FA password, the owner message is pinned and includes the account phone and Telegram ID, never the password. Lock ON still terminates new logins only. The session running this bot is never a termination target. A session younger than 24 hours cannot terminate other logins until Telegram allows it; that delay does not log the current session out.

Replace source/docs/tests only. Do not copy a blank `config.json` or a new `.secret.key`. Deployment does not start a reset, send an email, or apply a password.

Project directory:

```text
/home/tgidsellerindian/tg-recovery-helper
```


## Upgrading to v2.7 safely

v2.7 does not add config keys. Password setup no longer asks for a hint or a recovery email. The saved password is applied immediately when 2FA is already OFF. If 2FA is ON, Telegram's official timer is unchanged; when that timer ends, the saved password is applied with the email flag omitted. A pending unconfirmed recovery-email code is cancelled once and the password-only update is retried. Success is reported only after `account.getPassword` shows 2FA ON.

Replace source/docs/tests only. Do not copy a blank `config.json` or a new `.secret.key`. Deployment does not start a reset, send an email, or apply a password by itself.

## Upgrading to v2.6 safely

v2.6 adds login-email status and a guided LOGIN-email change. It adds two files (`login_email.py`, `tests/test_login_email.py`) and two default keys per profile (`email_info`, `login_email_change`).

1. Copy a private backup of the project directory first — including `config.json`, `.secret.key`, `accounts/` and the private sessions.
2. Replace only source/docs/tests; **never copy a blank `config.json` or a new key over the live ones.**
3. `.venv/bin/python -m unittest discover -s tests` must pass before restarting.
4. `.venv/bin/python manage.py restart`, then `.venv/bin/python manage.py status` and `logs`.
5. Existing profiles gain the two new keys with empty defaults on first read; recovery state, saved deadlines, sessions, protection locks and alert switches are untouched.

The login-email feature performs a read-only `account.getPassword` on refresh/startup, plus `sendVerifyEmailCode`/`verifyEmail` **only** after you explicitly confirm. Deployment itself sends no email request, no code and no login.

## Why the earlier prompt stopped replying

The temporary SSH runner reported `Connection reset by peer`, its remote process exited, and the bot lock was no longer held. The account was still verified and idle; no pending reset password had been saved. The input conversation existed only in memory in that earlier version.

v2.1 separates bot lifetime from the SSH connection and saves the conversation step. It also accepts direct owner session documents, detects their account/library and routes them without repeated Accept buttons.

## Start independently of SSH

```sh
cd /home/tgidsellerindian/tg-recovery-helper
.venv/bin/python manage.py start
```

The launcher uses disconnected stdin, a new process session, closed inherited SSH descriptors and a private `bot.log`. Closing the SSH client does not send the bot a terminal hangup.

Check/operate:

```sh
.venv/bin/python manage.py status
.venv/bin/python manage.py logs
.venv/bin/python manage.py stop
.venv/bin/python manage.py restart
```

PID/cwd/command verification prevents stopping an unrelated process. The application lock prevents a second local poller.

**This is a manual launcher, not an uptime supervisor.** Host reboot, resource limits, session revocation or network failure can still stop/delay work. It does not bypass the hosting plan's process policies. Use the official service or scheduled-task options for unattended work.

## Option A — managed bot service

Alwaysdata documents managed foreground services in **Advanced > Services**, available on paid plans. [Service documentation](https://help.alwaysdata.com/en/docs/web-hosting/services/)

- Working directory: `/home/tgidsellerindian/tg-recovery-helper`
- Command: `sh /home/tgidsellerindian/tg-recovery-helper/run.sh`
- Public HTTP port: none

Use foreground `run.sh` for the host supervisor, **not `manage.py start`**. Stop the manually detached copy before enabling the managed service. Do not poll the same token on two hosts.

## Option B — hourly saved-job fallback

In **Advanced > Scheduled tasks**, create an enabled command task every hour:

```sh
/home/tgidsellerindian/tg-recovery-helper/.venv/bin/python /home/tgidsellerindian/tg-recovery-helper/bot.py --run-once
```

The platform recommends dashboard-managed scheduled tasks. [1](https://help.alwaysdata.com/en/docs/web-hosting/tasks/)

This checks all previously confirmed jobs, performs one code-free service-chat check and one enabled protection/login check per valid profile, sends queued owner notices/category-only alerts when possible, then exits. Its first successful service-chat check establishes a baseline without replaying old messages. An hourly task cannot provide 30-second monitoring. It does not start resets for idle profiles or poll the chat UI. It yields if the normal bot holds the local lock. It only works after you actually enable the dashboard task.

No hosting service/task/account-wide cron/firewall rule is configured by this SSH code installation.

## New-login protection — operational safety

- Use **Protection lock** / `/protection` for all account statuses and per-ID ON/OFF buttons. `/unlock` and `/lock` apply to the selected account.
- Default ON for saved/new valid own accounts. OFF survives restart. The lock remains ON beyond seven days until manually disabled.
- First enable/re-enable trusts currently active authorizations. The current authorization and this trusted baseline are never auto-revoked. Review pre-existing devices manually in Telegram.
- Turn OFF before your own new login. Re-enable after signing in to trust sessions active then. If the controller chat is inaccessible, private console `.venv/bin/python manage.py emergency-unlock` safely stops the verified local bot, switches all locks OFF and restarts only if it was running. This is an authorized-console escape, not a Telegram command. OFF persists immediately; an in-progress request may still finish.
- Only a new, freshly revalidated, non-current, non-trusted authorization created after arming can reach the single-hash reset RPC. There is no logout-all call or arbitrary hash input.
- Healthy online checks are about every 30 seconds. The guard cannot prevent initial access, act offline, override Telegram restrictions, detect every short-lived session or reliably distinguish a copy using an existing authentication key.
- Telegram acknowledgment plus absence is required for a confirmed-termination notice. Timeout/False/errors are not success. Rate limits/session-age restrictions delay enforcement and produce a controlled owner attention notice when delivery works.
- `/alerts` also controls login notices, but switching notifications OFF does NOT disable revocation. Use the lock switch to allow a new device.
- Every profile has isolated baseline/seen/candidate state, control generation and category-only outbox; no IP, device name, message body, code or login link is stored/relayed by this feature. Keep the opaque authorization IDs/config private.
- The password-recovery engine, pending ciphertext and exact server deadlines are separate and unchanged. An hourly `--run-once` fallback cannot provide continuous/30-second protection.

## Code-free security alerts

- **Security alerts** / `/alerts` shows the master switch, account-specific status and Last check; all and individual ON/OFF controls need no code edits.
- Saved profiles and future valid imports default ON, subject to the master switch. Disabling all also pauses newly added profiles until enabled again.
- Only official Telegram service user `777000` is read. OTP-type/generic arrival category, account and IST time are sent only to the configured controller; actual codes, message bodies, links and media are excluded from storage/logs/notifications.
- Independent per-account workers check about every 30 seconds while the normal bot is online. The recovery scheduler remains hourly. Network/rate-limit delays and per-account locks may extend the check interval.
- First successful enable/re-enable skips existing history. Normal restarts retain cursors and catch up later arrivals if still retained on Telegram. OFF discards pending alerts; ON starts a fresh baseline.
- Reading history does not mark it read, request a code, send a user-session message, change a phone or modify reset state.
- Delivery is durable and normally deduplicated, not mathematically exactly-once: a crash after a successful send but before saving its acknowledgment can duplicate a category-only alert.
- A failed/revoked session is isolated and retried, with a controlled attention notice where delivery works. An unreadable monitor state needs private backup repair; it does not replace or reset the separate recovery job.

## My IDs and downtime

- Use **My IDs** or `/myids` (`/accounts` alias) for saved phone numbers, target IDs, job states and remaining times.
- Tap an account for its own dashboard/options. `/timer` opens the selected profile directly.
- **Refresh timer** recalculates a snapshot from the current clock and saved absolute deadline. It does not contact Telegram or initiate/reset/cancel a job. Refresh edits the screen in place when possible.
- **Live status** contacts the selected session for Telegram password/reset status. **Check saved job** runs the saved state machine only when its server/rate-limit dates permit it.
- Display deadlines are labeled IST and UTC. An eligibility cooldown is not shown as an already-started seven-day reset.
- Offline time counts. A bot that resumes a day later subtracts that elapsed day; it never adds a fresh seven days just because it restarted. If a deadline passed while no worker was running, action waits for startup/the next enabled scheduled check.
- A server cancellation or different official deadline takes precedence when reconciled. The local display cannot override Telegram.
- Viewing a different profile does not cancel/restart another account's confirmed waiting job.

## Owner flow

1. Send your own logged-in Telethon/Pyrogram SQLite session file directly. Filename/extension do not matter; the maximum is 5 MB.
2. The bot detects and adds/selects the account, then shows a short card. No Accept, phone or password prompt is required just to add it.
3. Repeat for other own accounts, or open **My IDs** (`/myids`) to browse numbers, timers and options.
4. Choose **Reset password** only when you want recovery. A new/changed phone is verified then; password confirmation/hint and final account-specific authorization follow.
5. An explicit `/resetpassword` that is waiting for a session can continue after a matching upload within ten minutes. Another profile, an expired/legacy intent or an already-waiting job does not auto-continue.

**Add my account** no longer creates a blank profile before a valid import. Actual database content is validated: a renamed file is fine, but a real archive, StringSession or logged-out/corrupt session is not accepted as a working SQLite session.

Re-uploading an account with an active reset selects it without replacing the active session, timer or pending password. Each reset still needs its own final confirmation; importing a file does not reset anything.

## Rotate the shared token privately

Stop the bot and temporarily disable scheduled tasks, then:

```sh
cd /home/tgidsellerindian/tg-recovery-helper
.venv/bin/python bot.py --setup
```

Use official @BotFather `/revoke`; enter replacement only in the hidden terminal prompt. Keep the controller ID unchanged. Restart the bot/task afterward. Do not paste replacement secrets into AI chats.

## Checks and private backups

```sh
.venv/bin/python -m unittest discover -s tests -v
```

The upgrade takes a private code/config/key/profile-state backup under `.backups/`. Session contents are not printed or copied to the assistant workspace. Existing profiles, verification, jobs and encryption key are preserved. No real password reset is sent during installation/testing.

The source ZIP excludes actual configuration, profiles, sessions, keys, logs and backups. Keep configured backups private.
