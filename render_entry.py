"""Render Web Service entrypoint: binds $PORT, bootstraps state once, and runs bot.py.

v2.45b additions:
- GET / serves a public status dashboard (account cards, reset countdowns,
  forward counts) that NEVER shows phone numbers or other private digits.
- A stamp-watchdog thread restarts the service when the forwarder supervisor
  goes quiet (the post-cutover wedge), so one stuck boot can never stall
  forwards for more than ~10 minutes.
"""
from __future__ import annotations

import hmac
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

CODE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ["BOT_DATA_DIR"]).resolve() if os.environ.get("BOT_DATA_DIR") else CODE_DIR
ROOT = DATA_DIR
IST = timezone(timedelta(hours=5, minutes=30))


def _sync_code_to_data_dir() -> None:
    """When BOT_DATA_DIR is a Render Persistent Disk, sync latest code files there without touching state."""
    if DATA_DIR == CODE_DIR:
        return
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for item in CODE_DIR.glob("*.py"):
        shutil.copy2(item, DATA_DIR / item.name)
    for extra in ("requirements.txt", "run.sh"):
        src = CODE_DIR / extra
        if src.is_file():
            shutil.copy2(src, DATA_DIR / extra)


def _bootstrap_from_ssh() -> None:
    """First-boot migration: stop Alwaysdata servers and pull config/sessions into Persistent Disk."""
    if (DATA_DIR / "config.json").is_file():
        return
    host = os.environ.get("BOOTSTRAP_SSH_HOST", "").strip()
    user = os.environ.get("BOOTSTRAP_SSH_USER", "").strip()
    password = os.environ.get("BOOTSTRAP_SSH_PASS", "")
    remote_dir = os.environ.get("BOOTSTRAP_SSH_DIR", "").strip()
    if not (host and user and password and remote_dir):
        return
    import paramiko

    print(f"[render_entry] First boot: migrating state from {user}@{host} into {DATA_DIR}...", flush=True)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, port=int(os.environ.get("BOOTSTRAP_SSH_PORT", "22")),
                   username=user, password=password, timeout=20)
    try:
        stop_cmd = (
            f"cd '{remote_dir}' && "
            f"echo 'migrated_to_render' > .shutdown_requested && "
            f"(.venv/bin/python manage.py stop >/dev/null 2>&1 || true) && "
            f"P=$(tr -dc '0-9' < bot.lock 2>/dev/null || true); "
            f"[ -n \"$P\" ] && kill -9 \"$P\" 2>/dev/null || true; "
            f"rm -f bot.lock"
        )
        _in, out, _err = client.exec_command(stop_cmd, timeout=30)
        out.channel.recv_exit_status()

        tar_cmd = f"cd '{remote_dir}' && tar czf - --exclude='*.session-journal' --exclude='*.session-wal' --exclude='*.session-shm' config.json .secret.key hosts.json accounts"
        _in, out, err = client.exec_command(tar_cmd, timeout=60)
        tar_bytes = out.read()
        rc = out.channel.recv_exit_status()
        if rc != 0 or not tar_bytes:
            raise RuntimeError(f"SSH tar failed (rc={rc}): {err.read().decode('utf-8', 'replace')}")

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
            tf.extractall(DATA_DIR)
        print("[render_entry] State & sessions migrated to Persistent Disk.", flush=True)
    finally:
        client.close()

    # Also ensure standby server (if configured) has .shutdown_requested so it stays stopped.
    h2 = os.environ.get("BOOTSTRAP_SSH_HOST2", "").strip()
    u2 = os.environ.get("BOOTSTRAP_SSH_USER2", "").strip()
    p2 = os.environ.get("BOOTSTRAP_SSH_PASS2", "") or password
    d2 = os.environ.get("BOOTSTRAP_SSH_DIR2", "").strip()
    if h2 and u2 and d2:
        c2 = paramiko.SSHClient()
        c2.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            c2.connect(h2, port=22, username=u2, password=p2, timeout=15)
            _i, o2, _e = c2.exec_command(
                f"cd '{d2}' && echo 'migrated_to_render' > .shutdown_requested && "
                f"(.venv/bin/python manage.py stop >/dev/null 2>&1 || true)", timeout=25)
            o2.channel.recv_exit_status()
        except Exception:
            pass
        finally:
            c2.close()


def _lock_host_rotation() -> None:
    """Kill the 48h auto-rotation when HOST_ROTATION_LOCK=1 (Render era).

    host_worker would otherwise os._exit(0) this service and try to start the
    bot on a retired alwaysdata host every 48 hours — a guaranteed outage.
    The durable hosts.json keeps its hosts for manual ops; only the automatic
    rotation flag is cleared, once per boot, on the persistent disk."""
    if os.environ.get("HOST_ROTATION_LOCK", "").strip() != "1":
        return
    path = ROOT / "hosts.json"
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
        if cfg.get("auto_switch_enabled"):
            cfg["auto_switch_enabled"] = False
            fd, tmp = tempfile.mkstemp(prefix=".hosts-", suffix=".tmp", dir=path.parent)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(cfg, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
            os.replace(tmp, path)
            print("[render_entry] host rotation LOCKED (auto_switch_enabled=false)", flush=True)
        else:
            print("[render_entry] host rotation already locked", flush=True)
    except (OSError, ValueError) as error:
        print(f"[render_entry] rotation lock skipped ({type(error).__name__})", flush=True)


def _prune_profiles() -> None:
    """Boot-time profile prune (PRUNE_PROFILES env, comma-separated).

    The owner asked to drop logged-out/terminated sessions from the bot. The
    Render disk cannot be SSH-edited, so removal happens here once per boot:
    the keys leave config.json profiles (bot rebuilds its registry without
    them). Account folders and their state files stay on disk untouched."""
    raw = os.environ.get("PRUNE_PROFILES", "").strip()
    if not raw:
        return
    keys = {k.strip() for k in raw.split(",") if k.strip()}
    cfg_path = ROOT / "config.json"
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        before = [str(k) for k in (cfg.get("profiles") or [])]
        after = [k for k in before if k not in keys]
        if after == before:
            return
        cfg["profiles"] = after
        fd, tmp = tempfile.mkstemp(prefix=".cfg-", suffix=".tmp", dir=cfg_path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(cfg, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(tmp, cfg_path)
        print(f"[render_entry] pruned profiles: {sorted(set(before) - set(after))}", flush=True)
    except (OSError, ValueError) as error:
        print(f"[render_entry] prune skipped ({type(error).__name__})", flush=True)


_OUTBOUND_IP: str | None = None


def _outbound_ip() -> str | None:
    # Best-effort once-per-boot outbound-IP probe for the PRIVATE /api/status
    # payload only. The public dashboard never shows IPs.
    global _OUTBOUND_IP
    if _OUTBOUND_IP:
        return _OUTBOUND_IP
    try:
        import urllib.request
        with urllib.request.urlopen("https://api.ipify.org", timeout=5) as resp:
            _OUTBOUND_IP = resp.read().decode("utf-8", "replace").strip()[:45]
    except Exception:
        _OUTBOUND_IP = None
    return _OUTBOUND_IP


def _log_tail(root: Path, lines: int = 40, skip: int = 0) -> list:
    # Lines of the newest bot log, digits redacted. PRIVATE /api/status only.
    # `skip` pages backwards (skip that many lines from the very end).
    try:
        candidates = list(root.glob("*.log")) + list(root.glob("logs/*.log"))
        if not candidates:
            return []
        newest = max(candidates, key=lambda p: p.stat().st_mtime)
        with open(newest, "r", encoding="utf-8", errors="replace") as handle:
            every = handle.readlines()
        end = max(0, len(every) - max(0, int(skip)))
        start = max(0, end - max(1, int(lines)))
        return [re.sub(r"\d{4,}", "****", ln.rstrip())[:300] for ln in every[start:end]]
    except Exception:
        return []


def dead_session_class(name) -> bool:
    """Same rule as sessions.dead_session_class (kept local: no bot imports here)."""
    low = str(name or "").lower()
    return any(word in low for word in ("authkey", "sessionrevoked", "sessionexpired", "userdeactivated",
                                        "sessionnotloggedin"))


def _safe_word(value) -> str:
    """An error CLASS only (never a message, code or identifier)."""
    text = str(value or "")[:80]
    return text if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", text) else ""


def _safe_int(value) -> int:
    """v2.62: a saved timestamp as an int; 0 for anything else."""
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _safe_events(value) -> list:
    """v2.62: the saved reset history as timestamps and fixed event names only."""
    out = []
    for item in (value if isinstance(value, list) else [])[-30:]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("event") or "")
        if not re.fullmatch(r"[a-z_]{1,40}", name):
            continue
        try:
            row = {"at": int(item.get("at") or 0), "event": name}
            until = int(item.get("until") or 0)
        except (TypeError, ValueError):
            continue
        if until:
            row["until"] = until
        out.append(row)
    return out


def _task_health(root: Path) -> dict:
    # Background-task restart counters written by supervisor.py (class names
    # only, never values). PRIVATE /api/status only.
    try:
        data = json.loads((root / "task_health.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


_SHORT_LIFE = False


def _boot_marker(root: Path) -> None:
    # Detects a restart loop: if the previous life of this service was shorter
    # than 20 minutes, say so in the logs and expose it in the private status.
    global _SHORT_LIFE
    path = root / ".render_boot"
    try:
        previous = path.stat().st_mtime
        _SHORT_LIFE = (time.time() - previous) < 1200
        if _SHORT_LIFE:
            print("[render_entry] RECURRING RESTART: previous life was under 20 minutes", flush=True)
    except OSError:
        _SHORT_LIFE = False
    try:
        path.write_text(str(int(time.time())), encoding="utf-8")
    except OSError:
        pass


def _file_age(path: Path) -> int | None:
    try:
        return max(0, int(time.time() - path.stat().st_mtime))
    except OSError:
        return None


def _stamp_watchdog(proc: "subprocess.Popen", root: Path, threshold: int = 600, interval: int = 20,
                    grace: int = 420) -> None:
    """Restart the whole service when the forwarder stamp goes stale.

    The health server runs in a separate thread, so a wedged bot used to look
    alive forever. Here: child dead -> exit (Render restarts); forwarder stamp
    older than ~10 minutes -> kill + exit (Render restarts fresh)."""
    stamp = root / ".otp_heartbeat"
    started = time.time()
    while True:
        time.sleep(interval)
        try:
            if proc.poll() is not None:
                print("[render_entry] bot process exited — asking Render to restart", flush=True)
                os._exit(0)
            if time.time() - started < grace:
                # v2.45h: boot grace. The stamp on disk belongs to the PREVIOUS
                # life; a slow startup must get the chance to write a fresh one.
                # Without this the watchdog killed the bot 20s after every boot
                # and the service crash-looped forever.
                continue
            # v2.45i: both liveness stamps. forwarder = OTP supervisor alive;
            # event-loop = the loop itself is turning. Either going stale for
            # longer than the threshold is a true freeze -> fresh process.
            for name, path in (("forwarder", stamp), ("event-loop", root / ".heartbeat")):
                age = _file_age(path)
                if age is not None and age > threshold:
                    print(f"[render_entry] {name} stamp stale {age}s — restarting service", flush=True)
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    time.sleep(2)
                    os._exit(0)
        except Exception as error:  # never let the watchdog itself die
            print(f"[render_entry] watchdog hiccup: {type(error).__name__}", flush=True)


def _fmt_countdown(until: int, now: float) -> str:
    rem = int(until - now)
    if rem <= 0:
        return "ab"
    d, r = divmod(rem, 86400)
    h, r2 = divmod(r, 3600)
    m = r2 // 60
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    return f"{m}m"


def _esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def _dashboard_html() -> str:
    """Public overview. Only labels, chips, countdowns and counters —
    never phone numbers, usernames, emails or message IDs."""
    now = time.time()
    updated = datetime.now(IST).strftime("%d %b %H:%M:%S IST")
    ctrl: dict = {}
    try:
        ctrl = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass

    cards = []
    for key in ctrl.get("profiles") or []:
        try:
            d = json.loads((ROOT / "accounts" / str(key) / "config.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        label = str(d.get("label") or str(key)[:8])
        st = d.get("otp_forward_state") or {}
        err = str(st.get("error") or "")
        pending = len(st.get("pending") or [])
        forwarded = int(st.get("forwarded") or 0)
        until = int(d.get("reset_until_date") or 0)
        status = str(d.get("reset_status") or "")
        guard = d.get("protection_state") or {}
        devices = int(guard.get("other_devices") or 0) if guard.get("initialized") else None
        guard_check = int(guard.get("last_check") or 0)
        last_msg = int(st.get("last_msg_at") or 0)
        hold = bool(st.get("spam_hold"))
        hold_since = int(st.get("spam_since") or 0)
        # v2.45l: service messages Telegram sent in a format this app cannot
        # decode. They are kept in place - never forwarded, never deleted.
        unreadable = len(st.get("unreadable") or [])
        unreadable_line = (
            f'<div class="row">🧩 Unreadable: {unreadable} service msg — rakhi hui, '
            f'forward nahi, delete nahi</div>' if unreadable else "")

        # v2.46.2: a saved job in Telegram's eligibility cooldown has no
        # reset_until_date, so it used to fall through to "IDLE / —" - which
        # reads as "nothing is scheduled" while the job is alive and requests
        # the reset on its own the moment Telegram allows it.
        cooldown_until = int(d.get("retry_at") or 0) if str(d.get("wait_kind") or "") == "cooldown" else 0
        if status == "waiting" and until > now:
            reset_chip = ("amber", "RESET RUNNING")
        elif status == "waiting" and cooldown_until > now:
            reset_chip = ("amber", "RESET COOLDOWN")
        elif status == "done":
            reset_chip = ("green", "SAFE")
        else:
            reset_chip = ("gray", "IDLE")

        if hold:
            state_chip = ("red", "SPAM HOLD")
        elif not err:
            state_chip = ("green", "CHALU ✓")
        elif err == "SafeError":
            state_chip = ("amber", "SAFE-WAIT")
        else:
            state_chip = ("red", "DHYAAN: " + _esc(err))

        queue_line = f"{pending} pending (safe)" if pending else "khaali"
        fwd_retry = int(st.get("fwd_retry_at") or 0)
        if hold:
            since = (datetime.fromtimestamp(hold_since, IST).strftime("%d %b %H:%M IST")
                     if hold_since else "")
            queue_line = (f"{pending} pending — ⏸ spam-limit: forward band hai"
                          + (f" (since {since})" if since else "")
                          + " · /otpfwd → Retry now")
        elif pending and fwd_retry > now:
            # v2.45j: a paused queue must never look healthy. Shows the reason
            # and the exact IST time of the next automatic retry.
            till = datetime.fromtimestamp(fwd_retry, IST).strftime("%d %b %H:%M IST")
            why = _esc(err) if err else "Telegram limit"
            queue_line = f"{pending} pending — ⏸ {why} · auto-retry {till}"
        if last_msg > 0:
            last_msg_line = f"{_esc(_fmt_countdown(int(now), last_msg))} pehle aaya tha"
        else:
            last_msg_line = "abhi tak kuch nahi aaya"
        if devices is not None:
            if guard_check > 0:
                dev_line = f"{devices} baaki ( {_esc(_fmt_countdown(int(now), guard_check))} pehle dekha)"
            else:
                dev_line = f"{devices} baaki"
        else:
            dev_line = "— (lock off)"
        countdown_label = "Reset countdown"
        if status == "waiting" and until > now:
            live_attr = f' data-until="{until}"'
            countdown_html = f'<span class="cd"{live_attr}>{_esc(_fmt_countdown(until, now))}</span>'
        elif status == "waiting" and cooldown_until > now:
            countdown_label = "Reset cooldown (Telegram)"
            live_attr = f' data-until="{cooldown_until}"'
            countdown_html = f'<span class="cd"{live_attr}>{_esc(_fmt_countdown(cooldown_until, now))}</span>'
        else:
            countdown_html = "—"
        cards.append(f"""
      <div class="card">
        <div class="top"><span class="name">{_esc(label)}</span>
          <span class="chip {state_chip[0]}">{state_chip[1]}</span></div>
        <div class="chiprow"><span class="chip {reset_chip[0]}">{reset_chip[1]}</span></div>
        <div class="row big">{countdown_label}: {countdown_html}</div>
        <div class="row">📩 Last OTP msg: {last_msg_line}</div>
        <div class="row">📱 Devices (baaki): {dev_line}</div>
        <div class="row">➡️ Forward kiye (total): {forwarded}</div>
        <div class="row">📋 Queue: {queue_line}</div>
        {unreadable_line}
      </div>""")

    body = "".join(cards) or "<p class='empty'>Data abhi load nahi hua — thodi der me dobara dekho.</p>"
    return f"""<!doctype html>
<html lang="hi"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="15">
<title>Bot Status — Live</title>
<style>
  * {{ margin:0; padding:0; box-sizing:border-box; }}
  body {{ font-family:-apple-system,'Segoe UI',Roboto,'Noto Sans',sans-serif;
    background:linear-gradient(160deg,#0b1220 0%,#0f172a 55%,#132039 100%);
    color:#e2e8f0; min-height:100vh; padding:32px 16px; }}
  .wrap {{ max-width:1060px; margin:0 auto; }}
  h1 {{ font-size:26px; letter-spacing:.4px; display:flex; align-items:center; gap:10px; }}
  .sub {{ color:#94a3b8; font-size:13.5px; margin-top:6px; }}
  .pulse {{ width:10px; height:10px; border-radius:50%; background:#22c55e;
    box-shadow:0 0 0 0 rgba(34,197,94,.6); animation:p 1.6s infinite; }}
  @keyframes p {{ 70% {{ box-shadow:0 0 0 12px rgba(34,197,94,0); }} 100% {{ box-shadow:0 0 0 0 rgba(34,197,94,0); }} }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fill,minmax(240px,1fr)); gap:14px; margin-top:26px; }}
  .card {{ background:#1e293b; border:1px solid #273449; border-radius:14px; padding:16px 16px 14px;
    transition:transform .15s ease; }}
  .card:hover {{ transform:translateY(-2px); border-color:#3b82f6; }}
  .top {{ display:flex; justify-content:space-between; align-items:center; gap:8px; }}
  .name {{ font-weight:700; font-size:15.5px; }}
  .chiprow {{ margin-top:8px; }}
  .chip {{ display:inline-block; font-size:10.5px; font-weight:700; letter-spacing:.5px;
    padding:3px 9px; border-radius:999px; text-transform:uppercase; }}
  .chip.green {{ background:rgba(34,197,94,.14); color:#4ade80; }}
  .chip.amber {{ background:rgba(245,158,11,.14); color:#fbbf24; }}
  .chip.red {{ background:rgba(239,68,68,.16); color:#f87171; }}
  .chip.gray {{ background:rgba(148,163,184,.14); color:#cbd5e1; }}
  .row {{ color:#a9b7cc; font-size:13px; margin-top:8px; }}
  .row.big {{ color:#dbe6f3; font-size:14px; }}
  .cd {{ font-variant-numeric:tabular-nums; color:#fbbf24; font-weight:700; }}
  .empty {{ color:#94a3b8; margin-top:30px; }}
  footer {{ margin-top:34px; color:#64748b; font-size:12px; text-align:center; }}
  .live {{ color:#4ade80; }}
</style></head>
<body><div class="wrap">
  <h1><span class="pulse"></span> Bot Status</h1>
  <div class="sub">Live dashboard — har 30 second me apne aap update hota hai · phone numbers kabhi nahi dikhte</div>
  <div class="grid">{body}</div>
  <footer>Updated: <span class="live">{_esc(updated)}</span> · Hosted on Render · 24×7</footer>
</div>
<script>
function tick() {{
  document.querySelectorAll('[data-until]').forEach(function (el) {{
    var rem = parseInt(el.dataset.until, 10) * 1000 - Date.now();
    if (rem <= 0) {{ el.textContent = 'ab'; return; }}
    var s = Math.floor(rem / 1000);
    var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600),
        m = Math.floor((s % 3600) / 60), x = s % 60;
    el.textContent = (d ? d + 'd ' : '') +
      String(h).padStart(2, '0') + ':' + String(m).padStart(2, '0') + ':' +
      String(x).padStart(2, '0');
  }});
}}
setInterval(tick, 1000); tick();
</script>
</body></html>"""


def _safe_status_payload(tail_lines: int = 40, tail_skip: int = 0) -> dict:
    payload: dict = {
        "ok": True,
        "host": "render",
        "heartbeat_age_s": _file_age(ROOT / ".heartbeat"),
        "otp_heartbeat_age_s": _file_age(ROOT / ".otp_heartbeat"),
        "outbound_ip": _outbound_ip(),
        "bot_log_tail": _log_tail(ROOT, max(1, min(2000, int(tail_lines or 40))),
                                  max(0, min(200000, int(tail_skip or 0)))),
        "task_health": _task_health(ROOT),
        "short_previous_life": _SHORT_LIFE,
        "accounts": [],
    }
    try:
        ctrl = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        payload["backup_last_at"] = int(ctrl.get("backup_last_at") or 0)
        payload["backup_last_kb"] = int(ctrl.get("backup_last_kb") or 0)
        payload["backup_last_error"] = str(ctrl.get("backup_last_error") or "")
        # v2.52: two booleans for the private status check - never the password itself.
        payload["autopass"] = bool(ctrl.get("auto_universal_when_2fa_off", True))
        payload["universal_saved"] = str(ctrl.get("universal_password") or "").startswith("fernet:")
        # v2.62: when the reset monitor last completed a pass, and what it saw.
        monitor = ctrl.get("reset_monitor") if isinstance(ctrl.get("reset_monitor"), dict) else {}
        try:
            payload["reset_monitor"] = {name: int(monitor.get(name) or 0)
                                        for name in ("last_pass_at", "waiting", "checked", "failed")}
        except (TypeError, ValueError):
            payload["reset_monitor"] = {}
        # v2.53: one-shot bot-session logouts (state words only, no identifiers).
        logouts = ctrl.get("bot_session_logouts") or {}
        if isinstance(logouts, dict):
            payload["bot_session_logouts"] = {
                str(key): {"done": bool((value or {}).get("done")),
                          "attempts": int((value or {}).get("attempts") or 0),
                          "at": int((value or {}).get("at") or 0),
                          "error": str((value or {}).get("error") or "")[:80]}
                for key, value in logouts.items() if isinstance(value, dict)}
        # v2.56: results of the one-shot owner ops (booleans, counts, timestamps,
        # error classes and the last four phone digits only; never a password).
        ops = ctrl.get("owner_ops_once") or {}
        if isinstance(ops, dict):
            payload["owner_ops_once"] = {
                str(op_id): {"at": int((value or {}).get("at") or 0),
                             "results": [item for item in ((value or {}).get("results") or [])
                                         if isinstance(item, dict)]}
                for op_id, value in ops.items() if isinstance(value, dict)}
        for key in ctrl.get("profiles") or []:
            cfg = ROOT / "accounts" / str(key) / "config.json"
            if not cfg.is_file():
                continue
            d = json.loads(cfg.read_text(encoding="utf-8"))
            st = d.get("otp_forward_state") or {}
            digits = re.sub(r"\D", "", str(d.get("owner_phone") or d.get("detected_phone") or ""))
            reset = d.get("device_reset_state") or {}
            reset = reset if isinstance(reset, dict) else {}
            reset_status_word = str(reset.get("status") or "idle")
            reset_retry = reset.get("retry_at")
            reset_retry = reset_retry if isinstance(reset_retry, int) and not isinstance(reset_retry, bool) else 0
            reset_error = str(reset.get("last_error") or "")[:80]
            guard = d.get("protection_state") if isinstance(d.get("protection_state"), dict) else {}
            alerts = d.get("security_alerts_state") if isinstance(d.get("security_alerts_state"), dict) else {}
            email = d.get("email_info") if isinstance(d.get("email_info"), dict) else {}
            change = d.get("login_email_change") if isinstance(d.get("login_email_change"), dict) else {}
            tempbox = d.get("login_email_tempbox") if isinstance(d.get("login_email_tempbox"), dict) else {}
            pattern = email.get("login_pattern")
            temp_provider = tempbox.get("provider")
            temp_confirmed = tempbox.get("confirmed_at")
            notices = d.get("notices") if isinstance(d.get("notices"), list) else []
            payload["accounts"].append({
                "key": str(key),
                "label": str(d.get("label") or ""),
                # v2.56: last four digits only, so an account can be identified
                # without the private status carrying full phone numbers.
                "phone_tail": digits[-4:],
                "registered": bool(d.get("registered")),
                "library": str(d.get("library") or ""),
                # v2.56: owner button "End other devices" and its automatic retry.
                "devreset": (reset_status_word if re.fullmatch(r"[a-z]{1,12}", reset_status_word) else ""),
                "devreset_retry_at": reset_retry,
                "devreset_error": (reset_error if re.fullmatch(r"[A-Za-z0-9_]{0,80}", reset_error) else ""),
                # v2.56: the other saved workers' error classes, so one account's
                # state can be read without the bot chat.
                "guard_error": _safe_word(guard.get("error")),
                "alerts_error": _safe_word(alerts.get("error")),
                "email_error": _safe_word(email.get("error")),
                # v2.64: the login-email status words and the masked pattern only
                # (never an address), the saved change stage and the disposable
                # mailbox provider, so the one-tap change can be verified here.
                "email_status": (email.get("login_status") if email.get("login_status") in ("unknown", "set", "not_set", "unsupported") else ""),
                "email_pattern": (pattern if isinstance(pattern, str) and re.fullmatch(r"[a-z0-9*]\*{3}@[a-z0-9*]\*{3}\.[a-z]{2,12}", pattern) else ""),
                "email_checked_at": (email.get("checked_at") if type(email.get("checked_at")) is int else 0),
                "email_stage": (change.get("stage") if change.get("stage") in ("idle", "confirm_send", "sending", "send_uncertain", "awaiting_code", "verifying", "verify_uncertain", "completed", "expired", "cancelled", "failed") else ""),
                "email_change_error": _safe_word(change.get("error")),
                "email_tempbox": (temp_provider if isinstance(temp_provider, str) and re.fullmatch(r"[a-z0-9.]{1,20}", temp_provider) else ""),
                "email_tempbox_confirmed_at": (temp_confirmed if type(temp_confirmed) is int else 0),
                "notices_pending": len(notices),
                # v2.56: Telegram no longer accepts this account's session.
                # v2.72: the durable quarantine flag counts too (the bot has
                # stopped using a key Telegram refused), and its class is shown.
                "session_dead": dead_session_class(d.get("session_dead_class")) or any(
                    dead_session_class((state or {}).get("error"))
                    for state in ((st if isinstance(st, dict) else {}) if d.get("otp_forward_enabled", True) else {},
                                  guard)),
                "session_dead_class": _safe_word(d.get("session_dead_class")),
                "session_dead_at": (d.get("session_dead_at") if type(d.get("session_dead_at")) is int else 0),
                "reset_status": str(d.get("reset_status") or ""),
                "phase": str(d.get("phase") or ""),
                # v2.46.2: deadlines and the last error CLASS only (no values),
                # so a saved reset job can be verified without the bot chat.
                "reset_wait_kind": str(d.get("wait_kind") or ""),
                "reset_until": int(d.get("reset_until_date") or 0),
                "reset_retry_at": (int(d.get("retry_at") or 0)
                                   if str(d.get("wait_kind") or "") == "cooldown" else 0),
                "reset_error": str(d.get("last_error_code") or ""),
                # v2.62: when the reset was started, whether the monitor already
                # saw it cancelled outside the bot, when Telegram was last read
                # for it, and the short reset history (timestamps and names only).
                "reset_started_at": _safe_int(d.get("reset_started_at")),
                "cancel_detected_for": _safe_int(d.get("cancel_detected_for")),
                "last_audit_at": _safe_int(d.get("last_audit_at")),
                "last_audit_error": _safe_word(d.get("last_audit_error")),
                "last_audit_kind": (str(d.get("last_audit_kind") or "")
                                    if re.fullmatch(r"[a-z]{1,12}", str(d.get("last_audit_kind") or "")) else ""),
                "reset_events": _safe_events(d.get("reset_events")),
                # v2.52: the controlled apply-state word only (applied, not_started, ...).
                "password_apply": (str(d.get("password_apply_status") or "")
                                   if re.fullmatch(r"[a-z_]{1,32}", str(d.get("password_apply_status") or "")) else ""),
                "lock": bool(d.get("protection_lock_enabled", True)),
                # v2.53: whether a session file is still attached, and when the bot logged it out.
                "session": bool(d.get("session_name")),
                "logged_out_at": int(d.get("bot_session_logout_at") or 0),
                "fwd_enabled": bool(d.get("otp_forward_enabled", True)),
                "fwd_error": str(st.get("error") or ""),
                # v2.49: the exact 4-byte type ID of the last object this build
                # could not decode (a type identifier only) and when it was seen.
                "fwd_unknown_type": str(st.get("unknown_type") or ""),
                "fwd_unknown_type_at": int(st.get("unknown_type_at") or 0),
                "fwd_pending": len(st.get("pending") or []),
                "fwd_total": int(st.get("forwarded") or 0),
                "fwd_retry_at": int(st.get("fwd_retry_at") or 0),
                "fwd_paused": bool((st.get("pending") or []) and int(st.get("fwd_retry_at") or 0) > time.time()),
                "flood_strikes": int(st.get("flood_strikes") or 0),
                "fwd_dropped": int(st.get("dropped") or 0),
                "fwd_last_check": int(st.get("last_check") or 0),
                "fwd_unreadable": len(st.get("unreadable") or []),
                # v2.46: official notices Telegram refuses to delete (kept in place).
                "fwd_kept": len(st.get("kept") or []),
                "fwd_held": len(st.get("held") or []),
                # v2.66: the "keep the OTP chat archived" switch and what the last
                # folder check saw (fixed words, timestamps and an error class only).
                "svc_keep_archived": bool(d.get("service_chat_keep_archived")),
                "svc_archive_state": (str(d.get("service_chat_archive_state") or "")
                                      if re.fullmatch(r"[a-z]{1,12}", str(d.get("service_chat_archive_state") or "")) else ""),
                "svc_archive_detail": (str(d.get("service_chat_archive_detail") or "")
                                       if re.fullmatch(r"[a-z_]+=[0-9-]+( [a-z_]+=[0-9-]+){0,12}", str(d.get("service_chat_archive_detail") or "")) else ""),
                "svc_archive_checked_at": _safe_int(d.get("service_chat_archive_checked_at")),
                "svc_rearchived_at": _safe_int(d.get("service_chat_rearchived_at")),
                "svc_rearchived_count": _safe_int(d.get("service_chat_rearchived_count")),
                "svc_archive_error": _safe_word(d.get("service_chat_archive_error")),
                "svc_archive_refused_at": _safe_int(d.get("service_chat_archive_refused_at")),
                "svc_archive_refused_notified": bool(d.get("service_chat_archive_refused_notified")),
                "spam_hold": bool(st.get("spam_hold") or False),
                "spam_since": int(st.get("spam_since") or 0),
                "spam_reason": str(st.get("spam_reason") or ""),
            })
    except (OSError, ValueError):
        pass
    return payload


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def _send_json(self, code: int, data: dict) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, page: str) -> None:
        body = page.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path in ("/health", "/healthz"):
            self._send_json(200, {
                "ok": True,
                "heartbeat_age_s": _file_age(ROOT / ".heartbeat"),
                "otp_heartbeat_age_s": _file_age(ROOT / ".otp_heartbeat"),
            })
            return
        if parsed.path in ("/", "/dashboard", "/status.html"):
            try:
                self._send_html(_dashboard_html())
            except Exception as error:  # never drop the connection: a 502 page
                # from the proxy hides the real cause and looks like an outage.
                print(f"[render_entry] dashboard render failed ({type(error).__name__})", flush=True)
                self._send_html("<!doctype html><meta charset='utf-8'>"
                                "<title>Dashboard</title>"
                                "<p style='font-family:sans-serif;padding:2em'>"
                                "Dashboard abhi render nahi hua — bot chalu hai. "
                                "Thodi der me refresh karein.</p>")
            return
        if parsed.path == "/api/status":
            expected = os.environ.get("RENDER_STATUS_KEY", "").strip()
            if not expected:
                self._send_json(503, {"error": "status_key_not_configured"})
                return
            auth = self.headers.get("Authorization", "")
            token = auth[7:].strip() if auth.startswith("Bearer ") else ""
            if not token:
                token = (parse_qs(parsed.query).get("key") or [""])[0]
            if not token or not hmac.compare_digest(token, expected):
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                lines = max(1, min(2000, int((parse_qs(parsed.query).get("tail") or ["40"])[0])))
            except (TypeError, ValueError):
                lines = 40
            try:
                skip = max(0, min(200000, int((parse_qs(parsed.query).get("before") or ["0"])[0])))
            except (TypeError, ValueError):
                skip = 0
            self._send_json(200, _safe_status_payload(lines, skip))
            return
        self._send_json(404, {"error": "not_found"})


def main() -> int:
    port = int(os.environ.get("PORT", "10000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _sync_code_to_data_dir()
    _bootstrap_from_ssh()
    _boot_marker(ROOT)
    _lock_host_rotation()
    _prune_profiles()
    print(f"[render_entry] outbound IP: {_outbound_ip()}", flush=True)
    # Clean stale lock/heartbeats before starting bot.py.
    for stale in ("bot.lock", ".host_standby", ".shutdown_requested"):
        (DATA_DIR / stale).unlink(missing_ok=True)
    proc = subprocess.Popen([sys.executable, "-u", str(DATA_DIR / "bot.py")], cwd=str(DATA_DIR))
    threading.Thread(target=_stamp_watchdog, args=(proc, DATA_DIR), daemon=True).start()
    return proc.wait()


if __name__ == "__main__":
    raise SystemExit(main())
