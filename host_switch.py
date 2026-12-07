"""Safe owner-only server switcher between configured SSH hosts.

Ensures at most ONE host runs the bot at any time:
1. Syncs code + durable state to a staging folder on the target server.
2. Verifies required files + preserves target .venv before swapping.
3. Marks the current server as standby (.host_standby) so its watchdog
   will not auto-restart it.
4. Starts the target server and verifies RUNNING before stopping this host.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from storage import SafeError, Vault, atomic_json, private_mode

log = logging.getLogger(__name__)

HOSTS_FILE = "hosts.json"
STANDBY_MARKER = ".host_standby"
SYNC_EXCLUDES = (
    "--exclude=.venv",
    "--exclude=venv",
    "--exclude=backup_zips",
    "--exclude=.backups",
    "--exclude=.runtime",
    "--exclude=__pycache__",
    "--exclude=*.pyc",
    "--exclude=bot.lock",
    "--exclude=.heartbeat",
    "--exclude=.heartbeat.tmp",
    "--exclude=.otp_heartbeat",
    "--exclude=.otp_heartbeat.tmp",
    "--exclude=.host_standby",
    "--exclude=.shutdown_requested",
    "--exclude=bot.log",
    "--exclude=bot.log.*",
)


def load_hosts(root: Path) -> dict:
    path = Path(root) / HOSTS_FILE
    if not path.is_file():
        return {"active_host": "", "hosts": {}, "auto_switch_enabled": True,
                "auto_sync_seconds": 86400, "auto_switch_seconds": 172800,
                "last_sync_at": 0, "last_switch_at": 0}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SafeError("hosts.json cannot be read.") from error
    if not isinstance(data, dict) or not isinstance(data.get("hosts", {}), dict):
        raise SafeError("hosts.json format is invalid.")
    return {
        "active_host": str(data.get("active_host") or ""),
        "hosts": data.get("hosts", {}),
        "auto_switch_enabled": bool(data.get("auto_switch_enabled", True)),
        "auto_sync_seconds": int(data.get("auto_sync_seconds") or 86400),
        "auto_switch_seconds": int(data.get("auto_switch_seconds") or 172800),
        "last_sync_at": int(data.get("last_sync_at") or 0),
        "last_switch_at": int(data.get("last_switch_at") or 0),
    }


def save_hosts(root: Path, data: dict) -> None:
    path = Path(root) / HOSTS_FILE
    atomic_json(path, data)
    private_mode(path)


def current_host_key(root: Path, cfg: dict | None = None) -> str:
    cfg = cfg or load_hosts(root)
    resolved = str(Path(root).resolve())
    user = os.environ.get("USER") or os.environ.get("USERNAME") or ""
    for key, info in cfg.get("hosts", {}).items():
        target_dir = str(info.get("dir") or "")
        if target_dir and resolved == target_dir:
            return key
        if user and info.get("user") == user:
            return key
    if "/com.termux/" in resolved:
        return "phone"
    return str(cfg.get("active_host") or socket.gethostname())


def current_host_label(root: Path, cfg: dict | None = None) -> str:
    cfg = cfg or load_hosts(root)
    key = current_host_key(root, cfg)
    info = cfg.get("hosts", {}).get(key)
    if info:
        return f"{info.get('label') or key} ({info.get('host')})"
    if key == "phone":
        return "Phone (Termux)"
    return f"{key} ({socket.gethostname()})"


def _ssh_password(root: Path, info: dict) -> str:
    raw = str(info.get("password") or "")
    if not raw:
        raise SafeError("SSH password is missing in hosts.json.")
    if raw.startswith("fernet:"):
        return Vault(root).open(raw)
    return raw


def _run_ssh_sync(info: dict, password: str, remote_cmd: str, *, stdin_bytes: bytes | None = None,
                  timeout: int = 30) -> tuple[int, str, str]:
    if not shutil.which("sshpass") or not shutil.which("ssh"):
        raise SafeError("sshpass or ssh is not installed on this host.")
    env = os.environ.copy()
    env["SSHPASS"] = password
    cmd = [
        "sshpass", "-e", "ssh",
        "-o", "ConnectTimeout=12",
        "-o", "ServerAliveInterval=8",
        "-o", "ServerAliveCountMax=2",
        "-o", "StrictHostKeyChecking=accept-new",
        "-p", str(int(info.get("port") or 22)),
        f"{info['user']}@{info['host']}",
        remote_cmd,
    ]
    proc = subprocess.run(cmd, input=stdin_bytes, capture_output=True, timeout=timeout, env=env)
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


async def probe_host(root: Path, key: str, info: dict) -> str:
    try:
        password = _ssh_password(root, info)
    except SafeError:
        return "CONFIG_ERROR"
    remote_dir = info["dir"]
    cmd = (
        f"cd '{remote_dir}' 2>/dev/null || {{ echo NO_DIR; exit 0; }}; "
        f"if [ -f .shutdown_requested ]; then echo SHUTDOWN; exit 0; fi; "
        f"S=$(.venv/bin/python manage.py status 2>/dev/null | head -c 7); "
        f"if [ \"$S\" = \"RUNNING\" ]; then echo RUNNING; "
        f"elif [ -f .host_standby ]; then echo STANDBY; "
        f"else echo STOPPED; fi"
    )
    try:
        rc, out, _err = await asyncio.to_thread(_run_ssh_sync, info, password, cmd, timeout=18)
    except (subprocess.TimeoutExpired, OSError):
        return "UNREACHABLE"
    status = out.strip().splitlines()[-1] if out.strip() else ""
    if rc != 0 or status not in ("RUNNING", "STANDBY", "STOPPED", "SHUTDOWN", "NO_DIR"):
        return "UNREACHABLE"
    return status


async def switch_screen(root: Path, *, check_live: bool = False):
    from telegram import InlineKeyboardButton as Button, InlineKeyboardMarkup as Markup
    cfg = load_hosts(root)
    hosts = cfg.get("hosts", {})
    cur_key = current_host_key(root, cfg)
    lines = [
        "SERVER HOST SWITCHER",
        f"Current host: {current_host_label(root, cfg)}",
        "",
    ]
    rows = []
    statuses = {}
    if check_live and hosts:
        results = await asyncio.gather(*(probe_host(root, k, v) for k, v in hosts.items()))
        statuses = dict(zip(hosts.keys(), results))
    for key, info in hosts.items():
        label = str(info.get("label") or key)
        host = str(info.get("host") or "")
        tag = "ACTIVE (this host)" if key == cur_key else statuses.get(key, "configured")
        lines.append(f"- {label} ({host}): {tag}")
        if key != cur_key:
            rows.append([Button(f"Switch to {label}", callback_data=f"switch:ask:{key}")])
    if not hosts:
        lines.append("No remote hosts configured in hosts.json.")
    now = int(time.time())
    auto_on = bool(cfg.get("auto_switch_enabled", True))
    last_sync = int(cfg.get("last_sync_at") or 0)
    last_sw = int(cfg.get("last_switch_at") or 0)
    sw_sec = max(3600, int(cfg.get("auto_switch_seconds") or 172800))
    sync_txt = f"{max(0, (now - last_sync) // 3600)}h ago" if last_sync else "pending"
    next_sw_h = max(0, (last_sw + sw_sec - now) // 3600) if last_sw else (sw_sec // 3600)
    lines += [
        "",
        f"Auto-sync (24h): last {sync_txt}",
        f"Auto-switch (48h): {'ON' if auto_on else 'OFF'}" + (f" (next in ~{next_sw_h}h)" if auto_on else ""),
    ]
    rows.append([Button("Sync standby now", callback_data="switch:sync_now"),
                 Button(f"Auto-switch: {'ON' if auto_on else 'OFF'}", callback_data="switch:auto_toggle")])
    rows.append([Button("Check live status", callback_data="switch:probe"),
                 Button("Diagnostics", callback_data="diag")])
    rows.append([Button("My IDs", callback_data="myids")])
    lines.append("")
    lines.append("Switching copies the latest state, puts this server on standby, starts the target server, and only then stops this process.")
    return "\n".join(lines), Markup(rows)


async def perform_switch(root: Path, target_key: str) -> str:
    root = Path(root).resolve()
    cfg = load_hosts(root)
    hosts = cfg.get("hosts", {})
    if target_key not in hosts:
        raise SafeError("Unknown target host.")
    cur_key = current_host_key(root, cfg)
    if target_key == cur_key:
        raise SafeError("The bot is already running on this host.")
    info = hosts[target_key]
    password = _ssh_password(root, info)
    remote_dir = str(info["dir"])

    # 1. Verify target SSH + python/.venv before touching anything.
    ping_cmd = f"echo PING && test -x '{remote_dir}/.venv/bin/python' && echo VENV_OK"
    try:
        rc, out, _err = await asyncio.to_thread(_run_ssh_sync, info, password, ping_cmd, timeout=20)
    except (subprocess.TimeoutExpired, OSError) as error:
        raise SafeError(f"Target server is unreachable ({type(error).__name__}). Switch aborted.") from None
    if rc != 0 or "PING" not in out:
        raise SafeError("Target server SSH check failed. Switch aborted.")
    if "VENV_OK" not in out:
        raise SafeError("Target server .venv/bin/python is missing. Switch aborted.")

    # 2. Update active_host + timestamps in hosts.json before packing so target inherits it.
    old_active = cfg.get("active_host", "")
    old_sync = cfg.get("last_sync_at", 0)
    old_switch = cfg.get("last_switch_at", 0)
    now = int(time.time())
    cfg["active_host"] = target_key
    cfg["last_sync_at"] = now
    cfg["last_switch_at"] = now
    save_hosts(root, cfg)

    # 3. Create tar archive of current root (syncs code, config, .secret.key, accounts, sessions, hosts.json).
    with tempfile.NamedTemporaryFile(suffix=".tgz", delete=False) as tf:
        tar_path = Path(tf.name)
    try:
        tar_cmd = ["tar", "czf", str(tar_path), *SYNC_EXCLUDES, "-C", str(root), "."]
        proc = await asyncio.to_thread(subprocess.run, tar_cmd, capture_output=True, timeout=120)
        if proc.returncode != 0:
            raise SafeError("Failed to package bot files for transfer. Switch aborted.")
        tar_bytes = tar_path.read_bytes()
    except Exception:
        cfg["active_host"] = old_active
        cfg["last_sync_at"] = old_sync
        cfg["last_switch_at"] = old_switch
        save_hosts(root, cfg)
        raise
    finally:
        tar_path.unlink(missing_ok=True)

    # 4. Stream tar to staging directory on target, verify, preserve .venv, stop any stray copy, swap atomically.
    stage_cmd = (
        f"set -e; "
        f"STG='{remote_dir}.staging'; "
        f"rm -rf \"$STG\"; mkdir -p \"$STG\"; "
        f"tar xzf - -C \"$STG\"; "
        f"test -f \"$STG/config.json\" && test -f \"$STG/.secret.key\" && test -f \"$STG/bot.py\" && test -f \"$STG/manage.py\"; "
        f"if [ -d '{remote_dir}/.venv' ]; then mv '{remote_dir}/.venv' \"$STG/.venv\"; fi; "
        f"if [ -f '{remote_dir}/manage.py' ] && [ -d \"$STG/.venv\" ]; then "
        f"  (cd '{remote_dir}' && \"$STG/.venv/bin/python\" manage.py stop >/dev/null 2>&1) || true; "
        f"  OLDPID=$(tr -dc '0-9' < '{remote_dir}/bot.lock' 2>/dev/null || true); "
        f"  [ -n \"$OLDPID\" ] && kill -9 \"$OLDPID\" 2>/dev/null || true; "
        f"fi; "
        f"rm -rf '{remote_dir}.old'; "
        f"if [ -d '{remote_dir}' ]; then mv '{remote_dir}' '{remote_dir}.old'; fi; "
        f"mv \"$STG\" '{remote_dir}'; "
        f"rm -rf '{remote_dir}.old'; "
        f"rm -f '{remote_dir}/bot.lock' '{remote_dir}/.host_standby' '{remote_dir}/.shutdown_requested' "
        f"      '{remote_dir}/.heartbeat' '{remote_dir}/.otp_heartbeat'; "
        f"echo SYNC_OK"
    )
    try:
        rc, out, _err = await asyncio.to_thread(
            _run_ssh_sync, info, password, stage_cmd, stdin_bytes=tar_bytes, timeout=120)
    except (subprocess.TimeoutExpired, OSError) as error:
        cfg["active_host"] = old_active
        save_hosts(root, cfg)
        raise SafeError(f"Transfer to target failed ({type(error).__name__}). This server remains active.") from None
    if rc != 0 or "SYNC_OK" not in out:
        cfg["active_host"] = old_active
        save_hosts(root, cfg)
        raise SafeError("Target staging/verification failed. This server remains active.")

    # 5. Put THIS server into standby BEFORE starting target so watchdog will not restart us.
    standby_path = root / STANDBY_MARKER
    standby_path.write_text(f"switched_to={target_key}\n", encoding="utf-8")

    # 6. Start target server and verify RUNNING.
    start_cmd = (
        f"cd '{remote_dir}' && .venv/bin/python manage.py start >/dev/null 2>&1 && "
        f"sleep 6 && .venv/bin/python manage.py status"
    )
    try:
        rc, out, _err = await asyncio.to_thread(_run_ssh_sync, info, password, start_cmd, timeout=35)
    except (subprocess.TimeoutExpired, OSError):
        out = ""
    if "RUNNING" not in out:
        standby_path.unlink(missing_ok=True)
        cfg["active_host"] = old_active
        save_hosts(root, cfg)
        raise SafeError("Target server did not reach RUNNING state. This server stays active.")

    label = str(info.get("label") or target_key)
    return f"Switched to {label} ({info['host']}). Target is RUNNING; stopping this host now."


async def sync_standby(root: Path, target_key: str) -> str:
    """Copy latest code, config, accounts, and sessions to a standby server without starting it."""
    root = Path(root).resolve()
    cfg = load_hosts(root)
    hosts = cfg.get("hosts", {})
    if target_key not in hosts:
        raise SafeError("Unknown standby host.")
    cur_key = current_host_key(root, cfg)
    if target_key == cur_key:
        raise SafeError("Cannot sync to the currently active host.")
    info = hosts[target_key]
    password = _ssh_password(root, info)
    remote_dir = str(info["dir"])

    now = int(time.time())
    cfg["last_sync_at"] = now
    if not cfg.get("last_switch_at"):
        cfg["last_switch_at"] = now
    save_hosts(root, cfg)

    with tempfile.NamedTemporaryFile(suffix=".tgz", delete=False) as tf:
        tar_path = Path(tf.name)
    try:
        tar_cmd = ["tar", "czf", str(tar_path), *SYNC_EXCLUDES, "-C", str(root), "."]
        proc = await asyncio.to_thread(subprocess.run, tar_cmd, capture_output=True, timeout=120)
        if proc.returncode != 0:
            raise SafeError("Failed to package files for standby sync.")
        tar_bytes = tar_path.read_bytes()
    finally:
        tar_path.unlink(missing_ok=True)

    stage_cmd = (
        f"set -e; "
        f"STG='{remote_dir}.staging'; "
        f"rm -rf \"$STG\"; mkdir -p \"$STG\"; "
        f"tar xzf - -C \"$STG\"; "
        f"test -f \"$STG/config.json\" && test -f \"$STG/.secret.key\" && test -f \"$STG/bot.py\"; "
        f"if [ -d '{remote_dir}/.venv' ]; then mv '{remote_dir}/.venv' \"$STG/.venv\"; fi; "
        f"if [ -f '{remote_dir}/manage.py' ] && [ -d \"$STG/.venv\" ]; then "
        f"  (cd '{remote_dir}' && \"$STG/.venv/bin/python\" manage.py stop >/dev/null 2>&1) || true; "
        f"  OLDPID=$(tr -dc '0-9' < '{remote_dir}/bot.lock' 2>/dev/null || true); "
        f"  [ -n \"$OLDPID\" ] && kill -9 \"$OLDPID\" 2>/dev/null || true; "
        f"fi; "
        f"rm -rf '{remote_dir}.old'; "
        f"if [ -d '{remote_dir}' ]; then mv '{remote_dir}' '{remote_dir}.old'; fi; "
        f"mv \"$STG\" '{remote_dir}'; "
        f"rm -rf '{remote_dir}.old'; "
        f"rm -f '{remote_dir}/bot.lock' '{remote_dir}/.shutdown_requested' '{remote_dir}/.heartbeat' '{remote_dir}/.otp_heartbeat'; "
        f"echo 'standby_sync_from={cur_key}' > '{remote_dir}/{STANDBY_MARKER}'; "
        f"echo SYNC_STANDBY_OK"
    )
    rc, out, _err = await asyncio.to_thread(
        _run_ssh_sync, info, password, stage_cmd, stdin_bytes=tar_bytes, timeout=120)
    if rc != 0 or "SYNC_STANDBY_OK" not in out:
        raise SafeError("Standby sync failed on target.")
    label = str(info.get("label") or target_key)
    return f"Standby server {label} synced successfully."
