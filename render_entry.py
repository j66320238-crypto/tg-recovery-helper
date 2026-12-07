"""Render Web Service entrypoint: binds $PORT, bootstraps state once, and runs bot.py."""
from __future__ import annotations

import hmac
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

CODE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ["BOT_DATA_DIR"]).resolve() if os.environ.get("BOT_DATA_DIR") else CODE_DIR
ROOT = DATA_DIR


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


def _file_age(path: Path) -> int | None:
    try:
        return max(0, int(time.time() - path.stat().st_mtime))
    except OSError:
        return None


def _safe_status_payload() -> dict:
    payload: dict = {
        "ok": True,
        "host": "render",
        "heartbeat_age_s": _file_age(ROOT / ".heartbeat"),
        "otp_heartbeat_age_s": _file_age(ROOT / ".otp_heartbeat"),
        "accounts": [],
    }
    try:
        ctrl = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
        payload["backup_last_at"] = int(ctrl.get("backup_last_at") or 0)
        payload["backup_last_kb"] = int(ctrl.get("backup_last_kb") or 0)
        payload["backup_last_error"] = str(ctrl.get("backup_last_error") or "")
        for key in ctrl.get("profiles") or []:
            cfg = ROOT / "accounts" / str(key) / "config.json"
            if not cfg.is_file():
                continue
            d = json.loads(cfg.read_text(encoding="utf-8"))
            st = d.get("otp_forward_state") or {}
            payload["accounts"].append({
                "key": str(key),
                "label": str(d.get("label") or ""),
                "reset_status": str(d.get("reset_status") or ""),
                "phase": str(d.get("phase") or ""),
                "lock": bool(d.get("protection_lock_enabled", True)),
                "fwd_enabled": bool(d.get("otp_forward_enabled", True)),
                "fwd_error": str(st.get("error") or ""),
                "fwd_pending": len(st.get("pending") or []),
                "fwd_total": int(st.get("forwarded") or 0),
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

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/health", "/healthz"):
            self._send_json(200, {
                "ok": True,
                "heartbeat_age_s": _file_age(ROOT / ".heartbeat"),
                "otp_heartbeat_age_s": _file_age(ROOT / ".otp_heartbeat"),
            })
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
            self._send_json(200, _safe_status_payload())
            return
        self._send_json(404, {"error": "not_found"})


def main() -> int:
    port = int(os.environ.get("PORT", "10000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _sync_code_to_data_dir()
    _bootstrap_from_ssh()
    # Clean stale lock/heartbeats before starting bot.py.
    for stale in ("bot.lock", ".host_standby", ".shutdown_requested"):
        (DATA_DIR / stale).unlink(missing_ok=True)
    proc = subprocess.run([sys.executable, "-u", str(DATA_DIR / "bot.py")], cwd=str(DATA_DIR))
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
