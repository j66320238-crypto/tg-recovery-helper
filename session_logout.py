"""One-shot, owner-authorised logout of THIS bot's own session for a profile.

`auth.logOut` ends only the calling auth key, so every other device of the
account stays logged in. The opposite operation (`reset_other_sessions`, which
logs out OTHER devices and keeps the bot session) is never used here.

The profile itself stays in the roster: only its bot session is detached, its
dead session file is removed, and its protection lock / alert state are left
exactly as they were.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time

from sessions import call_once, session_is_dead
from storage import SafeError

log = logging.getLogger(__name__)

ENV_KEY = "LOGOUT_BOT_SESSIONS"      # comma-separated profile keys, read once per boot
STATE_KEY = "bot_session_logouts"    # controller state: {key: {attempts, done, at, error}}
PROFILE_KEY = "bot_session_logout_at"
MAX_ATTEMPTS = 3


async def logout_bot_session(account) -> dict:
    """Log out the bot's own session of one profile and detach it locally.

    Returns {"file_removed": bool, "shared_file_kept": bool}. A session Telegram
    already refuses (dead key) is finalised the same way without a new request.
    """
    sessions = account.sessions
    async with account.engine.lock:
        try:
            adapter = await asyncio.wait_for(sessions.ensure(), 90)
        except Exception as error:
            if not session_is_dead(error):
                raise
            adapter = None  # Telegram already refuses this key: nothing left to log out.
        if adapter is not None:
            client = getattr(adapter, "client", None)
            library = getattr(adapter, "library", "")
            if client is None or library not in ("telethon", "pyrogram"):
                raise SafeError("This profile has no live session client to log out.")
            try:
                if library == "telethon":
                    from telethon import functions
                    await call_once(adapter, client, functions.auth.LogOutRequest())
                else:
                    from pyrogram import raw
                    await call_once(adapter, client.invoke, raw.functions.auth.LogOut())
            except Exception as error:
                if not session_is_dead(error):
                    raise
                # The key is already dead (e.g. the first attempt timed out after
                # Telegram accepted it): the session is logged out.
            await sessions._drop_cached()
        data = account.store.reload()
        name = str(data.get("session_name") or "")
        removed = False
        shared = name.startswith("@local/")
        if name and not shared:
            try:
                path = sessions.checked_path(name)
            except SafeError:
                path = None
            if path is not None:
                try:
                    path.unlink()
                    removed = True
                except OSError:
                    log.warning("Logged-out session file could not be removed; it stays detached")
        account.store.update(session_name="", library="", **{PROFILE_KEY: int(time.time())})
    return {"file_removed": removed, "shared_file_kept": shared}


async def run_one_shot_logouts(rt) -> None:
    """Run the owner-authorised logout once per profile key, before any worker starts.

    Every attempt is recorded in the controller state, so the same env value on
    a later boot can never log the same profile out again.
    """
    raw = os.environ.get(ENV_KEY, "")
    keys = [item.strip() for item in raw.split(",") if item.strip()]
    if not keys:
        return
    store = rt.store
    for key in keys:
        record = store.reload().get(STATE_KEY)
        record = dict(record) if isinstance(record, dict) else {}
        entry = record.get(key)
        entry = dict(entry) if isinstance(entry, dict) else {}
        if entry.get("done") or int(entry.get("attempts") or 0) >= MAX_ATTEMPTS:
            log.info("One-shot bot-session logout already handled for one profile; skipped")
            continue
        attempts = int(entry.get("attempts") or 0) + 1
        detail = ""
        try:
            account = rt.registry.get(key)
            await asyncio.wait_for(logout_bot_session(account), 150)
        except Exception as error:
            detail = type(error).__name__
            log.warning("One-shot bot-session logout failed (%s); attempt %d of %d",
                        detail, attempts, MAX_ATTEMPTS)
        record[key] = {"attempts": attempts, "done": not detail, "at": int(time.time()), "error": detail}
        store.update(**{STATE_KEY: record})
        if not detail:
            log.info("Bot session logged out for one profile; other devices were not touched")
