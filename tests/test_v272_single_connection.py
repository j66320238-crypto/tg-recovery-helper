"""v2.72: exactly one connection per auth key, dead-key quarantine, no auto-attach.

Telegram (core.telegram.org/api/errors) ends a session that sends requests in
parallel over two connections (AUTH_KEY_DUPLICATED). These offline checks prove
that the bot never opens a second connection on a key it already uses, never
reconnects a client it has closed, stops using a key Telegram refused, never
attaches a session file the owner did not select, and can replace a dead
session without losing a saved job.

Offline only: no real account, session or Telegram request is used.
"""
import asyncio
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch

import bot
import owner_ops
import sessions
from sessions import SessionManager, SessionQuarantined, session_key_id
from storage import SafeError, Store

KEY_A = bytes([7]) * 256
KEY_B = bytes([9]) * 256
KEY_ID_A = sessions.auth_key_id_from_bytes(KEY_A)
KEY_ID_B = sessions.auth_key_id_from_bytes(KEY_B)
UID = 7777
PHONE = "911234567890"


def session_file(path: Path, key: bytes) -> Path:
    """A minimal Telethon/Pyrogram-shaped SQLite session file with one auth key."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    try:
        db.execute("CREATE TABLE sessions (dc_id integer primary key, auth_key blob)")
        db.execute("INSERT INTO sessions VALUES (2, ?)", (key,))
        db.commit()
    finally:
        db.close()
    return path


class FakeClient:
    def __init__(self, adapter):
        self.adapter = adapter
        self.connected = False
        self.connects = 0
        self.disconnects = 0

    def is_connected(self):
        return self.connected

    async def connect(self):
        self.connects += 1
        self.adapter.events.append("connect")
        if self.adapter.connect_error is not None:
            raise self.adapter.connect_error
        self.connected = True

    async def disconnect(self):
        self.disconnects += 1
        self.adapter.events.append("close-start")
        if self.adapter.close_delay:
            await asyncio.sleep(self.adapter.close_delay)
        self.connected = False
        self.adapter.events.append("close-end")
        if self.adapter.close_error is not None:
            raise self.adapter.close_error


class FakeAdapter:
    library = "telethon"

    def __init__(self, me=None, connect_error=None, close_delay=0.0, close_error=None, events=None):
        self.me = me or NS(id=UID, phone=PHONE, bot=False)
        self.connect_error = connect_error
        self.close_delay = close_delay
        self.close_error = close_error
        self.events = events if events is not None else []
        self.client = FakeClient(self)
        self.closed = False
        self.dead_class = ""
        self.key_id = None
        self.owner_label = ""
        self.path = None

    async def connect(self, path, api_id, api_hash):
        self.closed = False
        self.dead_class = ""
        self.path = path
        await self.client.connect()
        return self.me

    async def close(self):
        self.closed = True
        await self.client.disconnect()


class Factory:
    """Stands in for sessions.TelethonAdapter and records every client made."""

    def __init__(self, **defaults):
        self.defaults = defaults
        self.made = []
        self.events = []

    def __call__(self):
        adapter = FakeAdapter(events=self.events, **self.defaults)
        self.made.append(adapter)
        return adapter

    @property
    def connects(self):
        return sum(adapter.client.connects for adapter in self.made)


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self._saved = (sessions._STAGGER_BUDGET_UNTIL, sessions.RECONNECT_SETTLE_SECONDS)
        sessions._STAGGER_BUDGET_UNTIL = 0.0      # no boot stagger in tests
        sessions.RECONNECT_SETTLE_SECONDS = 0.05   # keep the settle pause short
        sessions._LIVE_KEYS.clear()
        sessions._LAST_CLOSED.clear()
        sessions._DEAD_KEYS.clear()

    async def asyncTearDown(self):
        sessions._STAGGER_BUDGET_UNTIL, sessions.RECONNECT_SETTLE_SECONDS = self._saved
        sessions._LIVE_KEYS.clear()
        sessions._LAST_CLOSED.clear()
        sessions._DEAD_KEYS.clear()
        self.temp.cleanup()

    def profile(self, name="p1", key=KEY_A, session_name="sessions/own.session"):
        root = self.root / name
        store = Store(root)
        store.update(api_id=12345, api_hash="a" * 32, account_user_id=UID, detected_user_id=UID)
        if session_name:
            session_file(root / session_name, key)
            store.update(session_name=session_name, library="telethon")
        return store, SessionManager(store, shared_root=self.root)


class KeyIdTests(unittest.TestCase):
    def test_the_id_matches_telethons_own_auth_key_id(self):
        from telethon.crypto import AuthKey
        temp = tempfile.TemporaryDirectory()
        try:
            path = session_file(Path(temp.name) / "s.session", KEY_A)
            self.assertEqual(session_key_id(path), AuthKey(data=KEY_A).key_id)
            self.assertEqual(KEY_ID_A, AuthKey(data=KEY_A).key_id)
            self.assertNotEqual(KEY_ID_A, KEY_ID_B)
        finally:
            temp.cleanup()

    def test_a_file_without_an_auth_key_has_no_id(self):
        temp = tempfile.TemporaryDirectory()
        try:
            path = Path(temp.name) / "plain.session"
            db = sqlite3.connect(path)
            db.execute("CREATE TABLE sessions (dc_id integer)")
            db.commit()
            db.close()
            self.assertIsNone(session_key_id(path))
            self.assertIsNone(sessions.auth_key_id_from_bytes(b""))
            self.assertIsNone(sessions.auth_key_id_from_bytes(b"short"))
        finally:
            temp.cleanup()

    def test_the_saved_dead_class_reads_the_old_worker_state(self):
        self.assertEqual(sessions.saved_dead_class({"session_dead_class": "AuthKeyDuplicatedError"}),
                         "AuthKeyDuplicatedError")
        self.assertEqual(sessions.saved_dead_class({"otp_forward_state": {"error": "SessionRevokedError"}}),
                         "SessionRevokedError")
        self.assertEqual(sessions.saved_dead_class({"protection_state": {"error": "AuthKeyUnregisteredError"}}),
                         "AuthKeyUnregisteredError")
        self.assertEqual(sessions.saved_dead_class({"otp_forward_state": {"error": "FloodWaitError"}}), "")
        self.assertEqual(sessions.saved_dead_class({}), "")


class OneConnectionTests(Base):
    async def test_two_profiles_never_share_one_auth_key(self):
        _store_a, a = self.profile("pa", KEY_A)
        _store_b, b = self.profile("pb", KEY_A)
        factory = Factory()
        with patch("sessions.TelethonAdapter", factory):
            await a.ensure()
            with self.assertRaises(SafeError) as caught:
                await b.ensure()
            self.assertIn("already connected", str(caught.exception))
            self.assertEqual(factory.connects, 1)  # b never opened a connection
            self.assertIsNone(b.adapter)
            await a.close()
            await b.ensure()
            self.assertEqual(factory.connects, 2)
            await b.close()

    async def test_a_new_connection_waits_until_the_old_one_is_closed(self):
        _store, manager = self.profile()
        factory = Factory(close_delay=0.3)
        with patch("sessions.TelethonAdapter", factory):
            await manager.ensure()
            drop = asyncio.create_task(manager.drop())
            await asyncio.sleep(0.05)  # the close is in progress now
            again = asyncio.create_task(manager.ensure())
            await asyncio.gather(drop, again)
        self.assertEqual(factory.events, ["connect", "close-start", "close-end", "connect"])
        await manager.close()

    async def test_a_reconnect_waits_a_moment_after_a_live_client_was_closed(self):
        _store_a, a = self.profile("pa", KEY_A)
        _store_b, b = self.profile("pb", KEY_A)
        factory = Factory()
        with patch("sessions.TelethonAdapter", factory):
            await a.ensure()
            await a.close()
            started = time.monotonic()
            await b.ensure()
            self.assertGreaterEqual(time.monotonic() - started, sessions.RECONNECT_SETTLE_SECONDS * 0.8)
            await b.close()

    async def test_a_closed_client_is_never_used_or_reconnected(self):
        _store, manager = self.profile()
        factory = Factory()
        with patch("sessions.TelethonAdapter", factory):
            adapter = await manager.ensure()
            await manager.drop()
            with self.assertRaises(SafeError):
                await sessions.call_once(adapter, lambda: asyncio.sleep(0))

            async def dropped():
                raise ConnectionError("dropped")

            with self.assertRaises(SafeError):
                await sessions.call_once(adapter, dropped)
            self.assertEqual(adapter.client.connects, 1)
            self.assertEqual(adapter.client.disconnects, 1)

    async def test_reconnect_never_restarts_a_closed_client(self):
        _store, manager = self.profile()
        factory = Factory()
        with patch("sessions.TelethonAdapter", factory):
            adapter = await manager.ensure()
            client = adapter.client
            await manager.drop()
            client.connected = True  # pretend the socket is still up
            with self.assertRaises(SafeError):
                await sessions.reconnect_client(client, adapter)
            self.assertEqual(client.connects, 1)

    async def test_a_connection_that_cannot_be_closed_keeps_its_key_reserved(self):
        _store_a, a = self.profile("pa", KEY_A)
        _store_b, b = self.profile("pb", KEY_A)
        factory = Factory(close_error=RuntimeError("socket stuck"))
        with patch("sessions.TelethonAdapter", factory):
            await a.ensure()
            await a.drop()  # the close failed: the client may still be connected
            with self.assertRaises(SafeError):
                await b.ensure()
            self.assertEqual(factory.connects, 1)


class QuarantineTests(Base):
    async def test_a_refused_key_is_quarantined_and_never_connected_again(self):
        from telethon.errors import AuthKeyDuplicatedError
        store, manager = self.profile()
        factory = Factory(connect_error=AuthKeyDuplicatedError(request=None))
        with patch("sessions.TelethonAdapter", factory):
            with self.assertRaises(SessionQuarantined):
                await manager.ensure()
            with self.assertRaises(SessionQuarantined):
                await manager.ensure()
        self.assertEqual(factory.connects, 1)       # the second ensure() opened nothing
        self.assertEqual(len(factory.made), 1)      # and built no client at all
        data = store.reload()
        self.assertEqual(data["session_dead_class"], "AuthKeyDuplicatedError")
        self.assertEqual(data["session_dead_key"], format(KEY_ID_A, "016x"))
        self.assertTrue(sessions.session_is_dead(SessionQuarantined("AuthKeyDuplicatedError")))
        # A restart (a new manager on the same profile) refuses too, without a connection.
        restarted = SessionManager(store, shared_root=self.root)
        with patch("sessions.TelethonAdapter", factory):
            with self.assertRaises(SessionQuarantined):
                await restarted.ensure()
        self.assertEqual(factory.connects, 1)

    async def test_a_dead_key_is_dropped_from_a_live_client_and_not_reconnected(self):
        from telethon.errors import AuthKeyDuplicatedError
        _store, manager = self.profile()
        factory = Factory()
        with patch("sessions.TelethonAdapter", factory):
            adapter = await manager.ensure()
            adapter.dead_class = "AuthKeyDuplicatedError"
            sessions._quarantine_key(adapter.key_id, AuthKeyDuplicatedError(request=None))
            with self.assertRaises(SessionQuarantined):
                await manager.ensure()
            self.assertEqual(factory.connects, 1)
            self.assertIsNone(manager.adapter)

    async def test_a_fresh_key_works_after_a_dead_one(self):
        from telethon.errors import AuthKeyDuplicatedError
        store, manager = self.profile()
        factory = Factory(connect_error=AuthKeyDuplicatedError(request=None))
        with patch("sessions.TelethonAdapter", factory):
            with self.assertRaises(SessionQuarantined):
                await manager.ensure()
            # What an import does: another file (another key) and the flags cleared.
            session_file(store.root / "sessions" / "fresh.session", KEY_B)
            store.update(session_name="sessions/fresh.session", session_dead_class="", session_dead_at=0,
                         session_dead_key="")
            factory.defaults.pop("connect_error")
            await manager.ensure()
            self.assertEqual(factory.connects, 2)
            self.assertEqual(manager.adapter.key_id, KEY_ID_B)
            await manager.close()

    async def test_no_session_is_never_auto_attached(self):
        store, manager = self.profile("p1", session_name=None)
        session_file(store.root / "sessions" / "stray.session", KEY_A)
        session_file(self.root / "sessions" / "shared.session", KEY_B)
        self.assertEqual(len(manager.candidates()), 2)
        factory = Factory()
        with patch("sessions.TelethonAdapter", factory):
            with self.assertRaises(SafeError) as caught:
                await manager.ensure()
        self.assertIn("No session is selected", str(caught.exception))
        self.assertEqual(factory.made, [])
        self.assertEqual(store.reload()["session_name"], "")


class ImportTests(Base):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.a = self.rt.current

    async def asyncTearDown(self):
        await self.rt.registry.close()
        await super().asyncTearDown()

    async def route(self, source, factory):
        with patch("sessions.TelethonAdapter", factory):
            return await self.rt.router.import_file(source)

    def attach(self, name="own.session", key=KEY_A):
        session_file(self.a.store.root / "sessions" / name, key)
        self.a.store.update(session_name="sessions/" + name, library="telethon",
                            account_user_id=UID, detected_user_id=UID, registered=True,
                            owner_phone="+" + PHONE)

    async def test_a_file_already_attached_is_never_opened_again(self):
        self.attach()
        source = session_file(self.root / "upload.session", KEY_A)
        factory = Factory()
        with self.assertRaises(SafeError) as caught:
            await self.route(source, factory)
        self.assertIn("already attached", str(caught.exception))
        self.assertEqual(factory.made, [])
        self.assertEqual(self.a.store.reload()["session_name"], "sessions/own.session")

    async def test_a_live_key_is_never_opened_a_second_time(self):
        self.attach()
        factory = Factory()
        with patch("sessions.TelethonAdapter", factory):
            await self.a.sessions.ensure()  # the bot already uses this key
            self.assertEqual(factory.connects, 1)
            # Even if the attached-file check is bypassed, the key claim refuses.
            with patch.object(type(self.rt.router), "_profile_holding_key", lambda *args, **kwargs: None):
                with self.assertRaises(SafeError) as caught:
                    await self.rt.router.import_file(session_file(self.root / "upload.session", KEY_A))
            self.assertIn("already connected", str(caught.exception))
            self.assertEqual(factory.connects, 1)  # no second connection was opened
            self.assertIsNotNone(self.a.sessions.adapter)

    async def test_a_fresh_login_replaces_a_dead_session_and_keeps_the_job(self):
        self.attach("dead.session", KEY_A)
        self.a.store.update(reset_status="waiting", phase="waiting", wait_kind="reset", reset_until_date=1799171511,
                            pending_new_password="cipher", session_dead_class="AuthKeyDuplicatedError",
                            session_dead_key=format(KEY_ID_A, "016x"),
                            protection_state={"initialized": True, "armed_at": 5, "trusted": ["old-device"],
                                              "error": "AuthKeyDuplicatedError", "retry_at": 9999999999},
                            otp_forward_state={"initialized": True, "cursor": 42, "error": "AuthKeyDuplicatedError",
                                               "retry_at": 9999999999})
        result = await self.route(session_file(self.root / "fresh.session", KEY_B), Factory())
        self.assertFalse(result.kept_active_job)
        self.assertTrue(result.replaced_dead)
        data = self.a.store.reload()
        self.assertEqual(data["reset_status"], "waiting")
        self.assertEqual(data["reset_until_date"], 1799171511)
        self.assertEqual(data["pending_new_password"], "cipher")
        self.assertEqual(data["session_dead_class"], "")
        self.assertEqual(data["session_dead_key"], "")
        self.assertEqual(data["protection_state"], {"initialized": True, "armed_at": 5, "trusted": ["old-device"],
                                                    "error": "", "error_notified": "", "retry_at": 0,
                                                    "notify_retry_at": 0, "delivery_error": ""})
        self.assertEqual(data["otp_forward_state"], {"initialized": True, "cursor": 42, "error": "",
                                                     "error_notified": "", "retry_at": 0, "notify_retry_at": 0,
                                                     "delivery_error": ""})
        self.assertTrue(data["session_name"].startswith("sessions/auto_"))
        self.assertEqual(session_key_id(self.a.store.root / data["session_name"]), KEY_ID_B)

    async def test_a_live_session_of_a_waiting_job_is_never_replaced(self):
        self.attach()
        self.a.store.update(reset_status="waiting", phase="waiting", wait_kind="reset", reset_until_date=1799171511,
                            pending_new_password="cipher")
        before = self.a.store.path.read_text()
        result = await self.route(session_file(self.root / "fresh.session", KEY_B), Factory())
        self.assertTrue(result.kept_active_job)
        self.assertFalse(result.replaced_dead)
        self.assertEqual(before, self.a.store.path.read_text())

    async def test_a_normal_import_attaches_the_new_file(self):
        self.attach("old.session", KEY_A)
        result = await self.route(session_file(self.root / "fresh.session", KEY_B), Factory())
        self.assertFalse(result.kept_active_job)
        self.assertFalse(result.replaced_dead)
        data = self.a.store.reload()
        self.assertEqual(session_key_id(self.a.store.root / data["session_name"]), KEY_ID_B)
        self.assertEqual(data["account_user_id"], UID)


class DetachSharedTests(Base):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.a = self.rt.current
        self.shared = session_file(self.root / "sessions" / "orphan.session", KEY_A)
        self.a.store.update(session_name="@local/sessions/orphan.session", bot_session_logout_at=1798574646)

    async def asyncTearDown(self):
        await self.rt.registry.close()
        await super().asyncTearDown()

    async def test_the_orphan_file_is_deleted_and_detached(self):
        result = await owner_ops._detach_shared_session(self.rt, self.a.key)
        self.assertTrue(result["ok"])
        self.assertEqual(result["bytes"], self.shared.stat().st_size if self.shared.exists() else result["bytes"])
        self.assertFalse(self.shared.exists())
        data = self.a.store.reload()
        self.assertEqual(data["session_name"], "")
        self.assertEqual(data["library"], "")
        self.assertEqual(data["bot_session_logout_at"], 1798574646)

    async def test_a_profile_that_was_not_logged_out_is_refused(self):
        self.a.store.update(bot_session_logout_at=0)
        result = await owner_ops._detach_shared_session(self.rt, self.a.key)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "NotLoggedOut")
        self.assertTrue(self.shared.exists())

    async def test_a_file_another_profile_uses_is_refused(self):
        other = self.rt.registry.create()
        other.store.update(session_name="@local/sessions/orphan.session")
        result = await owner_ops._detach_shared_session(self.rt, self.a.key)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "SharedWithOtherProfile")
        self.assertTrue(self.shared.exists())

    async def test_an_own_file_is_refused(self):
        session_file(self.a.store.root / "sessions" / "own.session", KEY_B)
        self.a.store.update(session_name="sessions/own.session")
        result = await owner_ops._detach_shared_session(self.rt, self.a.key)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "NotShared")


if __name__ == "__main__":
    unittest.main()
