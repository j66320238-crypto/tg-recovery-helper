"""v2.55 forwarding follow-ups: nothing stays stuck behind one unknown object.

1. OtpForwarder: a completed, healthy read clears the "last undecodable object"
   note, so the status screen stops showing a type ID that is long gone. A read
   or forward that still fails with TypeNotFoundError keeps it.
2. TelethonAdapter: the delete read-back no longer fails as a whole when ONE
   message in the chat cannot be decoded; the wanted ids are verified one by
   one and an id that cannot be read counts as still present.
3. Add ID: a number that lives on another data centre is followed there. With
   request_retries=1 Telethon switches the DC but does not resend the request,
   so the login used to end on a bare "Telegram refused this step".

Offline and synthetic: no live account, bot token, login code or session.
"""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import add_id
import bot
import otp_forward
from otp_forward import STATE_KEY, OtpForwarder, forward_state
from security_alerts import ServiceEvent
from sessions import TelethonAdapter
from storage import SafeError, Store

PHONE = "+919876543210"


class TypeNotFoundError(Exception):
    def __init__(self, constructor_id=0x9815CEC8):
        super().__init__("unknown type")
        self.invalid_constructor_id = constructor_id


class PhoneMigrateError(Exception):
    def __init__(self, new_dc):
        super().__init__("phone migrated")
        self.new_dc = new_dc


# --------------------------------------------------------------------------- 1
class ProbeHistory:
    def __init__(self, events=(), poison=()):
        self.events = list(events)
        self.poison = set(poison)
        self.top = 0
        self.probed = []

    async def service_messages(self, offset_id=0, limit=50):
        if self.poison:
            raise TypeNotFoundError()
        return sorted(self.events, key=lambda e: e.message_id, reverse=True)[:limit]

    async def top_service_message_id(self):
        return self.top

    async def service_message_by_id(self, mid):
        self.probed.append(mid)
        if mid in self.poison:
            raise TypeNotFoundError()
        return next((e for e in self.events if e.message_id == mid), None)


class UnknownTypeClearedTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.now = [1800000000]
        self.a.store.update(account_user_id=7777, detected_user_id=7777, registered=True,
                            owner_phone="+911234567890", library="telethon",
                            session_name="sessions/fake.session")
        self.a.sessions.me = NS(id=7777)
        self.a.sessions.ensure = AsyncMock()
        self.forwarder = OtpForwarder(self.rt.registry, self.controller, clock=lambda: self.now[0])

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def state(self):
        return forward_state(self.a.store.reload())

    async def test_healthy_read_clears_a_stale_undecodable_object(self):
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 50,
                                           "unknown_type": "0x38116ee0", "unknown_type_at": 1797000000}})
        probe = ProbeHistory([ServiceEvent(51, self.now[0], "otp")])
        probe.top = 51
        self.a.sessions.ensure.return_value = probe
        await self.forwarder.poll_account(self.a)
        state = self.state()
        self.assertEqual(state["pending"], [51])
        self.assertEqual(state["unknown_type"], "")
        self.assertEqual(state["unknown_type_at"], 0)

    async def test_a_read_that_still_fails_keeps_it(self):
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 50,
                                           "unknown_type": "0x9815cec8", "unknown_type_at": 1797000000}})
        probe = ProbeHistory([ServiceEvent(51, self.now[0], "otp"), ServiceEvent(52, self.now[0], "otp")],
                             poison={51, 52})
        probe.top = 52
        self.a.sessions.ensure.return_value = probe
        otp_forward._repeat_log.clear()  # the defer log is repeat-suppressed for 15 minutes
        with self.assertLogs("otp_forward", level="WARNING"):
            await self.forwarder.poll_account(self.a)
        state = self.state()
        self.assertEqual(state["error"], "TypeNotFoundError")
        self.assertEqual(state["unknown_type"], "0x9815cec8")

    def test_an_open_forward_decode_failure_keeps_it(self):
        state = forward_state({STATE_KEY: {"error": "TypeNotFoundError",
                                           "error_notified": "TypeNotFoundError",
                                           "unknown_type": "0x9815cec8", "unknown_type_at": 7}})
        OtpForwarder._clear_unknown_type(state)
        self.assertEqual(state["unknown_type"], "0x9815cec8")
        self.assertEqual(state["unknown_type_at"], 7)

    def test_an_open_delivery_decode_failure_keeps_it(self):
        state = forward_state({STATE_KEY: {"delivery_error": "TypeNotFoundError",
                                           "unknown_type": "0x38116ee0", "unknown_type_at": 7}})
        OtpForwarder._clear_unknown_type(state)
        self.assertEqual(state["unknown_type"], "0x38116ee0")


# --------------------------------------------------------------------------- 2
class MessageEmpty:
    def __init__(self, mid):
        self.id = mid


class UndecodableWindowClient:
    """The newest message in the chat cannot be decoded, so the paged read
    fails as a whole. A single-id read of the wanted ids still works, except
    for the ids Telegram has actually removed (None) or that cannot be read."""

    def __init__(self, *, present=(), gone=(), undecodable=(), window_error=None):
        self.present = set(present)
        self.gone = set(gone)
        self.undecodable = set(undecodable)
        self.window_error = window_error
        self.calls = []

    async def get_messages(self, peer, ids=None, limit=None, **kwargs):
        self.calls.append((ids, limit))
        if ids is None:
            if self.window_error is not None:
                raise self.window_error
            raise TypeNotFoundError()
        if ids in self.undecodable:
            raise TypeNotFoundError()
        if ids in self.present:
            return NS(id=ids, out=True)
        if ids in self.gone:
            return MessageEmpty(ids)  # what Telegram returns for a removed id
        return None


class PresenceFallbackTests(unittest.IsolatedAsyncioTestCase):
    async def test_one_undecodable_message_does_not_block_the_read_back(self):
        adapter = TelethonAdapter()
        adapter.client = UndecodableWindowClient(present={70}, gone={71}, undecodable={72})
        left = await adapter._ids_still_present("peer", [70, 71, 72])
        self.assertEqual(left, [70, 72],
                         "an id that cannot be read is never assumed deleted")
        self.assertEqual([c for c in adapter.client.calls if c[0] is None], [(None, 100)])

    async def test_any_other_window_error_is_not_swallowed(self):
        adapter = TelethonAdapter()
        adapter.client = UndecodableWindowClient(window_error=RuntimeError("boom"))
        with self.assertRaises(RuntimeError):
            await adapter._ids_still_present("peer", [70])

    async def test_a_failing_single_id_read_is_reported_as_present(self):
        adapter = TelethonAdapter()
        adapter.client = UndecodableWindowClient(undecodable={70, 71})
        self.assertEqual(await adapter._ids_still_present("peer", [70, 71]), [70, 71])


# --------------------------------------------------------------------------- 3
class MigratingClient:
    """Telethon stand-in: the first call answers with a DC migration the way
    Telethon does with request_retries=1 (switch, then a bare ValueError)."""

    def __init__(self, *, direct=False, failures=1, error=None):
        self.session = NS(dc_id=2)
        self.direct = direct
        self.failures = failures
        self.error = error
        self.connected = False
        self.switched = []
        self.sent = []

    async def connect(self):
        self.connected = True

    def is_connected(self):
        return self.connected

    async def disconnect(self):
        self.connected = False

    async def _switch_dc(self, new_dc):
        self.switched.append(int(new_dc))
        self.session.dc_id = int(new_dc)
        self.connected = True

    async def send_code_request(self, phone):
        self.sent.append(phone)
        if self.error is not None:
            raise self.error
        if self.failures:
            self.failures -= 1
            if self.direct:
                raise PhoneMigrateError(4)
            self.session.dc_id = 4  # what _switch_dc(4) did before the ValueError
            raise ValueError("Request was unsuccessful 1 time(s)")
        return NS(phone_code_hash="HASH")


class AddIdMigrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.service = self.rt.add_id

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    async def start(self, client):
        with patch.object(add_id, "_new_client", lambda *args, **kwargs: client):
            return await self.service.start(PHONE)

    async def test_code_request_is_resent_after_telethon_switched_dc(self):
        client = MigratingClient()
        pending = await self.start(client)
        self.assertEqual(client.sent, [PHONE, PHONE])
        self.assertEqual(pending.code_hash, "HASH")
        self.assertEqual(self.service.pending, pending)

    async def test_a_direct_migrate_error_switches_dc_and_retries(self):
        client = MigratingClient(direct=True)
        pending = await self.start(client)
        self.assertEqual(client.switched, [4])
        self.assertEqual(client.sent, [PHONE, PHONE])
        self.assertEqual(pending.code_hash, "HASH")

    async def test_a_second_failure_is_not_retried_again(self):
        client = MigratingClient(failures=2)
        with self.assertRaises(SafeError):
            await self.start(client)
        self.assertEqual(client.sent, [PHONE, PHONE])
        self.assertIsNone(self.service.pending)

    async def test_an_ordinary_error_is_never_retried(self):
        client = MigratingClient(error=RuntimeError("secret detail"))
        with self.assertRaises(SafeError) as caught:
            await self.start(client)
        self.assertEqual(client.sent, [PHONE])
        self.assertNotIn("secret detail", str(caught.exception))

    async def test_request_helper_follows_a_moved_dc_once(self):
        client = MigratingClient()
        calls = []

        async def call():
            calls.append(1)
            if len(calls) == 1:
                client.session.dc_id = 4
                raise ValueError("Request was unsuccessful 1 time(s)")
            return "done"

        self.assertEqual(await add_id._request(client, call, 5), "done")
        self.assertEqual(len(calls), 2)

    async def test_request_helper_ignores_a_value_error_without_a_dc_move(self):
        client = MigratingClient()
        calls = []

        async def call():
            calls.append(1)
            raise ValueError("Request was unsuccessful 1 time(s)")

        with self.assertRaises(ValueError):
            await add_id._request(client, call, 5)
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
