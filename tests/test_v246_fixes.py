"""v2.46 fixes: verified deletion, Telegram-kept notices, legacy dialog#d58a08c6.

1. tlcompat: Telegram still sends dialog#d58a08c6; Telethon 1.46 cannot decode
   it, so a whole getDialogs / getPeerDialogs response failed and an account's
   forwarder paused on a readable chat.
2. TelethonAdapter: official-service reads address the explicit peer first.
3. TelethonAdapter: delete_service_messages / delete_target_messages return
   Telegram's OWN deleted count, and purge_* removes what a plain delete leaves
   behind (a "history cleared" marker) and reports what Telegram refuses.
4. OtpForwarder: the service-chat sweep also removes this account's own
   leftovers, remembers notices Telegram refuses to delete, reports them once
   and stops hammering them.
5. OtpForwarder: a probe window where NOTHING parses is a failed read, not N
   undecodable messages.
6. classify_service_text: "Incomplete login attempt" is not an OTP.

Offline and synthetic: no login code is requested, no live account is touched.
"""
from __future__ import annotations

import asyncio
import json
import struct
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import bot
import otp_forward
import tlcompat
from otp_forward import STATE_KEY, OtpForwarder, forward_state
from security_alerts import SERVICE_USER_ID, ServiceEvent, classify_service_text
from sessions import TelethonAdapter
from storage import SafeError, Store

SENTINEL = "SYNTHETIC-PRIVATE-BODY Login code: 983761 https://example.invalid/secret-login"


class TypeNotFoundError(Exception):
    def __init__(self, constructor_id=0xd58a08c6):
        super().__init__("unknown type")
        self.invalid_constructor_id = constructor_id


# --------------------------------------------------------------------------- 1
class LegacyDialogTests(unittest.TestCase):
    def legacy_bytes(self, flags=1 | 2 | 4 | 8 | 16 | 32 | 64):
        from telethon.tl.types import DraftMessageEmpty, PeerNotifySettings, PeerUser
        parts = [
            struct.pack("<I", 0xd58a08c6),
            struct.pack("<I", flags),
            PeerUser(777000)._bytes(),
            struct.pack("<iiiiii", 45762, 45760, 0, 2, 1, 3),
            PeerNotifySettings()._bytes(),
        ]
        if flags & 1:
            parts.append(struct.pack("<i", 99))            # pts
        if flags & 2:
            parts.append(DraftMessageEmpty()._bytes())     # draft
        if flags & 16:
            parts.append(struct.pack("<i", 0))             # folder_id
        if flags & 32:
            parts.append(struct.pack("<i", 86400))         # ttl_period
        return b"".join(parts)

    def test_legacy_constructor_is_registered_exactly_once(self):
        from telethon.tl.alltlobjects import tlobjects
        self.assertIn(0xd58a08c6, tlobjects)
        self.assertEqual(tlobjects[0xd58a08c6].CONSTRUCTOR_ID, 0xd58a08c6)
        self.assertFalse(tlcompat.install(), "install() must be idempotent")

    def test_without_the_shim_the_same_bytes_are_undecodable(self):
        from telethon.errors import TypeNotFoundError as TelethonTypeNotFound
        from telethon.extensions.binaryreader import BinaryReader
        from telethon.tl.alltlobjects import tlobjects
        saved = tlobjects.pop(0xd58a08c6)
        try:
            with self.assertRaises(TelethonTypeNotFound) as caught:
                BinaryReader(self.legacy_bytes()).tgread_object()
            self.assertEqual(caught.exception.invalid_constructor_id, 0xd58a08c6)
        finally:
            tlobjects[0xd58a08c6] = saved

    def test_legacy_layout_is_parsed_to_the_last_byte(self):
        from telethon.extensions.binaryreader import BinaryReader
        reader = BinaryReader(self.legacy_bytes())
        dialog = reader.tgread_object()
        self.assertEqual(type(dialog).__name__, "Dialog")
        self.assertEqual(dialog.peer.user_id, 777000)
        self.assertEqual(dialog.top_message, 45762)
        self.assertEqual(dialog.read_inbox_max_id, 45760)
        self.assertEqual(dialog.unread_count, 2)
        self.assertEqual(dialog.unread_mentions_count, 1)
        self.assertEqual(dialog.unread_reactions_count, 3)
        self.assertEqual(dialog.unread_poll_votes_count, 0)
        self.assertEqual(dialog.pts, 99)
        self.assertEqual(dialog.folder_id, 0)
        self.assertEqual(dialog.ttl_period, 86400)
        self.assertTrue(dialog.pinned and dialog.unread_mark and dialog.view_forum_as_messages)
        self.assertEqual(reader.read(), b"", "the legacy layout must consume every byte")

    def test_optional_fields_absent(self):
        from telethon.extensions.binaryreader import BinaryReader
        reader = BinaryReader(self.legacy_bytes(flags=0))
        dialog = reader.tgread_object()
        self.assertEqual(dialog.top_message, 45762)
        self.assertIsNone(dialog.pts)
        self.assertIsNone(dialog.draft)
        self.assertIsNone(dialog.folder_id)
        self.assertIsNone(dialog.ttl_period)
        self.assertFalse(dialog.pinned)
        self.assertEqual(reader.read(), b"")


# --------------------------------------------------------------------------- 2+3
class FakeClient:
    """Minimal Telethon client stand-in for the delete / read paths."""

    def __init__(self, survivors=(), foreign=False, delete_count=None, history_removes=True,
                 window=None, lie_on_batch=False):
        self.survivors = set(survivors)   # ids deleteMessages does NOT remove
        self.foreign = foreign            # the other side has a message <= max id
        self.delete_count = delete_count
        self.history_removes = history_removes
        self.window = window              # explicit history rows, newest first
        self.lie_on_batch = lie_on_batch  # multi-id getMessages answers "empty"
        self.calls = []

    def _row(self, mid):
        return NS(id=mid, out=not self.foreign)

    async def delete_messages(self, peer, ids):
        self.calls.append(("delete", list(ids)))
        return NS(pts_count=len(ids) if self.delete_count is None else self.delete_count)

    async def get_messages(self, peer, ids=None, limit=None, **kwargs):
        self.calls.append(("get", ids, limit))
        if ids is not None:
            if isinstance(ids, (list, tuple)):
                if self.lie_on_batch:
                    return [None for _ in ids]
                return [self._row(i) if i in self.survivors else None for i in ids]
            return self._row(ids) if ids in self.survivors else None
        if self.window is not None:
            return [self._row(i) for i in self.window]
        newest = max(self.survivors) if self.survivors else 1
        return [self._row(newest)]

    async def get_input_entity(self, name):
        self.calls.append(("resolve", name))
        return NS(user_id=6612195926, access_hash=1)

    async def __call__(self, request):
        self.calls.append(("deleteHistory", getattr(request, "max_id", None),
                           getattr(request, "revoke", None), getattr(request, "just_clear", None)))
        if self.history_removes:
            self.survivors.clear()
        return NS(pts=1, pts_count=1 if self.history_removes else 0, offset=0)


class PurgeAdapterTests(unittest.IsolatedAsyncioTestCase):
    async def test_delete_service_messages_returns_telegrams_own_count(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(delete_count=0)
        self.assertEqual(await adapter.delete_service_messages([70]), 0,
                         "Telegram answers 0 without an error when it refuses")

    async def test_delete_target_messages_returns_telegrams_own_count(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(delete_count=2)
        self.assertEqual(await adapter.delete_target_messages("@tgidsel", [51, 52]), 2)

    async def test_clean_delete_never_calls_delete_history(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient()
        self.assertEqual(await adapter.purge_service_messages([70, 71]), [])
        self.assertEqual([c for c in adapter.client.calls if c[0] == "deleteHistory"], [])

    async def test_marker_left_behind_is_removed_for_both_sides(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(survivors={71})
        self.assertEqual(await adapter.purge_service_messages([70, 71]), [])
        history = [c for c in adapter.client.calls if c[0] == "deleteHistory"]
        self.assertEqual(history, [("deleteHistory", 71, True, False)])

    async def test_refused_notices_are_reported_not_guessed(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(survivors={70}, history_removes=False)
        self.assertEqual(await adapter.purge_service_messages([70]), [70])
        self.assertIn(("deleteHistory", 70, True, False), adapter.client.calls)

    async def test_target_purge_never_wipes_what_the_other_side_wrote(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(survivors={51}, foreign=True)
        self.assertEqual(await adapter.purge_target_messages("@tgidsel", [51]), [51])
        self.assertEqual([c for c in adapter.client.calls if c[0] == "deleteHistory"], [])

    async def test_target_purge_removes_its_own_marker(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(survivors={51}, foreign=False)
        self.assertEqual(await adapter.purge_target_messages("@tgidsel", [51]), [])
        self.assertIn(("deleteHistory", 51, True, False), adapter.client.calls)

    async def test_a_multi_id_read_that_lies_is_never_trusted(self):
        # Live on the 777000 chat: getMessages with a LIST of ids answered
        # "empty" for ids a single-id read still returned. Presence must come
        # from the chat's own history, or a refused delete looks clean.
        adapter = TelethonAdapter()
        adapter.client = FakeClient(survivors={70}, lie_on_batch=True)
        self.assertEqual(await adapter.purge_service_messages([70]), [])
        self.assertEqual([c for c in adapter.client.calls if c[0] == "deleteHistory"],
                         [("deleteHistory", 70, True, False)],
                         "the marker Telegram left behind was still removed")
        self.assertFalse([c for c in adapter.client.calls
                          if c[0] == "get" and isinstance(c[1], (list, tuple))],
                         "no presence check may depend on a multi-id read")

    async def test_ids_below_the_history_window_are_verified_one_by_one(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(survivors={70}, window=[80, 75])
        self.assertEqual(await adapter.purge_service_messages([70]), [])
        self.assertIn(("get", 70, None), adapter.client.calls)
        self.assertEqual([c for c in adapter.client.calls if c[0] == "deleteHistory"],
                         [("deleteHistory", 70, True, False)])

    async def test_id_inside_the_window_that_history_does_not_show_is_gone(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(window=[80, 75, 72])
        self.assertEqual(await adapter.purge_service_messages([73, 74]), [])
        self.assertNotIn(("get", 73, None), adapter.client.calls)
        self.assertNotIn(("get", 74, None), adapter.client.calls)
        self.assertEqual([c for c in adapter.client.calls if c[0] == "deleteHistory"], [])

    async def test_queued_message_below_blocks_the_history_wipe(self):
        # deleteHistory takes EVERYTHING up to max_id, including a queued id
        # that was not forwarded yet - so the history step must be skipped.
        adapter = TelethonAdapter()
        adapter.client = FakeClient(survivors={71})
        self.assertEqual(await adapter.purge_service_messages([70, 71], protect=[70]), [71])
        self.assertEqual([c for c in adapter.client.calls if c[0] == "deleteHistory"], [])

    async def test_queued_message_above_does_not_block(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(survivors={71})
        self.assertEqual(await adapter.purge_service_messages([70, 71], protect=[72]), [])
        self.assertEqual([c for c in adapter.client.calls if c[0] == "deleteHistory"],
                         [("deleteHistory", 71, True, False)])

    async def test_service_read_falls_back_only_for_peer_addressing_errors(self):
        adapter = TelethonAdapter()
        adapter.client = NS(get_messages=AsyncMock(side_effect=[ValueError("cache"), []]))
        self.assertEqual(await adapter.service_messages(), [])
        self.assertEqual(adapter.client.get_messages.await_count, 2)
        adapter.client = NS(get_messages=AsyncMock(side_effect=TypeNotFoundError()))
        with self.assertRaises(TypeNotFoundError):
            await adapter.service_messages()
        self.assertEqual(adapter.client.get_messages.await_count, 1,
                         "an undecodable object is never retried with another peer form")


# --------------------------------------------------------------------------- 4
class PurgeHistory:
    """Adapter fake whose purge honours a refuse-list."""

    def __init__(self, events=(), refuse=()):
        self.events = list(events)
        self.refuse = set(refuse)
        self.purged = []
        self.protect = []
        self.forwarded = []

    async def service_messages(self, offset_id=0, limit=50):
        return sorted((e for e in self.events if not offset_id or e.message_id < offset_id),
                      key=lambda e: e.message_id, reverse=True)[:limit]

    async def purge_service_messages(self, ids, protect=()):
        ids = list(ids)
        self.purged.append(ids)
        self.protect.append(sorted(int(i) for i in protect))
        left = [i for i in ids if i in self.refuse]
        gone = set(ids) - set(left)
        self.events = [e for e in self.events if e.message_id not in gone]
        return left

    async def forward_service_messages(self, target, message_ids):
        self.forwarded.append((target, list(message_ids)))
        return [900000 + int(m) for m in message_ids]

    async def mute_service_chat(self):
        return True

    async def archive_service_chat(self):
        return True


class SweepKeptTests(unittest.IsolatedAsyncioTestCase):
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
                            session_name="sessions/fake.session", service_chat_quieted=True)
        self.history = PurgeHistory()
        self.a.sessions.me = NS(id=7777)
        self.a.sessions.ensure = AsyncMock(return_value=self.history)
        self.forwarder = OtpForwarder(self.rt.registry, self.controller, clock=lambda: self.now[0])
        self.app = NS(bot=NS(send_message=AsyncMock()))
        # v2.47: the sweep only deletes what a completed forward check has seen
        # (id <= cursor), so these leftovers sit below a cursor of 80.
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 80}})

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def state(self):
        return forward_state(self.a.store.reload())

    async def test_sweep_also_removes_this_accounts_own_leftovers(self):
        # The "history cleared" marker Telegram leaves when a delete empties the
        # chat is an OUTGOING message; it used to survive every sweep.
        self.history.events = [ServiceEvent(70, self.now[0] - 300, "message", True),
                               ServiceEvent(71, self.now[0] - 300, "otp", False)]
        await self.forwarder._sweep_service_chat(self.a)
        self.assertEqual(self.history.purged, [[71, 70]])
        self.assertEqual(self.state()["kept"], [])

    async def test_queued_and_fresh_arrivals_are_never_purged(self):
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 80, "pending": [70]}})
        self.history.events = [ServiceEvent(70, self.now[0] - 300, "otp", False),
                               ServiceEvent(71, self.now[0] - 10, "otp", False),
                               ServiceEvent(72, self.now[0] - 300, "otp", False)]
        await self.forwarder._sweep_service_chat(self.a)
        self.assertEqual(self.history.purged, [[72]])
        self.assertEqual(self.history.protect, [[70]],
                         "the queued id must survive a history wipe of a higher leftover")

    async def test_refused_notices_are_remembered_and_not_hammered(self):
        self.history.events = [ServiceEvent(70, self.now[0] - 300, "message", False)]
        self.history.refuse = {70}
        with self.assertLogs("otp_forward", level="WARNING"):
            await self.forwarder._sweep_service_chat(self.a)
        self.assertEqual(self.state()["kept"], [70])
        self.now[0] += 61
        await self.forwarder._sweep_service_chat(self.a)
        self.assertEqual(self.history.purged, [[70]], "a refused id is not retried every minute")

    async def test_kept_notices_get_one_quiet_retry_a_day(self):
        self.history.events = [ServiceEvent(70, self.now[0] - 300, "message", False)]
        self.history.refuse = {70}
        await self.forwarder._sweep_service_chat(self.a)
        self.history.refuse = set()
        self.now[0] += self.forwarder.KEPT_RETRY_AFTER + 61
        await self.forwarder._sweep_service_chat(self.a)
        self.assertEqual(self.history.purged, [[70], [70]])
        self.assertEqual(self.history.events, [])
        self.assertEqual(self.state()["kept"], [70], "the record stays until the next refusal")

    async def test_owner_is_told_once_about_kept_notices(self):
        self.history.events = [ServiceEvent(70, self.now[0] - 300, "message", False)]
        self.history.refuse = {70}
        await self.forwarder.flush_account(self.a, self.app)
        notice = self.app.bot.send_message.await_args.args[1]
        self.assertIn("does not allow deleting", notice)
        self.assertIn("70", notice)
        self.assertNotIn(SENTINEL, notice)
        self.assertEqual(self.state()["kept_notified"], [70])
        self.app.bot.send_message.reset_mock()
        self.now[0] += 61
        await self.forwarder.flush_account(self.a, self.app)
        self.app.bot.send_message.assert_not_awaited()

    async def test_forwarded_source_message_goes_through_the_verified_purge(self):
        self.history.events = [ServiceEvent(51, self.now[0], "otp", False)]
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 50, "pending": [51]}})
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51])])
        self.assertIn([51], self.history.purged)


# --------------------------------------------------------------------------- 5
class ProbeHistory:
    def __init__(self, events=(), poison=(), probe_error=None):
        self.events = list(events)
        self.poison = set(poison)
        self.probe_error = probe_error
        self.top = 0
        self.probed = []

    async def service_messages(self, offset_id=0, limit=50):
        if self.poison or self.probe_error:
            raise TypeNotFoundError()
        return sorted(self.events, key=lambda e: e.message_id, reverse=True)[:limit]

    async def top_service_message_id(self):
        return self.top

    async def service_message_by_id(self, mid):
        self.probed.append(mid)
        if self.probe_error:
            raise self.probe_error
        if mid in self.poison:
            raise TypeNotFoundError()
        return next((e for e in self.events if e.message_id == mid), None)


class ProbeWindowTests(unittest.IsolatedAsyncioTestCase):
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
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 50}})

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def state(self):
        return forward_state(self.a.store.reload())

    async def test_window_where_nothing_parses_stays_deferred(self):
        probe = ProbeHistory([ServiceEvent(51, self.now[0], "otp"), ServiceEvent(52, self.now[0], "otp")],
                             poison={51, 52})
        probe.top = 52
        self.a.sessions.ensure.return_value = probe
        otp_forward._repeat_log.clear()  # the defer log is repeat-suppressed for 15 minutes
        with self.assertLogs("otp_forward", level="WARNING"):
            await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["error"], "TypeNotFoundError")
        self.assertEqual(self.state()["unreadable"], [], "a failed read is not N bad messages")
        self.assertEqual(self.state()["pending"], [])
        self.assertEqual(probe.probed, [51, 52])

    async def test_one_bad_message_among_readable_ones_is_still_quarantined(self):
        probe = ProbeHistory([ServiceEvent(51, self.now[0], "otp"), ServiceEvent(52, self.now[0], "otp")],
                             poison={52})
        probe.top = 52
        self.a.sessions.ensure.return_value = probe
        await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["unreadable"], [52])
        self.assertEqual(self.state()["pending"], [51])
        self.assertEqual(self.state()["error"], "")


# --------------------------------------------------------------------------- 6
class ClassifyTests(unittest.TestCase):
    def test_real_codes_are_otps(self):
        for text in ("Login code: 12345. Do not give this code to anyone, even if they say "
                     "they are from Telegram!",
                     "Your Telegram code: 12345",
                     "Your password reset code: 482913",
                     "رمز تسجيل الدخول: 12345",
                     "Код для входа: 12345",
                     "Código de inicio de sesión: 12345",
                     "Anmeldecode: 12345",
                     "登录验证码：12345",
                     "लॉगिन कोड: 12345"):
            with self.subTest(text=text[:24]):
                self.assertEqual(classify_service_text(text), "otp")

    def test_security_notices_are_not_otps(self):
        for text in ("Incomplete login attempt. Dear X, Telegram blocked an attempt to log into "
                     "your account from a new device on 09/12/2026 at 04:38:31 UTC. "
                     "Please don't share login codes with others, because they allow anyone "
                     "to log in to your account and access your chats.",
                     "Two-Step Verification settings changed. Dear X, your Two-Step Verification "
                     "password and/or email was changed on 06/12/2026 at 09:28:47 UTC.",
                     "Passkey removed. Dear X, a passkey was removed from your account on "
                     "03/12/2026 at 12:56:00 UTC.",
                     "Login code: please contact support",  # no code after the words
                     ""):
            with self.subTest(text=text[:24]):
                self.assertEqual(classify_service_text(text), "message")

    def test_body_never_leaves_the_classifier(self):
        self.assertNotIn("983761", repr(classify_service_text(SENTINEL)))


# --------------------------------------------------------------------------- log
class DedupePerAccountTests(unittest.TestCase):
    def test_same_template_different_account_is_not_dropped(self):
        import logging
        template = "Service-chat sweep: Telegram kept %s official notice(s) in place for %s"
        f = bot._DedupeFilter()
        a = logging.LogRecord("otp_forward", logging.WARNING, "p", 1, template,
                              (9, "379120cb3d2d"), None)
        b = logging.LogRecord("otp_forward", logging.WARNING, "p", 1, template,
                              (3, "79b07933176b"), None)
        c = logging.LogRecord("otp_forward", logging.WARNING, "p", 1, template,
                              (9, "379120cb3d2d"), None)
        self.assertTrue(f.filter(a))
        self.assertTrue(f.filter(b), "a second account's warning is a different event")
        self.assertFalse(f.filter(c), "the same rendered line is still suppressed")

    def test_map_stays_bounded(self):
        import logging
        f = bot._DedupeFilter()
        for i in range(f.MAX_KEYS + 5):
            f.filter(logging.LogRecord("x", logging.WARNING, "p", 1, "line %s", (i,), None))
        self.assertLessEqual(len(f._last), f.MAX_KEYS)


# --------------------------------------------------------------------------- reset display
class ResetDisplayTests(unittest.TestCase):
    """v2.46.2: a saved reset job in Telegram's eligibility cooldown must not
    look like 'nothing is scheduled' on the dashboard."""

    def _root(self, cfg):
        root = Path(tempfile.mkdtemp())
        (root / "accounts" / "acct1").mkdir(parents=True)
        (root / "config.json").write_text(json.dumps({"profiles": ["acct1"]}), encoding="utf-8")
        base = {"label": "Account 9", "otp_forward_state": {"pending": [], "forwarded": 7},
                "protection_state": {"initialized": True, "other_devices": 0,
                                     "last_check": int(time.time())}}
        base.update(cfg)
        (root / "accounts" / "acct1" / "config.json").write_text(json.dumps(base), encoding="utf-8")
        return root

    def _render(self, cfg):
        import render_entry
        root = self._root(cfg)
        old = render_entry.ROOT
        render_entry.ROOT = root
        try:
            return render_entry._dashboard_html()
        finally:
            render_entry.ROOT = old

    def test_cooldown_job_is_not_shown_as_idle(self):
        html = self._render({"reset_status": "waiting", "phase": "cooldown", "wait_kind": "cooldown",
                             "retry_at": int(time.time()) + 3 * 86400, "reset_until_date": 0})
        self.assertIn("RESET COOLDOWN", html)
        self.assertNotIn(">IDLE<", html)
        self.assertIn("Reset cooldown (Telegram)", html)
        self.assertIn("2d ", html)

    def test_running_done_and_idle_are_unchanged(self):
        self.assertIn("RESET RUNNING", self._render(
            {"reset_status": "waiting", "phase": "waiting", "wait_kind": "reset",
             "reset_until_date": int(time.time()) + 3600}))
        self.assertIn("SAFE", self._render({"reset_status": "done", "phase": "done"}))
        self.assertIn(">IDLE<", self._render({"reset_status": "", "phase": ""}))

    def test_expired_cooldown_is_not_promised_as_a_countdown(self):
        html = self._render({"reset_status": "waiting", "phase": "cooldown", "wait_kind": "cooldown",
                             "retry_at": int(time.time()) - 60, "reset_until_date": 0})
        self.assertNotIn("RESET COOLDOWN", html)

    def test_status_payload_exposes_reset_deadlines_and_error_class_only(self):
        import render_entry
        root = self._root({"reset_status": "waiting", "phase": "cooldown", "wait_kind": "cooldown",
                           "retry_at": 123, "reset_until_date": 0, "last_error_code": "FloodWaitError",
                           "pending_new_password": "SECRET", "owner_phone": "+919699014190"})
        old = render_entry.ROOT
        render_entry.ROOT = root
        try:
            payload = render_entry._safe_status_payload()
        finally:
            render_entry.ROOT = old
        acc = payload["accounts"][0]
        self.assertEqual((acc["reset_wait_kind"], acc["reset_retry_at"], acc["reset_until"],
                          acc["reset_error"]), ("cooldown", 123, 0, "FloodWaitError"))
        self.assertNotIn("SECRET", json.dumps(payload))
        self.assertNotIn("919699014190", json.dumps(payload))


# --------------------------------------------------------------------------- state
class StateTests(unittest.TestCase):
    def test_kept_fields_round_trip(self):
        state = forward_state({STATE_KEY: {"kept": [70, 70, 71], "kept_at": 5, "kept_notified": [70]}})
        self.assertEqual((state["kept"], state["kept_at"], state["kept_notified"]), ([70, 71], 5, [70]))

    def test_kept_fields_are_validated(self):
        for bad in ({"kept": ["x"]}, {"kept": list(range(60))}, {"kept": "70"},
                    {"kept_at": "soon"}, {"kept_notified": [0]}, {"kept_notified": {70}}):
            with self.subTest(bad=bad), self.assertRaises(SafeError):
                forward_state({STATE_KEY: bad})

    def test_body_or_text_fields_are_still_rejected(self):
        for field in ("body", "text", "code", "url", "media", "text_hash"):
            with self.subTest(field=field), self.assertRaises(SafeError):
                forward_state({STATE_KEY: {field: SENTINEL}})


# --------------------------------------------------------------------------- target chain
class TargetCleanupOrderTests(unittest.IsolatedAsyncioTestCase):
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
                            session_name="sessions/fake.session", service_chat_quieted=True,
                            target_chat_quieted=True)
        self.calls = []

        class History(PurgeHistory):
            async def purge_target_messages(inner, username, ids, protect=()):
                self.calls.append(("purge", list(ids)))
                return []

            async def delete_target_chat(inner, username):
                self.calls.append(("remove_chat", username))
                return True

        self.history = History([ServiceEvent(51, self.now[0], "otp", False)])
        self.a.sessions.me = NS(id=7777)
        self.a.sessions.ensure = AsyncMock(return_value=self.history)
        self.forwarder = OtpForwarder(self.rt.registry, self.controller, clock=lambda: self.now[0])
        self.forwarder.DELETE_AFTER = 0
        self.forwarder.RETRY_DELAY = 0
        self.app = NS(bot=NS(send_message=AsyncMock()))
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 50, "pending": [51]}})

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    async def test_copies_are_purged_before_the_chat_is_removed(self):
        await self.forwarder.flush_account(self.a, self.app)
        if self.forwarder._delete_tasks:
            await asyncio.gather(*list(self.forwarder._delete_tasks))
        self.assertEqual(self.calls, [("purge", [900051]), ("remove_chat", "@tgidsel")],
                         "a removed dialog hides whatever the other side still has")


if __name__ == "__main__":
    unittest.main()
