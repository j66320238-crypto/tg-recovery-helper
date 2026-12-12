"""v2.49 fixes: the legacy Telegram response envelopes Telethon 1.46 cannot decode.

1. tlcompat: on 12 Dec 2026 Acc23's OTP-forward history read failed with
   ``TypeNotFoundError unknown_type=0x3a54685e``. That is
   ``messages.messagesSlice#3a54685e`` (layer 210) - the response ENVELOPE
   Telegram still sends for some replies, not one bad message - so reading the
   window one ID at a time could not isolate it and the account's forwarder
   stayed deferred. The shim now also decodes
   ``messages.messagesSlice#762b263d`` and ``messages.messages#8c718e87``
   (layer 215) and ``dialog#a8edd0f5`` (layer 149).
2. OtpForwarder: a deferral remembers the EXACT undecodable type ID and when
   it was seen, so the private status shows it (the log tail masks digits).
3. /api/status carries those two fields.

Offline and synthetic: no login code is requested, no live account is touched.
"""
from __future__ import annotations

import itertools
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import bot
import tlcompat
from otp_forward import STATE_KEY, OtpForwarder, forward_state
from security_alerts import ServiceEvent
from storage import SafeError, Store

SLICE_L210 = 0x3A54685E   # messages.messagesSlice#3a54685e - the Acc23 failure
SLICE_L215 = 0x762B263D   # messages.messagesSlice#762b263d
MESSAGES_L215 = 0x8C718E87  # messages.messages#8c718e87
DIALOG_L223 = 0xD58A08C6  # dialog#d58a08c6 (v2.46)
DIALOG_L149 = 0xA8EDD0F5  # dialog#a8edd0f5
VECTOR_ID = 0x1CB5C415


class TypeNotFoundError(Exception):
    """Like telethon's TypeNotFoundError: ONLY the 4-byte type ID, no content."""

    def __init__(self, constructor_id=SLICE_L210):
        super().__init__("unknown type")
        self.invalid_constructor_id = constructor_id


def vec(items) -> bytes:
    return struct.pack("<Ii", VECTOR_ID, len(items)) + b"".join(item._bytes() for item in items)


def slice_bytes(constructor, flags=0, count=43, next_rate=0, offset_id_offset=0, search_flood=None,
                messages=(), chats=(), users=()) -> bytes:
    parts = [struct.pack("<I", constructor), struct.pack("<Ii", flags, count)]
    if flags & 1:
        parts.append(struct.pack("<i", next_rate))
    if flags & 4:
        parts.append(struct.pack("<i", offset_id_offset))
    if flags & 8:
        parts.append(search_flood._bytes())
    parts += [vec(messages), vec(chats), vec(users)]
    return b"".join(parts)


def messages_bytes(constructor, messages=(), chats=(), users=()) -> bytes:
    return struct.pack("<I", constructor) + vec(messages) + vec(chats) + vec(users)


def dialog_bytes(constructor, flags=1 | 2 | 4 | 8 | 16 | 32 | 64) -> bytes:
    from telethon.tl.types import DraftMessageEmpty, PeerNotifySettings, PeerUser
    parts = [
        struct.pack("<I", constructor),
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


def sample_messages():
    from telethon.tl.types import MessageEmpty, PeerUser
    return [MessageEmpty(101, PeerUser(777000)), MessageEmpty(102, PeerUser(777000))]


def sample_chats():
    from telethon.tl.types import ChatEmpty
    return [ChatEmpty(777000)]


def sample_users():
    from telethon.tl.types import UserEmpty
    return [UserEmpty(6796442068)]


# --------------------------------------------------------------------------- 1
class SignatureTests(unittest.TestCase):
    def test_every_signature_hashes_to_its_constructor_id(self):
        for legacy_id, signature in tlcompat.SIGNATURES.items():
            with self.subTest(hex(legacy_id)):
                self.assertEqual(zlib.crc32(signature.encode()) & 0xFFFFFFFF, legacy_id,
                                 "a constructor ID is the CRC32 of its canonical signature")
                self.assertNotIn("<", signature, "canonical form writes 'Vector X'")
                self.assertNotIn("?true", signature,
                                 "canonical form leaves out conditional true fields")

    def test_exactly_the_verified_constructors(self):
        self.assertEqual(set(tlcompat.SIGNATURES),
                         {SLICE_L210, SLICE_L215, MESSAGES_L215, DIALOG_L223, DIALOG_L149})
        self.assertEqual(set(tlcompat.NAMES), set(tlcompat.SIGNATURES))
        self.assertEqual(tlcompat.LEGACY_DIALOG_ID, DIALOG_L223)
        self.assertEqual(tlcompat.NAMES[SLICE_L210], "messages.messagesSlice#3a54685e")


class LegacyEnvelopeTests(unittest.TestCase):
    def samples(self) -> dict:
        from telethon.tl.types import SearchPostsFlood
        return {
            SLICE_L210: slice_bytes(SLICE_L210, messages=sample_messages(), chats=sample_chats(),
                                    users=sample_users()),
            SLICE_L215: slice_bytes(SLICE_L215, flags=8,
                                    search_flood=SearchPostsFlood(total_daily=1, remains=2, stars_amount=3)),
            MESSAGES_L215: messages_bytes(MESSAGES_L215, messages=sample_messages(),
                                          chats=sample_chats(), users=sample_users()),
            DIALOG_L223: dialog_bytes(DIALOG_L223),
            DIALOG_L149: dialog_bytes(DIALOG_L149),
        }

    def test_all_are_registered_exactly_once(self):
        from telethon.tl.alltlobjects import tlobjects
        for legacy_id in tlcompat.SIGNATURES:
            with self.subTest(hex(legacy_id)):
                self.assertIn(legacy_id, tlobjects)
                self.assertEqual(tlobjects[legacy_id].CONSTRUCTOR_ID, legacy_id)
        self.assertFalse(tlcompat.install(), "install() must be idempotent")
        self.assertEqual(tlcompat.registered(), sorted(tlcompat.SIGNATURES))
        self.assertIn("messages.messagesSlice#3a54685e", tlcompat.summary())
        self.assertIn("dialog#d58a08c6", tlcompat.summary())

    def test_without_the_shim_the_same_bytes_are_undecodable(self):
        from telethon.errors import TypeNotFoundError as TelethonTypeNotFound
        from telethon.extensions.binaryreader import BinaryReader
        from telethon.tl.alltlobjects import tlobjects
        for legacy_id, payload in self.samples().items():
            with self.subTest(hex(legacy_id)):
                saved = tlobjects.pop(legacy_id)
                try:
                    with self.assertRaises(TelethonTypeNotFound) as caught:
                        BinaryReader(payload).tgread_object()
                    self.assertEqual(caught.exception.invalid_constructor_id, legacy_id)
                finally:
                    tlobjects[legacy_id] = saved

    def test_layer210_slice_is_parsed_to_the_last_byte(self):
        from telethon.extensions.binaryreader import BinaryReader
        reader = BinaryReader(slice_bytes(
            SLICE_L210, flags=1 | 2 | 4, count=43, next_rate=5, offset_id_offset=7,
            messages=sample_messages(), chats=sample_chats(), users=sample_users()))
        result = reader.tgread_object()
        self.assertEqual(type(result).__name__, "MessagesSlice")
        self.assertEqual(result.count, 43)
        self.assertEqual(result.next_rate, 5)
        self.assertEqual(result.offset_id_offset, 7)
        self.assertTrue(result.inexact)
        self.assertIsNone(result.search_flood)
        self.assertEqual(result.topics, [])
        self.assertEqual([m.id for m in result.messages], [101, 102])
        self.assertEqual([c.id for c in result.chats], [777000])
        self.assertEqual([u.id for u in result.users], [6796442068])
        self.assertEqual(reader.read(), b"", "the legacy layout must consume every byte")

    def test_layer210_slice_optional_fields_absent(self):
        from telethon.extensions.binaryreader import BinaryReader
        reader = BinaryReader(slice_bytes(SLICE_L210, flags=0, count=0))
        result = reader.tgread_object()
        self.assertEqual(result.count, 0)
        self.assertIsNone(result.next_rate)
        self.assertIsNone(result.offset_id_offset)
        self.assertFalse(result.inexact)
        self.assertEqual((result.messages, result.chats, result.users, result.topics), ([], [], [], []))
        self.assertEqual(reader.read(), b"")

    def test_layer215_slice_reads_search_flood(self):
        from telethon.extensions.binaryreader import BinaryReader
        from telethon.tl.types import SearchPostsFlood
        reader = BinaryReader(slice_bytes(
            SLICE_L215, flags=1 | 4 | 8, count=2, next_rate=9, offset_id_offset=3,
            search_flood=SearchPostsFlood(total_daily=1, remains=2, stars_amount=3),
            messages=sample_messages()))
        result = reader.tgread_object()
        self.assertEqual(type(result).__name__, "MessagesSlice")
        self.assertEqual((result.count, result.next_rate, result.offset_id_offset), (2, 9, 3))
        self.assertFalse(result.inexact)
        self.assertEqual(result.search_flood.total_daily, 1)
        self.assertEqual(result.search_flood.remains, 2)
        self.assertEqual(result.search_flood.stars_amount, 3)
        self.assertEqual([m.id for m in result.messages], [101, 102])
        self.assertEqual(reader.read(), b"")

    def test_layer215_messages_is_parsed_to_the_last_byte(self):
        from telethon.extensions.binaryreader import BinaryReader
        reader = BinaryReader(messages_bytes(MESSAGES_L215, messages=sample_messages(),
                                             chats=sample_chats(), users=sample_users()))
        result = reader.tgread_object()
        self.assertEqual(type(result).__name__, "Messages")
        self.assertEqual([m.id for m in result.messages], [101, 102])
        self.assertEqual([c.id for c in result.chats], [777000])
        self.assertEqual([u.id for u in result.users], [6796442068])
        self.assertEqual(result.topics, [])
        self.assertEqual(reader.read(), b"")

    def test_layer149_dialog_is_parsed_to_the_last_byte(self):
        from telethon.extensions.binaryreader import BinaryReader
        reader = BinaryReader(dialog_bytes(DIALOG_L149))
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
        self.assertTrue(dialog.pinned and dialog.unread_mark)
        self.assertFalse(dialog.view_forum_as_messages, "layer 149 has no such bit")
        self.assertEqual(reader.read(), b"")

    def test_telethon_read_paths_accept_the_legacy_slice(self):
        # What client.get_messages() does with a reply: total count, entities
        # from users + chats, then the messages - and it is NOT "not modified".
        from telethon.extensions.binaryreader import BinaryReader
        from telethon.tl import types
        result = BinaryReader(slice_bytes(SLICE_L210, count=43, messages=sample_messages(),
                                          chats=sample_chats(), users=sample_users())).tgread_object()
        self.assertIsInstance(result, types.messages.MessagesSlice)
        self.assertFalse(isinstance(result, types.messages.MessagesNotModified))
        self.assertEqual(getattr(result, "count", len(result.messages)), 43)
        entities = {x.id for x in itertools.chain(result.users, result.chats)}
        self.assertEqual(entities, {777000, 6796442068})
        self.assertEqual([m.id for m in result.messages], [101, 102])


# --------------------------------------------------------------------------- 2
class PlainHistory:
    def __init__(self, events):
        self.events = list(events)

    async def service_messages(self, offset_id=0, limit=50):
        return sorted((e for e in self.events if not offset_id or e.message_id < offset_id),
                      key=lambda e: e.message_id, reverse=True)[:limit]


class EnvelopeHistory(PlainHistory):
    """The paged read fails the way a legacy envelope does; single reads parse."""

    async def service_messages(self, offset_id=0, limit=50):
        raise TypeNotFoundError(SLICE_L210)

    async def top_service_message_id(self):
        return max((e.message_id for e in self.events), default=0)

    async def service_message_by_id(self, mid):
        return next((e for e in self.events if e.message_id == mid), None)


class UnknownTypeStateTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.now = [1800000000]
        self.forwarder = OtpForwarder(self.rt.registry, self.controller, clock=lambda: self.now[0])

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def state(self):
        return forward_state(self.a.store.reload())

    def attach(self, adapter, uid=7777):
        self.a.store.update(account_user_id=uid, detected_user_id=uid, registered=True,
                            owner_phone="+911234567890", library="telethon",
                            session_name="sessions/fake.session")
        self.a.sessions.me = NS(id=uid)
        self.a.sessions.ensure = AsyncMock(return_value=adapter)

    async def test_deferral_records_the_exact_unknown_type_id(self):
        await self.forwarder._defer(self.a, TypeNotFoundError(SLICE_L210))
        st = self.state()
        self.assertEqual(st["error"], "TypeNotFoundError")
        self.assertEqual(st["unknown_type"], "0x3a54685e")
        self.assertEqual(st["unknown_type_at"], self.now[0])
        self.assertGreater(st["retry_at"], self.now[0])

    async def test_other_errors_never_touch_the_recorded_type(self):
        await self.forwarder._defer(self.a, TypeNotFoundError(SLICE_L210))
        self.now[0] += 60
        await self.forwarder._defer(self.a, TimeoutError())
        st = self.state()
        self.assertEqual(st["error"], "TimeoutError")
        self.assertEqual(st["unknown_type"], "0x3a54685e")   # kept for diagnosis
        self.assertEqual(st["unknown_type_at"], self.now[0] - 60)

    async def test_a_new_unknown_type_replaces_the_old_one(self):
        await self.forwarder._defer(self.a, TypeNotFoundError(SLICE_L210))
        self.now[0] += 60
        await self.forwarder._defer(self.a, TypeNotFoundError(DIALOG_L223))
        st = self.state()
        self.assertEqual(st["unknown_type"], "0xd58a08c6")
        self.assertEqual(st["unknown_type_at"], self.now[0])

    async def test_a_failed_envelope_read_records_the_type_and_stays_deferred(self):
        base = [ServiceEvent(50, self.now[0] - 600, "message")]
        self.attach(PlainHistory(base))
        await self.forwarder.poll_account(self.a)            # baseline: cursor = 50
        self.assertEqual(self.state()["cursor"], 50)
        self.attach(EnvelopeHistory(base + [ServiceEvent(51, self.now[0], "otp", False)]))
        await self.forwarder.poll_account(self.a)
        st = self.state()
        self.assertEqual(st["error"], "TypeNotFoundError")
        self.assertEqual(st["unknown_type"], "0x3a54685e")
        self.assertEqual(st["unknown_type_at"], self.now[0])
        self.assertEqual(st["unreadable"], [])               # not one bad message
        self.assertEqual(st["pending"], [])                  # nothing guessed, nothing lost
        self.assertGreater(st["retry_at"], self.now[0])


class StateValidationTests(unittest.TestCase):
    def test_defaults_are_empty(self):
        st = forward_state({})
        self.assertEqual(st["unknown_type"], "")
        self.assertEqual(st["unknown_type_at"], 0)

    def test_accepts_the_recorded_pair(self):
        st = forward_state({STATE_KEY: {"unknown_type": "0x3a54685e", "unknown_type_at": 5}})
        self.assertEqual(st["unknown_type"], "0x3a54685e")
        self.assertEqual(st["unknown_type_at"], 5)

    def test_rejects_anything_else(self):
        for bad in ({"unknown_type": "0x3A54685E"}, {"unknown_type": "0x3a54685"},
                    {"unknown_type": "0x3a54685e0"}, {"unknown_type": 123},
                    {"unknown_type": "0x3a54685e; rm -rf /"}, {"unknown_type": None},
                    {"unknown_type": "TypeNotFoundError"}, {"unknown_type": "3a54685e"},
                    {"unknown_type_at": "x"}, {"unknown_type_at": -1}, {"unknown_type_at": True}):
            with self.subTest(bad=bad), self.assertRaises(SafeError):
                forward_state({STATE_KEY: bad})


# --------------------------------------------------------------------------- 3
class StatusPayloadTests(unittest.TestCase):
    def payload(self, state) -> dict:
        import render_entry
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "accounts" / "acct1").mkdir(parents=True)
            (root / "config.json").write_text(json.dumps({"profiles": ["acct1"]}), encoding="utf-8")
            (root / "accounts" / "acct1" / "config.json").write_text(json.dumps(
                {"label": "Account 23", "otp_forward_state": state}), encoding="utf-8")
            old = render_entry.ROOT
            render_entry.ROOT = root
            try:
                return render_entry._safe_status_payload()
            finally:
                render_entry.ROOT = old

    def test_status_payload_carries_the_unknown_type(self):
        acc = self.payload({"pending": [], "unknown_type": "0x3a54685e",
                            "unknown_type_at": 1797090000})["accounts"][0]
        self.assertEqual(acc["fwd_unknown_type"], "0x3a54685e")
        self.assertEqual(acc["fwd_unknown_type_at"], 1797090000)

    def test_status_payload_defaults_to_empty(self):
        acc = self.payload({"pending": []})["accounts"][0]
        self.assertEqual(acc["fwd_unknown_type"], "")
        self.assertEqual(acc["fwd_unknown_type_at"], 0)


if __name__ == "__main__":
    unittest.main()
