"""v2.55: every Telegram constructor from another API layer (tllegacy).

On 14-15 Dec 2026 Acc19's OTP forwarding stayed deferred on
``TypeNotFoundError unknown_type=0x9815cec8`` and Acc23 had shown
``0x38116ee0``: those are not envelopes but ``message#9815cec8`` (layer 216)
and ``message#38116ee0`` (layer 136-169) - the server answering with the
message constructor of an OLD layer for the whole chat. Reading the window one
ID at a time could not isolate it (every message had it), so the account was
stuck.

``tllegacy`` decodes every constructor Telegram has used since layer 46. The
table is only trusted because a constructor ID IS the CRC32 of its canonical
signature: the first test recomputes all of them. Offline and synthetic - no
login code, no live account, no message content of any real chat.
"""
from __future__ import annotations

import struct
import unittest
import zlib
from datetime import datetime, timezone

import sessions  # noqa: F401  (installs the shim exactly like the bot does)
import tlcompat
import tllegacy
from telethon.extensions.binaryreader import BinaryReader
from telethon.tl.alltlobjects import tlobjects

VECTOR = 0x1CB5C415
MSG_L216 = 0x9815CEC8   # the Acc19 failure (layers 206-216)
MSG_L139 = 0x38116EE0   # the Acc23 failure (layers 136-169)
MSG_L199 = 0x96FDBBE9   # seen earlier (layers 196-199)
MSG_L73 = 0x44F9B43D    # layers 73-104: from_id:int, to_id, reply_to_msg_id:int
MSG_L46 = 0xC992E15C    # layer 46: fwd_from_id + fwd_date
USER_L216 = 0x020B1422  # the user constructor of the same layers as MSG_L216
FWD_L119 = 0x5F777DCE
FWD_L73 = 0x559EBE6D
REPLY_L119 = 0xA6D57763
REPLY_L224 = 0x1B97DD66
SERVICE_L129 = 0x2B085862
ENVELOPE_L215 = 0x8C718E87
BUTTON_URL = 0x258AFF05
BUTTON_CALLBACK = 0x35BBDB6B
PEER_USER_OLD = 0x9DB1BC6D
EMPTY_OLD = 0x83E5DE54
REPLIES_OLD = 0x4128FAAC


def tl_string(text: str) -> bytes:
    """A TL string: length byte(s), the bytes, then padding to a multiple of 4."""
    data = text.encode()
    if len(data) < 254:
        raw = bytes([len(data)]) + data
    else:
        raw = b"\xfe" + struct.pack("<I", len(data))[:3] + data
    return raw + b"\x00" * (-len(raw) % 4)


def vec(items) -> bytes:
    return struct.pack("<Ii", VECTOR, len(items)) + b"".join(items)


def peer_user(user_id: int) -> bytes:
    """peerUser#59511722 (layers 135+): the ID is a 64-bit value."""
    from telethon.tl.types import PeerUser
    return PeerUser(user_id)._bytes()


def old_peer_user(user_id: int) -> bytes:
    """peerUser#9db1bc6d (layers 46-131): the ID is a 32-bit value."""
    return struct.pack("<Ii", PEER_USER_OLD, user_id)


def at(stamp: int) -> datetime:
    """The datetime this build shows for a Unix timestamp."""
    return datetime.fromtimestamp(stamp, timezone.utc)


def parse_signature(rest: str):
    if rest.startswith("= "):  # a constructor without fields
        return [], rest[2:]
    fields, _, result = rest.rpartition(" = ")
    out = []
    for token in fields.split():
        name, typ = token.split(":", 1)
        out.append((name, typ))
    return out, result


def canonical(name: str, fields, result: str) -> str:
    parts = [name]
    for fname, typ in fields:
        if typ.endswith("?true"):
            continue
        parts.append(f"{fname}:{typ.replace('Vector<', 'Vector ').replace('>', '')}")
    parts.append("= " + result)
    return " ".join(parts)


def encode_type(typ: str) -> bytes:
    """Bytes for one field type. Boxed objects are left to the stub reader."""
    if typ == "int":
        return struct.pack("<i", 7)
    if typ == "long":
        return struct.pack("<q", 7)
    if typ == "double":
        return struct.pack("<d", 1.5)
    if typ == "string":
        return tl_string("a")
    if typ == "bytes":
        return tl_string("b")
    if typ == "int128":
        return b"\x11" * 16
    if typ == "int256":
        return b"\x22" * 32
    if typ.startswith("Vector<") and typ.endswith(">"):
        return struct.pack("<Ii", VECTOR, 2) + encode_type(typ[7:-1]) * 2
    return b""


def encode_fields(fields) -> bytes:
    """Every flags field all-ones, so EVERY conditional field is on the wire."""
    out = []
    for _, typ in fields:
        if typ == "#":
            out.append(struct.pack("<I", 0xFFFFFFFF))
        elif typ.endswith("?true"):
            continue
        elif "?" in typ:
            out.append(encode_type(typ.split("?", 1)[1]))
        else:
            out.append(encode_type(typ))
    return b"".join(out)


class _StubReader(BinaryReader):
    """Real primitive reads; a boxed object is a Peer marker that consumes nothing."""

    def tgread_object(self):
        from telethon.tl.types import PeerUser
        return PeerUser(777000)


# --------------------------------------------------------------------------- 1
class TableTests(unittest.TestCase):
    def rows(self):
        return [(int(cid, 16), name, rest) for cid, name, rest in tllegacy._lines()]

    def test_every_line_hashes_to_its_constructor_id(self):
        rows = self.rows()
        self.assertGreater(len(rows), 1000)
        for constructor_id, name, rest in rows:
            with self.subTest(hex(constructor_id)):
                fields, result = parse_signature(rest)
                self.assertEqual(zlib.crc32(canonical(name, fields, result).encode()) & 0xFFFFFFFF,
                                 constructor_id, "a constructor ID is the CRC32 of its canonical signature")
                self.assertTrue(name and result)
                self.assertNotIn("<", canonical(name, fields, result))

    def test_ids_are_unique_and_never_shadow_this_build(self):
        seen = set()
        for constructor_id, name, _ in self.rows():
            self.assertNotIn(constructor_id, seen, name)
            seen.add(constructor_id)
            entry = tlobjects[constructor_id]
            self.assertEqual(entry.CONSTRUCTOR_ID, constructor_id)
            self.assertTrue(hasattr(entry, "from_reader"))

    def test_the_constructors_that_blocked_forwarding_are_present(self):
        ids = {constructor_id for constructor_id, _, _ in self.rows()}
        for wanted in (MSG_L216, MSG_L139, MSG_L199, MSG_L73, MSG_L46, USER_L216, FWD_L119, FWD_L73,
                       REPLY_L119, REPLY_L224, SERVICE_L129, ENVELOPE_L215, BUTTON_URL, BUTTON_CALLBACK,
                       PEER_USER_OLD, EMPTY_OLD, REPLIES_OLD):
            self.assertIn(wanted, ids)
        names = {constructor_id: name for constructor_id, name, _ in self.rows()}
        self.assertEqual(names[MSG_L216], "message")
        self.assertEqual(names[USER_L216], "user")
        self.assertEqual(names[REPLY_L224], "messageReplyHeader")

    def test_install_is_idempotent_and_counted(self):
        self.assertEqual(tllegacy.install(), 0)
        self.assertEqual(tllegacy.count(), len(self.rows()))
        self.assertIn("constructors from other API layers", tlcompat.summary())
        self.assertFalse(tlcompat.install())


# --------------------------------------------------------------------------- 2
class EveryEntryTests(unittest.TestCase):
    def test_every_entry_reads_exactly_its_own_bytes(self):
        """All 1000+ entries: every flags bit set, every conditional field
        present, and the reader must land on the last byte."""
        real = 0
        for constructor_id, name, rest in tllegacy._lines():
            cid = int(constructor_id, 16)
            if cid in tlcompat.SIGNATURES:
                continue  # hand-written and pinned by tests/test_v249_fixes.py
            fields, _ = parse_signature(rest)
            reader = _StubReader(encode_fields(fields))
            try:
                obj = tlobjects[cid].from_reader(reader)
            except Exception as error:  # pragma: no cover - a table bug must be loud
                self.fail(f"{name}#{cid}: {type(error).__name__}: {error}")
            self.assertIsNotNone(obj)
            self.assertEqual(reader.read(), b"", f"{name}#{cid} did not consume its own layout")
            if type(obj).__name__ != "LegacyObject":
                real += 1
        self.assertGreater(real, 400, "most entries must decode into this build's own classes")

    def test_what_telethon_itself_walks_is_always_a_real_class(self):
        """get_messages / get_dialogs touch these directly: r.messages, r.users,
        r.chats, and _finish_init() on every message. A plain LegacyObject
        here would turn one old constructor into a second, different failure,
        so a later layer's added field (topics, unread_poll_votes_count ...)
        must be filled in as "absent" instead."""
        touched = {"message", "messageService", "messageEmpty", "user", "chat", "channel",
                   "dialog", "messageFwdHeader", "messageReplyHeader", "messageReplies",
                   "messages.messages", "messages.messagesSlice", "messages.channelMessages",
                   "messages.dialogs", "messages.dialogsSlice", "messages.peerDialogs"}
        seen = set()
        for constructor_id, name, rest in tllegacy._lines():
            if name not in touched:
                continue
            cid = int(constructor_id, 16)
            if cid in tlcompat.SIGNATURES:
                seen.add(name)  # hand-written; pinned by tests/test_v249_fixes.py
                continue
            fields, _ = parse_signature(rest)
            obj = tlobjects[cid].from_reader(_StubReader(encode_fields(fields)))
            with self.subTest(f"{name}#{cid}"):
                self.assertNotEqual(type(obj).__name__, "LegacyObject")
            seen.add(name)
        self.assertEqual(seen, touched, "every one of these constructors is in the table")

    def test_message_entries_decode_into_a_real_message(self):
        for constructor_id, name, rest in tllegacy._lines():
            if name != "message":
                continue
            cid = int(constructor_id, 16)
            fields, _ = parse_signature(rest)
            obj = tlobjects[cid].from_reader(_StubReader(encode_fields(fields)))
            with self.subTest(hex(cid)):
                self.assertEqual(type(obj).__name__, "Message")
                self.assertEqual(obj.id, 7)
                self.assertEqual(obj.message, "a")
                self.assertIsInstance(obj.date, datetime)
                self.assertTrue(obj.out, "flags.1 is out in every layer")
                if any(fname == "legacy" for fname, _ in fields):
                    self.assertTrue(obj.legacy)


# --------------------------------------------------------------------------- 3
class RealClientPathTests(unittest.IsolatedAsyncioTestCase):
    """The whole Telethon path the forwarder uses, with no network: a real
    TelegramClient whose single request is answered with legacy bytes."""

    async def client_gets_legacy_messages(self, payload: bytes, limit=5):
        from telethon import TelegramClient
        from telethon.sessions import MemorySession
        from telethon.tl.types import InputPeerUser
        client = TelegramClient(MemorySession(), 12345, "a" * 32)
        result = BinaryReader(payload).tgread_object()
        requests = []

        async def fake_call(sender, request, ordered=False, **kwargs):
            requests.append((type(request).__name__, getattr(request, "limit", None)))
            return result

        client._call = fake_call
        got = await client.get_messages(InputPeerUser(777000, 0), limit=limit)
        return got, requests

    async def test_get_messages_returns_a_real_message_from_an_old_slice(self):
        message = (struct.pack("<IIi", MSG_L216, 1 << 8, 0) + struct.pack("<i", 45770)
                   + peer_user(777000) + peer_user(777000)
                   + struct.pack("<i", 1797290000) + tl_string("Telegram code: 12345"))
        payload = (struct.pack("<Ii", 0x0B446AE3, 1) + vec([message]) + vec([]) + vec([user_layer216()]))
        got, requests = await self.client_gets_legacy_messages(payload)
        self.assertEqual([type(m).__name__ for m in got], ["Message"])
        self.assertEqual(got[0].id, 45770)
        self.assertEqual(got[0].message, "Telegram code: 12345")
        self.assertEqual(got[0].date, at(1797290000))
        self.assertEqual((got[0].chat_id, got[0].sender_id, got[0].out), (777000, 777000, False))
        self.assertEqual(requests[0], ("GetHistoryRequest", 5))

    async def test_without_the_shim_the_same_request_fails_as_before(self):
        from telethon.errors import TypeNotFoundError
        message = (struct.pack("<IIi", MSG_L216, 1 << 8, 0) + struct.pack("<i", 45770)
                   + peer_user(777000) + peer_user(777000)
                   + struct.pack("<i", 1797290000) + tl_string("Telegram code: 12345"))
        payload = (struct.pack("<Ii", 0x0B446AE3, 1) + vec([message]) + vec([]) + vec([user_layer216()]))
        saved = {cid: tlobjects.pop(cid) for cid in (0x0B446AE3, MSG_L216, USER_L216)}
        try:
            with self.assertRaises(TypeNotFoundError):
                await self.client_gets_legacy_messages(payload)
        finally:
            tlobjects.update(saved)


def message_layer216(mid=45770, text="Telegram code: 12345") -> bytes:
    """message#9815cec8 with from_id, a reply_markup and entities."""
    flags = (1 << 8) | (1 << 6) | (1 << 7)
    button = struct.pack("<I", BUTTON_URL) + tl_string("Learn more") + tl_string("https://telegram.org")
    row = struct.pack("<I", 0x77608B83) + vec([button])
    markup = struct.pack("<I", 0x48A30254) + vec([row])
    entities = vec([struct.pack("<Iii", 0xBD610BC9, 0, 8)])
    return (struct.pack("<IIi", MSG_L216, flags, 0) + struct.pack("<i", mid)
            + peer_user(777000) + peer_user(777000)
            + struct.pack("<i", 1797290000) + tl_string(text) + markup + entities)


def user_layer216(user_id=777000) -> bytes:
    # flags.14 is BOTH "bot" and "bot_info_version:int" in every layer.
    flags = (1 << 14) | (1 << 0) | (1 << 1)  # bot, access_hash, first_name
    return (struct.pack("<II", USER_L216, flags) + struct.pack("<I", 0)
            + struct.pack("<q", user_id) + struct.pack("<q", 1234567890) + tl_string("Telegram")
            + struct.pack("<i", 3))


class RealPayloadTests(unittest.TestCase):
    def read(self, payload: bytes):
        reader = BinaryReader(payload)
        obj = reader.tgread_object()
        self.assertEqual(reader.read(), b"", "the legacy layout must consume every byte")
        return obj

    def test_without_the_shim_the_same_bytes_are_undecodable(self):
        from telethon.errors import TypeNotFoundError
        for payload, wanted in ((message_layer216(), MSG_L216), (user_layer216(), USER_L216)):
            saved = tlobjects.pop(wanted)
            try:
                with self.assertRaises(TypeNotFoundError) as caught:
                    BinaryReader(payload).tgread_object()
                self.assertEqual(caught.exception.invalid_constructor_id, wanted)
            finally:
                tlobjects[wanted] = saved

    def test_layer216_message_inside_the_layer215_envelope(self):
        """Exactly what Acc19's forwarder gets from get_messages()."""
        payload = (struct.pack("<I", ENVELOPE_L215) + vec([message_layer216()])
                   + vec([]) + vec([user_layer216()]))
        result = self.read(payload)
        self.assertEqual(type(result).__name__, "Messages")
        message = result.messages[0]
        self.assertEqual(type(message).__name__, "Message")
        self.assertEqual(message.id, 45770)
        self.assertEqual(message.message, "Telegram code: 12345")
        self.assertEqual(message.date, at(1797290000))
        self.assertFalse(message.out)
        self.assertEqual(message.from_id, __import__("telethon").tl.types.PeerUser(777000))
        self.assertEqual(message.peer_id.user_id, 777000)
        self.assertEqual([(e.offset, e.length) for e in message.entities], [(0, 8)])
        button = message.reply_markup.rows[0].buttons[0]
        self.assertEqual((button.text, button.url), ("Learn more", "https://telegram.org"))
        self.assertEqual(result.users[0].id, 777000)
        self.assertEqual(result.users[0].first_name, "Telegram")
        self.assertTrue(result.users[0].bot)

    def test_old_slice_envelope_around_a_layer139_message(self):
        """A messagesSlice from an old layer, decoded by tllegacy itself:
        Telethon must get its own class, so _load_next_chunk sees a slice and
        walks real messages and users (r.messages / r.users / _finish_init)."""
        from telethon.tl import types
        message = (struct.pack("<Ii", MSG_L139, 1 << 8) + struct.pack("<i", 45772)
                   + peer_user(777000) + peer_user(777000)
                   + struct.pack("<i", 1797290000) + tl_string("Telegram code: 11111"))
        payload = (struct.pack("<Ii", 0x0B446AE3, 1) + vec([message]) + vec([]) + vec([user_layer216()]))
        result = self.read(payload)
        self.assertIsInstance(result, types.messages.MessagesSlice)
        self.assertEqual(result.count, 1)
        self.assertEqual(result.messages[0].id, 45772)
        self.assertEqual(result.messages[0].message, "Telegram code: 11111")
        self.assertTrue(callable(result.messages[0]._finish_init))
        self.assertIsInstance(result.users[0], types.User)
        self.assertEqual(result.users[0].id, 777000)

    def test_layer139_message_with_legacy_forward_and_reply_headers(self):
        from telethon.tl.types import PeerUser
        fwd = (struct.pack("<II", FWD_L119, (1 << 0) | (1 << 5)) + peer_user(777000)
               + tl_string("Telegram") + struct.pack("<i", 1797280000))
        reply = struct.pack("<Ii", REPLY_L119, 0) + struct.pack("<i", 45700)
        replies = struct.pack("<Iii", 0x83D60FC2, 0, 3) + struct.pack("<i", 4)
        flags = (1 << 8) | (1 << 2) | (1 << 3) | (1 << 23) | (1 << 15)
        payload = (struct.pack("<Ii", MSG_L139, flags) + struct.pack("<i", 45771)
                   + peer_user(777000) + peer_user(777000) + fwd + reply
                   + struct.pack("<i", 1797290000) + tl_string("Telegram code: 54321")
                   + replies + struct.pack("<i", 1797290100))
        message = self.read(payload)
        self.assertEqual(type(message).__name__, "Message")
        self.assertEqual(message.id, 45771)
        self.assertEqual(message.message, "Telegram code: 54321")
        self.assertEqual(message.from_id, PeerUser(777000))
        self.assertEqual(message.fwd_from.from_id, PeerUser(777000))
        self.assertEqual(message.fwd_from.from_name, "Telegram")
        self.assertEqual(message.fwd_from.date, at(1797280000))
        self.assertEqual(message.reply_to.reply_to_msg_id, 45700)
        self.assertEqual((message.replies.replies, message.replies.replies_pts), (3, 4))
        self.assertEqual(message.edit_date, at(1797290100))

    def test_layer73_message_maps_int_fields_to_todays_objects(self):
        from telethon.tl.types import PeerUser
        fwd = struct.pack("<Ii", FWD_L73, 1) + struct.pack("<i", 777000) + struct.pack("<i", 1700000000)
        flags = (1 << 8) | (1 << 2) | (1 << 3)
        payload = (struct.pack("<Ii", MSG_L73, flags) + struct.pack("<i", 55)
                   + struct.pack("<i", 777000) + old_peer_user(777000) + fwd
                   + struct.pack("<i", 50) + struct.pack("<i", 1797290000) + tl_string("old layer"))
        message = self.read(payload)
        self.assertEqual(type(message).__name__, "Message")
        self.assertEqual(message.from_id, PeerUser(777000), "from_id:int becomes PeerUser")
        self.assertEqual(message.peer_id, PeerUser(777000), "to_id becomes peer_id")
        self.assertEqual(message.reply_to.reply_to_msg_id, 50)
        self.assertEqual(message.fwd_from.from_id, PeerUser(777000))
        self.assertEqual(message.fwd_from.date, at(1700000000))

    def test_layer46_message_builds_a_forward_header_from_two_fields(self):
        from telethon.tl.types import PeerUser
        flags = (1 << 8) | (1 << 2)
        payload = (struct.pack("<Ii", MSG_L46, flags) + struct.pack("<i", 12)
                   + struct.pack("<i", 777000) + old_peer_user(777000)
                   + old_peer_user(777000) + struct.pack("<i", 1600000000)
                   + struct.pack("<i", 1797290000) + tl_string("ancient"))
        message = self.read(payload)
        self.assertEqual(message.fwd_from.from_id, PeerUser(777000))
        self.assertEqual(message.fwd_from.date, at(1600000000))
        self.assertEqual(message.message, "ancient")

    def test_legacy_service_message(self):
        from telethon.tl.types import MessageActionChatCreate, PeerUser
        action = MessageActionChatCreate(title="Group", users=[1, 2])._bytes()
        flags = (1 << 8) | (1 << 25)
        payload = (struct.pack("<Ii", SERVICE_L129, flags) + struct.pack("<i", 9)
                   + peer_user(777000) + peer_user(777000)
                   + struct.pack("<i", 1797290000) + action + struct.pack("<i", 86400))
        message = self.read(payload)
        self.assertEqual(type(message).__name__, "MessageService")
        self.assertEqual(message.id, 9)
        self.assertEqual(message.action.title, "Group")
        self.assertEqual(message.ttl_period, 86400)

    def test_layer224_reply_header_and_removed_button(self):
        header = (struct.pack("<Ii", REPLY_L224, (1 << 4) | (1 << 12))
                  + struct.pack("<i", 77) + tl_string("option-1"))
        obj = self.read(header)
        self.assertEqual(obj.reply_to_msg_id, 77)
        self.assertEqual(obj.poll_option, "option-1")
        button = self.read(struct.pack("<Ii", BUTTON_CALLBACK, 1) + tl_string("OK") + tl_string("payload"))
        self.assertEqual(type(button).__name__, "LegacyObject")
        self.assertEqual((button.text, button.data, button.requires_password), ("OK", "payload", True))
        self.assertFalse(hasattr(button, "to_bytes"), "a removed constructor stays a plain read-only object")

    def test_small_legacy_objects(self):
        from telethon.tl.types import PeerUser
        self.assertEqual(self.read(struct.pack("<Ii", PEER_USER_OLD, 777000)), PeerUser(777000))
        empty = self.read(struct.pack("<Ii", EMPTY_OLD, 5))
        self.assertEqual(type(empty).__name__, "MessageEmpty")
        self.assertEqual(empty.id, 5)
        replies = self.read(struct.pack("<Iiiii", REPLIES_OLD, 1, 3, 4, 123))
        self.assertTrue(replies.comments)
        self.assertEqual((replies.replies, replies.replies_pts, replies.channel_id), (3, 4, 123))


if __name__ == "__main__":
    unittest.main()
