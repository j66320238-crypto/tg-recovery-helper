"""v2.49: decode the TL objects this Telethon build is missing.

Telegram's server sometimes answers a request with an OLD constructor from an
earlier API layer instead of the one for the layer the client asked for.
Telethon 1.46.0 (layer 233) then cannot decode the reply and raises
``TypeNotFoundError(invalid_constructor_id=...)`` for the WHOLE response.

Every entry below was read from Telegram's own Android client
(``TLRPC.java``, classes ``TL_<name>_layer<N>``; its ``readParams`` is exactly
what the server sends) and is pinned by the CRC32 of its canonical TL
signature - ``tests/test_v249_fixes.py`` recomputes every one of them.

* ``dialog#d58a08c6`` (layer 223) and ``dialog#a8edd0f5`` (layer 149) - found
  09 Dec 2026 on Acc22/Acc23. Every call that touches a dialog list failed as
  a whole: Telethon's own entity-cache fallback
  ``get_input_entity() -> get_dialogs(limit=0)``, used whenever the service
  peer is not cached, and the forwarder's ``top_service_message_id()``
  (``messages.getPeerDialogs``). The account's forwarder then pauses on a
  perfectly readable chat, the sweep is skipped, and nothing is ever queued
  or cleaned.
* ``messages.messagesSlice#3a54685e`` (layer 210) - found 12 Dec 2026 on
  Acc23 (+4915204190777): the OTP-forward history read failed with
  ``unknown_type=0x3a54685e``. The unknown object is the response ENVELOPE,
  not one message, so reading the window one ID at a time cannot isolate it
  and the account's forwarder stays deferred.
* ``messages.messagesSlice#762b263d`` and ``messages.messages#8c718e87``
  (layer 215) - the same envelopes one layer later. Telethon 1.46.0 only
  knows the current ``#5f206716`` / ``#1d73e7ea``.

``install()`` registers the missing parsers next to Telethon's own classes.
It is idempotent, never touches an existing entry, and only fixed 4-byte type
IDs and field layouts are involved - no message content and no identifiers.

v2.55: the same ``install()`` now also registers ``tllegacy`` - every other
constructor Telegram has used in any layer since 46, each verified by its own
CRC32. The five entries above stay hand-written and are still pinned by
``tests/test_v249_fixes.py``.
"""
from __future__ import annotations

# The legacy dialog found in v2.46, kept under its original name.
LEGACY_DIALOG_ID = 0xD58A08C6

# Canonical TL signature of every legacy constructor below: its CRC32 IS the
# constructor ID. Canonical form (tl-parser): "Vector<X>" is written
# "Vector X" and conditional "flags.N?true" fields are left out, so the two
# dialogs differ only by ttl_period and the two slices only by search_flood.
SIGNATURES = {
    0xD58A08C6: (
        "dialog flags:# peer:Peer top_message:int read_inbox_max_id:int "
        "read_outbox_max_id:int unread_count:int unread_mentions_count:int "
        "unread_reactions_count:int notify_settings:PeerNotifySettings "
        "pts:flags.0?int draft:flags.1?DraftMessage folder_id:flags.4?int "
        "ttl_period:flags.5?int = Dialog"),
    0xA8EDD0F5: (
        "dialog flags:# peer:Peer top_message:int read_inbox_max_id:int "
        "read_outbox_max_id:int unread_count:int unread_mentions_count:int "
        "unread_reactions_count:int notify_settings:PeerNotifySettings "
        "pts:flags.0?int draft:flags.1?DraftMessage folder_id:flags.4?int "
        "= Dialog"),
    0x3A54685E: (
        "messages.messagesSlice flags:# count:int next_rate:flags.0?int "
        "offset_id_offset:flags.2?int messages:Vector Message "
        "chats:Vector Chat users:Vector User = messages.Messages"),
    0x762B263D: (
        "messages.messagesSlice flags:# count:int next_rate:flags.0?int "
        "offset_id_offset:flags.2?int search_flood:flags.3?SearchPostsFlood "
        "messages:Vector Message chats:Vector Chat users:Vector User "
        "= messages.Messages"),
    0x8C718E87: (
        "messages.messages messages:Vector Message chats:Vector Chat "
        "users:Vector User = messages.Messages"),
}

NAMES = {
    0xD58A08C6: "dialog#d58a08c6",
    0xA8EDD0F5: "dialog#a8edd0f5",
    0x3A54685E: "messages.messagesSlice#3a54685e",
    0x762B263D: "messages.messagesSlice#762b263d",
    0x8C718E87: "messages.messages#8c718e87",
}


def _read_vector(reader):
    """One TL vector, read exactly the way Telethon's own readers read it."""
    reader.read_int()  # the vector's own constructor ID; Telethon does not check it either
    return [reader.tgread_object() for _ in range(reader.read_int())]


def _dialog(base, legacy_id: int, *, forum_flag: bool):
    """dialog#d58a08c6 (layer 223) / dialog#a8edd0f5 (layer 149).

    Field order and flag bits follow TLRPC.java. The layer-149 constructor has
    no ``view_forum_as_messages`` bit; everything else is byte-for-byte
    Telethon's own ``dialog#fc89f7f3`` reader minus the newer
    ``unread_poll_votes_count:int``, so a legacy dialog decodes into a normal
    Dialog with ``unread_poll_votes_count = 0``.
    """

    class LegacyDialog(base):
        CONSTRUCTOR_ID = legacy_id
        SUBCLASS_OF_ID = base.SUBCLASS_OF_ID

        @classmethod
        def from_reader(cls, reader):
            flags = reader.read_int()
            _peer = reader.tgread_object()
            _top_message = reader.read_int()
            _read_inbox_max_id = reader.read_int()
            _read_outbox_max_id = reader.read_int()
            _unread_count = reader.read_int()
            _unread_mentions_count = reader.read_int()
            _unread_reactions_count = reader.read_int()
            _notify_settings = reader.tgread_object()
            if flags & 1:
                _pts = reader.read_int()
            else:
                _pts = None
            if flags & 2:
                _draft = reader.tgread_object()
            else:
                _draft = None
            if flags & 16:
                _folder_id = reader.read_int()
            else:
                _folder_id = None
            if flags & 32:
                _ttl_period = reader.read_int()
            else:
                _ttl_period = None
            return cls(peer=_peer, top_message=_top_message,
                       read_inbox_max_id=_read_inbox_max_id,
                       read_outbox_max_id=_read_outbox_max_id, unread_count=_unread_count,
                       unread_mentions_count=_unread_mentions_count,
                       unread_reactions_count=_unread_reactions_count,
                       unread_poll_votes_count=0, notify_settings=_notify_settings,
                       pinned=bool(flags & 4), unread_mark=bool(flags & 8),
                       view_forum_as_messages=bool(flags & 64) if forum_flag else False,
                       pts=_pts, draft=_draft, folder_id=_folder_id, ttl_period=_ttl_period)

    LegacyDialog.__name__ = "Dialog"
    LegacyDialog.__qualname__ = "Dialog"
    LegacyDialog.__doc__ = (f"dialog#{legacy_id:08x} - a Dialog from an older layer "
                            "Telegram still sends.")
    return LegacyDialog


def _messages_slice(base, legacy_id: int, *, search_flood: bool):
    """messages.messagesSlice#3a54685e (layer 210) / #762b263d (layer 215).

    The current constructor (``#5f206716``) plus ``topics``; the legacy ones
    end after ``users``. Field order and flag bits follow TLRPC.java.
    """

    class LegacyMessagesSlice(base):
        CONSTRUCTOR_ID = legacy_id
        SUBCLASS_OF_ID = base.SUBCLASS_OF_ID

        @classmethod
        def from_reader(cls, reader):
            flags = reader.read_int()
            _count = reader.read_int()
            if flags & 1:
                _next_rate = reader.read_int()
            else:
                _next_rate = None
            if flags & 4:
                _offset_id_offset = reader.read_int()
            else:
                _offset_id_offset = None
            if search_flood and flags & 8:
                _search_flood = reader.tgread_object()
            else:
                _search_flood = None
            _messages = _read_vector(reader)
            _chats = _read_vector(reader)
            _users = _read_vector(reader)
            return cls(count=_count, messages=_messages, topics=[], chats=_chats, users=_users,
                       inexact=bool(flags & 2), next_rate=_next_rate,
                       offset_id_offset=_offset_id_offset, search_flood=_search_flood)

    LegacyMessagesSlice.__name__ = "MessagesSlice"
    LegacyMessagesSlice.__qualname__ = "MessagesSlice"
    LegacyMessagesSlice.__doc__ = (f"messages.messagesSlice#{legacy_id:08x} - a messages slice "
                                   "from an older layer Telegram still sends.")
    return LegacyMessagesSlice


def _messages(base, legacy_id: int):
    """messages.messages#8c718e87 (layer 215): no ``topics`` vector."""

    class LegacyMessages(base):
        CONSTRUCTOR_ID = legacy_id
        SUBCLASS_OF_ID = base.SUBCLASS_OF_ID

        @classmethod
        def from_reader(cls, reader):
            _messages = _read_vector(reader)
            _chats = _read_vector(reader)
            _users = _read_vector(reader)
            return cls(messages=_messages, topics=[], chats=_chats, users=_users)

    LegacyMessages.__name__ = "Messages"
    LegacyMessages.__qualname__ = "Messages"
    LegacyMessages.__doc__ = (f"messages.messages#{legacy_id:08x} - a message list from an "
                              "older layer Telegram still sends.")
    return LegacyMessages


def install() -> bool:
    """Register every missing legacy parser. Returns True when one was added."""
    try:
        from telethon.tl.alltlobjects import tlobjects
        from telethon.tl.types import Dialog
        from telethon.tl.types.messages import Messages, MessagesSlice
    except Exception:  # pragma: no cover - Telethon missing: nothing to patch
        return False
    builders = {
        0xD58A08C6: lambda: _dialog(Dialog, 0xD58A08C6, forum_flag=True),
        0xA8EDD0F5: lambda: _dialog(Dialog, 0xA8EDD0F5, forum_flag=False),
        0x3A54685E: lambda: _messages_slice(MessagesSlice, 0x3A54685E, search_flood=False),
        0x762B263D: lambda: _messages_slice(MessagesSlice, 0x762B263D, search_flood=True),
        0x8C718E87: lambda: _messages(Messages, 0x8C718E87),
    }
    added = False
    for legacy_id, build in builders.items():
        if legacy_id in tlobjects:
            continue
        try:
            tlobjects[legacy_id] = build()
        except Exception:  # pragma: no cover - one bad entry must not stop the others
            continue
        added = True
    try:
        # v2.55: every OTHER constructor Telegram has used since layer 46.
        import tllegacy

        if tllegacy.install():
            added = True
    except Exception:  # pragma: no cover - never let the table break the shim
        pass
    return added


def registered() -> list:
    """The legacy constructor IDs this process can decode, in ID order."""
    try:
        from telethon.tl.alltlobjects import tlobjects
    except Exception:  # pragma: no cover - Telethon missing
        return []
    return sorted(legacy_id for legacy_id in SIGNATURES if legacy_id in tlobjects)


def summary() -> str:
    """One log line: which legacy constructors are registered."""
    hand = ", ".join(NAMES[legacy_id] for legacy_id in registered()) or "none"
    try:
        import tllegacy

        return f"{hand}; plus {tllegacy.summary()}"
    except Exception:  # pragma: no cover - the table is optional
        return hand
