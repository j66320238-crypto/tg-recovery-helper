"""v2.46: decode the one TL object this Telethon build is missing.

Root cause (found 09 Dec 2026 on Acc22/Acc23): Telegram still answers some
``messages.getDialogs`` / ``messages.getPeerDialogs`` calls with the OLD dialog
constructor ``dialog#d58a08c6``. Telethon 1.46.0 (layer 233) only ships the
newer ``dialog#fc89f7f3``, so the WHOLE response fails to parse with
``TypeNotFoundError(invalid_constructor_id=0xd58a08c6)`` and every call that
touches a dialog list dies:

* Telethon's own entity-cache fallback ``get_input_entity() ->
  get_dialogs(limit=0)``, used whenever the service peer is not cached; and
* the forwarder's ``top_service_message_id()`` (``messages.getPeerDialogs``).

The account's forwarder then pauses on a perfectly readable chat, the sweep is
skipped, and nothing is ever queued or cleaned.

``install()`` registers a parser for the legacy constructor next to Telethon's
own ``Dialog``. It is idempotent, never touches an existing entry, and only
the fixed 4-byte type ID and field layout are involved - no message content
and no identifiers.
"""
from __future__ import annotations

# dialog#d58a08c6 flags:# pinned:flags.2?true unread_mark:flags.3?true peer:Peer
#   top_message:int read_inbox_max_id:int read_outbox_max_id:int unread_count:int
#   unread_mentions_count:int unread_reactions_count:int
#   notify_settings:PeerNotifySettings pts:flags.0?int draft:flags.1?DraftMessage
#   folder_id:flags.4?int ttl_period:flags.5?int = Dialog;
#
# Field order and flag bits verified locally against the layer-158 definition
# shipped with the pinned Pyrogram 2.0.106 (pyrogram.raw.types.Dialog.ID ==
# 0xd58a08c6, __slots__ and write()/read() below). It is byte-for-byte
# Telethon's own dialog#fc89f7f3 reader minus the newer
# unread_poll_votes_count:int, so a legacy dialog decodes into a normal
# Dialog with unread_poll_votes_count = 0.
LEGACY_DIALOG_ID = 0xD58A08C6


def install() -> bool:
    """Register the legacy Dialog parser. Returns True when it was added."""
    try:
        from telethon.tl.alltlobjects import tlobjects
        from telethon.tl.types import Dialog
    except Exception:  # pragma: no cover - Telethon missing: nothing to patch
        return False
    if LEGACY_DIALOG_ID in tlobjects:
        return False

    class LegacyDialog(Dialog):
        CONSTRUCTOR_ID = LEGACY_DIALOG_ID
        SUBCLASS_OF_ID = Dialog.SUBCLASS_OF_ID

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
                       view_forum_as_messages=bool(flags & 64), pts=_pts, draft=_draft,
                       folder_id=_folder_id, ttl_period=_ttl_period)

    LegacyDialog.__name__ = "Dialog"
    LegacyDialog.__qualname__ = "Dialog"
    LegacyDialog.__doc__ = "dialog#d58a08c6 - the pre-layer-233 Dialog Telegram still sends."
    tlobjects[LEGACY_DIALOG_ID] = LegacyDialog
    return True
