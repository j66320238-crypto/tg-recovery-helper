"""v2.50: owner-only Premium boost for ONE chat: join -> boost -> leave.

v2.59 adds the read-only survey (survey_account) and the private invite of a
chat the account is not in yet.
v2.60: the real reply to an invite join carries no `chats` list, so the chat
is read back from the invite; an account that joined for this run always
leaves again. With the owner's explicit word (`leave_members`) an account
that was already a member may leave too.

Safety rules (these are the owner's live recovery sessions):
  * Free boost slots are always used. Since v2.62 the owner's `/boost <link>`
    also MOVES slots that are still assigned to another chat (the word `free`
    keeps a free-slots-only run); Telegram's own cooldown decides whether a
    move is allowed right now.
  * An account that was already a member of the target is never made to leave.
  * No message is read, sent or deleted, no other chat is touched, the session
    is never logged out and the protection lock is not changed.
  * Only exception CLASS names are logged or reported - never values.
"""
from __future__ import annotations

import asyncio
import datetime
import logging
import re
import time
from dataclasses import dataclass

from sessions import call_once
from storage import SafeError

log = logging.getLogger(__name__)

USERNAME = re.compile(r"[A-Za-z0-9_]{4,32}\Z")
INVITE = re.compile(r"[A-Za-z0-9_-]{8,64}\Z")
PACING_SECONDS = 4      # pause between two accounts: no burst from one IP
ACCOUNT_TIMEOUT = 240   # hard cap for one account (join + boost + leave)
MAX_FLOOD_WAIT = 120    # a longer wait is reported instead of slept
USAGE = (
    "Usage: /boost <link or @username> [free]\n\n"
    "Every Premium account joins the chat, boosts it with ALL of its boost slots and leaves again; "
    "slots that are still assigned to another chat are moved too (Telegram's own cooldown decides). "
    "Add the word `free` to use only the free slots."
)


def parse_target(text: str) -> tuple[str, str]:
    """("username", name) or ("invite", hash) from a t.me link, @name or name."""
    raw = (text or "").strip()
    if not raw:
        raise SafeError(USAGE)
    if raw.lower().startswith("tg://"):
        head, _, query = raw[5:].partition("?")
        fields = dict(part.split("=", 1) for part in query.split("&") if "=" in part)
        if head.lower() != "boost" or not fields.get("domain"):
            raise SafeError(USAGE)
        value = fields["domain"]
    else:
        value = raw.split("?", 1)[0].split("#", 1)[0].rstrip("/")
        lowered = value.lower()
        for prefix in ("https://", "http://"):
            if lowered.startswith(prefix):
                value = value[len(prefix):]
                lowered = value.lower()
                break
        for host in ("t.me/", "telegram.me/"):
            if lowered.startswith(host):
                value = value[len(host):]
                break
        parts = [part for part in value.split("/") if part]
        first = parts[0].lower() if parts else ""
        if len(parts) == 2 and first in ("boost", "s"):
            value = parts[1]
        elif len(parts) == 2 and first == "joinchat":
            value = "+" + parts[1]
        elif len(parts) == 1:
            value = parts[0]
        else:
            raise SafeError(USAGE)
        if value.startswith("+"):
            if not INVITE.fullmatch(value[1:]):
                raise SafeError(USAGE)
            return "invite", value[1:]
    value = value.lstrip("@")
    if not USERNAME.fullmatch(value):
        raise SafeError(USAGE)
    return "username", value


@dataclass
class BoostResult:
    label: str
    status: str = "error"
    premium: bool = False
    slots_total: int = 0
    slots_free: int = 0
    slots_on_target: int = 0
    slots_elsewhere: int = 0
    cooldown_until: int = 0
    elsewhere: str = ""
    applied: int = 0
    boosts_before: int | None = None
    boosts_after: int | None = None
    level_after: int | None = None
    joined: bool = False
    left: str = ""      # yes | no | unknown | stayed | ""
    detail: str = ""
    # v2.59: read-only survey facts (never used to change anything)
    member: bool = False
    chat_type: str = ""
    boostable: bool = False
    target_title: str = ""
    members: int = 0
    movable: int = 0


def _int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _stamp(value) -> int:
    """Unix time from a datetime (Telethon) or an int; 0 when absent."""
    if isinstance(value, datetime.datetime):
        try:
            return int(value.timestamp())
        except (OverflowError, OSError, ValueError):
            return 0
    return int(_int(value) or 0)


def _peer_id(peer) -> int:
    for name in ("channel_id", "chat_id", "user_id"):
        value = _int(getattr(peer, name, None))
        if value:
            return value
    return 0


def _cooldown(boost) -> int:
    """Telethon 1.46 names the field cooldown_until_date (a datetime)."""
    return _stamp(getattr(boost, "cooldown_until_date", None)) or _stamp(getattr(boost, "cooldown_until", None))


def _chat_kind(chat) -> str:
    """channel | supergroup | basic group | the class name when it is unknown.

    Only channels and supergroups can be boosted; a basic group never can."""
    name = type(chat).__name__
    if name in ("Channel", "ChannelForbidden"):
        return "channel" if getattr(chat, "broadcast", False) else "supergroup"
    if name in ("Chat", "ChatForbidden"):
        return "basic group"
    return name[:40]


def _joined_chat(update):
    """The chat from a join reply: `chat` (new result type) or `chats[0]` (Updates)."""
    if update is None:
        return None
    chat = getattr(update, "chat", None)
    if chat is not None:
        return chat
    for item in getattr(update, "chats", []) or []:
        if not getattr(item, "deactivated", False):
            return item
    return None


async def _leave(adapter, client, chat, me) -> str:
    from telethon import functions
    from telethon.errors import UserNotParticipantError
    basic_group = type(chat).__name__ == "Chat"
    try:
        if basic_group:
            await call_once(adapter, client, functions.messages.DeleteChatUserRequest(chat.id, me.id))
        else:
            await call_once(adapter, client, functions.channels.LeaveChannelRequest(chat))
    except Exception as error:
        log.warning("Boost leave failed (%s)", type(error).__name__)
        return "no"
    if basic_group:
        return "yes"
    try:
        await call_once(adapter, client, functions.channels.GetParticipantRequest(chat, me.id))
    except UserNotParticipantError:
        return "yes"
    except Exception as error:
        log.warning("Boost leave could not be verified (%s)", type(error).__name__)
        return "unknown"
    return "no"


async def boost_account(account, target, *, move: bool = False, survey: bool = False,
                        leave_members: bool = False) -> BoostResult:
    """Join `target`, boost it with every usable slot, leave again.

    With `survey=True` nothing is joined, boosted, moved or left: the account's
    slots and the kind of chat are only READ and returned (v2.59).
    With `leave_members=True` (the owner's explicit word, v2.60) an account that
    was already a member of the target leaves it as well; by default such an
    account always stays."""
    label = str(account.store.reload().get("label") or account.key)
    res = BoostResult(label)
    try:
        adapter = await account.sessions.ensure()
    except Exception as error:
        res.status, res.detail = "no-session", type(error).__name__
        return res
    client = getattr(adapter, "client", None)
    if getattr(adapter, "library", "") != "telethon" or client is None:
        res.status = "unsupported"
        return res
    from telethon import functions
    from telethon.errors import FloodWaitError, UserAlreadyParticipantError, UserNotParticipantError
    joined = False
    chat = None
    member = False
    try:
        me = await call_once(adapter, client.get_me)
        if not getattr(me, "premium", False):
            res.status = "not-premium"
            return res
        res.premium = True
        kind, value = target
        # 1) Resolve the chat and the membership WITHOUT joining.
        invite = None
        if kind == "username":
            chat = await call_once(adapter, client.get_entity, value)
            try:
                await call_once(adapter, client, functions.channels.GetParticipantRequest(chat, me.id))
                member = True
            except UserNotParticipantError:
                member = False
            chat_id = _int(getattr(chat, "id", None))
            if not chat_id:
                res.status, res.detail = "error", "chat-not-resolved"
                return res
        else:
            invite = await call_once(adapter, client, functions.messages.CheckChatInviteRequest(value))
            name = type(invite).__name__
            if name == "ChatInviteRequest":
                res.status = "join-request-required"
                return res
            chat = getattr(invite, "chat", None)
            member = name == "ChatInviteAlready"
            chat_id = _int(getattr(chat, "id", None)) if chat is not None else None
            if chat is not None and not chat_id:
                res.status, res.detail = "error", "chat-not-resolved"
                return res
        res.member = member
        res.members = _int(getattr(chat if chat is not None else invite, "participants_count", None)) or 0
        if chat is not None:
            res.chat_type = _chat_kind(chat)
            res.target_title = str(getattr(chat, "title", "") or "")[:80]
        else:
            # v2.59: a private invite to a chat this account is not in yet carries
            # no chat object (only title / kind / member count). The chat itself
            # is known after joining, so nothing here may depend on its id.
            if getattr(invite, "broadcast", False):
                res.chat_type = "channel"
            elif getattr(invite, "channel", False):
                res.chat_type = "supergroup"
            else:
                res.chat_type = "basic group"
            res.target_title = str(getattr(invite, "title", "") or "")[:80]
        res.boostable = res.chat_type in ("channel", "supergroup")
        # 2) Which slots may be used? Free ones always, used ones only with `move`.
        mine = await call_once(adapter, client, functions.premium.GetMyBoostsRequest())
        titles = {_int(getattr(c, "id", None)) or 0: str(getattr(c, "title", "") or "")
                  for c in getattr(mine, "chats", []) or []}
        free: list[int] = []
        movable: list[int] = []
        elsewhere: list[str] = []
        now = int(time.time())
        for item in getattr(mine, "my_boosts", []) or []:
            slot = _int(getattr(item, "slot", None))
            if not slot:
                continue
            res.slots_total += 1
            peer = getattr(item, "peer", None)
            if peer is None:
                res.slots_free += 1
                free.append(slot)
                continue
            if chat_id is not None and _peer_id(peer) == chat_id:
                res.slots_on_target += 1
                continue
            res.slots_elsewhere += 1
            elsewhere.append(titles.get(_peer_id(peer)) or "another chat")
            until = _cooldown(item)
            res.cooldown_until = max(res.cooldown_until, until)
            if move and until <= now:
                movable.append(slot)
        res.movable = len(movable)
        res.elsewhere = ", ".join(sorted(set(elsewhere)))[:120]
        if survey:
            res.status = "survey"
            return res
        if not res.boostable:
            # v2.59: a basic group cannot take boosts, so the account never joins it.
            res.status = "not-boostable"
            return res
        if not free and not movable:
            if res.slots_elsewhere and res.cooldown_until > now:
                res.status = "cooldown"
            elif res.slots_on_target and not res.slots_elsewhere:
                res.status = "already"
            else:
                res.status = "nothing-to-apply"
            return res
        # 3) Join only when the account is not a member yet.
        if not member:
            if kind == "username":
                await call_once(adapter, client, functions.channels.JoinChannelRequest(chat))
            else:
                try:
                    update = await call_once(adapter, client, functions.messages.ImportChatInviteRequest(value))
                except UserAlreadyParticipantError:
                    update = None  # the first answer was lost; the account is in
                chat = _joined_chat(update)
                if chat is None:
                    # v2.60: the real reply usually carries no chat (UpdatesTooLong /
                    # ChatInviteJoinResult). The account joined, so read it back.
                    again = await call_once(adapter, client, functions.messages.CheckChatInviteRequest(value))
                    chat = getattr(again, "chat", None)
                if chat is None:
                    res.status = "error"
                    res.detail = "join-unresolved:" + type(update).__name__[:40]
                    return res
                chat_id = _int(getattr(chat, "id", None))
            joined = True
            res.joined = True
            res.chat_type = _chat_kind(chat)
            res.boostable = res.chat_type in ("channel", "supergroup")
            if not res.boostable:
                res.status = "not-boostable"  # joined by mistake: the finally block leaves again
                return res
        res.joined = joined
        peer = await call_once(adapter, client.get_input_entity, chat)
        # 4) Boost, then verify from the account's own slot list.
        before = await call_once(adapter, client, functions.premium.GetBoostsStatusRequest(peer))
        res.boosts_before = _int(getattr(before, "boosts", None))
        for group, optional in ((free, False), (movable, True)):
            if not group:
                continue
            try:
                await call_once(adapter, client, functions.premium.ApplyBoostRequest(peer, slots=list(group)))
            except FloodWaitError as error:
                wait = _int(getattr(error, "seconds", 0)) or 0
                if not wait or wait > MAX_FLOOD_WAIT:
                    raise
                await asyncio.sleep(wait + 2)
                await call_once(adapter, client, functions.premium.ApplyBoostRequest(peer, slots=list(group)))
            except Exception as error:
                # A refused move (cooldown) must never undo the free boosts.
                if not optional:
                    raise
                res.detail = "move-" + type(error).__name__
        after = await call_once(adapter, client, functions.premium.GetBoostsStatusRequest(peer))
        res.boosts_after = _int(getattr(after, "boosts", None))
        res.level_after = _int(getattr(after, "level", None))
        verify = await call_once(adapter, client, functions.premium.GetMyBoostsRequest())
        on_target = sum(1 for item in getattr(verify, "my_boosts", []) or []
                        if getattr(item, "peer", None) is not None and _peer_id(item.peer) == chat_id)
        res.applied = max(0, on_target - res.slots_on_target)
        res.status = "applied" if res.applied else "nothing-applied"
    except Exception as error:
        res.status, res.detail = "error", type(error).__name__
    finally:
        if not survey and chat is not None and (joined or (leave_members and member)):
            res.left = await _leave(adapter, client, chat, me)
        elif res.joined is False and res.premium and res.status in ("applied", "nothing-applied"):
            res.left = "stayed"
    if survey:
        log.info("Boost survey finished for %s: %s%s", res.label, res.status,
                 (" (" + res.detail + ")") if res.detail else "")
    else:
        log.info("Boost run finished for %s: %s (%s applied)%s", res.label, res.status, res.applied,
                 (" (" + res.detail + ")") if res.detail else "")
    return res


async def survey_account(account, target) -> BoostResult:
    """v2.59 read-only: this account's Premium slots and where they are.

    Nothing is joined, boosted, moved or left; `movable` says how many slots
    on other chats could be moved right now (Telegram's cooldown decides)."""
    return await boost_account(account, target, move=True, survey=True)


def survey_dict(key: str, res: BoostResult) -> dict:
    """One account's survey as plain data (counts and chat names only)."""
    return {"key": key, "label": res.label, "status": res.status, "premium": res.premium,
            "slots_total": res.slots_total, "slots_free": res.slots_free,
            "slots_on_target": res.slots_on_target, "slots_elsewhere": res.slots_elsewhere,
            "movable_now": res.movable, "elsewhere": res.elsewhere, "cooldown_until": res.cooldown_until,
            "member": res.member, "chat_type": res.chat_type, "boostable": res.boostable,
            "target_title": res.target_title, "members": res.members, "detail": res.detail}


def result_dict(key: str, res: BoostResult) -> dict:
    """One account's boost run as plain data (counts and chat names only)."""
    row = survey_dict(key, res)
    row.update(applied=res.applied, boosts_before=res.boosts_before, boosts_after=res.boosts_after,
               level_after=res.level_after, joined=res.joined, left=res.left)
    return row


def _when(stamp: int) -> str:
    if not stamp:
        return "later"
    return datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).strftime("%d %b %H:%M UTC")


def _tail(res: BoostResult) -> str:
    if res.left == "yes":
        return "; left ✓"
    if res.left == "stayed":
        return "; was already a member"
    if res.left == "no":
        return "; STILL A MEMBER"
    if res.left == "unknown":
        return "; left (not verified)"
    return ""


def _line(res: BoostResult) -> str:
    if res.status == "not-premium":
        return f"{res.label}: not Premium — skipped"
    if res.status == "unsupported":
        return f"{res.label}: this session type cannot boost — skipped"
    if res.status == "no-session":
        return f"{res.label}: no usable session ({res.detail})"
    if res.status == "join-request-required":
        return f"{res.label}: the chat needs a join request — skipped"
    if res.status == "not-boostable":
        return f"{res.label}: a {res.chat_type} cannot be boosted — skipped"
    if res.status == "error" and not res.premium:
        return f"{res.label}: error ({res.detail})"
    parts = [f"{res.slots_total} slot(s)"]
    if res.slots_free:
        parts.append(f"{res.slots_free} free")
    if res.slots_on_target:
        parts.append(f"{res.slots_on_target} already here")
    if res.slots_elsewhere:
        parts.append(f"{res.slots_elsewhere} on {res.elsewhere or 'another chat'}")
    head = f"{res.label}: Premium — " + ", ".join(parts)
    if res.status == "error":
        return head + f"; error ({res.detail})" + _tail(res)
    if res.status == "already":
        return head + "; nothing to do"
    if res.status == "cooldown":
        return head + f"; cooldown till {_when(res.cooldown_until)} — 0 applied"
    if res.status == "nothing-to-apply":
        return head + "; 0 applied"
    move_note = f"; move refused ({res.detail[5:]})" if res.detail.startswith("move-") else ""
    if res.status == "nothing-applied":
        return head + "; Telegram applied 0" + move_note + _tail(res)
    change = ""
    if res.boosts_before is not None and res.boosts_after is not None:
        change = f"; boosts {res.boosts_before} → {res.boosts_after}"
    return head + f" → {res.applied} applied" + change + move_note + _tail(res)


def format_report(target, results, *, move: bool) -> str:
    kind, value = target
    shown = "@" + value if kind == "username" else "invite " + value[:6] + "…"
    lines = [f"BOOST REPORT — {shown}", f"move: {'ON' if move else 'off'}", ""]
    lines += [_line(res) for res in results]
    total = sum(max(0, res.applied) for res in results)
    lines += ["", f"Total boosts applied: {total}"]
    if not move and any(res.slots_elsewhere and not res.applied for res in results):
        lines.append("Tip: send the same command without `free` to shift slots that are still on another chat.")
    if any(res.left == "no" for res in results):
        lines.append("Note: an account marked STILL A MEMBER did not leave; open the chat and leave by hand.")
    return "\n".join(lines)
