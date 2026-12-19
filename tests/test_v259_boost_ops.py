"""v2.59: private-invite boost, the read-only boost survey and the deferred one-shot jobs.

Offline only: no real account, bot token, session or chat is used. The checks
prove that a private invite of a chat the account is not in yet now works
(join -> boost -> leave), that the survey never joins or boosts, that the
deferred one-shot jobs run beside the workers under each account's own lock,
and that an id never runs twice.
"""
import asyncio
import datetime
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import bot
import owner_ops
from chat_boost import boost_account, survey_account, survey_dict
from storage import SafeError, Store
from telethon.errors import UserNotParticipantError

_REAL_SLEEP = asyncio.sleep


async def _fast_sleep(_seconds):
    """Skip the pacing delay but still yield to the event loop."""
    await _REAL_SLEEP(0)


LINK = "https://t.me/+6BrTWw893K5kYmFl"
USERNAME = ("username", "Redactexdx")
class Channel:
    """Named like Telethon's channel/supergroup constructor (boostable)."""

    def __init__(self, id, title="Redacted", access_hash=1):
        self.id, self.title, self.access_hash = id, title, access_hash
        self.broadcast, self.megagroup = False, True


PLAIN_INVITE = NS(title="Target GC", channel=True, broadcast=False, public=False, participants_count=12)
BASIC_INVITE = NS(title="Small GC", channel=False, broadcast=False, public=False, participants_count=3)


def days(offset):
    return datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=offset)


def slot(number, peer=None, cooldown=None):
    return NS(slot=number, peer=peer, cooldown_until_date=cooldown)


def used(number, chat_id, cooldown=None):
    return slot(number, peer=NS(channel_id=chat_id), cooldown=cooldown)


class FakeClient:
    def __init__(self, *, premium=True, slots=(), chats=(), member=False, invite=None, target_id=555):
        self.premium = premium
        self.slots = list(slots)
        self.chats = list(chats)
        self.member = member
        self.invite = invite
        self.target_id = target_id
        self.boosts = 0
        self.calls = []
        self.requests = []

    async def get_me(self):
        self.calls.append("get_me")
        return NS(id=42, premium=self.premium)

    async def get_entity(self, value):
        self.calls.append("get_entity")
        return Channel(self.target_id)

    async def get_input_entity(self, entity):
        self.calls.append("get_input_entity")
        return NS(channel_id=self.target_id, access_hash=1)

    async def __call__(self, request):
        name = type(request).__name__
        self.calls.append(name)
        self.requests.append(request)
        if name == "GetParticipantRequest":
            if self.member:
                return NS()
            raise UserNotParticipantError(request=None)
        if name == "JoinChannelRequest":
            self.member = True
            return NS()
        if name == "CheckChatInviteRequest":
            return self.invite if self.invite is not None else NS(chat=Channel(self.target_id))
        if name == "ImportChatInviteRequest":
            self.member = True
            return NS(chats=[Channel(self.target_id, "Target GC")])
        if name == "GetMyBoostsRequest":
            return NS(my_boosts=list(self.slots), chats=list(self.chats))
        if name == "GetBoostsStatusRequest":
            return NS(boosts=self.boosts, level=1)
        if name == "ApplyBoostRequest":
            for number in request.slots or []:
                for item in self.slots:
                    if item.slot == number:
                        item.peer = NS(channel_id=self.target_id)
                self.boosts += 1
            return NS()
        if name == "LeaveChannelRequest":
            self.member = False
            return NS()
        raise AssertionError("unexpected request " + name)


def account(client=None, *, library="telethon", ensure_error=None, label="Account 24"):
    adapter = NS(library=library, client=client)

    async def ensure():
        if ensure_error:
            raise ensure_error
        return adapter

    return NS(key="k", store=NS(reload=lambda: {"label": label}), sessions=NS(ensure=ensure))


class PrivateInviteTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_private_invite_of_a_non_member_joins_boosts_and_leaves(self):
        client = FakeClient(slots=[slot(1), slot(2)], invite=PLAIN_INVITE)
        result = await boost_account(account(client), ("invite", "6BrTWw893K5kYmFl"))
        self.assertEqual((result.status, result.applied), ("applied", 2))
        self.assertEqual((result.joined, result.left), (True, "yes"))
        self.assertEqual((result.chat_type, result.boostable, result.target_title, result.members),
                         ("supergroup", True, "Target GC", 12))
        self.assertEqual(client.calls, [
            "get_me", "CheckChatInviteRequest", "GetMyBoostsRequest", "ImportChatInviteRequest",
            "get_input_entity", "GetBoostsStatusRequest", "ApplyBoostRequest", "GetBoostsStatusRequest",
            "GetMyBoostsRequest", "LeaveChannelRequest", "GetParticipantRequest"])

    async def test_a_private_invite_with_nothing_to_apply_never_joins(self):
        client = FakeClient(slots=[used(1, 999, days(3))], chats=[NS(id=999, title="VIBE VILLAIN")],
                            invite=PLAIN_INVITE)
        result = await boost_account(account(client), ("invite", "6BrTWw893K5kYmFl"), move=True)
        self.assertEqual((result.status, result.applied), ("cooldown", 0))
        self.assertNotIn("ImportChatInviteRequest", client.calls)

    async def test_the_survey_only_reads(self):
        client = FakeClient(slots=[slot(1), used(2, 999, days(-1)), used(3, 999, days(3))],
                            chats=[NS(id=999, title="VIBE VILLAIN")], invite=PLAIN_INVITE)
        result = await survey_account(account(client), ("invite", "6BrTWw893K5kYmFl"))
        self.assertEqual(result.status, "survey")
        self.assertTrue(result.premium)
        self.assertEqual((result.slots_total, result.slots_free, result.slots_elsewhere, result.movable),
                         (3, 1, 2, 1))
        self.assertEqual(result.elsewhere, "VIBE VILLAIN")
        self.assertGreater(result.cooldown_until, 0)
        self.assertEqual((result.member, result.chat_type, result.boostable), (False, "supergroup", True))
        self.assertEqual(client.calls, ["get_me", "CheckChatInviteRequest", "GetMyBoostsRequest"])
        row = survey_dict("k", result)
        self.assertEqual((row["key"], row["movable_now"], row["target_title"], row["members"]),
                         ("k", 1, "Target GC", 12))
        self.assertNotIn("applied", row)

    async def test_the_survey_of_a_basic_group_says_it_cannot_be_boosted(self):
        client = FakeClient(slots=[slot(1)], invite=BASIC_INVITE)
        result = await survey_account(account(client), ("invite", "6BrTWw893K5kYmFl"))
        self.assertEqual((result.chat_type, result.boostable, result.target_title), ("basic group", False, "Small GC"))
        self.assertNotIn("ImportChatInviteRequest", client.calls)

    async def test_the_survey_of_a_public_target_reads_membership(self):
        client = FakeClient(slots=[slot(1)], member=True)
        result = await survey_account(account(client), USERNAME)
        self.assertEqual((result.status, result.member, result.chat_type, result.boostable),
                         ("survey", True, "supergroup", True))
        self.assertEqual(client.calls, ["get_me", "get_entity", "GetParticipantRequest", "GetMyBoostsRequest"])

    async def test_the_survey_skips_non_premium_and_broken_sessions(self):
        client = FakeClient(premium=False, invite=PLAIN_INVITE)
        result = await survey_account(account(client), ("invite", "6BrTWw893K5kYmFl"))
        self.assertEqual((result.status, result.premium), ("not-premium", False))
        self.assertEqual(client.calls, ["get_me"])
        result = await survey_account(account(None, ensure_error=SafeError("no session")), ("invite", "x"))
        self.assertEqual((result.status, result.detail), ("no-session", "SafeError"))


class BoostOpsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.a.store.update(label="Account 24", session_name="sessions/a.session", library="telethon")
        self.client_a = FakeClient(slots=[slot(1), slot(2)], invite=PLAIN_INVITE)
        self.a.sessions.ensure = AsyncMock(return_value=NS(library="telethon", client=self.client_a))
        self.b = self.rt.registry.create()
        self.b.store.update(label="Account 25", session_name="sessions/b.session", library="telethon")
        self.client_b = FakeClient(premium=False, invite=PLAIN_INVITE)
        self.b.sessions.ensure = AsyncMock(return_value=NS(library="telethon", client=self.client_b))
        self.c = self.rt.registry.create()
        self.c.store.update(label="Account 26", session_name="sessions/c.session", library="telethon")
        self.c.sessions.ensure = AsyncMock(side_effect=SafeError("no session"))
        self.saved = os.environ.pop(owner_ops.ENV_KEY, None)

    async def asyncTearDown(self):
        await owner_ops.drain()
        os.environ.pop(owner_ops.ENV_KEY, None)
        if self.saved is not None:
            os.environ[owner_ops.ENV_KEY] = self.saved
        await self.rt.registry.close()
        self.temp.cleanup()

    def record(self, op_id):
        return self.controller.reload()[owner_ops.STATE_KEY][op_id]

    async def run_op(self, op, op_id="b1"):
        os.environ[owner_ops.ENV_KEY] = json.dumps({"id": op_id, "ops": [op]})
        with patch.object(owner_ops.asyncio, "sleep", new=_fast_sleep):
            ran = await owner_ops.run_one_shot_ops(self.rt)
            pending = self.record(op_id) if ran else None
            await owner_ops.drain()
        return ran, pending

    async def test_the_survey_is_read_only_and_finishes_in_the_record(self):
        ran, pending = await self.run_op({"op": "boost_survey", "link": LINK})
        self.assertTrue(ran)
        self.assertTrue(pending["pending"])
        self.assertEqual(pending["results"], [{"op": "boost_survey", "ok": True, "pending": True,
                                               "accounts": 3, "move": False}])
        final = self.record("b1")
        self.assertFalse(final["pending"])
        self.assertIn("finished_at", final["results"][0])
        rows = final["results"][0]["accounts"]
        self.assertEqual([row["label"] for row in rows], ["Account 24", "Account 25", "Account 26"])
        self.assertEqual((rows[0]["status"], rows[0]["slots_total"], rows[0]["slots_free"], rows[0]["chat_type"],
                          rows[0]["boostable"], rows[0]["target_title"]), ("survey", 2, 2, "supergroup", True, "Target GC"))
        self.assertEqual(rows[1]["status"], "not-premium")
        self.assertEqual(rows[2]["status"], "no-session")
        self.assertEqual(self.client_a.calls, ["get_me", "CheckChatInviteRequest", "GetMyBoostsRequest"])
        self.assertEqual(self.client_b.calls, ["get_me"])
        self.assertEqual(self.controller.reload()["notices"], [])
        self.assertNotIn("6BrTWw893K5kYmFl", json.dumps(final))

    async def test_the_boost_joins_boosts_leaves_and_reports(self):
        ran, pending = await self.run_op({"op": "boost_chat", "link": LINK, "move": True}, "b2")
        self.assertTrue(ran)
        self.assertTrue(pending["pending"])
        final = self.record("b2")
        rows = final["results"][0]["accounts"]
        self.assertEqual((rows[0]["status"], rows[0]["applied"], rows[0]["joined"], rows[0]["left"]),
                         ("applied", 2, True, "yes"))
        self.assertEqual(rows[1]["status"], "not-premium")
        self.assertEqual(rows[2]["status"], "no-session")
        self.assertIn("ImportChatInviteRequest", self.client_a.calls)
        self.assertIn("ApplyBoostRequest", self.client_a.calls)
        self.assertIn("LeaveChannelRequest", self.client_a.calls)
        self.assertFalse(self.client_a.member)
        self.assertEqual(self.client_b.calls, ["get_me"])
        notice = self.controller.reload()["notices"][0]
        self.assertIn("BOOST REPORT", notice)
        self.assertIn("Total boosts applied: 2", notice)
        self.assertNotIn("report", final["results"][0])
        self.assertNotIn("6BrTWw893K5kYmFl", json.dumps(final))

    async def test_without_move_a_slot_on_another_chat_stays_there(self):
        self.client_a = FakeClient(slots=[used(1, 999, days(-1)), slot(2)],
                                   chats=[NS(id=999, title="VIBE VILLAIN")], invite=PLAIN_INVITE)
        self.a.sessions.ensure = AsyncMock(return_value=NS(library="telethon", client=self.client_a))
        await self.run_op({"op": "boost_chat", "link": LINK, "move": False}, "b3")
        rows = self.record("b3")["results"][0]["accounts"]
        self.assertEqual((rows[0]["status"], rows[0]["applied"], rows[0]["slots_elsewhere"]), ("applied", 1, 1))
        self.assertEqual(rows[0]["elsewhere"], "VIBE VILLAIN")
        self.assertEqual(self.client_a.slots[0].peer.channel_id, 999)

    async def test_an_invalid_link_is_refused_before_anything_starts(self):
        ran, pending = await self.run_op({"op": "boost_chat", "link": "https://example.com/x"}, "b4")
        self.assertTrue(ran)
        self.assertFalse(pending["pending"])
        self.assertEqual(pending["results"], [{"op": "boost_chat", "ok": False, "error": "InvalidTarget"}])
        self.assertEqual(self.client_a.calls, [])
        self.assertEqual(self.controller.reload()["notices"], [])

    async def test_the_same_id_never_runs_twice(self):
        await self.run_op({"op": "boost_survey", "link": LINK}, "b5")
        os.environ[owner_ops.ENV_KEY] = json.dumps({"id": "b5", "ops": [{"op": "boost_chat", "link": LINK, "move": True}]})
        self.assertFalse(await owner_ops.run_one_shot_ops(self.rt))
        self.assertEqual(self.client_a.calls, ["get_me", "CheckChatInviteRequest", "GetMyBoostsRequest"])
        self.assertEqual(self.controller.reload()["notices"], [])

    async def test_an_account_is_not_touched_while_its_forwarder_holds_the_lock(self):
        os.environ[owner_ops.ENV_KEY] = json.dumps({"id": "b6", "ops": [{"op": "boost_survey", "link": LINK}]})
        with patch.object(owner_ops.asyncio, "sleep", new=_fast_sleep):
            await owner_ops.run_one_shot_ops(self.rt)
            await self.a.engine.lock.acquire()  # the forwarder of Account 24 is busy
            job = asyncio.create_task(owner_ops.drain())
            for _ in range(8):
                await _REAL_SLEEP(0)
            self.assertFalse(job.done())
            self.assertEqual(self.client_a.calls, [])
            self.assertEqual(self.client_b.calls, [])
            self.a.engine.lock.release()
            await job
        rows = self.record("b6")["results"][0]["accounts"]
        self.assertEqual([row["status"] for row in rows], ["survey", "not-premium", "no-session"])


if __name__ == "__main__":
    unittest.main()
