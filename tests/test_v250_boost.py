"""v2.50: /boost - owner-only Premium boost (join -> boost -> leave), fake clients only.

No test touches the network or a real session: every Telegram call is answered
by FakeClient, which records the requests and keeps a tiny in-memory state.
"""
import asyncio
import datetime
import logging
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import bot
import chat_boost
import owner_ops
from chat_boost import BoostResult, boost_account, format_report, parse_target
from storage import SafeError, Store
from telethon.errors import FloodWaitError, UserNotParticipantError

_REAL_SLEEP = asyncio.sleep


async def _fast_sleep(_seconds):
    """Skip the pacing delay but still yield to the event loop."""
    await _REAL_SLEEP(0)

TARGET = ("username", "Redactexdx")
INVITE = ("invite", "1VsKPVziAVlmMDc9")


class ChatInviteRequest:
    """Only the class NAME matters: boost_account skips such chats."""


class Channel:
    """Named like Telethon's channel/supergroup constructor (boostable)."""

    def __init__(self, id, title="Redacted", access_hash=1):
        self.id, self.title, self.access_hash = id, title, access_hash
        self.broadcast, self.megagroup = False, True


def days(offset):
    return datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=offset)


def slot(number, peer=None, cooldown=None):
    return NS(slot=number, peer=peer, cooldown_until_date=cooldown)


def used(number, chat_id, cooldown=None):
    return slot(number, peer=NS(channel_id=chat_id), cooldown=cooldown)


class FakeClient:
    def __init__(self, *, premium=True, slots=(), chats=(), member=False, apply_error=None,
                 flood_wait=0, target_id=555, invite=None):
        self.premium = premium
        self.slots = list(slots)
        self.chats = list(chats)
        self.member = member
        self.apply_error = apply_error
        self.flood_wait = flood_wait
        self.flooded = False
        self.target_id = target_id
        self.invite = invite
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
            return self.invite or NS(chat=Channel(self.target_id))
        if name == "ImportChatInviteRequest":
            self.member = True
            return NS(chats=[Channel(self.target_id)])
        if name == "GetMyBoostsRequest":
            return NS(my_boosts=list(self.slots), chats=list(self.chats))
        if name == "GetBoostsStatusRequest":
            return NS(boosts=self.boosts, level=1)
        if name == "ApplyBoostRequest":
            if self.flood_wait and not self.flooded:
                self.flooded = True
                raise FloodWaitError(request=None, capture=self.flood_wait)
            if self.apply_error:
                raise self.apply_error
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


async def _await(value):
    return value


class ParseTargetTests(unittest.TestCase):
    def test_boost_links_and_plain_names(self):
        for text in ("https://t.me/boost/Redactexdx", "http://t.me/boost/Redactexdx/",
                     "https://t.me/boost/Redactexdx?x=1", "t.me/boost/Redactexdx",
                     "tg://boost?domain=Redactexdx", "https://t.me/Redactexdx",
                     "https://t.me/s/Redactexdx", "@Redactexdx", "Redactexdx"):
            self.assertEqual(parse_target(text), TARGET, text)

    def test_invite_links(self):
        self.assertEqual(parse_target("https://t.me/+1VsKPVziAVlmMDc9"), INVITE)
        self.assertEqual(parse_target("https://t.me/joinchat/1VsKPVziAVlmMDc9"), INVITE)

    def test_anything_else_is_refused(self):
        for text in ("", "   ", "https://t.me/Redactexdx/123", "https://example.com/x",
                     "ab", "a" * 40, "https://t.me/+short", "tg://resolve?domain=x"):
            with self.assertRaises(SafeError, msg=text):
                parse_target(text)


class BoostAccountTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # An earlier test file may leave a root log handler that points at a
        # deleted temp folder; keep this module's INFO line away from it.
        self._logger = logging.getLogger("chat_boost")
        self._saved = (self._logger.propagate, list(self._logger.handlers))
        self._logger.propagate = False
        self._logger.handlers = [logging.NullHandler()]

    async def asyncTearDown(self):
        self._logger.propagate, self._logger.handlers = self._saved

    async def test_a_non_premium_account_never_touches_the_chat(self):
        client = FakeClient(premium=False)
        result = await boost_account(account(client), TARGET)
        self.assertEqual(result.status, "not-premium")
        self.assertEqual(client.calls, ["get_me"])

    async def test_free_slots_are_applied_and_the_account_leaves(self):
        client = FakeClient(slots=[slot(1), slot(2)])
        result = await boost_account(account(client), TARGET)
        self.assertEqual(result.status, "applied")
        self.assertEqual(result.applied, 2)
        self.assertEqual((result.boosts_before, result.boosts_after), (0, 2))
        self.assertEqual((result.joined, result.left), (True, "yes"))
        self.assertEqual(client.calls, [
            "get_me", "get_entity", "GetParticipantRequest", "GetMyBoostsRequest",
            "JoinChannelRequest", "get_input_entity", "GetBoostsStatusRequest",
            "ApplyBoostRequest", "GetBoostsStatusRequest", "GetMyBoostsRequest",
            "LeaveChannelRequest", "GetParticipantRequest"])

    async def test_used_slots_are_never_moved_without_the_word_move(self):
        client = FakeClient(slots=[used(1, 999, days(3))], chats=[NS(id=999, title="VIBE VILLAIN")])
        result = await boost_account(account(client), TARGET)
        self.assertEqual(result.status, "cooldown")
        self.assertEqual((result.applied, result.slots_elsewhere), (0, 1))
        self.assertEqual(result.elsewhere, "VIBE VILLAIN")
        self.assertGreater(result.cooldown_until, 0)
        self.assertNotIn("JoinChannelRequest", client.calls)
        self.assertNotIn("ApplyBoostRequest", client.calls)

    async def test_move_shifts_a_slot_whose_cooldown_has_passed(self):
        client = FakeClient(slots=[used(1, 999, days(-1)), slot(2)],
                            chats=[NS(id=999, title="VIBE VILLAIN")])
        result = await boost_account(account(client), TARGET, move=True)
        self.assertEqual(result.status, "applied")
        self.assertEqual(result.applied, 2)
        applied = [r for r in client.requests if type(r).__name__ == "ApplyBoostRequest"]
        self.assertEqual(len(applied), 2)  # free slots first, the move in its own request
        self.assertEqual(applied[0].slots, [2])
        self.assertEqual(applied[1].slots, [1])

    async def test_a_refused_move_keeps_the_free_boosts(self):
        class Refused(Exception):
            pass

        class RefusingClient(FakeClient):
            async def __call__(self, request):
                if type(request).__name__ == "ApplyBoostRequest" and request.slots == [1]:
                    self.calls.append("ApplyBoostRequest")
                    self.requests.append(request)
                    raise Refused()
                return await super().__call__(request)

        client = RefusingClient(slots=[used(1, 999, days(-1)), slot(2)],
                                chats=[NS(id=999, title="VIBE VILLAIN")])
        result = await boost_account(account(client), TARGET, move=True)
        self.assertEqual((result.status, result.applied), ("applied", 1))
        self.assertEqual(result.detail, "move-Refused")
        self.assertIn("move refused (Refused)", format_report(TARGET, [result], move=True))

    async def test_move_respects_a_running_cooldown(self):
        client = FakeClient(slots=[used(1, 999, days(3))], chats=[NS(id=999, title="VIBE VILLAIN")])
        result = await boost_account(account(client), TARGET, move=True)
        self.assertEqual((result.status, result.applied), ("cooldown", 0))
        self.assertNotIn("ApplyBoostRequest", client.calls)

    async def test_slots_already_on_the_target_are_left_alone(self):
        client = FakeClient(slots=[used(1, 555)])
        result = await boost_account(account(client), TARGET)
        self.assertEqual((result.status, result.slots_on_target), ("already", 1))
        self.assertNotIn("JoinChannelRequest", client.calls)
        self.assertNotIn("ApplyBoostRequest", client.calls)

    async def test_an_existing_member_is_never_removed(self):
        client = FakeClient(slots=[slot(1)], member=True)
        result = await boost_account(account(client), TARGET)
        self.assertEqual((result.status, result.left), ("applied", "stayed"))
        self.assertNotIn("JoinChannelRequest", client.calls)
        self.assertNotIn("LeaveChannelRequest", client.calls)

    async def test_a_short_flood_wait_is_waited_once(self):
        client = FakeClient(slots=[slot(1)], flood_wait=3)
        with patch.object(chat_boost.asyncio, "sleep", new=AsyncMock()) as slept:
            result = await boost_account(account(client), TARGET)
        self.assertEqual(result.status, "applied")
        slept.assert_awaited_once()
        self.assertEqual(client.calls.count("ApplyBoostRequest"), 2)

    async def test_a_long_flood_wait_is_reported_and_never_slept(self):
        client = FakeClient(slots=[slot(1)], flood_wait=999)
        with patch.object(chat_boost.asyncio, "sleep", new=AsyncMock()) as slept:
            result = await boost_account(account(client), TARGET)
        slept.assert_not_awaited()
        self.assertEqual((result.status, result.detail, result.left), ("error", "FloodWaitError", "yes"))

    async def test_a_failed_apply_still_leaves(self):
        client = FakeClient(slots=[slot(1)], apply_error=ValueError("no values are ever reported"))
        result = await boost_account(account(client), TARGET)
        self.assertEqual((result.status, result.detail, result.left), ("error", "ValueError", "yes"))
        self.assertNotIn("no values", result.detail)

    async def test_other_session_types_and_missing_sessions_are_skipped(self):
        result = await boost_account(account(None, library="pyrogram"), TARGET)
        self.assertEqual(result.status, "unsupported")
        result = await boost_account(account(None, ensure_error=SafeError("no session")), TARGET)
        self.assertEqual((result.status, result.detail), ("no-session", "SafeError"))

    async def test_an_invite_link_joins_boosts_and_leaves(self):
        client = FakeClient(slots=[slot(1)])
        result = await boost_account(account(client), INVITE)
        self.assertEqual((result.status, result.left), ("applied", "yes"))
        self.assertIn("ImportChatInviteRequest", client.calls)
        self.assertNotIn("JoinChannelRequest", client.calls)

    async def test_a_basic_group_is_never_joined(self):
        class Chat:
            def __init__(self, id):
                self.id, self.title = id, "Small GC"

        client = FakeClient(slots=[slot(1)], invite=NS(title="Small GC", channel=False, broadcast=False))
        result = await boost_account(account(client), INVITE)
        self.assertEqual((result.status, result.chat_type, result.boostable), ("not-boostable", "basic group", False))
        self.assertNotIn("ImportChatInviteRequest", client.calls)
        client = FakeClient(slots=[slot(1)])
        client.get_entity = lambda value: _await(Chat(555))
        result = await boost_account(account(client), TARGET)
        self.assertEqual((result.status, result.chat_type), ("not-boostable", "basic group"))
        self.assertNotIn("JoinChannelRequest", client.calls)
        self.assertIn("a basic group cannot be boosted", format_report(TARGET, [result], move=False))

    async def test_a_chat_that_needs_a_join_request_is_skipped(self):
        client = FakeClient(slots=[slot(1)], invite=ChatInviteRequest())
        result = await boost_account(account(client), INVITE)
        self.assertEqual(result.status, "join-request-required")
        self.assertNotIn("ImportChatInviteRequest", client.calls)


class ReportTests(unittest.TestCase):
    def results(self):
        return [
            BoostResult("Account 5", "not-premium"),
            BoostResult("Account 23", "cooldown", premium=True, slots_total=4, slots_elsewhere=4,
                        elsewhere="VIBE VILLAIN", cooldown_until=1798000000),
            BoostResult("Account 24", "applied", premium=True, slots_total=4, slots_free=4, applied=4,
                        boosts_before=0, boosts_after=4, joined=True, left="yes"),
        ]

    def test_report_totals_and_the_move_tip(self):
        text = format_report(TARGET, self.results(), move=False)
        self.assertIn("BOOST REPORT — @Redactexdx", text)
        self.assertIn("move: off", text)
        self.assertIn("Total boosts applied: 4", text)
        self.assertIn("not Premium", text)
        self.assertIn("VIBE VILLAIN", text)
        self.assertIn("left ✓", text)
        self.assertIn("`free`", text)  # v2.62: the tip names the opt-out word
        self.assertNotIn("STILL A MEMBER", text)

    def test_report_without_the_tip_when_move_was_used(self):
        text = format_report(TARGET, self.results(), move=True)
        self.assertIn("move: ON", text)
        self.assertNotIn("Tip:", text)

    def test_report_flags_an_account_that_did_not_leave(self):
        rows = [BoostResult("Account 24", "applied", premium=True, slots_total=1, slots_free=1,
                            applied=1, joined=True, left="no")]
        text = format_report(TARGET, rows, move=False)
        self.assertIn("STILL A MEMBER", text)
        self.assertIn("Total boosts applied: 1", text)


class BoostCommandTests(unittest.IsolatedAsyncioTestCase):
    """v2.62: /boost <link> MOVES slots that are still on another chat (the word
    `free` opts out), runs beside the workers as a deferred job and queues its
    report as a notice; a second run is refused while one is in progress."""

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.account = self.rt.current
        self.account.store.update(registered=True, account_user_id=7777, detected_user_id=7777, label="Account 1")
        self.second = self.rt.registry.create()
        self.second.store.update(registered=True, account_user_id=8888, detected_user_id=8888, label="Account 2")
        self.ctx = NS(application=NS(bot_data={"runtime": self.rt}, bot=NS(send_message=AsyncMock())),
                      user_data={}, args=[])

    async def asyncTearDown(self):
        await owner_ops.drain()
        await self.rt.registry.close()
        self.temp.cleanup()

    def message(self, uid=1234):
        return NS(effective_user=NS(id=uid), effective_chat=NS(type="private"),
                  effective_message=NS(text="", reply_text=AsyncMock(), delete=AsyncMock()),
                  callback_query=None)

    def shown(self, update):
        return "\n".join(call.args[0] for call in update.effective_message.reply_text.await_args_list)

    def report(self):
        """The last notice the run delivered to the owner (the flush empties the queue)."""
        calls = self.ctx.application.bot.send_message.await_args_list
        return calls[-1].args[1] if calls else ""

    async def test_only_the_owner_may_boost(self):
        update = self.message(uid=999)
        self.ctx.args = ["Redactexdx"]
        with patch.object(chat_boost, "boost_account", new=AsyncMock()) as run:
            await bot.boost_command(update, self.ctx)
        run.assert_not_awaited()
        self.assertIn("Access denied", self.shown(update))

    async def test_usage_is_shown_without_a_target(self):
        update = self.message()
        self.ctx.args = []
        with patch.object(chat_boost, "boost_account", new=AsyncMock()) as run:
            await bot.boost_command(update, self.ctx)
        run.assert_not_awaited()
        self.assertIn("Usage: /boost", self.shown(update))

    async def test_a_bad_link_is_refused_before_any_account_is_touched(self):
        update = self.message()
        self.ctx.args = ["https://example.com/x"]
        with patch.object(chat_boost, "boost_account", new=AsyncMock()) as run:
            await bot.boost_command(update, self.ctx)
        run.assert_not_awaited()
        self.assertIn("Usage: /boost", self.shown(update))

    async def test_the_link_alone_moves_slots_and_the_report_is_queued(self):
        update = self.message()
        self.ctx.args = ["https://t.me/boost/Redactexdx"]
        rows = [BoostResult("Account 1", "not-premium"),
                BoostResult("Account 2", "applied", premium=True, slots_total=4, slots_free=4,
                            applied=4, joined=True, left="yes")]
        with patch.object(chat_boost, "boost_account", new=AsyncMock(side_effect=rows)) as run, \
                patch.object(owner_ops.asyncio, "sleep", new=_fast_sleep):
            await bot.boost_command(update, self.ctx)
            await owner_ops.drain()
        self.assertEqual(run.await_count, 2)
        self.assertEqual(run.await_args.args[1], TARGET)
        self.assertIs(run.await_args.kwargs["move"], True)  # v2.62: moving is the default
        text = self.shown(update)
        self.assertIn("Boosting @Redactexdx", text)
        self.assertIn("move: ON", text)
        self.assertNotIn("Total boosts applied", text)  # the report is a notice, not the reply
        notice = self.report()
        self.assertIn("BOOST REPORT", notice)
        self.assertIn("move: ON", notice)
        self.assertIn("Total boosts applied: 4", notice)
        self.assertNotIn(owner_ops.STATE_KEY, self.store.reload())  # a command writes no one-shot record

    async def test_the_word_free_keeps_a_free_slots_only_run(self):
        update = self.message()
        self.ctx.args = ["Redactexdx", "free"]
        rows = [BoostResult("Account 1", "not-premium"), BoostResult("Account 2", "not-premium")]
        with patch.object(chat_boost, "boost_account", new=AsyncMock(side_effect=rows)) as run, \
                patch.object(owner_ops.asyncio, "sleep", new=_fast_sleep):
            await bot.boost_command(update, self.ctx)
            await owner_ops.drain()
        self.assertEqual(run.await_count, 2)
        self.assertIs(run.await_args.kwargs["move"], False)
        self.assertIn("move: off", self.shown(update))
        self.assertIn("move: off", self.report())

    async def test_one_failing_profile_does_not_stop_the_others(self):
        update = self.message()
        self.ctx.args = ["Redactexdx"]
        rows = [RuntimeError("boom"), BoostResult("Account 2", "not-premium")]
        with patch.object(chat_boost, "boost_account", new=AsyncMock(side_effect=rows)) as run, \
                patch.object(owner_ops.asyncio, "sleep", new=_fast_sleep):
            await bot.boost_command(update, self.ctx)
            await owner_ops.drain()
        self.assertEqual(run.await_count, 2)
        notice = self.report()
        self.assertIn("RuntimeError", notice)
        self.assertIn("Account 2", notice)
        self.assertNotIn("boom", notice)  # Only the class name is ever shown.

    async def test_a_second_run_is_refused_while_one_is_in_progress(self):
        gate = asyncio.Event()

        async def _slow(account, target, **kwargs):
            await gate.wait()
            return BoostResult("Account 1", "not-premium")

        with patch.object(chat_boost, "boost_account", new=_slow), \
                patch.object(owner_ops.asyncio, "sleep", new=_fast_sleep):
            first = self.message()
            self.ctx.args = ["Redactexdx"]
            await bot.boost_command(first, self.ctx)
            self.assertIn("move: ON", self.shown(first))
            second = self.message()
            await bot.boost_command(second, self.ctx)
            self.assertIn("already in progress", self.shown(second))
            gate.set()
            await owner_ops.drain()
            third = self.message()
            await bot.boost_command(third, self.ctx)  # the finished run no longer blocks a new one
            self.assertIn("Boosting @Redactexdx", self.shown(third))
            await owner_ops.drain()
        self.assertEqual(self.report().count("BOOST REPORT"), 1)


if __name__ == "__main__":
    unittest.main()
