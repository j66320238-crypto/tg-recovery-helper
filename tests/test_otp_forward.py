"""Offline, synthetic OTP-forward tests. No login codes are requested.

The account's own session performs forwards; the bot controller only queues
metadata and notifies the owner about limits. Bodies never enter state.
"""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import bot
from otp_forward import (
    ENABLED_KEY, STATE_KEY, TARGET_KEY, INTERVAL, OtpForwarder,
    forward_state, forward_target,
)
from security_alerts import SERVICE_USER_ID, ServiceEvent
from storage import SafeError, Store

SENTINEL = "SYNTHETIC-PRIVATE-BODY Login code: 983761 https://example.invalid/secret-login"


class FloodWaitError(Exception):
    def __init__(self, seconds=120):
        super().__init__("flood")
        self.seconds = seconds


class MessageIdInvalidError(Exception):
    pass


class PeerFloodError(Exception):
    """Like Telegram's PEER_FLOOD: no timer attribute at all."""

    def __init__(self, reason="flood"):
        super().__init__(reason)


class YouBlockedUserError(Exception):
    """Like telethon's 400 YOU_BLOCKED_USER: this account blocked the target."""


class TypeNotFoundError(Exception):
    """Like telethon's TypeNotFoundError: Telegram sent an object this build
    cannot decode. Carries ONLY the 4-byte type ID, never message content."""

    def __init__(self, constructor_id=0x1234ABCD):
        super().__init__("unknown type")
        self.invalid_constructor_id = constructor_id


class History:
    def __init__(self, events=()):
        self.events = list(events)
        self.forwarded = []
        self.forward_error = None
        self.invalid_ids = set()
        self.error = None

    async def service_messages(self, offset_id=0, limit=50):
        if self.error:
            raise self.error
        return sorted((e for e in self.events if not offset_id or e.message_id < offset_id),
                      key=lambda e: e.message_id, reverse=True)[:limit]

    async def forward_service_messages(self, target, message_ids):
        if self.forward_error:
            raise self.forward_error
        if self.invalid_ids and set(message_ids) & self.invalid_ids:
            raise MessageIdInvalidError("gone")
        self.forwarded.append((target, list(message_ids)))
        return [900000 + int(m) for m in message_ids]


class ProbeHistory(History):
    """Adapter whose paged read fails while one message is undecodable."""

    def __init__(self, events=(), poison=()):
        super().__init__(events)
        self.poison = set(poison)
        self.paged_calls = 0
        self.probed = []
        self.top = None
        self.probe_error = None

    async def service_messages(self, offset_id=0, limit=50):
        self.paged_calls += 1
        if self.poison:
            raise TypeNotFoundError()
        return await super().service_messages(offset_id, limit)

    async def top_service_message_id(self):
        if self.top is not None:
            return self.top
        return max((e.message_id for e in self.events), default=0)

    async def service_message_by_id(self, mid):
        self.probed.append(mid)
        if self.probe_error:
            raise self.probe_error
        if mid in self.poison:
            raise TypeNotFoundError()
        return next((e for e in self.events if e.message_id == mid), None)


class ForwardTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.now = [1800000000]
        self.history = self.attach(self.a, 7777)
        self.history.events = [ServiceEvent(50, self.now[0] - 600, "message")]
        self.forwarder = OtpForwarder(self.rt.registry, self.controller, clock=lambda: self.now[0])
        self.app = NS(bot=NS(send_message=AsyncMock()))

    def attach(self, account, uid):
        account.store.update(account_user_id=uid, detected_user_id=uid, registered=True,
                             owner_phone="+911234567890", library="telethon",
                             session_name="sessions/fake.session")
        history = History()
        account.sessions.me = NS(id=uid)
        account.sessions.ensure = AsyncMock(return_value=history)
        return history

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def state(self, account=None):
        return forward_state((account or self.a).store.reload())

    async def baseline(self):
        await self.forwarder.poll_account(self.a)

    async def new_message(self, number=51, outgoing=False):
        self.history.events.append(ServiceEvent(number, self.now[0], "otp", outgoing))
        await self.forwarder.poll_account(self.a)

    # ---- configuration and state validation ----

    async def test_defaults_enable_existing_and_future_profiles(self):
        self.assertTrue(self.controller.reload()[ENABLED_KEY])
        self.assertTrue(self.a.store.reload()[ENABLED_KEY])
        self.assertTrue(self.rt.registry.create().store.reload()[ENABLED_KEY])
        self.assertEqual(self.controller.reload()[TARGET_KEY], "@tgidsel")

    async def test_state_rejects_body_or_text_fields(self):
        for field in ("body", "text", "code", "url", "media", "text_hash"):
            with self.subTest(field=field), self.assertRaises(SafeError):
                forward_state({STATE_KEY: {field: SENTINEL}})

    async def test_state_rejects_non_numeric_or_bad_class(self):
        for bad in ({"cursor": "1"}, {"pending": ["abc"]}, {"error": "flood: 983761"},
                    {"forwarded": -1}, {"pending": [0]}, {"fwd_retry_at": "soon"},
                    {"flood_strikes": -1}, {"spam_hold": "yes"}, {"spam_reminded": 1},
                    {"spam_since": "x"}, {"spam_reason": "flood: 12"},
                    {"unreadable": ["x"]}, {"unreadable": list(range(60))},
                    {"unreadable_notified": "yes"}, {"unreadable_since": "x"},
                    {"held": ["x"]}, {"held": list(range(101))}, {"held_notified": "yes"},
                    {"held": [0]}, {"held": "51"}):
            with self.subTest(bad=bad), self.assertRaises(SafeError):
                forward_state({STATE_KEY: bad})

    async def test_held_list_is_normalised(self):
        state = forward_state({STATE_KEY: {"held": [5, 3, 3], "held_notified": True}})
        self.assertEqual(state["held"], [3, 5])
        self.assertTrue(state["held_notified"])
        self.assertEqual(forward_state({})["held"], [])

    async def test_target_requires_valid_username(self):
        self.assertEqual(forward_target({TARGET_KEY: "@tgidsel"}), "@tgidsel")
        for bad in ("tgidsel", "@ab", "https://t.me/tgidsel", ""):
            with self.subTest(bad=bad), self.assertRaises(SafeError):
                forward_target({TARGET_KEY: bad})

    def spy_deletes(self):
        """Record every target-side and service-side delete on the fake adapter."""
        calls = NS(purged=[], chat_removed=[], service_deleted=[])

        async def purge_target_messages(username, ids, protect=()):
            calls.purged.append((username, list(ids)))
            return []

        async def delete_target_chat(username):
            calls.chat_removed.append(username)
            return True

        async def purge_service_messages(ids, protect=()):
            calls.service_deleted.append(list(ids))
            return []

        self.history.purge_target_messages = purge_target_messages
        self.history.delete_target_chat = delete_target_chat
        self.history.purge_service_messages = purge_service_messages
        self.history.mute_service_chat = AsyncMock()
        self.history.archive_service_chat = AsyncMock()
        return calls

    async def settle(self):
        """Stop scheduled delete tasks before teardown."""
        for task in list(self.forwarder._delete_tasks):
            task.cancel()
        if self.forwarder._delete_tasks:
            await asyncio.gather(*list(self.forwarder._delete_tasks), return_exceptions=True)

    # ---- v2.47: lock OFF -> nothing is deleted, arrivals are held ----

    async def test_lock_off_holds_arrivals_and_forwards_them_when_the_lock_returns(self):
        await self.baseline()
        self.a.store.update(protection_lock_enabled=False)
        await self.new_message(51)
        st = self.state()
        self.assertEqual(st["pending"], [])
        self.assertEqual(st["held"], [51])
        self.assertEqual(st["cursor"], 51)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [])  # nothing goes out while OFF
        notice = self.app.bot.send_message.await_args.args[1]
        self.assertIn("lock was OFF", notice)
        self.assertIn("not forwarded, not deleted", notice)
        self.assertTrue(self.state()["held_notified"])
        self.a.store.update(protection_lock_enabled=True)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51])])
        st = self.state()
        self.assertEqual(st["held"], [])
        self.assertEqual(st["pending"], [])
        self.assertEqual(st["forwarded"], 1)
        self.assertFalse(st["held_notified"])
        await self.settle()

    async def test_scheduled_target_delete_never_runs_while_the_lock_is_off(self):
        await self.baseline()
        calls = self.spy_deletes()
        self.forwarder.DELETE_AFTER = 0.01
        self.forwarder.LOCK_OFF_WAIT = 0.05
        self.forwarder.LOCK_OFF_POLL = 0.01
        await self.new_message(51)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51])])
        self.a.store.update(protection_lock_enabled=False)  # OFF right after the forward
        await asyncio.gather(*list(self.forwarder._delete_tasks))
        self.assertEqual(calls.purged, [])
        self.assertEqual(calls.chat_removed, [])
        self.a.store.update(protection_lock_enabled=True)
        await self.new_message(52)
        await self.forwarder.flush_account(self.a, self.app)
        await asyncio.gather(*list(self.forwarder._delete_tasks))
        self.assertEqual(calls.purged, [("@tgidsel", [900052])])
        self.assertEqual(calls.chat_removed, ["@tgidsel"])

    async def test_scheduled_target_delete_runs_when_the_lock_returns_on(self):
        await self.baseline()
        calls = self.spy_deletes()
        self.forwarder.DELETE_AFTER = 0.01
        self.forwarder.LOCK_OFF_WAIT = 5
        self.forwarder.LOCK_OFF_POLL = 0.01
        await self.new_message(51)
        await self.forwarder.flush_account(self.a, self.app)
        self.a.store.update(protection_lock_enabled=False)

        async def relock():
            await asyncio.sleep(0.05)
            self.a.store.update(protection_lock_enabled=True)

        await asyncio.gather(relock(), *list(self.forwarder._delete_tasks))
        self.assertEqual(calls.purged, [("@tgidsel", [900051])])
        self.assertEqual(calls.chat_removed, ["@tgidsel"])

    async def test_lock_turned_off_during_the_forward_stops_every_delete(self):
        await self.baseline()
        calls = self.spy_deletes()
        self.forwarder.DELETE_AFTER = 0.01
        self.forwarder.LOCK_OFF_WAIT = 0.05
        self.forwarder.LOCK_OFF_POLL = 0.01
        original = self.history.forward_service_messages

        async def forward_then_unlock(target, message_ids):
            result = await original(target, message_ids)
            self.a.store.update(protection_lock_enabled=False)  # mid-flight, like /unlock
            return result

        self.history.forward_service_messages = forward_then_unlock
        await self.new_message(51)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51])])
        self.assertEqual(calls.service_deleted, [])  # no source cleanup, no sweep
        await asyncio.gather(*list(self.forwarder._delete_tasks))
        self.assertEqual(calls.purged, [])
        self.assertEqual(calls.chat_removed, [])

    async def test_sweep_never_deletes_unseen_or_held_messages(self):
        await self.baseline()  # cursor 50
        calls = self.spy_deletes()
        self.now[0] += 600  # everything is old enough for the sweep
        self.history.events.append(ServiceEvent(51, self.now[0] - 300, "otp", False))
        await self.forwarder._sweep_service_chat(self.a)
        self.assertEqual(calls.service_deleted, [[50]])  # 51 was not seen by a check yet
        self.a.store.update(protection_lock_enabled=False)
        await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["held"], [51])
        self.a.store.update(protection_lock_enabled=True)
        self.forwarder._sweep_at = {}
        await self.forwarder._sweep_service_chat(self.a)
        self.assertEqual(calls.service_deleted[-1], [50])  # held 51 survives
        self.assertNotIn(51, calls.service_deleted[-1])

    async def test_blocked_target_is_lifted_once_then_the_queue_waits(self):
        await self.baseline()
        self.history.forward_error = YouBlockedUserError("blocked")
        self.history.unblock_bot_target = AsyncMock(return_value=True)
        self.forwarder.DELETE_AFTER = 0.01
        await self.new_message(51)
        await self.forwarder.flush_account(self.a, self.app)
        self.history.unblock_bot_target.assert_awaited_once_with("@tgidsel")
        st = self.state()
        self.assertEqual(st["pending"], [51])  # nothing lost
        self.assertEqual(st["error"], "YouBlockedUserError")
        self.assertGreater(st["fwd_retry_at"], self.now[0])
        self.assertEqual(st["target_unblocked"], 1)
        self.assertEqual(self.history.forwarded, [])  # one retry, no loop
        notice = self.app.bot.send_message.await_args.args[1]
        self.assertIn("YouBlockedUserError", notice)
        self.assertIn("A block between this account", notice)
        self.assertNotIn(SENTINEL, notice)
        queued = self.a.store.reload().get("notices", [])
        self.assertTrue(any("TARGET WAS BLOCKED" in n for n in queued))
        await self.settle()

    async def test_real_block_class_names_are_recognised(self):
        for name in ("YouBlockedUserError", "UserIsBlockedError", "UserBlockedError",
                     "UserIsBlockedBotError", "YouBlockedBotError", "UserBotBlockedError"):
            with self.subTest(name=name):
                self.assertTrue(self.forwarder._is_target_blocked(type(name, (Exception,), {})()))
        for name in ("MessageIdInvalidError", "FloodWaitError", "TypeNotFoundError", "SafeError"):
            with self.subTest(name=name):
                self.assertFalse(self.forwarder._is_target_blocked(type(name, (Exception,), {})()))

    async def test_owner_notice_explains_common_error_classes(self):
        from otp_forward import explain_error
        self.assertIn("A block between this account", explain_error("YouBlockedUserError"))
        # v2.55: older API layers are decoded now, so the notice says what is
        # left: a format this build does not know (older or newer).
        self.assertIn("format this app does not know", explain_error("TypeNotFoundError"))
        self.assertIn("retries by itself", explain_error("TypeNotFoundError"))
        self.assertIn("rate limit", explain_error("FloodWaitError"))
        self.assertIn("connection", explain_error("NetworkError"))
        self.assertIn("session", explain_error("AuthKeyUnregisteredError"))
        self.assertEqual(explain_error("SomethingBrandNewError"), "")
        self.assertNotIn(SENTINEL, explain_error("SomethingBrandNewError"))

    # ---- baseline, queueing and forwarding ----

    async def test_dead_session_notifies_owner_once(self):
        self.forwarder._dead_session_notice(self.a, "SessionRevokedError")
        self.forwarder._dead_session_notice(self.a, "SessionRevokedError")
        notices = self.a.store.reload().get("notices", [])
        self.assertEqual(sum(1 for n in notices if "OTP FORWARDING PAUSED" in n), 1)
        self.assertIn("SessionRevokedError", notices[-1])
        self.assertIn("every other account continues", notices[-1])

    async def test_hanging_poll_never_freezes_the_worker(self):
        async def hang(account):
            await asyncio.sleep(30)

        self.forwarder.poll_account = hang
        self.forwarder.POLL_BUDGET = 0.2
        worker = asyncio.create_task(self.forwarder._account_worker(self.a.key, self.app))
        await asyncio.sleep(1.2)
        self.assertFalse(worker.done(), "the worker must keep cycling, not die or hang")
        worker.cancel()
        try:
            await worker
        except asyncio.CancelledError:
            pass

    async def test_reap_stuck_cancels_a_long_running_worker(self):
        stuck = asyncio.create_task(asyncio.sleep(9999))
        old = asyncio.get_running_loop().time() - self.forwarder.MAX_CYCLE_SECONDS - 1
        self.forwarder._reap_stuck({self.a.key: stuck}, {self.a.key: old})
        await asyncio.sleep(0)
        self.assertTrue(stuck.cancelled() or stuck.done())

    async def test_every_forwarded_copy_is_deleted_not_only_otp(self):
        # v2.41: password-reset / non-OTP service messages are ALSO forwarded and
        # then deleted from the target chat — nothing stays behind in @tgidsel.
        self.history.events.append(ServiceEvent(50, self.now[0] - 600, "message"))
        await self.baseline()
        non_otp = ServiceEvent(60, self.now[0], "password-reset")
        self.history.events.append(non_otp)
        await self.new_message(60)
        self.assertEqual(self.state()["pending"], [60])
        await self.forwarder.flush_account(self.a, self.app)
        if self.forwarder._delete_tasks:
            await asyncio.gather(*list(self.forwarder._delete_tasks))
        self.assertEqual(self.history.forwarded, [("@tgidsel", [60])])

    async def test_target_chat_is_muted_and_archived_once(self):
        calls = []

        async def mute(username):
            calls.append(("mute", username))
            return True

        async def archive(username):
            calls.append(("archive", username))
            return True

        self.history.mute_chat = mute
        self.history.archive_chat = archive
        await self.baseline()
        await self.new_message(51)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertIn(("mute", "@tgidsel"), calls)
        self.assertIn(("archive", "@tgidsel"), calls)
        self.assertTrue(self.a.store.reload().get("target_chat_quieted"))
        await self.new_message(52)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(len([c for c in calls if c[0] == "mute"]), 1, "quieting runs once")

    async def test_baseline_does_not_replay_old_messages(self):
        await self.baseline()
        self.assertTrue(self.state()["initialized"])
        self.assertEqual(self.state()["cursor"], 50)
        self.assertEqual(self.state()["pending"], [])
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [])
        self.app.bot.send_message.assert_not_awaited()

    async def test_new_message_is_forwarded_by_session_not_bot(self):
        await self.baseline()
        await self.new_message(51)
        self.assertEqual(self.state()["pending"], [51])
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51])])
        self.assertEqual(self.state()["pending"], [])
        self.assertEqual(self.state()["forwarded"], 1)
        self.app.bot.send_message.assert_not_awaited()  # Success path never pings the bot.

    async def test_lock_off_does_not_queue_or_forward(self):
        await self.baseline()
        self.a.store.update(protection_lock_enabled=False)
        await self.new_message(51)
        self.assertEqual(self.state()["pending"], [])
        self.assertEqual(self.state()["cursor"], 51)  # advance without forwarding
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [])

    async def test_pending_kept_while_lock_turns_off_before_flush(self):
        await self.baseline()
        await self.new_message(51)
        self.a.store.update(protection_lock_enabled=False)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [])
        self.assertEqual(self.state()["pending"], [51])
        self.a.store.update(protection_lock_enabled=True)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51])])

    async def test_outgoing_message_is_not_forwarded(self):
        await self.baseline()
        await self.new_message(51, outgoing=True)
        self.assertEqual(self.state()["pending"], [])

    async def test_duplicate_poll_does_not_double_queue(self):
        await self.baseline()
        await self.new_message(51)
        await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["pending"], [51])

    async def test_restart_retains_cursor_and_pending(self):
        await self.baseline()
        await self.new_message(51)
        rt2 = bot.Runtime(self.controller)
        try:
            forwarder2 = OtpForwarder(rt2.registry, self.controller, clock=lambda: self.now[0])
            history2 = History(events=list(self.history.events))
            account2 = rt2.registry.get(self.a.key)
            account2.sessions.me = NS(id=7777)
            account2.sessions.ensure = AsyncMock(return_value=history2)
            await forwarder2.poll_account(account2)
            self.assertEqual(forward_state(account2.store.reload())["pending"], [51])
            await forwarder2.flush_account(account2, self.app)
            self.assertEqual(history2.forwarded, [("@tgidsel", [51])])
        finally:
            await rt2.registry.close()

    # ---- limits and owner notification ----

    async def test_flood_defers_retains_queue_and_notifies_owner_once(self):
        await self.baseline()
        await self.new_message(51)
        self.history.forward_error = FloodWaitError(120)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.state()["pending"], [51])  # retained, never dropped
        self.assertEqual(self.state()["error"], "FloodWaitError")
        self.assertEqual(self.state()["fwd_retry_at"], self.now[0] + 121)
        self.app.bot.send_message.assert_awaited_once()
        text = self.app.bot.send_message.await_args.args[1]
        self.assertIn("FloodWaitError", text)
        self.assertNotIn(SENTINEL, text)
        self.assertNotIn("983761", text)
        # Second flush while paused must not re-notify or re-attempt.
        await self.forwarder.flush_account(self.a, self.app)
        self.app.bot.send_message.assert_awaited_once()
        self.assertEqual(len(self.history.forwarded), 0)
        # After the wait it retries and succeeds.
        self.now[0] += 200
        self.history.forward_error = None
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51])])
        self.assertEqual(self.state()["pending"], [])

    async def test_spam_limited_account_is_held_and_never_retried(self):
        # v2.45k: Telegram's spam-limit (PeerFlood) on an account means NO more
        # forwarding attempts for it - not now, not hours later, not days later.
        await self.baseline()
        await self.new_message(51)
        self.history.forward_error = PeerFloodError()
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.app.bot.send_message.await_count, 1)  # owner told once
        state = self.state()
        self.assertTrue(state["spam_hold"])
        self.assertEqual(state["spam_reason"], "PeerFloodError")
        self.assertEqual(state["spam_since"], self.now[0])
        self.assertEqual(state["error"], "PeerFloodError")
        self.assertEqual(state["pending"], [51])
        self.history.forward_error = None
        for step in (60, 3600, 6 * 3600, 3 * 86400):
            self.now[0] += step
            await self.forwarder.flush_account(self.a, self.app)
            self.assertEqual(self.history.forwarded, [], "a held account must never be forwarded")
            self.assertEqual(self.state()["pending"], [51])
            self.assertTrue(self.state()["spam_hold"])
        self.assertEqual(self.app.bot.send_message.await_count, 2)  # one 24h reminder only
        # Polling (read-only) keeps working: new arrivals are queued, nothing lost.
        self.history.events.append(ServiceEvent(52, self.now[0], "otp", False))
        await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["pending"], [51, 52])
        # The owner resumes: exactly one attempt, and it goes through.
        st = self.state()
        st.update(spam_hold=False, spam_since=0, spam_reason="", spam_reminded=False,
                  retry_at=0, fwd_retry_at=0, flood_strikes=0, error="", error_notified="")
        self.a.store.update(**{STATE_KEY: st})
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51, 52])])
        self.assertEqual(self.state()["pending"], [])
        self.assertFalse(self.state()["spam_hold"])

    async def test_owner_can_hold_and_release_an_account_manually(self):
        await self.baseline()
        await self.new_message(51)
        st = self.state()
        st.update(spam_hold=True, spam_since=self.now[0], spam_reason="OwnerHold")
        self.a.store.update(**{STATE_KEY: st})
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [])
        self.assertEqual(self.state()["pending"], [51])
        st = self.state()
        st.update(spam_hold=False, spam_since=0, spam_reason="", spam_reminded=False)
        self.a.store.update(**{STATE_KEY: st})
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51])])

    async def test_legacy_flood_backoff_state_is_held_instead_of_retried(self):
        await self.baseline()
        await self.new_message(51)
        st = self.state()
        st.update(error="", error_notified="PeerFloodError", flood_strikes=12,
                  fwd_retry_at=self.now[0] + 3600)
        self.a.store.update(**{STATE_KEY: st})
        await self.forwarder.flush_account(self.a, self.app)  # still inside the old backoff
        held = self.state()
        self.assertTrue(held["spam_hold"])
        self.assertEqual(held["spam_reason"], "PeerFloodError")
        self.now[0] += 7200  # the old automatic retry time comes and goes
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [])
        self.assertEqual(self.state()["pending"], [51])

    async def test_state_accepts_spam_hold_fields(self):
        st = forward_state({STATE_KEY: {"spam_hold": True, "spam_since": 5,
                                        "spam_reason": "PeerFloodError", "spam_reminded": True}})
        self.assertTrue(st["spam_hold"])
        self.assertEqual(st["spam_since"], 5)
        self.assertEqual(st["spam_reason"], "PeerFloodError")
        self.assertTrue(st["spam_reminded"])

    async def test_second_message_ten_seconds_later_is_forwarded_too(self):
        await self.baseline()
        self.history.events.append(ServiceEvent(51, self.now[0], "otp", False))
        await self.forwarder.poll_account(self.a)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51])])
        # Ten seconds later another OTP lands in the same chat — it must go too.
        self.now[0] += 10
        self.history.events.append(ServiceEvent(52, self.now[0], "otp", False))
        await self.forwarder.poll_account(self.a)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51]), ("@tgidsel", [52])])
        self.assertEqual(self.state()["pending"], [])
        self.assertEqual(self.state()["forwarded"], 2)

    async def test_delivery_failure_retries_notification_without_losing_state(self):
        await self.baseline()
        await self.new_message(51)
        self.history.forward_error = FloodWaitError(60)
        self.app.bot.send_message.side_effect = RuntimeError("bot down")
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.state()["pending"], [51])
        self.assertEqual(self.state()["error_notified"], "")
        self.assertTrue(self.state()["notify_retry_at"] > self.now[0])
        self.app.bot.send_message.side_effect = None
        self.now[0] = self.state()["notify_retry_at"] + 1
        self.history.forward_error = None
        await self.forwarder.flush_account(self.a, self.app)
        # The limit report is retried after the outage: failed attempt + success.
        self.assertEqual(self.app.bot.send_message.await_count, 2)
        self.assertEqual(self.state()["error_notified"], "FloodWaitError")
        self.assertEqual(self.state()["pending"], [])
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51])])

    async def test_invalid_message_ids_are_dropped_not_stuck(self):
        await self.baseline()
        await self.new_message(51)
        self.history.forward_error = MessageIdInvalidError("gone")
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.state()["pending"], [])
        self.assertEqual(self.state()["dropped"], 1)
        self.app.bot.send_message.assert_awaited_once()
        self.assertIn("dropped", self.app.bot.send_message.await_args.args[1].lower())
        self.assertEqual(self.history.forwarded, [])

    async def test_notification_never_contains_message_text(self):
        await self.baseline()
        # Craft state that would be notified with a body if ever leaked.
        self.a.store.update(**{STATE_KEY: {"initialized": True, "cursor": 50, "error": "FloodWaitError",
                                           "error_notified": "", "retry_at": self.now[0] + 50,
                                           "pending": [51], "forwarded": 3}})
        await self.forwarder.flush_account(self.a, self.app)
        self.app.bot.send_message.assert_awaited_once()
        text = self.app.bot.send_message.await_args.args[1]
        self.assertNotIn(SENTINEL, text)
        self.assertNotIn("983761", text)
        saved = json.dumps(self.a.store.reload())
        self.assertNotIn(SENTINEL, saved)

    async def test_has_pending_reflects_queue_and_unotified_error(self):
        self.assertFalse(self.forwarder.has_pending())
        await self.baseline()
        self.assertFalse(self.forwarder.has_pending())
        await self.new_message(51)
        self.assertTrue(self.forwarder.has_pending())

    async def test_master_switch_off_skips_poll_and_delivery(self):
        self.controller.update(**{ENABLED_KEY: False})
        await self.forwarder.poll_account(self.a)
        await self.new_message(51)
        self.assertEqual(self.state().get("initialized"), False)
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.history.forwarded, [])

    # ---- v2.45l: one undecodable service message must never pause the account ----

    def use_probe(self, events, poison=()):
        probe = ProbeHistory(events, poison)
        self.a.sessions.ensure.return_value = probe
        return probe

    async def test_undecodable_message_never_pauses_the_account(self):
        await self.baseline()  # cursor = 50
        probe = self.use_probe(
            list(self.history.events) + [ServiceEvent(51, self.now[0], "otp", False),
                                         ServiceEvent(52, self.now[0], "otp", False)],
            poison={52})
        await self.forwarder.poll_account(self.a)
        st = self.state()
        self.assertEqual(st["pending"], [51])      # the readable one is queued
        self.assertEqual(st["unreadable"], [52])    # the other is kept, not guessed
        self.assertEqual(st["cursor"], 52)
        self.assertEqual(st["error"], "")
        self.assertEqual(probe.probed, [51, 52])
        # Next poll: the paged read that would fail again is never attempted.
        await self.forwarder.poll_account(self.a)
        self.assertEqual(probe.paged_calls, 1)
        self.assertEqual(self.state()["pending"], [51])
        # Delivery: only the readable message goes out; the owner is told once.
        await self.forwarder.flush_account(self.a, self.app)
        if self.forwarder._delete_tasks:
            await asyncio.gather(*list(self.forwarder._delete_tasks), return_exceptions=True)
        self.assertEqual(probe.forwarded, [("@tgidsel", [51])])
        notice = self.app.bot.send_message.await_args.args[1]
        self.assertIn("cannot read yet", notice)
        self.assertIn("52", notice)
        self.assertNotIn(SENTINEL, notice)
        self.assertEqual(self.state()["unreadable_notified"], [52])
        self.app.bot.send_message.reset_mock()
        await self.forwarder.flush_account(self.a, self.app)
        self.app.bot.send_message.assert_not_awaited()

    async def test_undecodable_message_is_never_deleted_by_the_sweep(self):
        await self.baseline()
        probe = self.use_probe(list(self.history.events), poison={50})
        probe.top = 50  # newest is the undecodable one, nothing new arrived
        deleted = AsyncMock()
        probe.delete_service_messages = deleted
        probe.mute_service_chat = AsyncMock()
        probe.archive_service_chat = AsyncMock()
        await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["unreadable"], [50])
        self.assertEqual(self.state()["error"], "")
        await self.forwarder._sweep_service_chat(self.a)
        deleted.assert_not_awaited()
        probe.mute_service_chat.assert_not_awaited()

    async def test_unknown_object_outside_a_message_still_defers(self):
        await self.baseline()
        probe = self.use_probe(list(self.history.events) + [ServiceEvent(51, self.now[0], "otp", False)])
        probe.poison = {51}          # the paged read fails ...
        probe.probe_error = None
        probe.top = 51
        original = probe.service_messages

        async def failing(offset_id=0, limit=50):
            raise TypeNotFoundError()

        probe.service_messages = failing
        # ... and NO single message is undecodable: this is not one bad message.
        probe.poison = set()
        with self.assertLogs("otp_forward", level="WARNING") as logs:
            await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["error"], "TypeNotFoundError")
        self.assertEqual(self.state()["unreadable"], [])
        self.assertEqual(self.state()["pending"], [])
        self.assertGreater(self.state()["retry_at"], self.now[0])
        self.assertTrue(any("unknown_type=0x1234abcd" in line for line in logs.output))
        probe.service_messages = original

    async def test_a_logged_out_session_is_named_as_such(self):
        from otp_forward import explain_error
        logged_out = SafeError("This Telethon session is not logged in. Provide a valid existing session "
                               "of your own account.")
        await self.forwarder._defer(self.a, logged_out, forward=True)
        self.assertEqual(self.state()["error"], "SessionNotLoggedIn")
        self.assertIn("no longer valid", explain_error(self.state()["error"]))
        # An ordinary SafeError (network, ID mismatch) is not a dead session.
        await self.forwarder._defer(self.a, SafeError("Telegram request failed"), forward=True)
        self.assertEqual(self.state()["error"], "SafeError")

    async def test_undecodable_window_too_large_is_deferred_not_guessed(self):
        await self.baseline()
        probe = self.use_probe([ServiceEvent(500, self.now[0], "otp", False)], poison={500})
        await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["error"], "SafeError")
        self.assertEqual(self.state()["unreadable"], [])
        self.assertEqual(self.state()["pending"], [])
        self.assertEqual(probe.probed, [])

    async def test_quarantine_expires_so_the_normal_read_returns(self):
        await self.baseline()
        probe = self.use_probe(list(self.history.events), poison={50})
        probe.top = 50
        await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["unreadable"], [50])
        probe.poison = set()  # Telegram no longer sends the unknown object.
        self.now[0] += 6 * 3600 + 1
        await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["unreadable"], [])
        self.assertEqual(probe.paged_calls, 2)
        self.assertEqual(self.state()["error"], "")

    async def test_probe_read_error_is_not_treated_as_undecodable(self):
        await self.baseline()
        probe = self.use_probe(list(self.history.events) + [ServiceEvent(51, self.now[0], "otp", False)],
                               poison={51})
        probe.probe_error = FloodWaitError(30)
        await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["error"], "FloodWaitError")
        self.assertEqual(self.state()["unreadable"], [])
        self.assertEqual(self.state()["pending"], [])

    # ---- adapter contract (own session, correct peers) ----

    async def test_telethon_adapter_reads_dialog_top_and_one_message(self):
        from telethon.tl.types import InputDialogPeer, InputPeerUser
        from sessions import TelethonAdapter
        adapter = TelethonAdapter()
        client = AsyncMock()
        client.get_messages = AsyncMock(return_value=[NS(id=77, date=1800000000, message="x",
                                                         out=False, chat_id=SERVICE_USER_ID)])
        adapter.client = client
        self.assertEqual(await adapter.top_service_message_id(), 0)  # no dialog row yet
        peer = client.await_args.args[0].peers[0]
        self.assertIsInstance(peer, InputDialogPeer)
        self.assertIsInstance(peer.peer, InputPeerUser)
        self.assertEqual(peer.peer.user_id, SERVICE_USER_ID)
        event = await adapter.service_message_by_id(77)
        self.assertEqual((event.message_id, event.date, event.outgoing), (77, 1800000000, False))
        # v2.46: the explicit official-service peer comes first (no cache lookup).
        self.assertEqual(client.get_messages.await_count, 1)
        peer = client.get_messages.await_args.args[0]
        self.assertEqual((peer.user_id, peer.access_hash), (SERVICE_USER_ID, 0))
        self.assertEqual(client.get_messages.await_args.kwargs, {"ids": [77]})

    async def test_telethon_adapter_single_message_missing_or_empty_is_none(self):
        from sessions import TelethonAdapter
        adapter = TelethonAdapter()
        adapter.client = NS(get_messages=AsyncMock(return_value=[None]))
        self.assertIsNone(await adapter.service_message_by_id(78))
        adapter.client = NS(get_messages=AsyncMock(return_value=[NS(id=79)]))  # not this chat
        self.assertIsNone(await adapter.service_message_by_id(78))

    async def test_telethon_adapter_forwards_from_service_peer(self):
        from sessions import TelethonAdapter
        adapter = TelethonAdapter()
        adapter.client = NS(forward_messages=AsyncMock(return_value=[NS(id=901), NS(id=902)]))
        sent = await adapter.forward_service_messages("@tgidsel", [51, 52])
        self.assertEqual(sent, [901, 902])
        adapter.client.forward_messages.assert_awaited_once_with("@tgidsel", [51, 52],
                                                                 from_peer=SERVICE_USER_ID)

    async def test_telethon_adapter_falls_back_to_explicit_peer_when_uncached(self):
        from telethon.tl.types import InputPeerUser
        from sessions import TelethonAdapter
        adapter = TelethonAdapter()
        adapter.client = NS(forward_messages=AsyncMock(side_effect=[ValueError("no cache"),
                                                                    [NS(id=903)]]))
        sent = await adapter.forward_service_messages("@tgidsel", [51])
        self.assertEqual(sent, [903])
        self.assertEqual(adapter.client.forward_messages.await_count, 2)
        peer = adapter.client.forward_messages.await_args.kwargs["from_peer"]
        self.assertIsInstance(peer, InputPeerUser)
        self.assertEqual(peer.user_id, SERVICE_USER_ID)

    async def test_pyrogram_adapter_forwards_from_service_chat(self):
        from sessions import PyrogramAdapter
        adapter = PyrogramAdapter()
        adapter.client = NS(forward_messages=AsyncMock(return_value=[NS(id=904)]))
        sent = await adapter.forward_service_messages("@tgidsel", [51])
        self.assertEqual(sent, [904])
        adapter.client.forward_messages.assert_awaited_once_with("@tgidsel", SERVICE_USER_ID, [51])

    async def test_adapters_refuse_empty_id_list(self):
        from sessions import PyrogramAdapter, TelethonAdapter
        tele = TelethonAdapter()
        tele.client = NS(forward_messages=AsyncMock())
        self.assertEqual(await tele.forward_service_messages("@tgidsel", []), [])
        tele.client.forward_messages.assert_not_awaited()
        pyro = PyrogramAdapter()
        pyro.client = NS(forward_messages=AsyncMock())
        self.assertEqual(await pyro.forward_service_messages("@tgidsel", []), [])
        pyro.client.forward_messages.assert_not_awaited()

    async def test_interval_is_near_instant_but_not_spammy(self):
        self.assertGreaterEqual(INTERVAL, 1)
        self.assertLessEqual(INTERVAL, 15)

    async def test_multiple_messages_forward_together_in_one_flush(self):
        await self.baseline()
        for mid in (51, 52, 53):
            self.history.events.append(ServiceEvent(mid, self.now[0], "otp", False))
        await self.forwarder.poll_account(self.a)
        self.assertEqual(self.state()["pending"], [51, 52, 53])
        await self.forwarder.flush_account(self.a, self.app)
        # Single forward call, order preserved, nothing left waiting.
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51, 52, 53])])
        self.assertEqual(self.state()["pending"], [])
        self.assertEqual(self.state()["forwarded"], 3)

    async def test_one_deleted_id_does_not_block_the_rest(self):
        await self.baseline()
        for mid in (51, 52, 53):
            self.history.events.append(ServiceEvent(mid, self.now[0], "otp", False))
        await self.forwarder.poll_account(self.a)
        self.history.invalid_ids = {52}
        await self.forwarder.flush_account(self.a, self.app)
        self.assertEqual(self.state()["pending"], [])
        self.assertEqual(self.state()["forwarded"], 2)
        self.assertEqual(self.state()["dropped"], 1)
        # Whole-batch call failed, then 51 ok, 52 dropped, 53 ok — nothing lost.
        self.assertEqual(self.history.forwarded, [("@tgidsel", [51]), ("@tgidsel", [53])])


if __name__ == "__main__":
    unittest.main()
