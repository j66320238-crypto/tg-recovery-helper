"""v2.57 one-shot: empty ONE account's official service chat (777000).

Offline only: no real account, bot token or session is used. The checks prove
that only messages the forwarder has already handled are deleted, that an
arrival which was not forwarded yet is never destroyed, that the chat leaves
the account's list when nothing is left, and that nothing else (logout,
password, other accounts) is touched.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import bot
import owner_ops
from sessions import TelethonAdapter
from storage import Store


class ClearAdapter:
    def __init__(self, result=None, error=None):
        self.result = result or {"found": 5, "deleted": 2, "cleared_only": 2, "left": 0, "untouched": 1,
                                 "chat_removed": True}
        self.error = error
        self.calls = []

    async def clear_service_chat(self, max_id, protect=()):
        self.calls.append((max_id, list(protect)))
        if self.error is not None:
            raise self.error
        return self.result


class OwnerOpsClearTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.a.store.update(account_user_id=7777, detected_user_id=7777, registered=True,
                            owner_phone="+911234567890", detected_phone="+911234567890",
                            session_name="sessions/fake.session", library="telethon",
                            service_chat_quieted=True,
                            otp_forward_state={"cursor": 500, "pending": [], "held": [], "scan": {},
                                               "unreadable": [], "kept": [11, 12, 13]})
        self.clear = ClearAdapter()
        self.a.sessions.me = NS(id=7777, phone="+911234567890")
        self.a.sessions.ensure = AsyncMock(return_value=self.clear)
        self.saved = os.environ.pop(owner_ops.ENV_KEY, None)

    async def asyncTearDown(self):
        os.environ.pop(owner_ops.ENV_KEY, None)
        if self.saved is not None:
            os.environ[owner_ops.ENV_KEY] = self.saved
        await self.rt.registry.close()
        self.temp.cleanup()

    def record(self):
        return self.controller.reload()[owner_ops.STATE_KEY]

    async def run_op(self, op_id="c1", key=None):
        op = {"op": "clear_service_chat"}
        if key is None:
            op["key"] = self.a.key
        elif key != "":
            op["key"] = key
        os.environ[owner_ops.ENV_KEY] = json.dumps({"id": op_id, "ops": [op]})
        await owner_ops.run_one_shot_ops(self.rt)
        return self.record()[op_id]["results"][0]

    async def test_handled_messages_are_cleared_and_the_result_is_exact(self):
        result = await self.run_op()
        self.assertTrue(result["ok"])
        self.assertEqual((result["found"], result["deleted"], result["cleared_only"], result["left"],
                          result["untouched"]), (5, 2, 2, 0, 1))
        self.assertTrue(result["chat_removed"])
        self.assertEqual(result["phone_tail"], "7890")
        self.assertEqual(self.clear.calls, [(500, [])])
        # The forwarder's own state is not touched by the one-shot.
        state = self.a.store.reload()
        self.assertTrue(state["service_chat_quieted"])
        self.assertEqual(state["otp_forward_state"]["cursor"], 500)
        self.assertEqual(state["otp_forward_state"]["kept"], [11, 12, 13])
        notice = self.controller.reload()["notices"][0]
        self.assertIn("OTP SERVICE CHAT CLEAR", notice)
        self.assertIn("5 message(s) found, 2 deleted, 2 official notice(s) Telegram does not allow deleting were "
                      "removed from this account's chat only, 0 still visible, 1 not handled yet", notice)
        self.assertIn("chat removed from the account's list: yes", notice)
        self.assertIn("no logout, no password, no other chat", notice)
        self.assertNotIn("911234567890", json.dumps(self.record()))

    async def test_queued_held_and_scanning_arrivals_are_passed_as_protected(self):
        self.a.store.update(otp_forward_state={"cursor": 500, "pending": [499], "held": [480, 470],
                                               "scan": {"ids": [490]}, "unreadable": []})
        result = await self.run_op("c2")
        self.assertTrue(result["ok"])
        self.assertEqual(self.clear.calls, [(500, [470, 480, 490, 499])])

    async def test_nothing_is_touched_when_something_was_not_handled(self):
        cases = (
            ("c3", {"otp_forward_state": {"cursor": 500, "unreadable": [600]}}, "UnreadableChat"),
            ("c4", {"otp_forward_state": {"cursor": 0, "pending": []}}, "NothingHandledYet"),
            ("c5", {"session_name": ""}, "NoSession"),
        )
        for op_id, changes, expected in cases:
            with self.subTest(expected=expected):
                base = {"cursor": 500, "pending": [], "held": [], "scan": {}, "unreadable": [], "kept": []}
                if "otp_forward_state" in changes:
                    base.update(changes["otp_forward_state"])
                    changes = {"otp_forward_state": base}
                self.a.store.update(**changes)
                result = await self.run_op(op_id)
                self.assertEqual(result["error"], expected)
                self.assertFalse(result["ok"])
        self.assertEqual(self.clear.calls, [])
        self.assertTrue(self.a.store.reload()["service_chat_quieted"])
        self.assertEqual(self.controller.reload()["notices"], [])

    async def test_another_session_or_a_missing_key_is_never_acted_on(self):
        self.a.sessions.me = NS(id=7777, phone="+910000000000")
        result = await self.run_op("c6")
        self.assertEqual(result["error"], "PhoneMismatch")
        self.a.sessions.me = NS(id=4242, phone="+911234567890")
        result = await self.run_op("c6b")
        self.assertEqual(result["error"], "SessionMismatch")
        self.assertEqual(self.clear.calls, [])
        self.a.sessions.me = NS(id=7777, phone="+911234567890")
        for op_id, key in (("c7", ""), ("c8", "NOT-A-KEY"), ("c9", "ABCDEF123456")):
            with self.subTest(key=key):
                result = await self.run_op(op_id, key=key)
                self.assertEqual(result["error"], "InvalidKey")
        result = await self.run_op("c10", key="aaaaaaaaaaaa")
        self.assertEqual(result["error"], "SafeError")
        self.assertEqual(self.clear.calls, [])

    async def test_a_library_without_the_method_and_a_failing_request_are_reported(self):
        self.a.sessions.ensure = AsyncMock(return_value=NS())
        result = await self.run_op("c11")
        self.assertEqual(result["error"], "UnsupportedLibrary")
        self.a.sessions.ensure = AsyncMock(return_value=ClearAdapter(error=type("FloodWaitError", (Exception,), {})()))
        result = await self.run_op("c12")
        self.assertEqual(result["error"], "FloodWaitError")
        self.assertFalse(result["ok"])
        self.assertTrue(self.a.store.reload()["service_chat_quieted"])
        self.assertEqual(self.controller.reload()["notices"], [])
        # A refused "delete for me" is reported, the rest of the result stays.
        self.a.sessions.ensure = AsyncMock(return_value=ClearAdapter(
            result={"found": 2, "deleted": 0, "cleared_only": 0, "left": 2, "untouched": 0, "chat_removed": False,
                    "clear_error": "FloodWaitError"}))
        result = await self.run_op("c12b")
        self.assertTrue(result["ok"])
        self.assertEqual(result["clear_error"], "FloodWaitError")
        self.assertEqual(result["left"], 2)
        self.assertIn("2 still visible", self.controller.reload()["notices"][0])

    async def test_the_same_id_never_runs_twice_and_other_accounts_stay_untouched(self):
        other = self.rt.registry.create()
        other.store.update(service_chat_quieted=True, otp_forward_state={"cursor": 9})
        await self.run_op("c13")
        await self.run_op("c13")
        self.assertEqual(len(self.clear.calls), 1)
        self.assertTrue(other.store.reload()["service_chat_quieted"])
        self.assertEqual(other.store.reload()["otp_forward_state"]["cursor"], 9)


class FakeServiceClient:
    """Models the official service chat. `keep` ids are notices Telegram refuses
    to delete for both sides. `for_me` says which "delete for me" step removes
    them from THIS account's copy: "per" (deleteMessages without revoke),
    "history" (deleteHistory just_clear up to max_id), "full" (deleteHistory
    just_clear only with max_id=0) or "none"."""

    def __init__(self, ids, keep=(), marker=False, on_wipe=None, clear_fails=False, for_me="per"):
        self.messages = {int(i): NS(id=int(i)) for i in ids}  # what THIS account can see
        self.telegram_side = {}  # what stays on Telegram's side after "delete for me"
        self.keep = {int(i) for i in keep}
        self.marker = marker
        self.on_wipe = on_wipe
        self.clear_fails = clear_fails
        self.for_me = for_me
        self.history = []
        self.deleted = []
        self.deleted_for_me = []
        self.wipes = []
        self.dialog_reads = 0

    def _for_me(self, ids):
        for i in ids:
            if i in self.messages:
                self.telegram_side[i] = self.messages.pop(i)

    async def get_messages(self, peer, limit=None, offset_id=0, ids=None):
        self.history.append((limit, offset_id, ids))
        if ids is not None:
            return self.messages.get(int(ids))
        ordered = sorted((i for i in self.messages if not offset_id or i < int(offset_id)), reverse=True)
        return [self.messages[i] for i in ordered[:int(limit or 100)]]

    async def delete_messages(self, peer, ids, revoke=True):
        ids = [int(i) for i in ids]
        if not revoke:  # delete for me only
            self.deleted_for_me.append(ids)
            if self.clear_fails:
                raise type("FloodWaitError", (Exception,), {})()
            if self.for_me == "per":
                self._for_me(ids)
            return NS(pts_count=0)
        removed = [i for i in ids if i in self.messages and i not in self.keep]
        for i in removed:
            del self.messages[i]
        self.deleted.append(ids)
        if self.marker and removed and not self.messages:
            newest = max(removed)
            self.messages[newest] = NS(id=newest, action=type("MessageActionHistoryClear", (), {})())
        return NS(pts_count=len(removed))

    async def __call__(self, request):
        name = type(request).__name__
        if name == "DeleteHistoryRequest" and bool(request.just_clear) and not bool(request.revoke):
            self.wipes.append((int(request.max_id), True, False))
            if self.for_me == "history" or (self.for_me == "full" and int(request.max_id) == 0):
                self._for_me([i for i in self.messages if int(request.max_id) == 0 or i <= int(request.max_id)])
            return True
        if name == "DeleteHistoryRequest":
            self.wipes.append((int(request.max_id), bool(request.just_clear), bool(request.revoke)))
            if self.on_wipe:
                self.on_wipe(self)
            for i in [i for i in self.messages if i <= int(request.max_id) and i not in self.keep]:
                del self.messages[i]
            return True
        if name == "GetPeerDialogsRequest":
            self.dialog_reads += 1
            return NS(dialogs=[NS()] if self.messages else [])
        return True


class AdapterClearTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_handled_ids_are_deleted_and_a_kept_notice_is_cleared_for_me(self):
        client = FakeServiceClient([10, 11, 12, 13], keep=(11,))
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(12)
        self.assertEqual(result, {"found": 4, "deleted": 2, "cleared_only": 1, "left": 0, "untouched": 1,
                                  "chat_removed": False})
        self.assertEqual(client.deleted, [[10, 11, 12]])  # delete for both sides
        self.assertEqual(client.deleted_for_me, [[11]])  # then delete for me, only what stayed
        self.assertEqual(client.wipes, [(12, False, True)])
        self.assertEqual(sorted(client.telegram_side), [11])  # notice 11 stays on Telegram's side
        self.assertEqual(sorted(client.messages), [13])  # 13 is above the cursor: never touched

    async def test_notices_telegram_refuses_leave_the_chat_list_for_this_account(self):
        client = FakeServiceClient([10, 11], keep=(10, 11), for_me="history")
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(11)
        self.assertEqual(result, {"found": 2, "deleted": 0, "cleared_only": 2, "left": 0, "untouched": 0,
                                  "chat_removed": True})
        self.assertEqual(client.deleted_for_me, [[10, 11]])
        self.assertEqual(client.wipes, [(11, False, True), (11, True, False)])
        self.assertEqual(sorted(client.telegram_side), [10, 11])
        self.assertEqual(client.messages, {})
        self.assertEqual(client.dialog_reads, 1)

    async def test_only_a_full_clear_removes_them_and_a_newer_arrival_blocks_it(self):
        client = FakeServiceClient([10, 11], keep=(10, 11), for_me="full")
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(11)
        self.assertEqual(result, {"found": 2, "deleted": 0, "cleared_only": 2, "left": 0, "untouched": 0,
                                  "chat_removed": True})
        self.assertEqual(client.wipes, [(11, False, True), (11, True, False), (0, True, False)])
        newer = FakeServiceClient([10, 11, 13], keep=(10, 11), for_me="full")
        adapter = TelethonAdapter()
        adapter.client = newer
        result = await adapter.clear_service_chat(11)
        self.assertEqual(result, {"found": 3, "deleted": 0, "cleared_only": 0, "left": 2, "untouched": 1,
                                  "chat_removed": False})
        # A full clear could take the arrival above the cursor, so it is never sent.
        self.assertEqual(newer.wipes, [(11, False, True), (11, True, False)])
        self.assertEqual(sorted(newer.messages), [10, 11, 13])

    async def test_notices_that_cannot_be_removed_at_all_stay(self):
        client = FakeServiceClient([10, 11], keep=(10, 11), for_me="none")
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(11)
        self.assertEqual(result, {"found": 2, "deleted": 0, "cleared_only": 0, "left": 2, "untouched": 0,
                                  "chat_removed": False})
        self.assertEqual(client.wipes, [(11, False, True), (11, True, False), (0, True, False)])
        self.assertEqual(sorted(client.messages), [10, 11])
        self.assertEqual(client.telegram_side, {})

    async def test_a_refused_delete_for_me_is_reported_and_changes_nothing(self):
        client = FakeServiceClient([10, 11], keep=(10, 11), clear_fails=True)
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(11)
        self.assertEqual(result, {"found": 2, "deleted": 0, "cleared_only": 0, "left": 2, "untouched": 0,
                                  "chat_removed": False, "clear_error": "FloodWaitError"})
        self.assertEqual(client.deleted_for_me, [[10, 11]])
        self.assertEqual(client.wipes, [(11, False, True)])
        self.assertEqual(sorted(client.messages), [10, 11])
        self.assertEqual(client.telegram_side, {})

    async def test_a_protected_arrival_keeps_the_chat_and_is_never_wiped(self):
        client = FakeServiceClient([10, 11, 12])
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(12, protect=[11])
        self.assertEqual(result, {"found": 3, "deleted": 2, "cleared_only": 0, "left": 0, "untouched": 1,
                                  "chat_removed": False})
        self.assertEqual(client.deleted, [[10, 12]])
        self.assertEqual(client.wipes, [])
        self.assertEqual(sorted(client.messages), [11])

    async def test_only_newer_arrivals_means_nothing_is_deleted(self):
        client = FakeServiceClient([10, 11])
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(9)
        self.assertEqual(result, {"found": 2, "deleted": 0, "cleared_only": 0, "left": 0, "untouched": 2,
                                  "chat_removed": False})
        self.assertEqual(client.deleted, [])
        self.assertEqual(client.wipes, [])
        self.assertEqual(sorted(client.messages), [10, 11])

    async def test_a_long_history_is_paged_and_the_chat_leaves_the_list(self):
        client = FakeServiceClient(range(1, 251))
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(250)
        self.assertEqual(result, {"found": 250, "deleted": 250, "cleared_only": 0, "left": 0, "untouched": 0,
                                  "chat_removed": True})
        self.assertEqual(client.wipes, [(250, False, True)])
        self.assertEqual(client.history[0], (200, 0, None))
        self.assertEqual(client.history[1], (200, 51, None))
        self.assertEqual(client.messages, {})

    async def test_an_empty_chat_and_a_history_cleared_marker_are_handled(self):
        empty = FakeServiceClient([])
        adapter = TelethonAdapter()
        adapter.client = empty
        result = await adapter.clear_service_chat(40)
        self.assertEqual(result, {"found": 0, "deleted": 0, "cleared_only": 0, "left": 0, "untouched": 0,
                                  "chat_removed": True})
        self.assertEqual(empty.wipes, [])
        self.assertEqual(empty.deleted, [])
        marker = FakeServiceClient([10, 11, 12], marker=True)
        adapter = TelethonAdapter()
        adapter.client = marker
        result = await adapter.clear_service_chat(12)
        self.assertEqual(result, {"found": 3, "deleted": 3, "cleared_only": 0, "left": 0, "untouched": 0,
                                  "chat_removed": True})
        self.assertEqual(marker.wipes, [(12, False, True)])
        self.assertEqual(marker.messages, {})

    async def test_an_arrival_during_the_clear_reopens_the_chat(self):
        def arrive(client):
            client.messages[99] = NS(id=99)

        client = FakeServiceClient([10, 11, 12], on_wipe=arrive)
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(12)
        self.assertEqual(result, {"found": 3, "deleted": 3, "cleared_only": 0, "left": 0, "untouched": 0,
                                  "chat_removed": False})
        self.assertEqual(sorted(client.messages), [99])


if __name__ == "__main__":
    unittest.main()
