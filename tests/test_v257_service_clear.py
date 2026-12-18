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
        self.result = result or {"found": 5, "deleted": 3, "left": 1, "untouched": 1, "chat_removed": False}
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
        self.assertEqual((result["found"], result["deleted"], result["left"], result["untouched"]), (5, 3, 1, 1))
        self.assertFalse(result["chat_removed"])
        self.assertEqual(result["phone_tail"], "7890")
        self.assertEqual(self.clear.calls, [(500, [])])
        # The forwarder's own state is not touched by the one-shot.
        state = self.a.store.reload()
        self.assertTrue(state["service_chat_quieted"])
        self.assertEqual(state["otp_forward_state"]["cursor"], 500)
        self.assertEqual(state["otp_forward_state"]["kept"], [11, 12, 13])
        notice = self.controller.reload()["notices"][0]
        self.assertIn("OTP SERVICE CHAT CLEAR", notice)
        self.assertIn("5 message(s) found, 3 deleted, 1 still in the chat, 1 not handled yet", notice)
        self.assertIn("chat removed from the account's list: no", notice)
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

    async def test_the_same_id_never_runs_twice_and_other_accounts_stay_untouched(self):
        other = self.rt.registry.create()
        other.store.update(service_chat_quieted=True, otp_forward_state={"cursor": 9})
        await self.run_op("c13")
        await self.run_op("c13")
        self.assertEqual(len(self.clear.calls), 1)
        self.assertTrue(other.store.reload()["service_chat_quieted"])
        self.assertEqual(other.store.reload()["otp_forward_state"]["cursor"], 9)


class FakeServiceClient:
    """Models the official service chat: delete_messages removes what Telegram
    allows, DeleteHistoryRequest wipes up to max_id, `keep` ids are protected,
    and an emptied chat can briefly show a "history cleared" marker."""

    def __init__(self, ids, keep=(), marker=False, on_wipe=None):
        self.messages = {int(i): NS(id=int(i)) for i in ids}
        self.keep = {int(i) for i in keep}
        self.marker = marker
        self.on_wipe = on_wipe
        self.history = []
        self.deleted = []
        self.wipes = []

    async def get_messages(self, peer, limit=None, offset_id=0, ids=None):
        self.history.append((limit, offset_id, ids))
        if ids is not None:
            return self.messages.get(int(ids))
        ordered = sorted((i for i in self.messages if not offset_id or i < int(offset_id)), reverse=True)
        return [self.messages[i] for i in ordered[:int(limit or 100)]]

    async def delete_messages(self, peer, ids):
        removed = [int(i) for i in ids if int(i) in self.messages and int(i) not in self.keep]
        for i in removed:
            del self.messages[i]
        self.deleted.append([int(i) for i in ids])
        if self.marker and removed and not self.messages:
            newest = max(removed)
            self.messages[newest] = NS(id=newest, action=type("MessageActionHistoryClear", (), {})())
        return NS(pts_count=len(removed))

    async def __call__(self, request):
        if type(request).__name__ == "DeleteHistoryRequest":
            self.wipes.append((int(request.max_id), bool(request.just_clear), bool(request.revoke)))
            if self.on_wipe:
                self.on_wipe(self)
            for i in [i for i in self.messages if i <= int(request.max_id) and i not in self.keep]:
                del self.messages[i]
        return True


class AdapterClearTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_handled_ids_are_deleted_and_a_kept_notice_is_reported(self):
        client = FakeServiceClient([10, 11, 12, 13], keep=(11,))
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(12)
        self.assertEqual(result, {"found": 4, "deleted": 2, "left": 1, "untouched": 1, "chat_removed": False})
        self.assertEqual(client.deleted, [[10, 11, 12]])
        self.assertEqual(client.wipes, [(12, False, True)])
        self.assertEqual(sorted(client.messages), [11, 13])  # 13 is above the cursor, 11 Telegram keeps

    async def test_a_protected_arrival_keeps_the_chat_and_is_never_wiped(self):
        client = FakeServiceClient([10, 11, 12])
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(12, protect=[11])
        self.assertEqual(result, {"found": 3, "deleted": 2, "left": 0, "untouched": 1, "chat_removed": False})
        self.assertEqual(client.deleted, [[10, 12]])
        self.assertEqual(client.wipes, [])
        self.assertEqual(sorted(client.messages), [11])

    async def test_only_newer_arrivals_means_nothing_is_deleted(self):
        client = FakeServiceClient([10, 11])
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(9)
        self.assertEqual(result, {"found": 2, "deleted": 0, "left": 0, "untouched": 2, "chat_removed": False})
        self.assertEqual(client.deleted, [])
        self.assertEqual(client.wipes, [])
        self.assertEqual(sorted(client.messages), [10, 11])

    async def test_a_long_history_is_paged_and_the_chat_leaves_the_list(self):
        client = FakeServiceClient(range(1, 251))
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(250)
        self.assertEqual(result, {"found": 250, "deleted": 250, "left": 0, "untouched": 0, "chat_removed": True})
        self.assertEqual(client.history[0], (200, 0, None))
        self.assertEqual(client.history[1], (200, 51, None))
        self.assertEqual(client.messages, {})

    async def test_an_empty_chat_and_a_history_cleared_marker_are_handled(self):
        empty = FakeServiceClient([])
        adapter = TelethonAdapter()
        adapter.client = empty
        result = await adapter.clear_service_chat(40)
        self.assertEqual(result, {"found": 0, "deleted": 0, "left": 0, "untouched": 0, "chat_removed": True})
        self.assertEqual(empty.wipes, [])
        self.assertEqual(empty.deleted, [])
        marker = FakeServiceClient([10, 11, 12], marker=True)
        adapter = TelethonAdapter()
        adapter.client = marker
        result = await adapter.clear_service_chat(12)
        self.assertEqual(result, {"found": 3, "deleted": 3, "left": 0, "untouched": 0, "chat_removed": True})
        self.assertEqual(marker.wipes, [(12, False, True)])
        self.assertEqual(marker.messages, {})

    async def test_an_arrival_during_the_clear_reopens_the_chat(self):
        def arrive(client):
            client.messages[99] = NS(id=99)

        client = FakeServiceClient([10, 11, 12], on_wipe=arrive)
        adapter = TelethonAdapter()
        adapter.client = client
        result = await adapter.clear_service_chat(12)
        self.assertEqual(result, {"found": 3, "deleted": 3, "left": 0, "untouched": 0, "chat_removed": False})
        self.assertEqual(sorted(client.messages), [99])


if __name__ == "__main__":
    unittest.main()
