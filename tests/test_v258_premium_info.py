"""v2.58 one-shot (read-only): how much Telegram Premium ONE account has.

Offline only: no real account, bot token or session is used. The checks prove
that the op only reads, that it never falls back to another account, that the
server status line is stored as one bounded line, and that nothing else is
changed.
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
from storage import Store


class FakePromoClient:
    def __init__(self, promo=None, promo_error=None):
        self.promo = promo if promo is not None else NS(
            status_text="You have 30 days of Telegram Premium\n",
            period_options=[NS(months=1, currency="USD", amount=499, current=False),
                            NS(months=12, currency="USD", amount=4999, current=True)],
            users=[NS(id=1, first_name="Someone")])
        self.promo_error = promo_error
        self.calls = []

    async def __call__(self, request):
        name = type(request).__name__
        self.calls.append(name)
        if name == "GetPremiumPromoRequest":
            if self.promo_error is not None:
                raise self.promo_error
            return self.promo
        raise AssertionError(name)


class OwnerOpsPremiumTests(unittest.IsolatedAsyncioTestCase):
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
                            otp_forward_state={"cursor": 500, "pending": []})
        self.client = FakePromoClient()
        self.a.sessions.me = NS(id=7777, phone="+911234567890", premium=True)
        self.a.sessions.ensure = AsyncMock(return_value=NS(client=self.client, rpc_timeout=30))
        self.saved = os.environ.pop(owner_ops.ENV_KEY, None)

    async def asyncTearDown(self):
        os.environ.pop(owner_ops.ENV_KEY, None)
        if self.saved is not None:
            os.environ[owner_ops.ENV_KEY] = self.saved
        await self.rt.registry.close()
        self.temp.cleanup()

    def record(self):
        return self.controller.reload()[owner_ops.STATE_KEY]

    async def run_op(self, op_id="p1", key=None):
        op = {"op": "premium_info"}
        if key is None:
            op["key"] = self.a.key
        elif key != "":
            op["key"] = key
        os.environ[owner_ops.ENV_KEY] = json.dumps({"id": op_id, "ops": [op]})
        await owner_ops.run_one_shot_ops(self.rt)
        return self.record()[op_id]["results"][0]

    async def test_premium_status_line_and_plan_are_reported(self):
        result = await self.run_op()
        self.assertTrue(result["ok"])
        self.assertTrue(result["premium"])
        self.assertEqual(result["phone_tail"], "7890")
        self.assertEqual(result["status_text"], "You have 30 days of Telegram Premium")
        self.assertEqual(result["period_options"], [
            {"months": 1, "currency": "USD", "amount": 499, "current": False},
            {"months": 12, "currency": "USD", "amount": 4999, "current": True}])
        self.assertEqual(self.client.calls, ["GetPremiumPromoRequest"])
        notice = self.controller.reload()["notices"][0]
        self.assertIn("PREMIUM STATUS", notice)
        self.assertIn("premium yes", notice)
        self.assertIn("Telegram says: You have 30 days of Telegram Premium", notice)
        self.assertIn("Current plan: 12 month(s)", notice)
        self.assertIn("nothing was bought, changed or started", notice)
        self.assertNotIn("911234567890", json.dumps(self.record()))
        self.assertEqual(self.a.store.reload()["otp_forward_state"], {"cursor": 500, "pending": []})

    async def test_a_free_account_is_reported_without_a_plan(self):
        self.a.sessions.me = NS(id=7777, phone="+911234567890", premium=False)
        self.client = FakePromoClient(promo=NS(status_text="", period_options=[], users=[]))
        self.a.sessions.ensure = AsyncMock(return_value=NS(client=self.client, rpc_timeout=30))
        result = await self.run_op("p2")
        self.assertTrue(result["ok"])
        self.assertFalse(result["premium"])
        self.assertEqual(result["status_text"], "")
        self.assertEqual(result["period_options"], [])
        notice = self.controller.reload()["notices"][0]
        self.assertIn("premium no", notice)
        self.assertNotIn("Current plan", notice)

    async def test_another_session_or_a_missing_key_is_never_read(self):
        self.a.sessions.me = NS(id=7777, phone="+910000000000", premium=True)
        result = await self.run_op("p3")
        self.assertEqual(result["error"], "PhoneMismatch")
        self.a.sessions.me = NS(id=4242, phone="+911234567890", premium=True)
        result = await self.run_op("p3b")
        self.assertEqual(result["error"], "SessionMismatch")
        self.assertEqual(self.client.calls, [])
        self.a.sessions.me = NS(id=7777, phone="+911234567890", premium=True)
        for op_id, key in (("p4", ""), ("p5", "NOT-A-KEY"), ("p6", "ABCDEF123456")):
            with self.subTest(key=key):
                result = await self.run_op(op_id, key=key)
                self.assertEqual(result["error"], "InvalidKey")
        result = await self.run_op("p7", key="aaaaaaaaaaaa")
        self.assertEqual(result["error"], "SafeError")
        self.assertEqual(self.client.calls, [])
        self.assertEqual(self.controller.reload()["notices"], [])

    async def test_no_session_and_another_library_are_refused(self):
        self.a.store.update(session_name="")
        result = await self.run_op("p8")
        self.assertEqual(result["error"], "NoSession")
        self.a.store.update(session_name="sessions/fake.session", library="pyrogram")
        result = await self.run_op("p9")
        self.assertEqual(result["error"], "UnsupportedLibrary")
        self.assertEqual(self.client.calls, [])
        self.assertEqual(self.controller.reload()["notices"], [])

    async def test_a_refused_read_is_reported_and_nothing_else_changes(self):
        self.client = FakePromoClient(promo_error=type("FloodWaitError", (Exception,), {})())
        self.a.sessions.ensure = AsyncMock(return_value=NS(client=self.client, rpc_timeout=30))
        result = await self.run_op("p10")
        self.assertTrue(result["ok"])
        self.assertEqual(result["promo_error"], "FloodWaitError")
        self.assertNotIn("status_text", result)
        self.assertIn("premium yes", self.controller.reload()["notices"][0])
        self.assertEqual(self.a.store.reload()["otp_forward_state"], {"cursor": 500, "pending": []})

    async def test_long_text_is_bounded_to_one_line(self):
        self.client = FakePromoClient(promo=NS(status_text=("x\n" * 600), period_options=[], users=[]))
        self.a.sessions.ensure = AsyncMock(return_value=NS(client=self.client, rpc_timeout=30))
        result = await self.run_op("p11")
        self.assertEqual(len(result["status_text"]), 200)
        self.assertNotIn("\n", result["status_text"])
        notice = self.controller.reload()["notices"][0]
        self.assertEqual(notice.count("\n"), 4)  # one bounded status line, never the raw text

    async def test_the_same_id_never_runs_twice_and_other_accounts_stay_untouched(self):
        other = self.rt.registry.create()
        other.store.update(otp_forward_state={"cursor": 9})
        await self.run_op("p12")
        await self.run_op("p12")
        self.assertEqual(self.client.calls, ["GetPremiumPromoRequest"])
        self.assertEqual(other.store.reload()["otp_forward_state"]["cursor"], 9)


if __name__ == "__main__":
    unittest.main()
