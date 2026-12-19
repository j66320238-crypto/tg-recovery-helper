"""v2.61 one-shot (read-only): Telegram Premium of EVERY account.

Offline only: no real account, bot token or session is used. The checks prove
that the job reads every profile exactly once under its own lock, that a dead
or missing session is one row and never stops the others, that the boost slot
expiry is only read (never a join, boost or move), that exactly one summary
notice is queued, that no full phone number or Telegram id is stored, and that
an id never runs twice.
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
from storage import SafeError, Store

_REAL_SLEEP = asyncio.sleep


async def _fast_sleep(_seconds):
    """Skip the pacing delay but still yield to the event loop."""
    await _REAL_SLEEP(0)


def stamp(text):
    return int(datetime.datetime.strptime(text, "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc).timestamp())


EXPIRES = datetime.datetime(2027, 7, 27, tzinfo=datetime.timezone.utc)


class FakePromoClient:
    def __init__(self, promo=None, boosts=None, boosts_error=None):
        self.promo = promo if promo is not None else NS(
            status_text="Your Premium Subscription is active. Extension date is 27.07.2027.",
            period_options=[NS(months=1, currency="PLN", amount=1379, current=False),
                            NS(months=12, currency="PLN", amount=10490, current=True)],
            users=[NS(id=1, first_name="Someone")])
        self.boosts = boosts if boosts is not None else NS(my_boosts=[
            NS(slot=1, expires=EXPIRES), NS(slot=2, expires=EXPIRES), NS(slot=3, expires=None)])
        self.boosts_error = boosts_error
        self.calls = []

    async def __call__(self, request):
        name = type(request).__name__
        self.calls.append(name)
        if name == "GetPremiumPromoRequest":
            return self.promo
        if name == "GetMyBoostsRequest":
            if self.boosts_error is not None:
                raise self.boosts_error
            return self.boosts
        raise AssertionError("unexpected request " + name)


class PremiumAllTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.accounts = {}
        self.clients = {}
        self.add("a", "Account 24", 7777, "+911234567890", premium=True)
        self.add("b", "Account 5", 5555, "+48111222333", premium=False,
                 promo=NS(status_text="", period_options=[], users=[]))
        self.add("c", "Account 26", 2626, "+48111222444", session=False)
        self.add("d", "Account 19", 1919, "+48111222555", ensure_error=SafeError("no session"))
        self.saved = os.environ.pop(owner_ops.ENV_KEY, None)

    async def asyncTearDown(self):
        await owner_ops.drain()
        os.environ.pop(owner_ops.ENV_KEY, None)
        if self.saved is not None:
            os.environ[owner_ops.ENV_KEY] = self.saved
        await self.rt.registry.close()
        self.temp.cleanup()

    def add(self, name, label, uid, phone, *, premium=True, session=True, ensure_error=None, promo=None):
        account = self.rt.current if name == "a" else self.rt.registry.create()
        account.store.update(label=label, account_user_id=uid, detected_user_id=uid, registered=True,
                             owner_phone=phone, detected_phone=phone,
                             session_name="sessions/fake.session" if session else "", library="telethon",
                             otp_forward_state={"cursor": 7, "pending": []})
        account.sessions.me = NS(id=uid, phone=phone, premium=premium)
        client = FakePromoClient(promo=promo)
        account.sessions.ensure = (AsyncMock(side_effect=ensure_error) if ensure_error
                                   else AsyncMock(return_value=NS(client=client, rpc_timeout=30)))
        self.accounts[name] = account
        self.clients[name] = client
        return account

    def record(self, op_id):
        return self.controller.reload()[owner_ops.STATE_KEY][op_id]

    async def run_all(self, op_id="q1"):
        os.environ[owner_ops.ENV_KEY] = json.dumps({"id": op_id, "ops": [{"op": "premium_all"}]})
        with patch.object(owner_ops.asyncio, "sleep", new=_fast_sleep):
            ran = await owner_ops.run_one_shot_ops(self.rt)
            pending = self.record(op_id) if ran else None
            await owner_ops.drain()
        return ran, pending

    async def test_every_profile_gets_one_row_with_plan_and_boost_expiry(self):
        ran, pending = await self.run_all()
        self.assertTrue(ran)
        self.assertTrue(pending["pending"])
        self.assertEqual(pending["results"], [{"op": "premium_all", "ok": True, "pending": True, "accounts": 4}])
        final = self.record("q1")
        self.assertFalse(final["pending"])
        result = final["results"][0]
        self.assertEqual((result["op"], result["ok"], result["pending"]), ("premium_all", True, False))
        rows = result["accounts"]
        self.assertEqual([row["label"] for row in rows], ["Account 24", "Account 5", "Account 26", "Account 19"])
        self.assertEqual([row["key"] for row in rows],
                         [self.accounts[n].key for n in ("a", "b", "c", "d")])
        a, b, c, d = rows
        self.assertEqual((a["ok"], a["premium"], a["phone_tail"]), (True, True, "7890"))
        self.assertEqual(a["status_text"], "Your Premium Subscription is active. Extension date is 27.07.2027.")
        self.assertEqual(a["period_options"], [
            {"months": 1, "currency": "PLN", "amount": 1379, "current": False},
            {"months": 12, "currency": "PLN", "amount": 10490, "current": True}])
        self.assertEqual((a["slots"], a["boost_expires"]), (3, [int(EXPIRES.timestamp())]))
        self.assertEqual(self.clients["a"].calls, ["GetPremiumPromoRequest", "GetMyBoostsRequest"])
        # A free account is never asked for boost slots.
        self.assertEqual((b["ok"], b["premium"], b["phone_tail"]), (True, False, "2333"))
        self.assertNotIn("slots", b)
        self.assertNotIn("boost_expires", b)
        self.assertEqual(self.clients["b"].calls, ["GetPremiumPromoRequest"])
        # A missing or dead session is one row and never stops the others.
        self.assertEqual((c["ok"], c["error"]), (False, "NoSession"))
        self.assertEqual((d["ok"], d["error"]), (False, "SafeError"))

    async def test_one_summary_notice_and_no_per_account_notices(self):
        await self.run_all("q2")
        notices = self.controller.reload()["notices"]
        self.assertEqual(len(notices), 1)
        notice = notices[0]
        self.assertIn("PREMIUM STATUS — every account", notice)
        self.assertIn("Account 24 (…7890): premium yes; current plan 12 month(s); boosts expire 27 Jul 2027.", notice)
        self.assertIn("Telegram says: Your Premium Subscription is active. Extension date is 27.07.2027.", notice)
        self.assertIn("Account 5 (…2333): premium no.", notice)
        self.assertIn("Account 26 (…2444): could not be read (NoSession).", notice)
        self.assertIn("Account 19 (…2555): could not be read (SafeError).", notice)
        self.assertIn("nothing was bought, changed or started", notice)
        self.assertLess(len(notice), 3600)
        for phone in ("911234567890", "48111222333", "48111222444", "48111222555"):
            self.assertNotIn(phone, notice)
            self.assertNotIn(phone, json.dumps(self.record("q2")))
        for uid in ("7777", "5555", "2626", "1919"):
            self.assertNotIn(uid, json.dumps(self.record("q2")))
        for name, account in self.accounts.items():
            self.assertEqual(account.store.reload()["otp_forward_state"], {"cursor": 7, "pending": []}, name)

    async def test_a_refused_boost_read_is_only_reported(self):
        self.clients["a"].boosts_error = type("FloodWaitError", (Exception,), {})()
        await self.run_all("q3")
        row = self.record("q3")["results"][0]["accounts"][0]
        self.assertEqual((row["ok"], row["premium"], row["boosts_error"]), (True, True, "FloodWaitError"))
        self.assertNotIn("boost_expires", row)
        self.assertIn("Account 24 (…7890): premium yes; current plan 12 month(s).",
                      self.controller.reload()["notices"][0])

    async def test_the_same_id_never_runs_twice(self):
        await self.run_all("q4")
        os.environ[owner_ops.ENV_KEY] = json.dumps({"id": "q4", "ops": [{"op": "premium_all"}]})
        self.assertFalse(await owner_ops.run_one_shot_ops(self.rt))
        self.assertEqual(self.clients["a"].calls, ["GetPremiumPromoRequest", "GetMyBoostsRequest"])
        self.assertEqual(len(self.controller.reload()["notices"]), 1)

    async def test_the_single_account_op_is_unchanged(self):
        os.environ[owner_ops.ENV_KEY] = json.dumps(
            {"id": "q5", "ops": [{"op": "premium_info", "key": self.accounts["a"].key}]})
        await owner_ops.run_one_shot_ops(self.rt)
        row = self.record("q5")["results"][0]
        self.assertEqual((row["ok"], row["premium"], row["label"]), (True, True, "Account 24"))
        self.assertNotIn("slots", row)
        self.assertEqual(self.clients["a"].calls, ["GetPremiumPromoRequest"])
        self.assertEqual(len(self.controller.reload()["notices"]), 1)
        self.assertIn("PREMIUM STATUS", self.controller.reload()["notices"][0])

    async def test_an_account_is_not_read_while_its_forwarder_holds_the_lock(self):
        os.environ[owner_ops.ENV_KEY] = json.dumps({"id": "q6", "ops": [{"op": "premium_all"}]})
        with patch.object(owner_ops.asyncio, "sleep", new=_fast_sleep):
            await owner_ops.run_one_shot_ops(self.rt)
            await self.accounts["a"].engine.lock.acquire()  # the forwarder of Account 24 is busy
            job = asyncio.create_task(owner_ops.drain())
            for _ in range(8):
                await _REAL_SLEEP(0)
            self.assertFalse(job.done())
            self.assertEqual(self.clients["a"].calls, [])
            self.assertEqual(self.clients["b"].calls, [])
            self.accounts["a"].engine.lock.release()
            await job
        rows = self.record("q6")["results"][0]["accounts"]
        self.assertEqual([row["ok"] for row in rows], [True, True, False, False])


if __name__ == "__main__":
    unittest.main()
