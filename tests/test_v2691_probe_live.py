"""v2.69.1: the owner probe reports the LIVE number of an account.

Offline only: no real account, session or Telegram request.
"""
import unittest
from types import SimpleNamespace as NS
from unittest.mock import patch

import owner_ops

OLD = "911234567890"
NEW = "919876543210"
UID = 7777
GUARD = {"error": "", "retry_at": 0, "initialized": True, "armed_at": 0, "other_devices": 1}


class Lock:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeClient:
    def __init__(self, user=None, error=None):
        self.user, self.error, self.calls = user, error, 0

    async def get_me(self):
        self.calls += 1
        if self.error:
            raise self.error
        return self.user


class FakeAdapter:
    def __init__(self, user=None, error=None):
        self.client = FakeClient(user, error)

    async def info(self):
        return NS(has_password=True, has_recovery=True, pending_reset_date=0,
                  recovery_email_unconfirmed=False, login_email_supported=True)

    async def authorizations(self):
        return [NS(current=True, created_at=1000), NS(current=False, created_at=900)]


class Sessions:
    def __init__(self, adapter, me):
        self.adapter, self.me = adapter, me

    async def ensure(self):
        return self.adapter


class ProbeLiveTests(unittest.IsolatedAsyncioTestCase):
    def build(self, user=None, error=None):
        adapter = FakeAdapter(user, error)
        sessions = Sessions(adapter, NS(id=UID, phone=OLD))  # the copy cached at connect time
        account = NS(sessions=sessions, engine=NS(lock=Lock()),
                     store=NS(reload=lambda: {"session_name": "s", "library": "telethon",
                                              "registered": True, "account_user_id": UID}))
        return NS(registry=NS(get=lambda key: account)), adapter, sessions

    async def probe(self, rt):
        with patch("owner_ops.guard_state", lambda data: dict(GUARD)):
            return await owner_ops._probe(rt, "k")

    async def test_the_live_number_is_reported_and_the_stale_copy_replaced(self):
        rt, adapter, sessions = self.build(user=NS(id=UID, phone=NEW))
        out = await self.probe(rt)
        self.assertTrue(out["ok"])
        self.assertTrue(out["phone_live"])
        self.assertEqual(out["phone_tail"], "3210")
        self.assertTrue(out["id_match"])
        self.assertEqual(sessions.me.phone, NEW)
        self.assertEqual(adapter.client.calls, 1)

    async def test_a_failed_live_read_keeps_the_cached_number(self):
        rt, adapter, sessions = self.build(error=RuntimeError("network"))
        out = await self.probe(rt)
        self.assertTrue(out["ok"])
        self.assertFalse(out["phone_live"])
        self.assertEqual(out["phone_live_error"], "RuntimeError")
        self.assertEqual(out["phone_tail"], "7890")
        self.assertEqual(sessions.me.phone, OLD)

    async def test_a_live_read_of_another_account_is_ignored(self):
        rt, adapter, sessions = self.build(user=NS(id=9999, phone=NEW))
        out = await self.probe(rt)
        self.assertFalse(out["phone_live"])
        self.assertEqual(out["phone_tail"], "7890")
        self.assertEqual(sessions.me.phone, OLD)


if __name__ == "__main__":
    unittest.main()
