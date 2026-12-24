"""v2.69: /verify compares with the LIVE account, not the copy cached at connect time.

Offline only: no real account, session or Telegram request.
"""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS

from sessions import SessionManager
from storage import SafeError, Store

OLD = "911234567890"
NEW = "919876543210"
UID = 7777


class FakeClient:
    def __init__(self, user=None, error=None):
        self.user = user
        self.error = error
        self.calls = 0

    async def get_me(self):
        self.calls += 1
        if self.error:
            raise self.error
        return self.user


class FakeAdapter:
    def __init__(self, user=None, error=None):
        self.client = FakeClient(user, error)
        self.library = "telethon"


class VerifyFreshTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32,
                          account_user_id=UID, detected_user_id=UID, registered=True, owner_phone="+" + OLD)
        self.manager = SessionManager(self.store)
        self.manager.me = NS(id=UID, phone=OLD)  # the copy cached when the session connected

    async def asyncTearDown(self):
        self.temp.cleanup()

    def attach(self, user=None, error=None):
        adapter = FakeAdapter(user, error)
        self.manager.adapter = adapter
        return adapter

    async def test_a_number_changed_in_the_official_app_is_verified_from_a_live_read(self):
        adapter = self.attach(user=NS(id=UID, phone=NEW))
        await self.manager.verify_phone("+919876543210")
        data = self.store.reload()
        self.assertEqual((data["owner_phone"], data["detected_phone"], data["registered"],
                          data["account_user_id"], data["detected_user_id"]),
                         ("+919876543210", "+919876543210", True, UID, UID))
        self.assertEqual(self.manager.me.phone, NEW)  # the stale copy was replaced
        self.assertEqual(adapter.client.calls, 1)

    async def test_the_cached_number_is_not_accepted_when_the_live_account_differs(self):
        self.attach(user=NS(id=UID, phone=NEW))
        with self.assertRaisesRegex(SafeError, "Phone mismatch"):
            await self.manager.verify_phone("+911234567890")
        self.assertEqual(self.store.reload()["owner_phone"], "+911234567890")

    async def test_a_failed_live_read_falls_back_to_the_cached_copy(self):
        adapter = self.attach(error=RuntimeError("network"))
        await self.manager.verify_phone("+911234567890")
        self.assertEqual(self.store.reload()["owner_phone"], "+911234567890")
        with self.assertRaisesRegex(SafeError, "Phone mismatch"):
            await self.manager.verify_phone("+919876543210")
        self.assertEqual(adapter.client.calls, 2)

    async def test_a_live_read_of_another_account_is_ignored(self):
        self.attach(user=NS(id=9999, phone=NEW))
        await self.manager.verify_phone("+911234567890")
        self.assertEqual(self.manager.me.phone, OLD)
        self.assertEqual(self.store.reload()["owner_phone"], "+911234567890")

    async def test_a_malformed_number_is_refused_before_any_read(self):
        adapter = self.attach(user=NS(id=UID, phone=NEW))
        for bad in ("9876543210", "+0123456789", "+91 98765 43210x", ""):
            with self.subTest(bad=bad), self.assertRaises(SafeError):
                await self.manager.verify_phone(bad)
        self.assertEqual(adapter.client.calls, 0)
        self.assertEqual(self.store.reload()["owner_phone"], "+911234567890")


if __name__ == "__main__":
    unittest.main()
