"""v2.22: passive daily reset monitor (audit) — deadline changes, outside cancellations, 2FA OFF."""
import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import bot
from recovery import RecoveryEngine
from sessions import PasswordInfo
from storage import Store


def info(pending=0, has_password=True):
    return PasswordInfo(has_password=has_password, has_recovery=False, hint="",
                        pending_reset_date=pending, login_email_pattern="",
                        login_email_supported=True, recovery_email_unconfirmed=False)


class AuditTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.account = self.rt.current
        self.account.store.update(registered=True, account_user_id=7777, detected_user_id=7777,
                                  owner_phone="+911234567890", label="Account 1",
                                  session_name="sessions/fake.session")
        self.account.store.update(reset_status="waiting", phase="waiting", wait_kind="reset",
                                  reset_started_at=1000, reset_until_date=5000, next_attempt_at=5000,
                                  pending_new_password=self.rt.vault.seal("pw"), pending_hint="")

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def engine_with(self, info_result):
        adapter = NS(info=AsyncMock(return_value=info_result))
        return RecoveryEngine(self.account.store,
                              NS(ensure=AsyncMock(return_value=adapter)),
                              self.rt.vault, lambda: 1000)

    async def test_active_reset_matches_saved_state(self):
        engine = self.engine_with(info(pending=5000))
        kind, text = await engine.audit()
        self.assertEqual(kind, "ok")
        self.assertIn("ACTIVE", text)
        self.assertIn("remaining", text.lower())
        data = self.account.store.reload()
        self.assertEqual(data["reset_until_date"], 5000)
        self.assertEqual(data["notices"], [])

    async def test_changed_deadline_is_reconciled(self):
        engine = self.engine_with(info(pending=9999))
        kind, text = await engine.audit()
        self.assertEqual(kind, "changed")
        data = self.account.store.reload()
        self.assertEqual(data["reset_until_date"], 9999)
        self.assertEqual(data["next_attempt_at"], 9999)
        self.assertTrue(any("deadline" in n.lower() for n in data["notices"]))

    async def test_cancel_outside_informs_owner_once_per_deadline(self):
        engine = self.engine_with(info(pending=0, has_password=True))
        kind, text = await engine.audit()
        self.assertEqual(kind, "cancelled")
        self.assertIn("cancelled", text.lower())
        data = self.account.store.reload()
        self.assertTrue(any("RESET WAS STOPPED (daily monitor)" in n for n in data["notices"]))
        self.assertEqual(int(data["cancel_detected_for"]), 5000)
        # The same deadline is not reported twice.
        await engine.audit()
        data = self.account.store.reload()
        self.assertEqual(sum(1 for n in data["notices"] if "daily monitor" in n), 1)

    async def test_two_fa_off_is_reported(self):
        engine = self.engine_with(info(pending=0, has_password=False))
        kind, text = await engine.audit()
        self.assertEqual(kind, "off")
        self.assertIn("2FA is currently OFF", text)

    async def test_idle_profile_has_nothing_to_monitor(self):
        self.account.store.update(reset_status="done", phase="done")
        engine = self.engine_with(info())
        kind, text = await engine.audit()
        self.assertEqual(kind, "idle")
        self.assertIn("No saved job", text)

    async def test_daily_audit_all_iterates_waiting_accounts_and_flushes(self):
        self.account.engine.audit = AsyncMock(return_value=("ok", "fine"))
        app = NS(bot=NS(send_message=AsyncMock()))
        await self.rt.daily_audit_all(app)
        self.account.engine.audit.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
