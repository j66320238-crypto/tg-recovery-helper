"""v2.51 /autopass: wherever a reset leaves 2FA OFF, the saved universal password
is applied. Default ON; OFF restores the previous behaviour exactly.
Offline only: no real reset, account, bot token or session is used."""
import inspect
import logging
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import bot
from recovery import RecoveryEngine
from sessions import PasswordInfo, ResetResult
from storage import DEFAULTS, Store, Vault

JOB = "job-password-for-test"
UNIVERSAL = "universal-password-for-test"


def quiet_loggers(*names):
    """Keep this file's own log records away from a root file handler that
    another test file leaves behind after its temp directory is gone (logging
    would then print a stray FileNotFoundError traceback). Restored in tearDown."""
    saved = []
    for name in names:
        logger = logging.getLogger(name)
        saved.append((logger, logger.propagate, list(logger.handlers)))
        logger.propagate = False
        logger.handlers = [logging.NullHandler()]
    return saved


def restore_loggers(saved):
    for logger, propagate, handlers in saved:
        logger.propagate, logger.handlers = propagate, handlers


class FakeAdapter:
    def __init__(self):
        self.password = True
        self.pending = 0
        self.result = ResetResult("wait", 2000)
        self.reset_calls = 0
        self.set_calls = 0
        self.decline_calls = 0
        self.logout_calls = 0
        self.set_error = None
        self.applied = []  # (password, hint) of every successful set_password
        self.info_calls = 0
        self.password_after_first_info = None  # 2FA turned ON by someone else meanwhile

    async def info(self):
        self.info_calls += 1
        if self.password_after_first_info is not None and self.info_calls > 1:
            return PasswordInfo(self.password_after_first_info, False, "", self.pending)
        return PasswordInfo(self.password, False, "", self.pending)

    async def reset(self):
        self.reset_calls += 1
        if self.result.kind == "ok":
            self.password, self.pending = False, 0
        elif self.result.kind == "wait":
            self.pending = self.result.date
        return self.result

    async def set_password(self, password, hint):
        self.set_calls += 1
        if self.set_error:
            raise self.set_error
        self.password = True
        self.applied.append((password, hint))
        return True

    async def decline(self):
        self.decline_calls += 1
        self.pending = 0
        return True

    async def device_labels(self):
        return []

    async def reset_other_sessions(self):
        self.logout_calls += 1
        return 0


class FakeSessions:
    def __init__(self, adapter):
        self.adapter = adapter

    async def ensure(self):
        return self.adapter


class EngineAutoPassTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._logs = quiet_loggers("recovery")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, account_user_id=1234, registered=True, owner_phone="+911234567890")
        self.vault = Vault(self.root)
        self.adapter = FakeAdapter()
        self.now = 1000
        self.saved = self.vault.seal(UNIVERSAL)
        self.switch = True
        self.provider_error = None

        def provider():
            if self.provider_error:
                raise self.provider_error
            return self.saved, self.switch

        self.engine = RecoveryEngine(self.store, FakeSessions(self.adapter), self.vault,
                                     lambda: self.now, universal_provider=provider)
        self.job = self.vault.seal(JOB)

    async def asyncTearDown(self):
        restore_loggers(self._logs)
        self.temp.cleanup()

    async def start_and_reach_deadline(self):
        """A normal job: own password saved, Telegram's deadline passes, the
        old password is removed."""
        await self.engine.start(self.job, "job hint")
        self.now = 2001
        self.adapter.pending = 2000
        self.adapter.result = ResetResult("ok")
        await self.engine.tick()

    def raw_waiting_job(self):
        """A legacy removal-only job: no password of its own was ever saved."""
        self.store.update(reset_status="waiting", phase="waiting", wait_kind="reset", reset_started_at=900,
                          reset_until_date=2000, next_attempt_at=2000, password_action="reset",
                          password_apply_status="pending", pending_new_password="", pending_hint="")

    async def reach_deadline(self):
        self.now = 2001
        self.adapter.pending = 2000
        self.adapter.result = ResetResult("ok")
        await self.engine.tick()

    def assert_nothing_leaked(self):
        saved = self.store.path.read_text()
        for secret in (JOB, UNIVERSAL):
            self.assertNotIn(secret, saved)
        for notice in self.store.reload()["notices"]:
            self.assertNotIn(JOB, notice)
            self.assertNotIn(UNIVERSAL, notice)
            self.assertNotIn("fernet", notice)

    # --- the reset flow -----------------------------------------------------

    async def test_switch_on_applies_the_universal_password_when_the_old_one_is_removed(self):
        await self.start_and_reach_deadline()
        self.assertEqual(self.adapter.applied, [(UNIVERSAL, "")])
        data = self.store.reload()
        self.assertEqual(data["reset_status"], "done")
        self.assertEqual(data["password_apply_status"], "applied")
        self.assertEqual(data["pending_new_password"], "")
        self.assertEqual(self.adapter.logout_calls, 1)
        notice = data["notices"][-1]
        self.assertIn("PASSWORD RESET DONE", notice)
        self.assertIn("UNIVERSAL", notice)
        self.assert_nothing_leaked()

    async def test_switch_off_keeps_the_jobs_own_password(self):
        self.switch = False
        await self.start_and_reach_deadline()
        self.assertEqual(self.adapter.applied, [(JOB, "job hint")])
        self.assertNotIn("UNIVERSAL", self.store.reload()["notices"][-1])

    async def test_no_provider_keeps_the_jobs_own_password(self):
        engine = RecoveryEngine(self.store, FakeSessions(self.adapter), self.vault, lambda: self.now)
        await engine.start(self.job, "job hint")
        self.now = 2001
        self.adapter.pending = 2000
        self.adapter.result = ResetResult("ok")
        await engine.tick()
        self.assertEqual(self.adapter.applied, [(JOB, "job hint")])

    async def test_switch_on_without_a_saved_password_keeps_the_jobs_own_password(self):
        self.saved = ""
        await self.start_and_reach_deadline()
        self.assertEqual(self.adapter.applied, [(JOB, "job hint")])

    async def test_switch_on_applies_the_universal_password_to_a_removal_only_job(self):
        self.raw_waiting_job()
        await self.reach_deadline()
        self.assertEqual(self.adapter.applied, [(UNIVERSAL, "")])
        self.assertEqual(self.store.reload()["password_apply_status"], "applied")

    async def test_switch_off_leaves_a_removal_only_job_without_a_password(self):
        self.switch = False
        self.raw_waiting_job()
        await self.reach_deadline()
        self.assertEqual(self.adapter.applied, [])
        data = self.store.reload()
        self.assertEqual(data["password_apply_status"], "not_started")
        self.assertIn("PASSWORD REMOVED", data["notices"][-1])

    async def test_resumed_job_after_a_restart_applies_the_universal_password(self):
        self.store.update(reset_status="waiting", phase="old_removed", wait_kind="", reset_until_date=0,
                          next_attempt_at=0, password_action="reset", password_apply_status="pending",
                          pending_new_password="", pending_hint="")
        self.adapter.password = False
        self.adapter.pending = 0
        await self.engine.tick()
        self.assertEqual(self.adapter.applied, [(UNIVERSAL, "")])
        self.assertEqual(self.store.reload()["password_apply_status"], "applied")

    async def test_unreadable_universal_password_falls_back_to_the_jobs_own_password(self):
        self.saved = "fernet:not-a-real-token"
        await self.start_and_reach_deadline()
        self.assertEqual(self.adapter.applied, [(JOB, "job hint")])
        self.assertIn("could not be opened", " ".join(self.store.reload()["notices"]))

    async def test_unreadable_universal_password_never_blocks_a_removal_only_job(self):
        self.saved = "fernet:not-a-real-token"
        self.raw_waiting_job()
        await self.reach_deadline()
        self.assertEqual(self.adapter.applied, [])
        self.assertEqual(self.store.reload()["password_apply_status"], "not_started")

    async def test_provider_failure_never_blocks_the_job(self):
        self.provider_error = RuntimeError("controller state unreadable")
        await self.start_and_reach_deadline()
        self.assertEqual(self.adapter.applied, [(JOB, "job hint")])

    async def test_setpassword_job_keeps_the_password_the_owner_just_confirmed(self):
        self.adapter.password = False
        self.adapter.pending = 0
        await self.engine.start(self.job, "job hint", set_only=True)
        self.assertEqual(self.adapter.applied, [(JOB, "job hint")])
        data = self.store.reload()
        self.assertEqual(data["password_action"], "set")
        self.assertEqual(data["password_apply_status"], "applied")
        self.assertNotIn("UNIVERSAL", data["notices"][-1])

    async def test_existing_2fa_is_never_overwritten_by_the_universal_password(self):
        self.store.update(reset_status="waiting", phase="old_removed", wait_kind="", next_attempt_at=0,
                          password_action="reset", password_apply_status="pending",
                          pending_new_password=self.job, pending_hint="")
        self.adapter.password = True  # Someone already set a password.
        await self.engine.tick()
        self.assertEqual(self.adapter.applied, [])
        self.assertEqual(self.store.reload()["password_apply_status"], "enabled_unconfirmed")

    # --- cancel -------------------------------------------------------------

    def active_job_with_2fa_off(self):
        self.store.update(reset_status="waiting", phase="old_removed", wait_kind="", password_action="reset",
                          pending_new_password=self.job, pending_hint="job hint", password_apply_status="pending")
        self.adapter.password = False
        self.adapter.pending = 0

    async def test_cancel_that_leaves_2fa_off_applies_the_universal_password(self):
        self.active_job_with_2fa_off()
        text = await self.engine.cancel()
        self.assertIn("AUTO UNIVERSAL PASSWORD applied", text)
        self.assertEqual(self.adapter.applied, [(UNIVERSAL, "")])
        data = self.store.reload()
        self.assertEqual(data["reset_status"], "cancelled")
        self.assertEqual(data["password_apply_status"], "applied")
        self.assertEqual(data["pending_new_password"], "")
        self.assertEqual(self.adapter.logout_calls, 0)  # A cancel never logs a device out.
        self.assertEqual(self.adapter.reset_calls, 0)
        self.assert_nothing_leaked()

    async def test_cancel_without_an_active_job_never_sets_a_password(self):
        self.store.update(reset_status="done", phase="done", password_action="reset")
        self.adapter.password = False
        self.adapter.pending = 0
        text = await self.engine.cancel()
        self.assertIn("2FA is currently OFF", text)
        self.assertEqual(self.adapter.applied, [])

    async def test_cancel_with_the_switch_off_changes_nothing(self):
        self.switch = False
        self.active_job_with_2fa_off()
        text = await self.engine.cancel()
        self.assertIn("2FA is currently OFF", text)
        self.assertEqual(self.adapter.applied, [])

    async def test_cancel_reports_a_failed_universal_password_without_raising(self):
        self.active_job_with_2fa_off()
        self.adapter.set_error = RuntimeError("boom")
        text = await self.engine.cancel()
        self.assertIn("2FA is currently OFF", text)
        data = self.store.reload()
        self.assertEqual(data["reset_status"], "cancelled")
        self.assertEqual(data["password_apply_status"], "not_confirmed")

    async def test_cancel_never_overwrites_a_password_set_in_the_meantime(self):
        self.active_job_with_2fa_off()
        self.adapter.password_after_first_info = True
        text = await self.engine.cancel()
        self.assertIn("2FA is currently OFF", text)
        self.assertEqual(self.adapter.applied, [])

    async def test_cancel_with_2fa_on_never_applies_anything(self):
        self.store.update(reset_status="waiting", phase="waiting", wait_kind="reset", reset_started_at=900,
                          reset_until_date=2000, next_attempt_at=2000, password_action="reset",
                          pending_new_password=self.job, password_apply_status="pending")
        self.adapter.password = True
        self.adapter.pending = 2000
        text = await self.engine.cancel()
        self.assertIn("Cancellation confirmed", text)
        self.assertEqual(self.adapter.decline_calls, 1)
        self.assertEqual(self.adapter.applied, [])


class AutopassUiTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._logs = quiet_loggers("bot", "recovery")
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.account = self.rt.current
        self.account.store.update(registered=True, account_user_id=7777, detected_user_id=7777,
                                  owner_phone="+911234567890", label="Account 1",
                                  session_name="sessions/fake.session")
        self.ctx = NS(application=NS(bot_data={"runtime": self.rt},
                                     bot=NS(send_message=AsyncMock(), pin_chat_message=AsyncMock())),
                      user_data={}, args=[])

    async def asyncTearDown(self):
        await self.rt.registry.close()
        restore_loggers(self._logs)
        self.temp.cleanup()

    def message(self, uid=1234):
        return NS(effective_user=NS(id=uid), effective_chat=NS(type="private"),
                  effective_message=NS(text="", reply_text=AsyncMock(), delete=AsyncMock()),
                  callback_query=None)

    def pressed(self, data):
        update = self.message()
        update.callback_query = NS(data=data, answer=AsyncMock(), edit_message_text=AsyncMock())
        return update

    @staticmethod
    def shown(update):
        return update.effective_message.reply_text.await_args.args[0]

    def test_default_is_on(self):
        self.assertIs(DEFAULTS["auto_universal_when_2fa_off"], True)
        self.assertIs(self.store.reload()["auto_universal_when_2fa_off"], True)

    async def test_command_shows_the_status_and_switches_both_ways(self):
        update = self.message()
        await bot.autopass_command(update, self.ctx)
        self.assertIn("Status: ON", self.shown(update))
        self.assertIs(self.store.reload()["auto_universal_when_2fa_off"], True)

        self.ctx.args = ["off"]
        update = self.message()
        await bot.autopass_command(update, self.ctx)
        self.assertIn("Status: OFF", self.shown(update))
        self.assertIs(self.store.reload()["auto_universal_when_2fa_off"], False)

        self.ctx.args = ["ON"]
        update = self.message()
        await bot.autopass_command(update, self.ctx)
        self.assertIn("Status: ON", self.shown(update))
        self.assertIs(self.store.reload()["auto_universal_when_2fa_off"], True)

    async def test_unknown_argument_never_changes_the_switch(self):
        self.ctx.args = ["maybe"]
        update = self.message()
        await bot.autopass_command(update, self.ctx)
        self.assertIn("/autopass on", self.shown(update))
        self.assertIs(self.store.reload()["auto_universal_when_2fa_off"], True)

    async def test_buttons_switch_both_ways(self):
        update = self.pressed("autopass:off")
        await bot.callback(update, self.ctx)
        self.assertIs(self.store.reload()["auto_universal_when_2fa_off"], False)
        self.assertIn("Status: OFF", self.shown(update))

        update = self.pressed("autopass:on")
        await bot.callback(update, self.ctx)
        self.assertIs(self.store.reload()["auto_universal_when_2fa_off"], True)

        update = self.pressed("autopass")
        await bot.callback(update, self.ctx)
        self.assertIn("Status: ON", self.shown(update))

    async def test_universal_screen_shows_the_switch_and_its_button(self):
        update = self.message()
        await bot.universal_action(update, self.ctx)
        self.assertIn("Auto-apply when 2FA is OFF: ON", self.shown(update))
        buttons = [button.callback_data for row in
                   update.effective_message.reply_text.await_args.kwargs["reply_markup"].inline_keyboard
                   for button in row]
        self.assertIn("autopass", buttons)

        self.store.update(auto_universal_when_2fa_off=False)
        update = self.message()
        await bot.universal_action(update, self.ctx)
        self.assertIn("Auto-apply when 2FA is OFF: OFF", self.shown(update))

    async def test_non_owner_cannot_switch(self):
        self.ctx.args = ["off"]
        update = self.message(uid=999)
        await bot.autopass_command(update, self.ctx)
        self.assertIs(self.store.reload()["auto_universal_when_2fa_off"], True)
        self.assertEqual(self.shown(update), "Access denied.")

    async def test_account_engine_reads_the_controller_switch_live(self):
        saved = self.rt.vault.seal(UNIVERSAL)
        self.store.update(universal_password=saved)
        self.assertEqual(self.account.engine._auto_universal(), saved)
        self.store.update(auto_universal_when_2fa_off=False)
        self.assertEqual(self.account.engine._auto_universal(), "")
        self.store.update(auto_universal_when_2fa_off=True, universal_password="")
        self.assertEqual(self.account.engine._auto_universal(), "")

    async def test_no_password_value_is_ever_shown(self):
        self.store.update(universal_password=self.rt.vault.seal(UNIVERSAL))
        update = self.message()
        await bot.autopass_command(update, self.ctx)
        await bot.universal_action(update, self.ctx)
        texts = [call.args[0] for call in update.effective_message.reply_text.await_args_list]
        self.assertEqual(len(texts), 2)
        for text in texts:
            self.assertNotIn(UNIVERSAL, text)
            self.assertNotIn("fernet", text)
        self.assertIn("Universal password saved: YES", texts[0])
        self.assertIn("Status: SET", texts[1])

    def test_command_is_registered_and_documented(self):
        self.assertGreaterEqual(tuple(int(part) for part in bot.VERSION.split(".")), (2, 51))
        self.assertIn("/autopass", bot.HELP)
        self.assertLessEqual(len(bot.HELP), 3596)
        self.assertIn('("autopass", autopass_command)', inspect.getsource(bot.main))
        self.assertIn('BotCommand("autopass"', inspect.getsource(bot.on_startup))
        for action in ("autopass", "autopass:on", "autopass:off"):
            self.assertIn(action, bot.EXACT_CALLBACKS)


if __name__ == "__main__":
    unittest.main()
