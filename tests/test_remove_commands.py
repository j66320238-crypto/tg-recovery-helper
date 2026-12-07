"""v2.20: /removeid (ID only, session kept) and /removesession (ID + session), typed 2-step confirm."""
import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import bot
from storage import Store


class RemoveCommandTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.account = self.rt.current
        self.account.store.update(registered=True, account_user_id=7777, detected_user_id=7777,
                                  owner_phone="+911234567890", label="Account 1",
                                  session_name="sessions/auto_aaa.session")
        own = self.account.store.root / "sessions"
        own.mkdir(exist_ok=True)
        self.own_session = own / "auto_aaa.session"
        self.own_session.write_bytes(b"SQLite format 3\x00" + b"0" * 32)
        self.second = self.rt.registry.create()
        self.second.store.update(registered=True, account_user_id=8888, detected_user_id=8888,
                                 owner_phone="+9647706088500", label="Account 2",
                                 session_name="sessions/auto_bbb.session")
        own2 = self.second.store.root / "sessions"
        own2.mkdir(exist_ok=True)
        (own2 / "auto_bbb.session").write_bytes(b"SQLite format 3\x00" + b"0" * 32)
        self.ctx = NS(application=NS(bot_data={"runtime": self.rt},
                                     bot=NS(send_message=AsyncMock())),
                      user_data={}, args=[])

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def message(self):
        return NS(effective_user=NS(id=1234), effective_chat=NS(type="private"),
                  effective_message=NS(text="", reply_text=AsyncMock(), delete=AsyncMock()),
                  callback_query=None)

    def shown(self, update):
        return "\n".join(call.args[0] for call in update.effective_message.reply_text.await_args_list)

    def key_of_label(self, label):
        for key in self.rt.registry.keys():
            try:
                if str(self.rt.registry.get(key).store.reload().get("label")) == label:
                    return key
            except Exception:
                continue
        return None

    async def test_removeid_requires_two_typed_confirmations_and_keeps_the_session(self):
        update = self.message()
        self.ctx.args = ["+9647706088500"]
        await bot.removeid_command(update, self.ctx)
        text = self.shown(update)
        self.assertIn("STEP 1 OF 2", text)
        self.assertIn("Account 2", text)
        self.assertIn("/removeid yes +9647706088500", text)
        self.assertIsNotNone(self.key_of_label("Account 2"))  # Not removed yet.
        # A confirm with a DIFFERENT number removes nothing.
        update2 = self.message()
        self.ctx.args = ["yes", "+911234567890"]
        await bot.removeid_command(update2, self.ctx)
        self.assertIn("does not match", self.shown(update2))
        self.assertIsNotNone(self.key_of_label("Account 2"))
        # Correct typed challenge: command + the SAME number.
        update3 = self.message()
        self.ctx.args = ["yes", "+9647706088500"]
        await bot.removeid_command(update3, self.ctx)
        text3 = self.shown(update3)
        self.assertIn("DONE", text3)
        self.assertIsNone(self.key_of_label("Account 2"))
        self.assertIsNotNone(self.key_of_label("Account 1"))  # Other profile untouched.
        # The profile's own session copy was moved to the shared folder, not deleted.
        shared = self.rt.registry.root / "sessions"
        kept = list(shared.glob("saved_9647706088500_*.session"))
        self.assertEqual(len(kept), 1)
        self.assertTrue(kept[0].is_file())
        self.assertEqual(kept[0].read_bytes(), b"SQLite format 3\x00" + b"0" * 32)

    async def test_removesession_deletes_profile_and_session_file(self):
        shared_file = self.rt.registry.root / "old_shared.session"
        shared_file.write_bytes(b"SQLite format 3\x00" + b"9" * 32)
        self.second.store.update(session_name="@local/old_shared.session")
        update = self.message()
        self.ctx.args = ["9647706088500"]
        await bot.removesession_command(update, self.ctx)
        self.assertIn("STEP 1 OF 2", self.shown(update))
        update2 = self.message()
        self.ctx.args = ["yes", "9647706088500"]
        await bot.removesession_command(update2, self.ctx)
        text = self.shown(update2)
        self.assertIn("DONE", text)
        self.assertIn("old_shared.session", text)
        self.assertIsNone(self.key_of_label("Account 2"))
        self.assertFalse(shared_file.exists())  # Session file deleted with the profile.

    async def test_removesession_keeps_a_shared_file_referenced_by_another_profile(self):
        shared_file = self.rt.registry.root / "shared.session"
        shared_file.write_bytes(b"x" * 16)
        self.account.store.update(session_name="@local/shared.session")
        self.second.store.update(session_name="@local/shared.session")
        self.ctx.args = ["7777"]  # By Telegram ID.
        await bot.removesession_command(self.message(), self.ctx)
        update = self.message()
        self.ctx.args = ["yes", "7777"]
        await bot.removesession_command(update, self.ctx)
        self.assertIsNone(self.key_of_label("Account 1"))
        self.assertTrue(shared_file.exists())  # Still referenced by Account 2.

    async def test_active_job_is_refused_until_cancelled(self):
        self.second.store.update(reset_status="waiting", phase="waiting")
        update = self.message()
        self.ctx.args = ["+9647706088500"]
        await bot.removeid_command(update, self.ctx)
        self.assertIn("SKIP — active saved job", self.shown(update))
        self.assertIsNotNone(self.key_of_label("Account 2"))
        update2 = self.message()
        self.ctx.args = ["yes", "+9647706088500"]
        await bot.removeid_command(update2, self.ctx)
        self.assertIn("Nothing was removed", self.shown(update2))  # No pending → nothing removed.
        self.assertIsNotNone(self.key_of_label("Account 2"))

    async def test_multiple_numbers_in_one_command(self):
        self.ctx.args = ["+911234567890", "8888"]
        await bot.removeid_command(self.message(), self.ctx)
        draft = self.ctx.user_data["draft"]
        self.assertEqual(sorted(draft["keys"]),
                         sorted([self.account.key, self.second.key]))
        self.ctx.args = ["yes", "+911234567890", "8888"]
        await bot.removeid_command(self.message(), self.ctx)
        keys = self.rt.registry.keys()
        self.assertEqual(len(keys), 1)  # Both removed; one blank idle profile auto-created.
        blank = self.rt.registry.get(keys[0]).store.reload()
        self.assertFalse(blank.get("registered"))
        self.assertEqual(blank.get("reset_status"), "idle")

    async def test_unknown_number_is_reported_and_nothing_removed(self):
        update = self.message()
        self.ctx.args = ["+19999999999"]
        await bot.removeid_command(update, self.ctx)
        self.assertIn("NOT FOUND: +19999999999", self.shown(update))
        self.assertIsNone(self.ctx.user_data.get("flow"))  # Nothing pending.
        self.assertEqual(len(self.rt.registry.keys()), 2)

    async def test_confirmation_expires_after_ten_minutes(self):
        update = self.message()
        self.ctx.args = ["+9647706088500"]
        await bot.removeid_command(update, self.ctx)
        self.ctx.user_data["draft"]["created"] = int(bot.time.time()) - 601
        update2 = self.message()
        self.ctx.args = ["yes", "+9647706088500"]
        await bot.removeid_command(update2, self.ctx)
        self.assertIn("expired", self.shown(update2))
        self.assertIsNotNone(self.key_of_label("Account 2"))

    async def test_commands_are_registered_and_help_mentions_them(self):
        app = NS(bot=NS(get_webhook_info=AsyncMock(return_value=NS(url="")),
                        set_my_commands=AsyncMock()))
        async def forever(*args, **kwargs):
            await asyncio.sleep(3600)
        import contextlib, unittest.mock
        with contextlib.suppress(Exception):
            with unittest.mock.patch.object(self.rt, "worker", side_effect=forever), \
                 unittest.mock.patch.object(self.rt.security, "worker", side_effect=forever), \
                 unittest.mock.patch.object(self.rt.guard, "worker", side_effect=forever), \
                 unittest.mock.patch.object(self.rt.otp_forward, "worker", side_effect=forever), \
                 unittest.mock.patch.object(self.rt, "maintenance", side_effect=forever), \
                 unittest.mock.patch.object(self.rt.email, "refresh_all", side_effect=forever):
                await bot.on_startup(app)
                await asyncio.sleep(0)
                commands = {c.command for c in app.bot.set_my_commands.await_args.args[0]}
                self.assertIn("removeid", commands)
                self.assertIn("removesession", commands)
                await bot.on_stop(app)
        self.assertIn("/removeid", bot.HELP)
        self.assertIn("/removesession", bot.HELP)


if __name__ == "__main__":
    unittest.main()


class RemoveAccountButtonTests(unittest.IsolatedAsyncioTestCase):
    """v2.23: the confirm button carries its target key — browsing between
    request and confirm can no longer invalidate it."""

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root)
        self.store.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.store)
        self.account = self.rt.current
        self.account.store.update(registered=True, account_user_id=7777, detected_user_id=7777,
                                  owner_phone="+911234567890", label="Account 1",
                                  session_name="sessions/auto_aaa.session")
        self.second = self.rt.registry.create()
        self.second.store.update(registered=True, account_user_id=8888, detected_user_id=8888,
                                 owner_phone="+9647830459744", label="Account 8",
                                 session_name="sessions/auto_bbb.session")
        self.ctx = NS(application=NS(bot_data={"runtime": self.rt},
                                     bot=NS(send_message=AsyncMock())),
                      user_data={})

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    def message_with_callback(self, data):
        return NS(effective_user=NS(id=1234), effective_chat=NS(type="private"),
                  effective_message=NS(text="", reply_text=AsyncMock(), delete=AsyncMock()),
                  callback_query=NS(data=data, answer=AsyncMock(), edit_message_text=AsyncMock()))

    def shown(self, update):
        return "\n".join(call.args[0] for call in update.effective_message.reply_text.await_args_list
                         + update.callback_query.edit_message_text.await_args_list)

    async def test_confirm_still_works_after_browsing_other_screens(self):
        # Open Account 8's removal card.
        update = self.message_with_callback("account:" + self.second.key)
        await bot.callback(update, self.ctx)
        update = self.message_with_callback("removeaccount")
        await bot.callback(update, self.ctx)
        nonce = self.ctx.user_data["remove_nonce"]
        key = self.ctx.user_data["remove_account"]
        # Browse other screens (clears drafts) and select another account.
        await bot.callback(self.message_with_callback("myids"), self.ctx)
        await bot.callback(self.message_with_callback("account:" + self.account.key), self.ctx)
        self.assertNotIn("remove_nonce", self.ctx.user_data)
        # The old card's button still removes exactly its own target.
        update = self.message_with_callback(f"remove_yes:{key}:{nonce}")
        await bot.callback(update, self.ctx)
        self.assertIsNone(next((k for k in self.rt.registry.keys()
                                if str(self.rt.registry.get(k).store.reload().get("label")) == "Account 8"), None))
        self.assertIsNotNone(next((k for k in self.rt.registry.keys()
                                   if str(self.rt.registry.get(k).store.reload().get("label")) == "Account 1"), None))

    async def test_a_second_card_invalidates_the_first(self):
        await bot.callback(self.message_with_callback("account:" + self.account.key), self.ctx)
        await bot.callback(self.message_with_callback("removeaccount"), self.ctx)
        stale = (self.account.key, self.ctx.user_data["remove_nonce"])
        # Request a card for the other profile — replaces the pending nonce.
        await bot.callback(self.message_with_callback("account:" + self.second.key), self.ctx)
        await bot.callback(self.message_with_callback("removeaccount"), self.ctx)
        update = self.message_with_callback(f"remove_yes:{stale[0]}:{stale[1]}")
        # The stale confirmation raises (the owner-facing error handler would
        # render it); nothing is removed.
        with self.assertRaises(bot.SafeError) as caught:
            await bot.callback(update, self.ctx)
        self.assertIn("expired or belongs", str(caught.exception))
        self.assertIsNotNone(next((k for k in self.rt.registry.keys()
                                   if str(self.rt.registry.get(k).store.reload().get("label")) == "Account 1"), None))
