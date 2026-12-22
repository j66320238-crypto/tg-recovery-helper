"""v2.66: keep an account's own OTP (service) chat archived at all times, and
start a password reset that is NOT running at Telegram.

Offline only: no real account, bot token, session, chat or Telegram request.
Every adapter below is a local stand-in.
"""
import asyncio
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

from pyrogram import raw as pyrogram_raw

import bot
import owner_ops
from otp_forward import OtpForwarder
from security_alerts import SERVICE_USER_ID
from sessions import (PasswordInfo, PyrogramAdapter, ResetResult, TelethonAdapter, dialog_archived,
                      folder_word)
from storage import Store

PASSWORD = "universal-pw-2468"
OLD_PASSWORD = "old-job-pw-1357"


class ReasonTests(unittest.TestCase):
    def test_not_logged_in_is_named_as_such(self):
        from storage import SafeError
        self.assertEqual(owner_ops._class(SafeError("This Telethon session is not logged in.")),
                         "SessionNotLoggedIn")
        self.assertEqual(owner_ops._class(SafeError("Telegram request failed")), "SafeError")
        self.assertEqual(owner_ops._class(RuntimeError("x")), "RuntimeError")


class UpdateFolderPeers:
    """Stand-in for the server update of that name (matched by class name)."""

    def __init__(self, folder_peers):
        self.folder_peers = folder_peers


class ArchiveAdapter:
    """Service-chat folder stand-in: records every archive/mute call."""

    def __init__(self, states=(True,), error=None, applied=True, unread=0):
        self.states = list(states)
        self.error = error
        self.applied = applied
        self.unread = unread
        self.reads = 0
        self.archived = 0
        self.muted = 0
        self.read_chat = 0

    async def service_chat_archived(self):
        self.reads += 1
        if self.error is not None:
            raise self.error
        return self.states[min(self.reads - 1, len(self.states) - 1)]

    async def mute_service_chat(self):
        self.muted += 1
        return True

    async def archive_service_chat(self):
        self.archived += 1
        return self.applied

    async def read_service_chat(self):
        self.read_chat += 1
        return True


class ResetAdapter:
    """Password stand-in for the real recovery state machine."""

    def __init__(self, pending=0, has_password=True, result=None, error=None):
        self.pending = pending
        self.has_password = has_password
        self.result = result
        self.error = error
        self.reset_calls = 0
        self.decline_calls = 0

    async def info(self):
        return PasswordInfo(has_password=self.has_password, has_recovery=False, hint="",
                            pending_reset_date=self.pending, login_email_pattern="",
                            login_email_supported=True, recovery_email_unconfirmed=False)

    async def reset(self):
        self.reset_calls += 1
        if self.error is not None:
            raise self.error
        return self.result

    async def decline(self):
        self.decline_calls += 1
        return True


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.a.store.update(account_user_id=7777, detected_user_id=7777, registered=True,
                            owner_phone="+911234567890", library="telethon",
                            session_name="sessions/fake.session", label="Account 35")
        self.now = [1800000000]
        self.future = int(time.time()) + 7 * 86400
        self.previous = os.environ.get("OWNER_OPS_ONCE")

    async def asyncTearDown(self):
        if self.previous is None:
            os.environ.pop("OWNER_OPS_ONCE", None)
        else:
            os.environ["OWNER_OPS_ONCE"] = self.previous
        await self.rt.registry.close()
        self.temp.cleanup()

    def attach(self, adapter, uid=7777, phone="+911234567890"):
        self.a.sessions.me = NS(id=uid, phone=phone)
        self.a.sessions.ensure = AsyncMock(return_value=adapter)
        return adapter

    def forwarder(self):
        forwarder = OtpForwarder(self.rt.registry, self.controller, clock=lambda: self.now[0])
        forwarder.ARCHIVE_SETTLE_SECONDS = 0  # no real pause before the read-back
        return forwarder

    async def run_ops(self, spec):
        os.environ["OWNER_OPS_ONCE"] = json.dumps(spec)
        self.assertTrue(await owner_ops.run_one_shot_ops(self.rt))
        await owner_ops.drain()
        return self.rt.store.reload()["owner_ops_once"][spec["id"]]["results"]


class KeepArchivedTests(Base):
    async def test_switch_off_never_touches_telegram(self):
        adapter = self.attach(ArchiveAdapter(states=(False,)))
        out = await self.forwarder().keep_service_chat_archived(self.a, force=True)
        self.assertEqual(out, {"checked": False, "state": "", "action": "", "error": ""})
        self.assertEqual(adapter.reads, 0)
        self.assertEqual(self.a.store.reload()["service_chat_archive_state"], "")

    async def test_an_archived_chat_is_only_recorded(self):
        adapter = self.attach(ArchiveAdapter(states=(True,)))
        self.a.store.update(service_chat_keep_archived=True)
        out = await self.forwarder().keep_service_chat_archived(self.a, force=True)
        self.assertEqual((out["checked"], out["state"], out["action"]), (True, "archived", "none"))
        self.assertEqual((adapter.reads, adapter.archived, adapter.muted), (1, 0, 0))
        data = self.a.store.reload()
        self.assertEqual((data["service_chat_archive_state"], data["service_chat_archive_checked_at"],
                          data["service_chat_rearchived_count"], data["service_chat_archive_error"]),
                         ("archived", 1800000000, 0, ""))

    async def test_an_unarchived_chat_is_archived_again_and_muted_once(self):
        adapter = self.attach(ArchiveAdapter(states=(False, True, False, True)))
        self.a.store.update(service_chat_keep_archived=True)
        forwarder = self.forwarder()
        out = await forwarder.keep_service_chat_archived(self.a, force=True)
        self.assertEqual((out["state"], out["action"]), ("archived", "archived"))
        data = self.a.store.reload()
        self.assertEqual((data["service_chat_archive_state"], data["service_chat_rearchived_at"],
                          data["service_chat_rearchived_count"], data["service_chat_quieted"]),
                         ("archived", 1800000000, 1, True))
        self.assertEqual((adapter.archived, adapter.muted), (1, 1))
        self.assertEqual(sum(1 for n in data["notices"] if "OTP CHAT ARCHIVED AGAIN" in n), 1)
        # It left the archive again: archived again, read back, one notice per process.
        self.now[0] += 120
        out = await forwarder.keep_service_chat_archived(self.a, force=True)
        data = self.a.store.reload()
        self.assertEqual((out["state"], out["action"], data["service_chat_rearchived_count"],
                          data["service_chat_rearchived_at"]),
                         ("archived", "archived", 2, 1800000120))
        self.assertEqual((adapter.archived, adapter.muted), (2, 1))
        self.assertEqual(sum(1 for n in data["notices"] if "OTP CHAT ARCHIVED AGAIN" in n), 1)

    async def test_a_read_back_that_fails_is_reported_as_it_is(self):
        adapter = self.attach(ArchiveAdapter(states=(False, False)))
        self.a.store.update(service_chat_keep_archived=True, service_chat_quieted=True)
        out = await self.forwarder().keep_service_chat_archived(self.a, force=True)
        self.assertEqual((out["state"], out["action"]), ("main", "archived"))
        self.assertEqual(self.a.store.reload()["service_chat_archive_state"], "main")

    async def test_a_quieted_account_is_not_muted_again(self):
        adapter = self.attach(ArchiveAdapter(states=(False, True)))
        self.a.store.update(service_chat_keep_archived=True, service_chat_quieted=True)
        await self.forwarder().keep_service_chat_archived(self.a, force=True)
        self.assertEqual((adapter.archived, adapter.muted), (1, 0))

    async def test_no_chat_row_is_left_alone(self):
        adapter = self.attach(ArchiveAdapter(states=(None,)))
        self.a.store.update(service_chat_keep_archived=True)
        out = await self.forwarder().keep_service_chat_archived(self.a, force=True)
        self.assertEqual((out["state"], out["action"]), ("absent", "none"))
        self.assertEqual(adapter.archived, 0)

    async def test_a_failed_read_is_recorded_and_never_raised(self):
        adapter = self.attach(ArchiveAdapter(error=RuntimeError("boom")))
        self.a.store.update(service_chat_keep_archived=True)
        out = await self.forwarder().keep_service_chat_archived(self.a, force=True)
        self.assertEqual((out["checked"], out["state"], out["error"]), (False, "error", "RuntimeError"))
        data = self.a.store.reload()
        self.assertEqual((data["service_chat_archive_state"], data["service_chat_archive_error"]),
                         ("error", "RuntimeError"))
        self.assertEqual(adapter.archived, 0)

    async def test_another_accounts_session_is_never_touched(self):
        adapter = self.attach(ArchiveAdapter(states=(False, True)), uid=9999)
        self.a.store.update(service_chat_keep_archived=True)
        out = await self.forwarder().keep_service_chat_archived(self.a, force=True)
        self.assertEqual((out["state"], out["error"]), ("error", "SafeError"))
        self.assertEqual((adapter.reads, adapter.archived), (0, 0))

    async def test_checks_are_spaced_and_forced_by_the_one_shot(self):
        adapter = self.attach(ArchiveAdapter(states=(True,)))
        self.a.store.update(service_chat_keep_archived=True)
        forwarder = self.forwarder()
        self.assertTrue((await forwarder.keep_service_chat_archived(self.a))["checked"])
        self.assertFalse((await forwarder.keep_service_chat_archived(self.a))["checked"])
        self.assertEqual(adapter.reads, 1)
        self.now[0] += forwarder.ARCHIVE_CHECK_SECONDS
        self.assertTrue((await forwarder.keep_service_chat_archived(self.a))["checked"])
        self.assertEqual(adapter.reads, 2)

    async def test_the_row_facts_are_saved_as_metadata(self):
        class FactsAdapter(ArchiveAdapter):
            async def service_chat_folder_facts(self):
                self.reads += 1
                in_main = self.states[min(self.reads - 1, len(self.states) - 1)] is False
                return {"present": True, "folder": -1, "unread": 0, "mentions": 0, "unread_mark": False,
                        "in_main": in_main, "in_archive": not in_main, "pinned": False, "muted": True,
                        "hash_known": True}

        adapter = self.attach(FactsAdapter(states=(False, True)))
        self.a.store.update(service_chat_keep_archived=True)
        out = await self.forwarder().keep_service_chat_archived(self.a)
        self.assertEqual((out["state"], out["action"]), ("archived", "archived"))
        self.assertEqual(self.a.store.reload()["service_chat_archive_detail"],
                         "folder=-1 unread=0 mentions=0 in_main=0 in_archive=1 pinned=0 muted=1 "
                         "hash_known=1 unread_mark=0 applied=1")
        self.assertEqual(adapter.archived, 1)
        self.assertEqual(adapter.read_chat, 0)

    async def test_an_unread_chat_is_read_once_and_asked_again(self):
        class UnreadAdapter(ArchiveAdapter):
            async def service_chat_folder_facts(self):
                self.reads += 1
                in_main = self.reads < 3  # moved only by the second request
                return {"present": True, "folder": -1, "unread": 2, "mentions": 0, "unread_mark": False,
                        "in_main": in_main, "in_archive": not in_main, "pinned": False, "muted": True,
                        "hash_known": True}

        adapter = self.attach(UnreadAdapter(states=(False,), applied=True))
        self.a.store.update(service_chat_keep_archived=True)
        out = await self.forwarder().keep_service_chat_archived(self.a)
        self.assertEqual((out["state"], out["action"]), ("archived", "archived"))
        self.assertEqual((adapter.archived, adapter.read_chat), (2, 1))
        self.assertTrue(self.a.store.reload()["service_chat_archive_detail"].endswith("applied=1 read=1"))

    async def test_a_read_chat_is_not_marked_read_again(self):
        class ReadAdapter(ArchiveAdapter):
            async def service_chat_folder_facts(self):
                self.reads += 1
                return {"present": True, "folder": -1, "unread": 0, "mentions": 0, "unread_mark": False,
                        "in_main": True, "in_archive": False, "pinned": False, "muted": True,
                        "hash_known": True}

        adapter = self.attach(ReadAdapter(states=(False,), applied=False))
        self.a.store.update(service_chat_keep_archived=True)
        out = await self.forwarder().keep_service_chat_archived(self.a)
        self.assertEqual((out["state"], out["action"]), ("main", "refused"))
        self.assertEqual((adapter.archived, adapter.read_chat), (1, 0))
        self.assertTrue(self.a.store.reload()["service_chat_archive_detail"].endswith("applied=0"))

    async def test_a_refusal_is_recorded_noticed_once_and_not_repeated(self):
        adapter = self.attach(ArchiveAdapter(states=(False, False, False, False), applied=False))
        self.a.store.update(service_chat_keep_archived=True, service_chat_quieted=True)
        forwarder = self.forwarder()
        out = await forwarder.keep_service_chat_archived(self.a)
        self.assertEqual((out["state"], out["action"]), ("main", "refused"))
        data = self.a.store.reload()
        self.assertEqual((data["service_chat_archive_refused_at"], data["service_chat_rearchived_count"],
                          data["service_chat_archive_refused_notified"], data["service_chat_archive_state"]),
                         (1800000000, 0, True, "main"))
        self.assertEqual(sum(1 for n in data["notices"] if "OTP CHAT STAYS IN THE MAIN LIST" in n), 1)
        self.assertEqual(adapter.archived, 1)
        # Inside the refusal window a regular check sends no new request and no second notice.
        self.now[0] += forwarder.ARCHIVE_REFUSED_SECONDS
        out = await forwarder.keep_service_chat_archived(self.a)
        self.assertEqual((out["checked"], out["state"], out["action"]), (True, "main", "refused"))
        self.assertEqual(adapter.archived, 1)
        data = self.a.store.reload()
        self.assertEqual(data["service_chat_archive_refused_at"], 1800000000)  # the window began with the request
        self.assertEqual(sum(1 for n in data["notices"] if "OTP CHAT STAYS IN THE MAIN LIST" in n), 1)
        # After the window exactly one new request goes out.
        self.now[0] = 1800000000 + forwarder.ARCHIVE_RETRY_SECONDS
        self.assertTrue((await forwarder.keep_service_chat_archived(self.a))["checked"])
        self.assertEqual(adapter.archived, 2)
        self.assertEqual(self.a.store.reload()["service_chat_archive_refused_at"], self.now[0])

    async def test_a_refused_chat_is_kept_read_without_a_new_request(self):
        class UnreadAdapter(ArchiveAdapter):
            def __init__(self):
                super().__init__(states=(False, False), applied=False)
                self.unread_seq = [2, 2, 2, 0]

            async def service_chat_folder_facts(self):
                self.reads += 1
                unread = self.unread_seq[min(self.reads - 1, len(self.unread_seq) - 1)]
                return {"present": True, "folder": -1, "unread": unread, "mentions": 0, "unread_mark": False,
                        "in_main": True, "in_archive": False, "pinned": False, "muted": True, "hash_known": True}

        adapter = self.attach(UnreadAdapter())
        self.a.store.update(service_chat_keep_archived=True, service_chat_quieted=True)
        forwarder = self.forwarder()
        out = await forwarder.keep_service_chat_archived(self.a)
        self.assertEqual((out["state"], out["action"]), ("main", "refused"))
        self.assertEqual((adapter.archived, adapter.read_chat), (1, 1))
        self.assertTrue(self.a.store.reload()["service_chat_archive_detail"].endswith("applied=0 read=1"))
        # A new unread notice: marked read, still no second archive request.
        self.now[0] += forwarder.ARCHIVE_REFUSED_SECONDS
        out = await forwarder.keep_service_chat_archived(self.a)
        self.assertEqual((out["state"], out["action"]), ("main", "refused"))
        self.assertEqual((adapter.archived, adapter.read_chat), (1, 2))
        self.assertTrue(self.a.store.reload()["service_chat_archive_detail"].endswith("applied=0 read=1"))

    async def test_a_later_archive_clears_the_refusal(self):
        adapter = self.attach(ArchiveAdapter(states=(False, True), applied=True))
        self.a.store.update(service_chat_keep_archived=True, service_chat_quieted=True,
                            service_chat_archive_refused_at=1800000000 - 10,
                            service_chat_archive_refused_notified=True)
        out = await self.forwarder().keep_service_chat_archived(self.a, force=True)
        self.assertEqual((out["state"], out["action"]), ("archived", "archived"))
        self.assertEqual(self.a.store.reload()["service_chat_archive_refused_at"], 0)

    async def test_an_archived_chat_clears_the_refusal_without_a_request(self):
        adapter = self.attach(ArchiveAdapter(states=(True,), applied=False))
        self.a.store.update(service_chat_keep_archived=True, service_chat_quieted=True,
                            service_chat_archive_refused_at=1800000000 - 10)
        out = await self.forwarder().keep_service_chat_archived(self.a)
        self.assertEqual((out["state"], out["action"]), ("archived", "none"))
        self.assertEqual((adapter.archived, self.a.store.reload()["service_chat_archive_refused_at"]), (0, 0))

    async def test_an_archive_telegram_did_not_apply_is_reported_and_slowed_down(self):
        adapter = self.attach(ArchiveAdapter(states=(False, False, False, False)))
        self.a.store.update(service_chat_keep_archived=True)
        forwarder = self.forwarder()
        out = await forwarder.keep_service_chat_archived(self.a)
        data = self.a.store.reload()
        self.assertEqual((out["state"], out["action"], data["service_chat_archive_state"]),
                         ("main", "archived", "main"))
        self.assertEqual(data["service_chat_rearchived_count"], 1)
        self.assertEqual(sum(1 for n in data["notices"] if "OTP CHAT ARCHIVED AGAIN" in n), 0)
        # The next check waits longer (120 s) instead of hammering Telegram.
        self.now[0] += 60
        self.assertFalse((await forwarder.keep_service_chat_archived(self.a))["checked"])
        self.now[0] += 60
        self.assertTrue((await forwarder.keep_service_chat_archived(self.a))["checked"])
        self.assertEqual(adapter.archived, 2)

    async def test_a_later_success_resets_the_slowdown(self):
        adapter = self.attach(ArchiveAdapter(states=(False, False, True, True)))
        self.a.store.update(service_chat_keep_archived=True)
        forwarder = self.forwarder()
        self.assertEqual((await forwarder.keep_service_chat_archived(self.a))["state"], "main")
        self.now[0] += 120
        out = await forwarder.keep_service_chat_archived(self.a)
        self.assertEqual((out["state"], out["action"]), ("archived", "none"))
        self.now[0] += 60
        self.assertTrue((await forwarder.keep_service_chat_archived(self.a))["checked"])
        self.assertEqual(adapter.archived, 1)

    async def test_the_account_cycle_runs_the_check(self):
        forwarder = self.forwarder()
        forwarder.poll_account = AsyncMock(return_value=False)
        forwarder.flush_account = AsyncMock()
        forwarder.keep_service_chat_archived = AsyncMock(return_value={})
        with patch("otp_forward.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError)):
            with self.assertRaises(asyncio.CancelledError):
                await forwarder._account_worker(self.a.key, None)
        forwarder.keep_service_chat_archived.assert_awaited_once_with(self.a)


class FakeClient:
    """Telethon client stand-in for the read-only folder calls."""

    def __init__(self, row=None, main=(), archive=(), first_error=None, user_hash=0,
                 folder_update=True):
        self.row = row
        self.main = list(main)
        self.archive = list(archive)
        self.first_error = first_error
        self.user_hash = user_hash
        self.folder_update = folder_update
        self.calls = []
        self.requests = []
        self.get_input_entity = AsyncMock()

    async def __call__(self, request):
        name = type(request).__name__
        self.calls.append(name)
        self.requests.append(request)
        if self.first_error is not None and len(self.calls) == 1:
            raise self.first_error
        if name == "GetPeerDialogsRequest":
            return NS(dialogs=[] if self.row is None else [self.row])
        if name == "GetDialogsRequest":
            users = self.main if request.folder_id == 0 else self.archive
            return NS(dialogs=[NS(peer=NS(user_id=uid)) for uid in users], users=[])
        if name == "GetUsersRequest":
            return [NS(id=SERVICE_USER_ID, access_hash=self.user_hash)]
        if name == "EditPeerFoldersRequest":
            if not self.folder_update:
                return NS(updates=[])  # accepted, but no folder change in the answer
            item = NS(peer=NS(user_id=SERVICE_USER_ID), folder_id=1)
            return NS(updates=[UpdateFolderPeers([item])])
        if name == "UpdateNotifySettingsRequest":
            return True
        if name == "ReadHistoryRequest":
            return True
        raise AssertionError("unexpected request " + name)


class FolderReadTests(unittest.IsolatedAsyncioTestCase):
    def test_folder_words_across_layers(self):
        self.assertTrue(dialog_archived(NS(folder_id=1)))
        self.assertFalse(dialog_archived(NS(folder_id=0)))
        self.assertFalse(dialog_archived(NS(folder_id=None)))
        self.assertTrue(dialog_archived(NS(folder_id=None, archived=True)))
        self.assertFalse(dialog_archived(NS(folder_id=None, archived=False)))

    def test_the_facts_decide_the_folder(self):
        base = {"present": True, "folder": -1, "in_main": False, "in_archive": False}
        self.assertIs(folder_word(dict(base, folder=1)), True)  # the row's own folder wins
        self.assertIs(folder_word(dict(base, in_main=True)), False)
        self.assertIs(folder_word(dict(base, in_archive=True)), True)
        self.assertIs(folder_word(dict(base, in_main=True, in_archive=True)), False)
        self.assertIs(folder_word(base), False)  # a row the listings do not reach is the main list
        self.assertIsNone(folder_word(dict(base, present=False)))

    async def test_telethon_reads_the_dialog_row_and_both_listings(self):
        from telethon.tl.types import InputDialogPeer, InputPeerUser
        adapter = TelethonAdapter()
        client = FakeClient(row=NS(folder_id=1, pinned=False, unread_count=0,
                                   notify_settings=NS(mute_until=2147483647)))
        adapter.client = client
        facts = await adapter.service_chat_folder_facts()
        self.assertEqual(facts, {"present": True, "folder": 1, "pinned": False, "unread": 0, "mentions": 0,
                                 "unread_mark": False, "muted": True, "in_main": False,
                                 "in_archive": False, "hash_known": False})
        self.assertEqual(client.calls, ["GetPeerDialogsRequest"])  # the row's own folder ends the read
        request = client.get_input_entity  # untouched: the explicit service peer is tried first
        self.assertEqual(request.await_count, 0)
        client.row = None
        client.archive = []
        client.calls = []
        self.assertEqual(await adapter.service_chat_folder_facts(),
                         {"present": False, "folder": -1, "pinned": False, "unread": 0, "mentions": 0,
                          "unread_mark": False, "muted": False, "in_main": False, "in_archive": False,
                          "hash_known": False})
        # The row itself carries the official-service peer and nothing else is read for it.
        adapter.client = FakeClient(row=NS(folder_id=None, pinned=True, unread_count=2,
                                           notify_settings=NS(mute_until=0)), main=[1, SERVICE_USER_ID])
        self.assertIs(await adapter.service_chat_archived(), False)
        self.assertIs(await adapter.service_chat_archived(), False)

    async def test_telethon_uses_the_service_peer_and_retries_once(self):
        from telethon import functions
        from telethon.errors import PeerIdInvalidError
        from telethon.tl.types import InputDialogPeer, InputPeerUser
        adapter = TelethonAdapter()
        client = FakeClient(row=NS(folder_id=1, pinned=False, unread_count=0, notify_settings=None),
                            first_error=PeerIdInvalidError(request=functions.messages.GetPeerDialogsRequest(peers=[])))
        adapter.client = client
        self.assertIs(await adapter.service_chat_archived(), True)
        self.assertEqual(client.calls, ["GetPeerDialogsRequest", "GetPeerDialogsRequest"])
        self.assertEqual(client.get_input_entity.await_args.args, (SERVICE_USER_ID,))
        # First attempt addresses the service user directly; the retry uses the resolved peer.
        adapter.client = FakeClient(row=None, main=[SERVICE_USER_ID])
        self.assertIs(await adapter.service_chat_archived(), False)
        adapter.client = FakeClient(row=None, archive=[SERVICE_USER_ID])
        self.assertIs(await adapter.service_chat_archived(), True)
        adapter.client = FakeClient(row=None)
        self.assertIsNone(await adapter.service_chat_archived())
        self.assertIsInstance(InputDialogPeer(peer=InputPeerUser(SERVICE_USER_ID, 0)), InputDialogPeer)

    async def test_the_writes_use_the_access_hash_this_account_knows(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(user_hash=987654321)
        self.assertTrue(await adapter.archive_service_chat())
        request = adapter.client.requests[-1]
        self.assertEqual(type(request).__name__, "EditPeerFoldersRequest")
        self.assertEqual(request.folder_peers[0].folder_id, 1)
        self.assertEqual(request.folder_peers[0].peer.access_hash, 987654321)
        self.assertTrue(await adapter.mute_service_chat())
        self.assertEqual(adapter.client.requests[-1].peer.access_hash, 987654321)
        self.assertEqual(adapter.client.calls.count("GetUsersRequest"), 1)  # remembered for the next write
        bare = TelethonAdapter()
        bare.client = FakeClient(user_hash=0)
        await bare.archive_service_chat()
        self.assertEqual(bare.client.requests[-1].folder_peers[0].peer.access_hash, 0)

    async def test_the_archive_answer_says_whether_telegram_moved_the_chat(self):
        adapter = TelethonAdapter()
        adapter.client = FakeClient(user_hash=5, folder_update=False)
        self.assertFalse(await adapter.archive_service_chat())  # accepted, nothing moved
        adapter.client = FakeClient(user_hash=5, folder_update=True)
        self.assertTrue(await adapter.archive_service_chat())
        self.assertTrue(await adapter.read_service_chat())
        self.assertEqual(adapter.client.requests[-1].max_id, 0)
        self.assertEqual(adapter.client.requests[-1].peer.access_hash, 5)

    def test_a_folder_change_is_recognised_only_for_this_peer_and_folder(self):
        from sessions import folder_change_named
        mine = NS(peer=NS(user_id=SERVICE_USER_ID), folder_id=1)
        other = NS(peer=NS(user_id=SERVICE_USER_ID + 1), folder_id=1)
        main = NS(peer=NS(user_id=SERVICE_USER_ID), folder_id=0)
        def named(folder_peers):
            return NS(updates=[UpdateFolderPeers(folder_peers)])

        self.assertTrue(folder_change_named(named([other, mine]), SERVICE_USER_ID, 1))
        self.assertFalse(folder_change_named(named([other, main]), SERVICE_USER_ID, 1))
        self.assertFalse(folder_change_named(NS(updates=[]), SERVICE_USER_ID, 1))
        self.assertFalse(folder_change_named(True, SERVICE_USER_ID, 1))

    def test_a_mute_until_is_read_as_a_timestamp_or_a_datetime(self):
        from datetime import datetime, timedelta, timezone
        from sessions import _muted
        self.assertTrue(_muted(2147483647))
        self.assertFalse(_muted(0))
        self.assertFalse(_muted(None))
        self.assertTrue(_muted(datetime.now(timezone.utc) + timedelta(days=1)))
        self.assertFalse(_muted(datetime.now(timezone.utc) - timedelta(days=1)))

    async def test_pyrogram_reads_the_dialog_row_and_both_listings(self):
        raw = pyrogram_raw
        adapter = PyrogramAdapter()
        seen = []

        async def invoke(request):
            name = type(request).__name__
            seen.append(name)
            if name == "GetPeerDialogs":
                return NS(dialogs=[NS(folder_id=None, pinned=False, unread_count=0,
                                      notify_settings=NS(mute_until=0))])
            rows = [NS(peer=NS(user_id=SERVICE_USER_ID), folder_id=None, pinned=True, unread_count=3,
                       notify_settings=NS(mute_until=0))] if request.folder_id == 0 else []
            return NS(dialogs=rows)

        adapter.client = NS(
            resolve_peer=AsyncMock(return_value=raw.types.InputPeerUser(user_id=SERVICE_USER_ID, access_hash=5)),
            invoke=invoke)
        facts = await adapter.service_chat_folder_facts()
        # The account's own list row decides pinned/unread/muted, not the single-row read.
        self.assertEqual(facts, {"present": True, "folder": -1, "pinned": True, "unread": 3, "mentions": 0,
                                 "unread_mark": False, "muted": False, "in_main": True,
                                 "in_archive": False, "hash_known": True})
        self.assertEqual(seen, ["GetPeerDialogs", "GetDialogs", "GetDialogs"])
        self.assertIs(await adapter.service_chat_archived(), False)

        async def empty(request):
            if type(request).__name__ == "GetPeerDialogs":
                return NS(dialogs=[])
            return NS(dialogs=[NS(peer=NS(user_id=SERVICE_USER_ID))] if request.folder_id == 1 else [])

        adapter.client = NS(resolve_peer=AsyncMock(side_effect=KeyError("peer")), invoke=empty)
        self.assertIs(await adapter.service_chat_archived(), True)


class OneShotTests(Base):
    async def test_keep_archived_switch_is_set_and_checked_at_once(self):
        adapter = self.attach(ArchiveAdapter(states=(False, True)))
        results = await self.run_ops({"id": "t266a", "ops": [{"op": "archive_always", "keys": [self.a.key]}]})
        row = results[0]["accounts"][0]
        self.assertEqual((results[0]["op"], results[0]["ok"], results[0]["on"]), ("archive_always", True, True))
        self.assertEqual((row["ok"], row["checked"], row["state"], row["action"], row["rearchived_count"]),
                         (True, True, "archived", "archived", 1))
        self.assertTrue(self.a.store.reload()["service_chat_keep_archived"])
        self.assertEqual((adapter.archived, adapter.muted), (1, 1))
        self.assertTrue(any("KEEP OTP CHAT ARCHIVED: ON" in n for n in self.rt.store.reload()["notices"]))
        results = await self.run_ops({"id": "t266b", "ops": [{"op": "archive_always", "keys": [self.a.key], "on": False}]})
        self.assertFalse(self.a.store.reload()["service_chat_keep_archived"])
        self.assertEqual((results[0]["ok"], results[0]["accounts"][0]["state"]), (True, "archived"))
        self.assertEqual(adapter.archived, 1)  # switching OFF never unarchives

    async def test_keep_archived_reports_a_refusal_as_it_is(self):
        adapter = self.attach(ArchiveAdapter(states=(False, False), applied=False))
        results = await self.run_ops({"id": "t266e", "ops": [{"op": "archive_always", "keys": [self.a.key]}]})
        row = results[0]["accounts"][0]
        self.assertEqual((row["ok"], row["checked"], row["state"], row["action"], row["refused"],
                          row["rearchived_count"]), (True, True, "main", "refused", True, 0))
        self.assertEqual(adapter.archived, 1)
        notices = self.rt.store.reload()["notices"]
        self.assertTrue(any("Telegram did not move it into the archive" in n for n in notices))
        self.assertTrue(any("Telegram does not archive the official chat" in n for n in notices))

    async def test_keep_archived_rejects_unknown_keys(self):
        results = await self.run_ops({"id": "t266c", "ops": [{"op": "archive_always", "keys": ["not-a-key"]}]})
        self.assertEqual((results[0]["ok"], results[0]["error"]), (False, "NoKeys"))
        results = await self.run_ops({"id": "t266d", "ops": [{"op": "archive_always", "key": "../etc"}]})
        self.assertEqual((results[0]["ok"], results[0]["error"]), (False, "NoKeys"))

    async def test_the_read_only_probe_reports_the_facts(self):
        class Facts:
            async def service_chat_folder_facts(self):
                return {"present": True, "folder": -1, "pinned": True, "unread": 2, "muted": False,
                        "in_main": True, "in_archive": False}

        self.attach(Facts())
        self.a.store.update(service_chat_quieted=True)
        results = await self.run_ops({"id": "t266o", "ops": [{"op": "archive_probe", "keys": [self.a.key]}]})
        row = results[0]["accounts"][0]
        self.assertEqual((results[0]["op"], results[0]["ok"], row["ok"], row["present"], row["folder"],
                          row["pinned"], row["unread"], row["muted"], row["in_main"], row["in_archive"],
                          row["hash_known"], row["archived"], row["quieted"]),
                         ("archive_probe", True, True, True, -1, True, 2, False, True, False, False, False, True))
        data = self.a.store.reload()  # read-only: no notice, no switch, no flag
        self.assertEqual((data["notices"], data["service_chat_keep_archived"], data["service_chat_archive_state"]),
                         ([], False, ""))

    def stale(self):
        self.a.store.update(reset_status="waiting", phase="waiting", wait_kind="reset",
                            reset_started_at=1000, reset_until_date=5000, next_attempt_at=5000,
                            pending_new_password=self.rt.vault.seal(OLD_PASSWORD), pending_hint="")
        self.rt.store.update(universal_password=self.rt.vault.seal(PASSWORD))

    async def test_a_stale_job_is_closed_and_a_new_reset_is_requested(self):
        adapter = self.attach(ResetAdapter(pending=0, result=ResetResult("wait", self.future)))
        self.stale()
        results = await self.run_ops({"id": "t266e", "ops": [
            {"op": "reset_start", "key": self.a.key, "confirm": True}]})
        row = results[0]
        self.assertEqual((row["ok"], row["started"], row["audit"], row["result"], row["reset_status"],
                          row["wait_kind"], row["reset_until"], row["before_until"], row["phone_tail"]),
                         (True, True, "cancelled", "timer_started", "waiting", "reset", self.future, 5000, "7890"))
        self.assertEqual((adapter.reset_calls, adapter.decline_calls), (1, 0))  # nothing was pending at Telegram
        data = self.a.store.reload()
        self.assertEqual((data["reset_until_date"], data["next_attempt_at"], data["password_apply_status"],
                          data["cancel_detected_for"], data["last_audit_kind"]),
                         (self.future, self.future, "pending", 0, "cancelled"))
        self.assertEqual([item["event"] for item in data["reset_events"]],
                         ["cancelled_outside", "cancelled_by_owner", "owner_confirmed", "reset_requested"])
        self.assertEqual(self.rt.vault.open(data["pending_new_password"]), PASSWORD)
        saved = json.dumps(self.rt.store.reload()) + json.dumps(data)
        self.assertNotIn(PASSWORD, saved)
        self.assertNotIn(OLD_PASSWORD, saved)
        self.assertTrue(any("RESET STARTED" in n for n in self.rt.store.reload()["notices"]))
        self.assertTrue(any("Telegram accepted the reset request" in n for n in data["notices"]))

    async def test_an_account_without_a_waiting_job_is_started_directly(self):
        adapter = self.attach(ResetAdapter(pending=0, result=ResetResult("wait", self.future)))
        self.rt.store.update(universal_password=self.rt.vault.seal(PASSWORD))
        results = await self.run_ops({"id": "t266f", "ops": [
            {"op": "reset_start", "key": self.a.key, "confirm": True}]})
        row = results[0]
        self.assertEqual((row["ok"], row["started"], row["result"], row["before_status"]),
                         (True, True, "timer_started", "idle"))
        self.assertNotIn("audit", row)
        self.assertEqual(adapter.reset_calls, 1)

    async def test_an_active_reset_is_never_restarted(self):
        adapter = self.attach(ResetAdapter(pending=5000, result=ResetResult("wait", self.future)))
        self.stale()
        results = await self.run_ops({"id": "t266g", "ops": [
            {"op": "reset_start", "key": self.a.key, "confirm": True}]})
        row = results[0]
        self.assertEqual((row["ok"], row["started"], row["audit"], row["error"]),
                         (False, False, "ok", "NotStopped"))
        self.assertEqual(adapter.reset_calls, 0)
        data = self.a.store.reload()
        self.assertEqual((data["reset_status"], data["reset_until_date"]), ("waiting", 5000))

    async def test_a_cooldown_is_reported_as_a_cooldown(self):
        until = int(time.time()) + 3 * 86400
        adapter = self.attach(ResetAdapter(pending=0, result=ResetResult("cooldown", until)))
        self.stale()
        results = await self.run_ops({"id": "t266h", "ops": [
            {"op": "reset_start", "key": self.a.key, "confirm": True}]})
        row = results[0]
        self.assertEqual((row["ok"], row["result"], row["wait_kind"], row["reset_until"], row["retry_at"]),
                         (True, "cooldown", "cooldown", 0, until))
        self.assertEqual(adapter.reset_calls, 1)

    async def test_confirmation_and_a_saved_password_are_required(self):
        adapter = self.attach(ResetAdapter(pending=0, result=ResetResult("wait", self.future)))
        self.stale()
        results = await self.run_ops({"id": "t266i", "ops": [{"op": "reset_start", "key": self.a.key}]})
        self.assertEqual((results[0]["ok"], results[0]["error"]), (False, "ConfirmRequired"))
        results = await self.run_ops({"id": "t266j", "ops": [
            {"op": "reset_start", "key": self.a.key, "confirm": "yes"}]})
        self.assertEqual(results[0]["error"], "ConfirmRequired")
        self.rt.store.update(universal_password="")
        results = await self.run_ops({"id": "t266k", "ops": [
            {"op": "reset_start", "key": self.a.key, "confirm": True}]})
        self.assertEqual((results[0]["ok"], results[0]["error"]), (False, "NoUniversalPassword"))
        results = await self.run_ops({"id": "t266l", "ops": [
            {"op": "reset_start", "key": "not-a-key", "confirm": True}]})
        self.assertEqual(results[0]["error"], "InvalidKey")
        self.assertEqual(adapter.reset_calls, 0)
        self.assertEqual(self.a.store.reload()["reset_status"], "waiting")

    async def test_another_accounts_session_is_refused(self):
        adapter = self.attach(ResetAdapter(pending=0, result=ResetResult("wait", self.future)),
                              phone="+919999999999")
        self.stale()
        results = await self.run_ops({"id": "t266m", "ops": [
            {"op": "reset_start", "key": self.a.key, "confirm": True}]})
        self.assertEqual((results[0]["ok"], results[0]["error"]), (False, "PhoneMismatch"))
        self.assertEqual(adapter.reset_calls, 0)
        self.assertEqual(self.a.store.reload()["reset_status"], "waiting")

    async def test_a_refused_request_is_reported_and_never_repeated(self):
        adapter = self.attach(ResetAdapter(pending=0, error=RuntimeError("telegram said no")))
        self.stale()
        results = await self.run_ops({"id": "t266n", "ops": [
            {"op": "reset_start", "key": self.a.key, "confirm": True}]})
        row = results[0]
        self.assertEqual((row["ok"], row["started"], row["error"], row["stage"]), (False, False, "SafeError", "start"))
        self.assertTrue(row["detail"])
        self.assertEqual(adapter.reset_calls, 1)
        self.assertTrue(any("RESET NOT STARTED YET" in n for n in self.rt.store.reload()["notices"]))
        # The confirmed job is saved before the request, so a refusal leaves a
        # deferred job the engine retries itself - no timer Telegram does not have.
        data = self.a.store.reload()
        self.assertEqual((data["reset_status"], data["phase"], data["last_error_code"], data["reset_until_date"]),
                         ("waiting", "requesting", "RuntimeError", 0))
        self.assertGreater(data["next_attempt_at"], 0)
        os.environ["OWNER_OPS_ONCE"] = json.dumps({"id": "t266n", "ops": [
            {"op": "reset_start", "key": self.a.key, "confirm": True}]})
        self.assertFalse(await owner_ops.run_one_shot_ops(self.rt))  # the same id never runs twice
        self.assertEqual(adapter.reset_calls, 1)

    async def test_version_and_status_fields(self):
        self.assertGreaterEqual(tuple(int(part) for part in bot.VERSION.split(".")), (2, 66))


if __name__ == "__main__":
    unittest.main()
