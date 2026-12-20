"""v2.64: one-tap LOGIN-email change through a disposable mailbox.

Synthetic/offline only: no real mailbox, no real email, no Telegram request.
Every RPC and every HTTP call below is a local mock.
"""
import asyncio
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, patch

import bot
import login_email
import owner_ops
import tempmail
from login_email import (CACHE_KEY, STATE_KEY, TEMP_KEY, LoginEmailCode, LoginEmailReceipt, LoginEmailService,
                         change_state, email_cache, email_screen, masked_email, tempbox_state)
from sessions import PasswordInfo, TelethonAdapter
from storage import SafeError, Store

OLD_PATTERN = "j***@g***.com"
CODE = "864209"
SECRET = "s3cret-mailbox-password"
PRIVATE = "PRIVATE-CONTENT " + CODE


class EmailInvalidError(Exception):
    pass


class EmailCodeInvalidError(Exception):
    pass


class RpcError(Exception):
    """A Telegram error Telethon does not know: only its RPC code is usable."""

    def __init__(self, message):
        super().__init__(PRIVATE)
        self.message = message


class StrictAdapter:
    """Logged-in session stand-in that only offers the three allowed calls."""

    def __init__(self, pattern=OLD_PATTERN):
        self.info_result = PasswordInfo(True, True, "", 0, pattern, True, False)
        self.info_error = None
        self.request_errors = {}
        self.reject_codes = set()
        self.verify_errors = {}
        self.applied = None
        self.code_length = 6
        self.requested = []
        self.confirmed = []

    def __getattr__(self, name):  # any other Telegram method is a test failure
        raise AssertionError("the login-email flow must not call " + name)

    async def info(self):
        if self.info_error:
            raise self.info_error
        return self.info_result

    async def request_login_email_code(self, email):
        self.requested.append(email)
        error = self.request_errors.get(email)
        if error:
            raise error
        return LoginEmailCode("t***@e***.com", self.code_length)

    async def confirm_login_email_code(self, code, email):
        self.confirmed.append((code, email))
        if code in self.reject_codes:
            raise EmailCodeInvalidError()
        if email in self.verify_errors:
            raise self.verify_errors[email]
        local, domain = email.split("@")
        self.info_result = PasswordInfo(True, True, "", 0, self.applied if self.applied is not None else local[:1] + "***@" + domain,
                                        True, False)
        return LoginEmailReceipt(True)


class FakeMail:
    """Stand-in for tempmail.TempMail (same three methods, no network)."""

    def __init__(self, providers=("mail.tm", "guerrilla"), codes=(CODE,), fail=()):
        self.providers = tuple(providers)
        self.responses = [list(item) if isinstance(item, (list, tuple)) else [item] for item in codes]
        self.fail = set(fail)
        self.created = []
        self.waited = []
        self.on_wait = None
        self.latest_result = [{"sender": "no-reply@telegram.org", "subject": "Telegram code: 246810", "at": 1797790000, "code": "246810"}]

    async def create(self, provider=None):
        name = provider or self.providers[0]
        if name in self.fail:
            raise SafeError("the mailbox service could not be reached (URLError)")
        box = tempmail.TempMailbox(name, f"tmp{len(self.created)}@example.com", SECRET, 1800000000)
        self.created.append(box)
        return box

    async def wait_code(self, box, *, length, timeout, interval):
        self.waited.append((box.provider, length))
        if self.on_wait:
            self.on_wait()
        if not self.responses:
            raise SafeError("Telegram's verification email did not arrive in the temporary mailbox in time.")
        return self.responses.pop(0) if len(self.responses) > 1 else list(self.responses[0])

    async def latest(self, box, limit=5):
        return list(self.latest_result)


def update(uid=1234, kind="private", action=None):
    return NS(effective_user=NS(id=uid), effective_chat=NS(type=kind),
              effective_message=NS(reply_text=AsyncMock(), delete=AsyncMock()),
              callback_query=NS(data=action, answer=AsyncMock(), edit_message_text=AsyncMock()) if action else None)


def context(rt):
    return NS(application=NS(bot_data={"runtime": rt}, bot=NS(send_message=AsyncMock())), user_data={})


def buttons(keyboard):
    return [b for row in keyboard.inline_keyboard for b in row]


def text_of(upd):
    return upd.effective_message.reply_text.await_args.args[0]


def edits_of(upd):
    return [c.args[0] for c in upd.callback_query.edit_message_text.await_args_list]


class FormatTests(unittest.TestCase):
    def test_extract_code_uses_the_reported_length_digits_first(self):
        self.assertEqual(tempmail.extract_code("Telegram code: 123456", "", 6), "123456")
        self.assertEqual(tempmail.extract_code("Telegram", "Your Telegram code is 48291. Never share it. 2026", 5), "48291")
        self.assertEqual(tempmail.extract_code("x", "code: A1B2C3", 6), "A1B2C3")
        self.assertEqual(tempmail.extract_code("Telegram code", "order 1234567, code 7654321", 6), "")  # 7 digits is not a 6-digit code
        self.assertEqual(tempmail.extract_code("Telegram code", "ref 111111, code 765432", 6), "111111")
        self.assertEqual(tempmail.extract_code("no code", "year 2026", 6), "")
        self.assertEqual(tempmail.extract_code("Telegram code: 123456", "", 0), "123456")
        self.assertEqual(tempmail.extract_code(None, 12345, 6), "")

    def test_tempbox_record_rejects_plaintext_and_unknown_fields(self):
        for bad in ({"sealed": "tmp0@example.com"}, {"provider": "Mail TM"}, {"created_at": "now"},
                    {"pattern": "tmp0@example.com"}, {"sealed": "fernet:x", "extra": 1}, {"sealed": 5}):
            with self.subTest(bad=bad), self.assertRaises(SafeError):
                tempbox_state({TEMP_KEY: bad})
        empty = tempbox_state({})
        self.assertEqual((empty["provider"], empty["sealed"], empty["pattern"]), ("", "", ""))

    def test_tempmail_touches_only_the_fixed_https_hosts(self):
        source = Path(tempmail.__file__).read_text()
        self.assertNotIn("http://", source)
        urls = {part.split('"')[0] for part in source.split('"https://')[1:]}
        self.assertEqual(urls, {"api.best-tempmail.com/v1", "api.mail.tm", "api.mail.gw",
                                "api.guerrillamail.com/ajax.php", "api.maildrop.cc/graphql", "emailbin.net"})
        self.assertEqual(tempmail.PROVIDERS, ("emailbin", "best-tempmail", "maildrop", "mail.tm", "mail.gw", "guerrilla"))
        for forbidden in ("subprocess", "eval(", "exec(", "os.system", "telethon", "pyrogram", "Path(", "socket"):
            self.assertNotIn(forbidden, source)
        self.assertEqual(source.count("open("), source.count("urlopen("))  # the one network call

    def test_login_email_feature_still_exposes_no_destructive_method(self):
        source = Path(login_email.__file__).read_text()
        for forbidden in ("reset_authorization", "ResetAuthorization", "resetLoginEmail", "log_out", "LogOut",
                          "edit_2fa", "Edit2FA", "enable_cloud_password", "reset_password", "ResetPassword",
                          "change_phone", "send_code_request", "SendCodeRequest", "DeleteAccount",
                          "emailVerifyPurposeLoginSetup"):
            self.assertNotIn(forbidden, source)

    def test_request_wraps_transport_failures_without_values(self):
        for error in (urllib.error.HTTPError("https://api.mail.tm/domains", 429, PRIVATE, {}, None),
                      urllib.error.URLError(PRIVATE), TimeoutError(PRIVATE)):
            with patch.object(urllib.request, "urlopen", side_effect=error):
                with self.assertRaises(SafeError) as caught:
                    tempmail._request("https://api.mail.tm/domains")
            self.assertNotIn("PRIVATE", str(caught.exception))
        with patch.object(urllib.request, "urlopen", side_effect=ValueError(PRIVATE)):
            with self.assertRaises(SafeError):
                tempmail._request("https://api.mail.tm/domains")

    def test_request_sends_json_and_bearer_token_and_reads_json(self):
        seen = {}

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit):
                seen["limit"] = limit
                return b'{"ok": true}'

        def fake_open(request, timeout, context):
            seen.update(url=request.full_url, headers=dict(request.headers), body=request.data, timeout=timeout)
            return Response()

        with patch.object(urllib.request, "urlopen", side_effect=fake_open):
            self.assertEqual(tempmail._request("https://api.mail.tm/token", data={"address": "a@b.com"}, token="T0K"), {"ok": True})
        self.assertEqual(json.loads(seen["body"]), {"address": "a@b.com"})
        self.assertEqual(seen["headers"]["Authorization"], "Bearer T0K")
        self.assertEqual(seen["headers"]["Accept"], "application/json")
        self.assertEqual(seen["timeout"], tempmail.HTTP_TIMEOUT)


class TempMailTests(unittest.IsolatedAsyncioTestCase):
    async def test_mailtm_creation_token_messages_and_code(self):
        state = {"listed": 0}
        calls = []

        def handler(url, data=None, token="", form=False):
            calls.append((url, data, token))
            if url.endswith("/domains"):
                return {"hydra:member": [{"domain": "off.example", "isActive": False, "isPrivate": False},
                                         {"domain": "example.com", "isActive": True, "isPrivate": False}]}
            if url.endswith("/accounts"):
                return {"address": data["address"]}
            if url.endswith("/token"):
                self.assertEqual((data["address"], data["password"]), (box.address, box.secret))
                return {"token": "T0KEN"}
            if url.endswith("/messages"):
                state["listed"] += 1
                if state["listed"] == 1:
                    return []
                return [{"id": "m1", "from": {"address": "shop@other.example"}, "subject": "Order 111111",
                         "intro": "111111", "createdAt": "2026-12-20T18:00:00+00:00"},
                        {"id": "m2", "from": {"address": "no-reply@telegram.org"}, "subject": "Telegram code: 246810",
                         "intro": "246810", "createdAt": "2026-12-20T18:01:00+00:00"}]
            if "/messages/" in url:
                return {"text": "Your Telegram code: 246810. Do not give this code to anyone.", "html": []}
            raise AssertionError(url)

        mail = tempmail.TempMail(request=handler, clock=lambda: 1800000000)
        box = await mail.create("mail.tm")
        self.assertEqual((box.provider, box.created_at), ("mail.tm", 1800000000))
        self.assertRegex(box.address, r"^[a-z0-9]{12}@example\.com$")
        self.assertGreaterEqual(len(box.secret), 20)
        self.assertNotIn(box.secret, box.address)
        codes = await mail.wait_code(box, length=6, timeout=5, interval=0.5)
        self.assertEqual(codes, ["246810"])
        self.assertEqual(calls[0][0], "https://api.mail.tm/domains")
        self.assertEqual(calls[1][0], "https://api.mail.tm/accounts")
        self.assertEqual(calls[2][0], "https://api.mail.tm/token")
        self.assertTrue(all(call[2] == "T0KEN" for call in calls[3:]))
        newest = await mail.latest(box, 2)
        self.assertEqual([item["subject"] for item in newest], ["Telegram code: 246810", "Order 111111"])
        self.assertEqual(newest[0]["code"], "246810")

    async def test_mailtm_retries_a_taken_address_and_falls_through_providers(self):
        attempts = {"n": 0}

        def handler(url, data=None, token="", form=False):
            if url.endswith("/domains"):
                if "mail.gw" in url:
                    raise urllib.error.URLError("down")
                return [{"domain": "example.com", "isActive": True, "isPrivate": False}]
            if url.endswith("/accounts"):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise SafeError("the mailbox service answered HTTP 422")
                return {"address": data["address"]}
            raise AssertionError(url)

        mail = tempmail.TempMail(request=handler, providers=("mail.gw", "mail.tm"))
        box = await mail.create()
        self.assertEqual((box.provider, attempts["n"]), ("mail.tm", 2))
        with self.assertRaisesRegex(SafeError, "Nothing was sent to Telegram"):
            await tempmail.TempMail(request=handler, providers=("mail.gw",)).create()
        bad = tempmail.TempMail(request=lambda *a, **k: {"hydra:member": [{"domain": "x", "isActive": True, "isPrivate": False}]})
        with self.assertRaises(SafeError):
            await bad.create("mail.tm")

    async def test_guerrilla_mailbox_reads_html_body_and_ignores_other_senders(self):
        def handler(url, data=None, token="", form=False):
            self.assertTrue(url.startswith(tempmail.GUERRILLA))
            if data is None:
                self.assertEqual(url, tempmail.GUERRILLA + "?f=get_email_address")
                return {"email_addr": "Abc123@guerrillamailblock.com", "sid_token": "sid123"}
            self.assertTrue(form)
            if data["f"] == "get_email_address":
                return {"email_addr": "Abc123@guerrillamailblock.com", "sid_token": "sid123"}
            if data["f"] == "check_email":
                self.assertEqual(data["sid_token"], "sid123")
                return {"list": [{"mail_id": "1", "mail_from": "no-reply@guerrillamail.com", "mail_subject": "Welcome",
                                  "mail_excerpt": "12345", "mail_timestamp": 0},
                                 {"mail_id": "2", "mail_from": "Telegram <no-reply@telegram.org>", "mail_subject": "Telegram code",
                                  "mail_excerpt": "...", "mail_timestamp": 1797790000}]}
            if data["f"] == "fetch_email":
                if data["email_id"] == "1":
                    return {"mail_body": "<p>Thank you for using Guerrilla Mail. Your order 12345 is ready.</p>"}
                return {"mail_body": "<html><style>p{color:red}</style><body><p>Your Telegram code: <b>97531</b></p></body></html>"}
            raise AssertionError(data)

        mail = tempmail.TempMail(request=handler)
        box = await mail.create("guerrilla")
        self.assertEqual((box.address, box.secret), ("abc123@guerrillamailblock.com", "sid123"))
        self.assertEqual(await mail.wait_code(box, length=5, timeout=5, interval=0.5), ["97531"])
        newest = await mail.latest(box)
        self.assertEqual([item["code"] for item in newest], ["97531", "12345"])

    async def test_best_tempmail_creation_listing_and_code(self):
        calls = []

        def handler(url, data=None, token="", form=False):
            calls.append((url, data))
            if url == tempmail.BEST + "/domains":
                return {"domains": ["linsal.site", "alagen.site"]}
            if url == tempmail.BEST + "/inboxes":
                self.assertEqual(data, {"domain": "alagen.site"})
                return {"success": True, "address": "Yaxapo9122@linsal.site", "lifetime_minutes": 120}
            if url.endswith("/messages?limit=20"):
                return {"success": True, "messages": [{"id": "m1", "from": "Telegram <no-reply@telegram.org>",
                                                       "subject": "Telegram code: 246810", "date": "2026-12-20T18:01:00+00:00"}]}
            if url.endswith("/messages/m1"):
                return {"success": True, "message": {"id": "m1", "text": "Your Telegram code: 246810. Do not give this code to anyone.",
                                                     "html": "<p>246810</p>", "subject": "Telegram code: 246810"}}
            raise AssertionError(url)

        mail = tempmail.TempMail(request=handler, clock=lambda: 1800000000)
        box = await mail.create("best-tempmail")
        self.assertEqual((box.provider, box.address, box.secret, box.created_at), ("best-tempmail", "yaxapo9122@linsal.site", "", 1800000000))
        self.assertEqual(await mail.wait_code(box, length=6, timeout=5, interval=0.5), ["246810"])
        self.assertEqual([call[0] for call in calls], [tempmail.BEST + "/domains", tempmail.BEST + "/inboxes",
                                                        tempmail.BEST + "/inboxes/yaxapo9122@linsal.site/messages?limit=20",
                                                        tempmail.BEST + "/inboxes/yaxapo9122@linsal.site/messages/m1"])
        bad = tempmail.TempMail(request=lambda *a, **k: {"success": True, "address": "not an address"})
        with self.assertRaises(SafeError):
            await bad.create("best-tempmail")

    async def test_maildrop_and_emailbin_public_inboxes(self):
        seen = []

        def handler(url, data=None, token="", form=False):
            seen.append((url, data))
            if url == tempmail.MAILDROP:
                self.assertIn('inbox(mailbox: "abc123xyz789")', data["query"])
                return {"data": {"inbox": [
                    {"id": "a1", "date": "2026-12-20T18:01:00Z", "headerfrom": "Telegram <no-reply@telegram.org>",
                     "subject": "Telegram code", "data": "Your Telegram code: 97531", "html": "<p>97531</p>"},
                    {"id": "a2", "date": "2026-12-20T17:01:00Z", "headerfrom": "shop@other.example",
                     "subject": "Order 12345", "data": "12345", "html": ""},
                    {"id": "a3", "date": "2026-12-20T18:02:00Z", "headerfrom": "Telegram <no-reply@telegram.org>",
                     "subject": "Telegram code", "html": "",
                     "data": "Received: from x by y; Message-ID: <20261220180200.654321@y>\r\n"
                             "Subject: Telegram code\r\n\r\nYour Telegram code: 864=\r\n209.\r\n"}]}}
            if url == tempmail.EMAILBIN + "/r/abc123xyz789":
                return [{"id": 1492, "date": "Sun, 06 Sep 2026 18:15:02 GMT", "recipient": "abc123xyz789@emailbin.net",
                         "sender": "no-reply@telegram.org", "subject": "Telegram code: 135790",
                         "body": {"text_plain": "Your Telegram code: 135790\n", "text_html": "<p>135790</p>"},
                         "shortlink": "18bfbb2178"},
                        {"id": 1493, "date": "Sun, 06 Sep 2026 18:16:02 GMT", "recipient": "abc123xyz789@emailbin.net",
                         "sender": "no-reply@telegram.org", "subject": "Telegram code", "body": {}, "shortlink": "18bfbb2179"}]
            if url == tempmail.EMAILBIN + "/s/18bfbb2179":
                return {"id": 1493, "shortlink": "18bfbb2179", "sender": "no-reply@telegram.org", "subject": "Telegram code",
                        "body": {"text_plain": "Your Telegram code: 112233\n", "text_html": ""}}
            raise AssertionError(url)

        mail = tempmail.TempMail(request=handler)
        drop = tempmail.TempMailbox("maildrop", "abc123xyz789@maildrop.cc", "", 1)
        binbox = tempmail.TempMailbox("emailbin", "abc123xyz789@emailbin.net", "", 1)
        self.assertEqual([item["id"] for item in await mail.messages(drop)], ["a2", "a1", "a3"])  # oldest first
        self.assertEqual(await mail.wait_code(drop, length=5, timeout=5, interval=0.5), ["97531"])
        # A raw message whose code is split by a quoted-printable soft break, headers not mistaken for a code.
        self.assertEqual(await mail.wait_code(drop, length=6, timeout=5, interval=0.5), ["864209"])
        newest = await mail.latest(binbox)  # newest first; the second entry's body comes from the single-message route
        self.assertEqual([(item["sender"], item["subject"], item["code"]) for item in newest],
                         [("no-reply@telegram.org", "Telegram code", "112233"),
                          ("no-reply@telegram.org", "Telegram code: 135790", "135790")])
        self.assertTrue(all(item["at"] > 0 for item in newest))
        made = await tempmail.TempMail(request=lambda *a, **k: []).create("emailbin")  # the empty inbox is read once
        self.assertRegex(made.address, r"^[a-z0-9]{12}@emailbin\.net$")
        self.assertEqual(made.secret, "")
        blocked = tempmail.TempMail(request=lambda *a, **k: {"banned": True})
        with self.assertRaisesRegex(SafeError, "blocked"):
            await blocked.create("emailbin")
        dropped = await tempmail.TempMail(request=lambda *a, **k: {"data": {"inbox": []}}).create("maildrop")
        self.assertRegex(dropped.address, r"^[a-z0-9]{12}@maildrop\.cc$")
        self.assertEqual(dropped.secret, "")
        banned = tempmail.TempMail(request=lambda *a, **k: {"banned": True})
        with self.assertRaisesRegex(SafeError, "blocked"):
            await banned.messages(binbox)
        for wrong in (tempmail.TempMailbox("maildrop", "Bad Name@maildrop.cc", "", 1),
                      tempmail.TempMailbox("maildrop", "abc123xyz789@other.example", "", 1),
                      tempmail.TempMailbox("emailbin", "x@y@emailbin.net", "", 1),
                      tempmail.TempMailbox("emailbin", "abc123xyz789@maildrop.cc", "", 1)):
            with self.assertRaises(SafeError):
                await mail.messages(wrong)

    async def test_probe_reports_every_provider_without_touching_telegram(self):
        def handler(url, data=None, token="", form=False):
            if url == tempmail.BEST + "/domains":
                return {"domains": ["linsal.site", "alagen.site"]}
            if url == "https://api.mail.tm/domains":
                return [{"domain": "euploading.com", "isActive": True, "isPrivate": False}]
            if url == "https://api.mail.gw/domains":
                raise SafeError("the mailbox service could not be reached (URLError)")
            if url == tempmail.MAILDROP:
                return {"data": {"status": "operational"}}
            if url.startswith(tempmail.EMAILBIN + "/r/"):
                return []
            if url == tempmail.GUERRILLA + "?f=get_email_address":
                return {"email_addr": "abc123@sharklasers.com", "sid_token": "sid"}
            raise AssertionError(url)

        rows = await tempmail.TempMail(request=handler).probe()
        self.assertEqual([row["provider"] for row in rows], list(tempmail.PROVIDERS))
        self.assertEqual([row["ok"] for row in rows], [True, True, True, True, False, True])
        self.assertEqual(rows[1]["detail"], "domains alagen.site, linsal.site")
        self.assertEqual(rows[4]["detail"], "the mailbox service could not be reached (URLError)")
        self.assertEqual(rows[5]["detail"], "domain sharklasers.com")
        self.assertEqual(await tempmail.TempMail(request=handler, providers=("nope",)).probe(),
                         [{"provider": "nope", "ok": False, "detail": "unknown mailbox provider"}])

    async def test_rate_limited_poll_keeps_waiting(self):
        state = {"n": 0}

        def handler(url, data=None, token="", form=False):
            state["n"] += 1
            if state["n"] == 1:
                raise SafeError("the mailbox service answered HTTP 429")
            return [{"id": 1492, "date": "Sun, 06 Sep 2026 18:15:02 GMT", "sender": "no-reply@telegram.org",
                     "subject": "Telegram code: 135790", "body": {"text_plain": "135790"}, "shortlink": "18bfbb2178"}]

        mail = tempmail.TempMail(request=handler)
        box = tempmail.TempMailbox("emailbin", "abc123xyz789@emailbin.net", "", 1)
        self.assertEqual(await mail.wait_code(box, length=6, timeout=5, interval=0.5), ["135790"])
        self.assertEqual(state["n"], 2)

    async def test_wait_code_times_out_without_telegram_mail(self):
        mail = tempmail.TempMail(request=lambda *a, **k: {"list": [{"mail_id": "1", "mail_from": "shop@other.example",
                                                                    "mail_subject": "Order 123456", "mail_excerpt": "123456"}]})
        box = tempmail.TempMailbox("guerrilla", "abc@example.com", "sid", 1)
        with self.assertRaisesRegex(SafeError, "did not arrive"):
            await mail.wait_code(box, length=6, timeout=1, interval=0.5)
        with self.assertRaisesRegex(SafeError, "unknown mailbox provider"):
            await mail.messages(tempmail.TempMailbox("other", "abc@example.com", "sid", 1))


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.now = [1800000000]
        self.api = self.attach(self.a, 7777)
        self.service = LoginEmailService(self.rt.registry, self.controller, clock=lambda: self.now[0])
        self.mail = FakeMail()
        self.saved_pause, self.saved_retry = login_email.TEMP_PAUSE, login_email.TEMP_RETRY_PAUSE
        self.saved_cooldown = login_email.SEND_COOLDOWN
        login_email.TEMP_PAUSE = login_email.TEMP_RETRY_PAUSE = login_email.SEND_COOLDOWN = 0

    async def asyncTearDown(self):
        login_email.TEMP_PAUSE, login_email.TEMP_RETRY_PAUSE = self.saved_pause, self.saved_retry
        login_email.SEND_COOLDOWN = self.saved_cooldown
        await self.rt.registry.close()
        self.temp.cleanup()

    def attach(self, account, uid):
        account.store.update(account_user_id=uid, detected_user_id=uid, registered=True,
                             owner_phone="+911234567890", detected_phone="+911234567890",
                             session_name="sessions/fake.session", library="telethon")
        api = StrictAdapter()
        account.sessions.me = NS(id=uid)
        account.sessions.ensure = AsyncMock(return_value=api)
        return api

    def state(self):
        return change_state(self.a.store.reload())

    def raw(self):
        return self.a.store.path.read_text()

    async def test_one_tap_change_confirms_reads_back_and_seals_the_mailbox(self):
        with self.assertLogs("login_email", level="INFO") as logs:
            result = await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertTrue(result["ok"])
        self.assertEqual((result["provider"], result["address"], result["readback"]), ("mail.tm", "tmp0@example.com", 1))
        self.assertEqual(result["pattern"], masked_email("tmp0@example.com"))
        self.assertEqual(result["before"], OLD_PATTERN)
        self.assertEqual(self.api.requested, ["tmp0@example.com"])
        self.assertEqual(self.api.confirmed, [(CODE, "tmp0@example.com")])
        self.assertEqual(self.mail.waited, [("mail.tm", 6)])
        self.assertEqual(self.state()["stage"], "completed")
        self.assertEqual(email_cache(self.a.store.reload())["login_pattern"], masked_email("tmp0@example.com"))
        for private in ("tmp0@example.com", CODE, SECRET, "example.com"):
            self.assertNotIn(private, self.raw())
        box = self.service.open_box(self.a.key)
        self.assertEqual((box.provider, box.address, box.secret), ("mail.tm", "tmp0@example.com", SECRET))
        record = tempbox_state(self.a.store.reload())
        self.assertEqual((record["provider"], record["confirmed_at"], record["pattern"]), ("mail.tm", 1800000000, masked_email("tmp0@example.com")))
        self.assertTrue(record["sealed"].startswith("fernet:"))
        self.assertFalse([line for line in logs.output if any(private in line for private in ("tmp0@example.com", CODE, SECRET))])

    async def test_confirmation_the_status_does_not_show_is_a_failure(self):
        self.api.applied = OLD_PATTERN  # Telegram confirms, but the account still shows the old address
        with self.assertRaisesRegex(SafeError, "still shows a different address"):
            await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual(self.state()["stage"], "verify_uncertain")
        self.assertEqual(self.state()["error"], "SafeError")
        self.assertNotEqual(email_cache(self.a.store.reload())["login_pattern"], masked_email("tmp0@example.com"))

    async def test_status_read_back_failure_keeps_the_receipt_and_is_reported(self):
        self.mail.on_wait = lambda: setattr(self.api, "info_error", TimeoutError(PRIVATE))
        result = await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual(result["readback"], 2)
        self.assertEqual(self.state()["stage"], "completed")
        self.assertEqual(email_cache(self.a.store.reload())["login_pattern"], masked_email("tmp0@example.com"))
        self.assertNotIn(PRIVATE, self.raw())

    async def test_refused_address_moves_to_the_next_provider(self):
        self.api.request_errors["tmp0@example.com"] = EmailInvalidError()
        result = await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual((result["provider"], result["address"]), ("guerrilla", "tmp1@example.com"))
        self.assertEqual(self.api.requested, ["tmp0@example.com", "tmp1@example.com"])
        self.assertEqual(self.api.confirmed, [(CODE, "tmp1@example.com")])
        self.assertEqual(self.state()["window_count"], 2)
        self.assertEqual(tempbox_state(self.a.store.reload())["provider"], "guerrilla")

    async def test_unknown_rpc_error_code_is_a_refused_address_without_values(self):
        self.api.request_errors["tmp0@example.com"] = RpcError("EMAIL_INVALID")
        result = await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual(result["address"], "tmp1@example.com")
        self.assertNotIn(PRIVATE, self.raw())

    async def test_address_refused_at_the_confirmation_step_moves_to_the_next_provider(self):
        # Telegram accepted the request and emailed the code, then refused the address (EMAIL_NOT_ALLOWED).
        self.api.verify_errors = {"tmp0@example.com": RpcError("EMAIL_NOT_ALLOWED")}
        result = await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual((result["provider"], result["address"]), ("guerrilla", "tmp1@example.com"))
        self.assertEqual(self.api.requested, ["tmp0@example.com", "tmp1@example.com"])
        self.assertEqual(self.api.confirmed, [(CODE, "tmp0@example.com"), (CODE, "tmp1@example.com")])
        self.assertEqual(self.state()["window_count"], 2)
        self.assertEqual(tempbox_state(self.a.store.reload())["provider"], "guerrilla")
        self.assertNotIn(PRIVATE, self.raw())

    async def test_confirmation_refusal_closes_the_step_and_is_plain(self):
        state = await self.service.prepare(self.a.key, "typed@example.com")
        await self.service.send(self.a.key, state["nonce"])
        self.api.verify_errors = {"typed@example.com": RpcError("EMAIL_NOT_ALLOWED")}
        with self.assertRaisesRegex(SafeError, "refused that email address at the confirmation step"):
            await self.service.verify(self.a.key, state["nonce"], CODE)
        saved = self.state()
        self.assertEqual((saved["stage"], saved["nonce"], saved["encrypted_email"]), ("confirm_send", "", ""))
        self.assertEqual(saved["error"], "EMAIL_NOT_ALLOWED")
        self.assertEqual(saved["window_count"], 1)  # the request was made; the counter stays
        self.assertEqual(email_cache(self.a.store.reload())["login_pattern"], OLD_PATTERN)

    async def test_saved_refusal_from_an_earlier_run_does_not_block_the_next_change(self):
        state = await self.service.prepare(self.a.key, "typed@example.com")
        await self.service.send(self.a.key, state["nonce"])
        self.api.verify_errors = {"typed@example.com": RpcError("EMAIL_NOT_ALLOWED")}
        with self.assertRaises(SafeError):
            await self.service.verify(self.a.key, state["nonce"], CODE)
        self.a.store.update(**{STATE_KEY: change_state({STATE_KEY: dict(self.state(), stage="verify_uncertain")})})  # an older build saved it as uncertain
        result = await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual((result["provider"], result["address"]), ("mail.tm", "tmp0@example.com"))
        self.assertEqual(self.api.requested[-1], "tmp0@example.com")

    async def test_confirmation_refusal_on_every_provider_never_claims_a_change(self):
        self.api.verify_errors = {"tmp0@example.com": RpcError("EMAIL_NOT_ALLOWED"), "tmp1@example.com": RpcError("EMAIL_INVALID")}
        with self.assertRaisesRegex(SafeError, "NOT changed"):
            await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual(self.state()["stage"], "confirm_send")
        self.assertEqual(self.state()["window_count"], 2)

    async def test_every_address_refused_never_claims_a_change(self):
        self.api.request_errors = {"tmp0@example.com": EmailInvalidError(), "tmp1@example.com": RpcError("EMAIL_NOT_ALLOWED")}
        with self.assertRaisesRegex(SafeError, "NOT changed"):
            await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual(self.api.confirmed, [])
        self.assertNotEqual(self.state()["stage"], "completed")
        self.assertEqual(self.state()["window_count"], 2)

    async def test_unreachable_provider_is_skipped_and_flood_stops_the_run(self):
        self.mail.fail = {"mail.tm"}
        result = await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual(result["provider"], "guerrilla")
        self.mail.fail = {"mail.tm", "guerrilla"}
        with self.assertRaisesRegex(SafeError, "No temporary mailbox"):
            await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual(len(self.api.requested), 1)

    async def test_not_set_and_active_step_are_refused_before_any_mailbox(self):
        self.api.info_result = PasswordInfo(True, True, "", 0, "", True, False)
        with self.assertRaisesRegex(SafeError, "NO login email"):
            await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual((self.mail.created, self.api.requested), ([], []))
        self.api.info_result = PasswordInfo(True, True, "", 0, OLD_PATTERN, True, False)
        state = await self.service.prepare(self.a.key, "typed@example.com")
        await self.service.send(self.a.key, state["nonce"])
        with self.assertRaisesRegex(SafeError, "already exists"):
            await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertEqual((self.mail.created, self.api.requested), ([], ["typed@example.com"]))

    async def test_code_that_never_arrives_leaves_a_resumable_step_and_a_readable_mailbox(self):
        self.mail.responses = []
        with self.assertRaisesRegex(SafeError, "did not arrive"):
            await self.service.change_to_tempmail(self.a.key, self.mail)
        saved = self.state()
        self.assertEqual((saved["stage"], saved["code_attempts"]), ("awaiting_code", 0))
        self.assertTrue(saved["nonce"])
        self.assertEqual(self.api.confirmed, [])
        self.assertEqual(self.service.open_box(self.a.key).address, "tmp0@example.com")
        self.assertEqual(tempbox_state(self.a.store.reload())["confirmed_at"], 0)

    async def test_second_candidate_is_tried_when_the_first_is_rejected(self):
        self.mail.responses = [["111111", "222222"]]
        self.api.reject_codes = {"111111"}
        original = self.service.verify

        async def verify(*args, **kwargs):
            self.now[0] += 10  # Telegram's short pause between two code attempts
            return await original(*args, **kwargs)

        self.service.verify = verify
        result = await self.service.change_to_tempmail(self.a.key, self.mail)
        self.assertTrue(result["ok"])
        self.assertEqual(self.api.confirmed, [("111111", "tmp0@example.com"), ("222222", "tmp0@example.com")])
        self.assertEqual(self.state()["code_attempts"], 2)
        for private in ("111111", "222222"):
            self.assertNotIn(private, self.raw())

    async def test_screen_offers_the_button_only_for_a_set_login_email(self):
        text, keyboard = email_screen(self.a)
        labels = [b.text for b in buttons(keyboard)]
        self.assertNotIn("Change LOGIN mail (temp mail, 1 tap)", labels)
        await self.service.refresh(self.a.key)
        text, keyboard = email_screen(self.a)
        labels = [b.text for b in buttons(keyboard)]
        self.assertIn("Change LOGIN mail (temp mail, 1 tap)", labels)
        self.assertIn("Change LOGIN email", labels)
        self.assertNotIn("Temp mailbox: latest mail", labels)
        await self.service.change_to_tempmail(self.a.key, self.mail)
        text, keyboard = email_screen(self.a)
        labels = [b.text for b in buttons(keyboard)]
        self.assertIn("Temporary mailbox (mail.tm): " + masked_email("tmp0@example.com"), text)
        self.assertIn("Temp mailbox: latest mail", labels)
        self.assertIn("Temp mailbox address", labels)
        self.assertNotIn("tmp0@example.com", text)

    async def test_accounts_keep_separate_mailboxes(self):
        b = self.rt.registry.create()
        self.attach(b, 8888)
        first = await self.service.change_to_tempmail(self.a.key, self.mail)
        second = await self.service.change_to_tempmail(b.key, self.mail)
        self.assertEqual((first["address"], second["address"]), ("tmp0@example.com", "tmp1@example.com"))
        self.assertEqual(self.service.open_box(self.a.key).address, "tmp0@example.com")
        self.assertEqual(self.service.open_box(b.key).address, "tmp1@example.com")
        public = tempmail.TempMailbox("maildrop", "abc123xyz789@maildrop.cc", "", 1800000000)
        self.service._save_box(self.a, public)
        self.assertEqual(self.service.open_box(self.a.key), public)  # a public inbox has no secret
        with self.assertRaisesRegex(SafeError, "No temporary mailbox"):
            self.service.open_box(self.controller.reload().get("key", "main") if False else self.rt.registry.create().key)


class BotFlowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.ctx = context(self.rt)
        self.api = StrictAdapter()
        self.a.store.update(account_user_id=7777, detected_user_id=7777, registered=True,
                            owner_phone="+911234567890", owner_ui_state={},
                            session_name="sessions/fake.session", library="telethon")
        self.a.sessions.me = NS(id=7777)
        self.a.sessions.ensure = AsyncMock(return_value=self.api)
        self.mail = FakeMail()
        self.rt.tempmail = self.mail

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    async def test_card_then_one_tap_change_then_mailbox_buttons(self):
        card = update(action=f"acct:{self.a.key}:emailtemp")
        await bot.callback(card, self.ctx)
        self.assertIn("CHANGE LOGIN EMAIL TO A TEMPORARY MAILBOX", text_of(card))
        self.assertIn("Yes, change it now", [b.text for b in buttons(card.effective_message.reply_text.await_args.kwargs["reply_markup"])])
        self.assertNotIn("tmp0@example.com", text_of(card))
        self.assertEqual((self.api.requested, self.mail.created), ([], []))  # Nothing happens before the second tap.

        go = update(action=f"acct:{self.a.key}:emailtempgo")
        await bot.callback(go, self.ctx)
        self.assertIn("LOGIN EMAIL UPDATED", edits_of(go)[-1])
        self.assertIn(masked_email("tmp0@example.com"), edits_of(go)[-1])
        self.assertEqual(self.api.confirmed, [(CODE, "tmp0@example.com")])
        self.assertNotIn("flow", self.ctx.user_data)

        shown = update(action=f"acct:{self.a.key}:emailaddr")
        await bot.callback(shown, self.ctx)
        self.assertIn("tmp0@example.com", text_of(shown))
        self.assertNotIn(SECRET, text_of(shown))

        latest = update(action=f"acct:{self.a.key}:emailbox")
        await bot.callback(latest, self.ctx)
        self.assertIn("Telegram code: 246810", text_of(latest))
        self.assertIn("Code: 246810", text_of(latest))

        screen = update(action=f"acct:{self.a.key}:email")
        await bot.callback(screen, self.ctx)
        self.assertIn("Temporary mailbox (mail.tm)", edits_of(screen)[-1])

    async def test_failed_one_tap_change_is_reported_plainly(self):
        self.mail.responses = []
        go = update(action=f"acct:{self.a.key}:emailtempgo")
        await bot.callback(go, self.ctx)
        self.assertIn("LOGIN EMAIL NOT CHANGED", edits_of(go)[-1])
        self.assertIn("did not arrive", edits_of(go)[-1])
        self.assertEqual(self.api.confirmed, [])

    async def test_not_set_authorized_and_stale_profile(self):
        self.api.info_result = PasswordInfo(True, True, "", 0, "", True, False)
        with self.assertRaisesRegex(SafeError, "NO login email"):
            await bot.callback(update(action=f"acct:{self.a.key}:emailtemp"), self.ctx)
        self.assertEqual(self.mail.created, [])
        self.api.info_result = PasswordInfo(True, True, "", 0, OLD_PATTERN, True, False)
        denied = update(uid=999, action=f"acct:{self.a.key}:emailtemp")
        await bot.callback(denied, self.ctx)
        self.assertEqual(denied.callback_query.answer.await_args.args[0], "Access denied.")
        self.assertEqual(self.mail.created, [])
        with self.assertRaises(SafeError):
            await bot.callback(update(action="acct:doesnotexist:emailtempgo"), self.ctx)
        with self.assertRaises(SafeError):
            await bot.callback(update(action="acct:doesnotexist:emailbox"), self.ctx)

    async def test_dashboard_offers_the_one_tap_button(self):
        from dashboard import account_keyboard
        labels = [b.text for b in buttons(account_keyboard(self.a.key, self.a.store.reload()))]
        self.assertIn("Change LOGIN mail (temp mail)", labels)


class OwnerOpsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.controller = Store(self.root)
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.a = self.rt.current
        self.api = StrictAdapter()
        self.a.store.update(account_user_id=7777, detected_user_id=7777, registered=True, label="Account 35",
                            owner_phone="+911234567890", session_name="sessions/fake.session", library="telethon")
        self.a.sessions.me = NS(id=7777)
        self.a.sessions.ensure = AsyncMock(return_value=self.api)
        self.rt.tempmail = FakeMail()
        self.previous = os.environ.get("OWNER_OPS_ONCE")

    async def asyncTearDown(self):
        if self.previous is None:
            os.environ.pop("OWNER_OPS_ONCE", None)
        else:
            os.environ["OWNER_OPS_ONCE"] = self.previous
        await self.rt.registry.close()
        self.temp.cleanup()

    async def run_ops(self, spec):
        os.environ["OWNER_OPS_ONCE"] = json.dumps(spec)
        self.assertTrue(await owner_ops.run_one_shot_ops(self.rt))
        await owner_ops.drain()
        return self.rt.store.reload()["owner_ops_once"][spec["id"]]["results"]

    async def test_one_shot_changes_the_named_profile_and_records_masked_rows(self):
        results = await self.run_ops({"id": "t264", "ops": [{"op": "login_email_temp", "keys": [self.a.key]}]})
        self.assertEqual(results[0]["op"], "login_email_temp")
        self.assertFalse(results[0]["pending"])
        row = results[0]["accounts"][0]
        self.assertEqual((row["ok"], row["label"], row["provider"], row["readback"]), (True, "Account 35", "mail.tm", 1))
        self.assertEqual(row["pattern"], masked_email("tmp0@example.com"))
        self.assertEqual(self.api.confirmed, [(CODE, "tmp0@example.com")])
        saved = json.dumps(self.rt.store.reload())
        for private in ("tmp0@example.com", CODE, SECRET):
            self.assertNotIn(private, saved)
        notices = self.rt.store.reload().get("notices") or []
        self.assertTrue(any("changed to " + masked_email("tmp0@example.com") in str(item) for item in notices))

    async def test_one_shot_reports_a_failure_and_never_repeats_an_id(self):
        self.rt.tempmail = FakeMail(codes=())
        results = await self.run_ops({"id": "t264b", "ops": [{"op": "login_email_temp", "keys": [self.a.key, "abcdef012345"]}]})
        rows = results[0]["accounts"]
        self.assertEqual((rows[0]["ok"], rows[1]["ok"]), (False, False))
        self.assertIn("did not arrive", rows[0]["error"])
        self.assertTrue(rows[1]["error"])
        self.assertEqual(self.api.confirmed, [])
        os.environ["OWNER_OPS_ONCE"] = json.dumps({"id": "t264b", "ops": [{"op": "login_email_temp", "keys": [self.a.key]}]})
        self.assertFalse(await owner_ops.run_one_shot_ops(self.rt))
        results = await self.run_ops({"id": "t264c", "ops": [{"op": "login_email_temp", "keys": ["not-a-key"]}]})
        self.assertEqual(results[0]["error"], "NoKeys")

    async def test_tempmail_probe_is_read_only_and_records_one_row_per_provider(self):
        calls = []

        async def fake_probe():
            calls.append("probe")
            return [{"provider": "best-tempmail", "ok": True, "detail": "domains linsal.site"},
                    {"provider": "mail.gw", "ok": False, "detail": "the mailbox service could not be reached (URLError)"}]

        self.rt.tempmail.probe = fake_probe
        results = await self.run_ops({"id": "t265p", "ops": [{"op": "tempmail_probe"}]})
        self.assertEqual(calls, ["probe"])
        self.assertEqual(results[0]["op"], "tempmail_probe")
        self.assertFalse(results[0]["pending"])
        self.assertEqual(results[0]["accounts"][1]["detail"], "the mailbox service could not be reached (URLError)")
        self.assertEqual(self.api.requested, [])  # no Telegram request of any kind
        self.assertFalse((self.rt.store.reload().get("notices") or []))


if __name__ == "__main__":
    unittest.main()
