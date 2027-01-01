"""Regression tests for keeping OTP forwarding off the follow-up critical path.

All objects are synthetic. These tests never connect a Telegram session.
"""
from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import bot
from storage import Store


class LateForwardingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.controller = Store(Path(self.temp.name))
        self.controller.update(owner_id=1234, api_id=12345, api_hash="a" * 32)
        self.rt = bot.Runtime(self.controller)
        self.account = self.rt.current
        self.account.sessions.ensure = AsyncMock()

    async def asyncTearDown(self):
        await self.rt.registry.close()
        self.temp.cleanup()

    async def test_official_message_only_queues_followups(self):
        """A slow guard/security read must not run inside the forwarder callback."""
        guard_poll = AsyncMock(side_effect=AssertionError("guard read ran on forwarder path"))
        security_poll = AsyncMock(side_effect=AssertionError("security read ran on forwarder path"))
        self.rt.guard.poll_account = guard_poll
        self.rt.security.poll_account = security_poll

        await asyncio.wait_for(self.rt.otp_forward.on_login(self.account), 0.1)

        self.assertIn(self.account.key, self.rt.guard._requested)
        self.assertIn(self.account.key, self.rt.security._requested)
        guard_poll.assert_not_awaited()
        security_poll.assert_not_awaited()
        self.account.sessions.ensure.assert_not_awaited()

    async def test_idle_guard_worker_consumes_requested_poll(self):
        self.rt.guard.idle = True
        self.rt.guard.request_poll(self.account)
        self.rt.guard.poll_account = AsyncMock()
        self.rt.guard.flush_account = AsyncMock()
        with patch("login_guard.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError)):
            with self.assertRaises(asyncio.CancelledError):
                await self.rt.guard._account_worker(self.account.key, None)
        self.rt.guard.poll_account.assert_awaited_once_with(self.account)
        self.rt.guard.flush_account.assert_awaited_once()
        self.assertNotIn(self.account.key, self.rt.guard._requested)
        self.account.sessions.ensure.assert_not_awaited()

    async def test_idle_security_worker_consumes_requested_poll(self):
        self.rt.security.idle = True
        self.rt.security.request_poll(self.account)
        self.rt.security.poll_account = AsyncMock()
        self.rt.security.flush_account = AsyncMock()
        with patch("security_alerts.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError)):
            with self.assertRaises(asyncio.CancelledError):
                await self.rt.security._account_worker(self.account.key, None)
        self.rt.security.poll_account.assert_awaited_once_with(self.account)
        self.rt.security.flush_account.assert_awaited_once()
        self.assertNotIn(self.account.key, self.rt.security._requested)
        self.account.sessions.ensure.assert_not_awaited()

    async def test_active_forwarder_yields_guard_and_security_before_rpc(self):
        self.account.engine.forwarding_token = object()
        try:
            await self.rt.guard.poll_account(self.account)
            await self.rt.security.poll_account(self.account)
        finally:
            self.account.engine.forwarding_token = None
        self.account.sessions.ensure.assert_not_awaited()

    async def test_requested_poll_is_deferred_while_forwarder_is_active(self):
        self.rt.guard.idle = True
        self.rt.guard.request_poll(self.account)
        self.rt.guard.poll_account = AsyncMock()
        self.rt.guard.flush_account = AsyncMock()
        self.account.engine.forwarding_token = object()
        try:
            with patch("login_guard.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError)):
                with self.assertRaises(asyncio.CancelledError):
                    await self.rt.guard._account_worker(self.account.key, None)
        finally:
            self.account.engine.forwarding_token = None
        self.rt.guard.poll_account.assert_not_awaited()
        self.assertIn(self.account.key, self.rt.guard._requested)

    async def test_forwarder_clears_its_priority_token_on_cancellation(self):
        seen = []

        async def cancel_poll(account):
            seen.append(account.engine.forwarding_token)
            raise asyncio.CancelledError

        self.rt.otp_forward.poll_account = cancel_poll
        self.rt.otp_forward.flush_account = AsyncMock()
        self.rt.otp_forward.keep_service_chat_archived = AsyncMock(return_value={})
        self.rt.otp_forward.on_login = None
        with self.assertRaises(asyncio.CancelledError):
            await self.rt.otp_forward._account_worker(self.account.key, None)
        self.assertEqual(len(seen), 1)
        self.assertIsNotNone(seen[0])
        self.assertIsNone(self.account.engine.forwarding_token)


if __name__ == "__main__":
    unittest.main()
