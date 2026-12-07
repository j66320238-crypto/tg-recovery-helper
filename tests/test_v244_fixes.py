"""v2.44 regression tests: the OTP-forward supervisor must abandon an
uninterruptible (D-state) worker zombie so a fresh worker can spawn, and one
hung account can never stall a whole poll_all pass."""
import asyncio
import tempfile
import unittest
from pathlib import Path

from otp_forward import OtpForwarder
from storage import Store


class TinyRegistry:
    """Only keys() is allowed here; these paths must not touch accounts."""

    def __init__(self, keys):
        self._keys = list(keys)

    def keys(self):
        return list(self._keys)

    def get(self, key):
        raise AssertionError("registry.get must not be needed on this path")


class FakeTask:
    """Just the surface _reap_stuck touches — full control, no loop races."""

    def __init__(self, done=False, cancelling=0):
        self._done = done
        self._cancelling = cancelling
        self.cancel_calls = 0
        self.callbacks = 0

    def done(self):
        return self._done

    def cancelling(self):
        return self._cancelling

    def cancel(self):
        self.cancel_calls += 1
        self._cancelling += 1

    def add_done_callback(self, cb):
        self.callbacks += 1


class ZombieReapTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name))
        self.fwd = OtpForwarder(TinyRegistry([]), self.store)
        self.fwd.MAX_CYCLE_SECONDS = 900
        # Ages are always relative to the REAL loop clock inside _reap_stuck.
        self.base = asyncio.get_running_loop().time()

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def test_fresh_stuck_worker_gets_one_cancel(self):
        task = FakeTask()
        tasks = {"a": task}
        spawn = {"a": self.base - 1.5 * self.fwd.MAX_CYCLE_SECONDS}
        self.fwd._reap_stuck(tasks, spawn)
        self.assertEqual(task.cancel_calls, 1, "the first pass asks the worker to stop")
        self.assertEqual(task.callbacks, 1, "its result is retrieved when it ends")
        self.assertIn("a", tasks, "cancel not yet ignored: the worker stays for one pass")

    async def test_zombie_is_abandoned_and_the_key_freed(self):
        task = FakeTask(cancelling=1)  # cancel already delivered, never acknowledged
        tasks = {"a": task}
        spawn = {"a": self.base - 3 * self.fwd.MAX_CYCLE_SECONDS}
        self.fwd._reap_stuck(tasks, spawn)
        self.assertNotIn("a", tasks, "the zombie must be abandoned so a fresh worker can spawn")
        self.assertNotIn("a", spawn)
        self.assertEqual(task.cancel_calls, 0, "no second cancel: it is left to the kernel")

    async def test_healthy_worker_never_touched(self):
        task = FakeTask()
        tasks = {"a": task}
        spawn = {"a": self.base - 0.5 * self.fwd.MAX_CYCLE_SECONDS}
        self.fwd._reap_stuck(tasks, spawn)
        self.assertIn("a", tasks, "a worker inside its budget is never cancelled")
        self.assertIn("a", spawn)
        self.assertEqual(task.cancel_calls, 0)
        self.assertEqual(task.callbacks, 0)

    async def test_done_worker_ignored(self):
        task = FakeTask(done=True)
        tasks = {"a": task}
        spawn = {"a": self.base - 10 * self.fwd.MAX_CYCLE_SECONDS}
        self.fwd._reap_stuck(tasks, spawn)
        self.assertIn("a", tasks, "a finished worker is left to the spawn pass")
        self.assertEqual(task.cancel_calls, 0)


class PollAllBudgetTests(unittest.IsolatedAsyncioTestCase):
    """One hung account may not stop the other accounts' poll pass."""

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name))
        self.fwd = OtpForwarder(TinyRegistry(["slow", "fast"]), self.store)
        self.fwd.POLL_BUDGET = 0.15

    async def asyncTearDown(self):
        self.temp.cleanup()

    async def test_poll_all_finishes_despite_one_hung_account(self):
        done = []

        async def fake_poll(key):
            if key == "slow":
                await asyncio.sleep(999)
            done.append(key)
            return 0

        self.fwd._poll_key = fake_poll  # instance override: no engine, no RPC
        await asyncio.wait_for(self.fwd.poll_all(), 5)
        self.assertIn("fast", done, "healthy accounts are still polled")
        self.assertNotIn("slow", done, "the hung account is cut at the budget")


class ForwarderHeartbeatTests(unittest.IsolatedAsyncioTestCase):
    async def test_touch_writes_stamp_and_consumes_tmp(self):
        temp = tempfile.TemporaryDirectory()
        try:
            store = Store(Path(temp.name))
            fwd = OtpForwarder(TinyRegistry([]), store)
            hb = store.root / ".otp_heartbeat"
            tick = [1000]
            fwd.clock = lambda: tick[0]
            await asyncio.to_thread(fwd._touch_fwd_heartbeat, hb)
            self.assertTrue(hb.exists(), "the stamp must exist after a touch")
            self.assertFalse((store.root / ".otp_heartbeat.tmp").exists(), "tmp must be consumed")
            first = hb.read_text()
            tick[0] = 1061  # one FWD pass later; no real-time sleep needed
            await asyncio.to_thread(fwd._touch_fwd_heartbeat, hb)
            self.assertNotEqual(first, hb.read_text(), "the stamp must advance")
        finally:
            temp.cleanup()


if __name__ == "__main__":
    unittest.main()
