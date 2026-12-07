"""v2.45 gates: bounded off-loop state I/O (_io) — the loop never waits on NFS."""
import asyncio
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from storage import SafeError  # noqa: E402
from otp_forward import _io  # noqa: E402


class IoHelperTests(unittest.TestCase):
    def test_io_returns_result(self):
        async def run():
            return await _io(lambda: 41 + 1)
        self.assertEqual(asyncio.run(run()), 42)

    def test_io_passes_arguments(self):
        async def run():
            return await _io(lambda a, b: a * b, 6, 7)
        self.assertEqual(asyncio.run(run()), 42)

    def test_io_runs_off_the_event_loop(self):
        async def run():
            ticks = []

            async def ticker():
                for _ in range(25):
                    await asyncio.sleep(0.02)
                    ticks.append(1)

            def blocking_io():
                time.sleep(0.35)

            await asyncio.gather(_io(blocking_io), ticker())
            return len(ticks)
        self.assertGreaterEqual(asyncio.run(run()), 8,
                                "the loop must keep ticking while blocking I/O runs in a thread")

    def test_io_timeout_raises_safeerror(self):
        async def run():
            return await _io(time.sleep, 0.6, timeout=0.1)
        with self.assertRaises(SafeError):
            asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
