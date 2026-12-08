"""v2.45i: self-healing wrapper for every long-running background task.

Why this exists
---------------
The OTP-forward supervisor died in silence on 8 Dec: a cancelled worker task
made ``task.exception()`` raise ``CancelledError`` (a BaseException), the
supervisor task ended, its ``finally`` cancelled all eight account workers and
nothing was logged. The feature stayed dead until the external watchdog
restarted the whole service ~10 minutes later. That was not a one-off: every
background task of this bot was started with a bare ``asyncio.create_task``,
so any unexpected exception (or a disk stall raising outside a guarded block)
took its feature down silently.

What this does
--------------
``supervised()`` re-enters the task factory after ANY death with a short
exponential backoff, and records the restart in ``task_health.json`` —
counts and exception CLASS names only, never values or tracebacks.

Rules
-----
* ``asyncio.CancelledError`` propagates (shutdown must work).
* ``SystemExit`` / ``KeyboardInterrupt`` propagate (deliberate exits).
* ``forever=True`` (default): a normal return is also a restart, because a
  forever-worker returning means it stopped doing its job.
* ``forever=False`` (one-shot tasks): a normal return ends the task; an
  exception is retried up to ``max_attempts`` times.
"""
import asyncio
import json
import os
import time

BACKOFF_MIN = 2.0
BACKOFF_MAX = 60.0


def record_health(path, name, restarts, error_class) -> None:
    """Atomic, best-effort health record. Never raises."""
    if not path:
        return
    try:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        data[str(name)] = {
            "restarts": int(restarts),
            "last_error": str(error_class or "")[:60],
            "last_at": int(time.time()),
        }
        tmp = f"{path}.tmp"
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


async def supervised(name, factory, *, forever=True, health_path=None, log=None,
                     max_attempts=3) -> None:
    """Run ``factory()`` (a coroutine factory) and keep it alive.

    ``factory`` must be a zero-argument callable returning a FRESH coroutine
    on every call — a coroutine object cannot be awaited twice.
    """
    restarts = 0
    while True:
        try:
            await factory()
        except asyncio.CancelledError:
            current = asyncio.current_task()
            requested = getattr(current, "cancelling", None)
            if requested is not None and requested() == 0:
                # Nobody asked us to stop, yet CancelledError arrived: the inner
                # code raised it by itself (the 8 Dec failure mode - retrieving
                # .exception() from a cancelled child). That is a DEATH, not a
                # shutdown, so the task is restarted like any other.
                restarts += 1
                if log is not None:
                    log.warning("Background task %s raised an unrequested "
                                "CancelledError; restarting (attempt %d)", name, restarts)
                record_health(health_path, name, restarts, "CancelledError")
                if not forever and restarts >= max_attempts:
                    return
            else:
                raise  # a real shutdown request: let it through
        except (SystemExit, KeyboardInterrupt):
            raise
        except BaseException as error:  # noqa: BLE001 - a dead task must not stay dead
            restarts += 1
            if log is not None:
                log.warning("Background task %s died (%s); restarting (attempt %d)",
                            name, type(error).__name__, restarts)
            record_health(health_path, name, restarts, type(error).__name__)
            if not forever and restarts >= max_attempts:
                return
        else:
            if not forever:
                return
            restarts += 1
            if log is not None:
                log.warning("Background task %s returned; restarting (attempt %d)",
                            name, restarts)
            record_health(health_path, name, restarts, "returned")
        await asyncio.sleep(min(BACKOFF_MAX, BACKOFF_MIN ** min(restarts, 6)))
