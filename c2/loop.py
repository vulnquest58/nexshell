#!/usr/bin/env python3
"""
NexShell v3 — Event-loop bridge  (c2/loop.py)

The C2 server runs on asyncio, but most of its work happens on worker threads:
background tasks, plugin threads, the agent health monitor and the EventBus
dispatcher (which spawns a thread per event). Those threads cannot touch
WebSockets directly.

This module records the running server loop at startup and offers two
thread-safe entry points:

    call_soon_threadsafe(fn, *args)  # schedule a sync call / coroutine factory
    submit(coroutine)                # schedule an already-created coroutine

Both return False when no loop is available (CLI-only use, unit tests) so
callers can degrade gracefully instead of raising inside a worker thread.
"""

import asyncio
import logging
import threading
from typing import Any, Callable, Optional

logger = logging.getLogger('nexshell.c2.loop')

_loop: Optional[asyncio.AbstractEventLoop] = None
_lock = threading.Lock()


def set_loop(loop: Optional[asyncio.AbstractEventLoop]) -> None:
    """Register the loop that owns the C2 application."""
    global _loop
    with _lock:
        _loop = loop


def bind_current_loop() -> Optional[asyncio.AbstractEventLoop]:
    """Record the loop of the calling (startup) coroutine."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return None
    set_loop(loop)
    return loop


def reset_loop() -> None:
    """Forget the registered loop (used on shutdown and in tests)."""
    set_loop(None)


def get_loop() -> Optional[asyncio.AbstractEventLoop]:
    with _lock:
        return _loop


def _running_loop() -> Optional[asyncio.AbstractEventLoop]:
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None


def _await_result(result: Any, loop: asyncio.AbstractEventLoop) -> None:
    """Schedule a returned coroutine on the loop it belongs to."""
    if asyncio.iscoroutine(result):
        try:
            loop.create_task(result)
        except Exception:  # pragma: no cover - loop shutting down
            result.close()


def call_soon_threadsafe(func: Callable[..., Any], *args: Any,
                         **kwargs: Any) -> bool:
    """Invoke ``func(*args, **kwargs)`` on the server loop thread.

    Safe from any thread, including the loop thread itself. A coroutine
    returned by ``func`` is scheduled rather than dropped.
    """
    loop = get_loop()
    if loop is None or loop.is_closed():
        return False

    if _running_loop() is loop:
        try:
            _await_result(func(*args, **kwargs), loop)
            return True
        except Exception as exc:
            logger.debug("[loop] inline call failed: %s", exc)
            return False

    def _invoke() -> None:
        try:
            _await_result(func(*args, **kwargs), loop)
        except Exception as exc:
            logger.debug("[loop] scheduled call failed: %s", exc)

    try:
        loop.call_soon_threadsafe(_invoke)
        return True
    except RuntimeError:  # loop closed between the checks
        return False


def submit(coro: Any) -> bool:
    """Schedule an already-created coroutine on the server loop."""
    loop = get_loop()
    if loop is None or loop.is_closed():
        if asyncio.iscoroutine(coro):
            coro.close()   # avoid "never awaited" warnings
        return False

    if _running_loop() is loop:
        loop.create_task(coro)
        return True

    try:
        asyncio.run_coroutine_threadsafe(coro, loop)
        return True
    except RuntimeError:
        if asyncio.iscoroutine(coro):
            coro.close()
        return False
