#!/usr/bin/env python3
"""
NexShell — Time helpers  (core/timeutil.py)

One place for "now in UTC", because ``datetime.utcnow()`` is deprecated and
scheduled for removal.

Why naive, not aware
--------------------
The obvious replacement — ``datetime.now(timezone.utc)`` — returns an *aware*
datetime whose ``isoformat()`` appends ``+00:00``. Every existing record in the
database was written as a naive UTC string (``2026-10-30T18:25:23``), and code
that compares timestamps reads them back with ``datetime.fromisoformat()`` and
then subtracts:

    datetime.fromisoformat(agent.last_seen) < now

Mixing naive and aware values raises ``TypeError: can't subtract
offset-naive and offset-aware datetimes``. So the helper deliberately returns
**naive UTC**, preserving the stored format and every comparison exactly, while
removing the deprecation.

Using this helper everywhere also means a future switch to aware timestamps is a
one-file change instead of an audit of 98 call sites.
"""

from datetime import datetime, timezone

__all__ = ['utcnow', 'utcnow_iso', 'utc_now_aware', 'stamp']


def utcnow() -> datetime:
    """Current UTC time as a naive datetime (same value as ``utcnow()``)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def utc_now_aware() -> datetime:
    """Current UTC time as an aware datetime (for comparisons that need it)."""
    return datetime.now(timezone.utc)


def utcnow_iso() -> str:
    """ISO-8601 naive UTC string, e.g. ``2026-10-30T18:25:23.123456``."""
    return utcnow().isoformat()


def stamp() -> str:
    """``YYYY-MM-DD HH:MM:SS`` — the format stored by the audit chain."""
    return utcnow().strftime('%Y-%m-%d %H:%M:%S')
