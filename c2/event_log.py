#!/usr/bin/env python3
"""
NexShell v3 — Event Log Sink  (c2/event_log.py)

Mirrors EventBus traffic into the persistent ``c2_events`` table so the
dashboard's Event Stream and 24h activity chart have real data to read.

This is the single write path for the event log: producers publish to the bus
and the sink records it, which is what keeps one row per event (writing from
both the publisher and the sink used to duplicate every entry).

High-frequency events (every agent beacon, every queue transition) are
excluded to keep the table useful and bounded; they are still delivered live
over the WebSocket.
"""

import logging
from typing import Iterable, Optional, Set

logger = logging.getLogger('nexshell.c2.event_log')

#: Events that would flood the table without adding operational value.
#: ``task.queued`` is included because the queue itself is already mirrored in
#: ``c2_tasks`` and pushed live over the WebSocket.
DEFAULT_SKIP = frozenset({'agent.beacon', 'task.queued'})

#: Payload keys that map onto real columns instead of the ``data`` blob.
_RESERVED = frozenset({'agent_id', 'operator', 'severity', 'message', 'source'})

#: Guards against wiring the same database twice (one ``NexDB`` per app).
_WIRED_FLAG = '_event_log_wired'

#: Tamper-evident chain, attached by :func:`attach_audit`.
_audit = None


def attach_audit(trail) -> None:
    """Route audited events into the hash-chained log as well."""
    global _audit
    _audit = trail


def _reset_for_tests() -> None:
    global _audit
    _audit = None


def wire_event_bus_to_db(db, skip: Optional[Iterable[str]] = None) -> Optional[object]:
    """Subscribe a persistent sink for every EventBus event.

    Returns the handler so the caller can unwire it on shutdown — a sink that
    outlives its database keeps the SQLite file open (and would resurrect a
    closed database on the next unrelated event).

    Idempotent per database instance: the marker lives on the object, not on
    ``id(db)``, so a recycled object id can never suppress a new sink.
    """
    if db is None:
        return None
    if getattr(db, _WIRED_FLAG, False):
        return getattr(db, '_event_log_handler', None)

    try:
        from core.event_bus import bus
    except Exception as exc:
        logger.debug("[event-log] EventBus unavailable: %s", exc)
        return None

    ignore: Set[str] = set(DEFAULT_SKIP)
    if skip:
        ignore |= set(skip)

    def _sink(event) -> None:
        data = event.data or {}
        payload = {key: value for key, value in data.items()
                   if key not in _RESERVED}

        # Security-relevant events go into the tamper-evident chain. This runs
        # *before* the noise filter: task.queued is too noisy for c2_events but
        # is exactly the kind of action an audit trail must record.
        trail = _audit
        if trail is not None:
            try:
                trail.append_event(event.name, {
                    'source':   str(data.get('source', '') or 'event_bus'),
                    'agent_id': str(data.get('agent_id', '') or ''),
                    'operator': str(data.get('operator', '') or ''),
                    'severity': str(data.get('severity', 'info') or 'info'),
                    'message':  str(data.get('message', '') or ''),
                    **payload,
                })
            except Exception as exc:
                logger.debug("[audit] append failed for %s: %s", event.name, exc)

        if event.name in ignore:
            return

        try:
            db.log_event(
                event.name,
                source=str(data.get('source', '') or 'event_bus'),
                agent_id=str(data.get('agent_id', '') or ''),
                operator=str(data.get('operator', '') or ''),
                severity=str(data.get('severity', 'info') or 'info'),
                message=str(data.get('message', '') or ''),
                data=payload,
            )
        except Exception as exc:              # never break a publisher
            logger.debug("[event-log] write failed for %s: %s", event.name, exc)

    bus.on_any(_sink)
    try:
        setattr(db, _WIRED_FLAG, True)
        setattr(db, '_event_log_handler', _sink)
    except Exception:
        pass
    logger.info("[event-log] EventBus -> c2_events sink active")
    return _sink


def unwire_event_bus_to_db(handler) -> bool:
    """Detach a sink created by :func:`wire_event_bus_to_db`."""
    if handler is None:
        return False
    try:
        from core.event_bus import bus
        bus.off_any(handler)
        return True
    except Exception:
        return False
