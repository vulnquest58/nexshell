#!/usr/bin/env python3
"""
NexShell — Compatibility shim  (modules/transport_compat.py)

``modules/transport/`` is a package and therefore shadows
``modules/transport.py`` when imported by name. This shim loads the v1 module
directly from its file path so legacy imports keep working.

Unlike the previous revision it never fails silently: an import error is logged
with a traceback, because a caller receiving ``TLSListener = None`` has no way
to tell a missing openssl from a typo in the transport layer.
"""

import importlib.util
import logging
from pathlib import Path

logger = logging.getLogger('nexshell.transport.compat')

_ORIG = Path(__file__).parent / 'transport.py'

TLSListener = None
HTTPTunnel = None
DoHExfil = None
TRANSPORT_INFO = {}
_generate_self_signed_cert = None

try:
    _spec = importlib.util.spec_from_file_location('_nexshell_transport_v1', str(_ORIG))
    if _spec is None or _spec.loader is None:
        raise ImportError(f"cannot create import spec for {_ORIG}")

    _mod = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_mod)

    TLSListener = _mod.TLSListener
    HTTPTunnel = _mod.HTTPTunnel
    DoHExfil = _mod.DoHExfil
    TRANSPORT_INFO = _mod.TRANSPORT_INFO
    _generate_self_signed_cert = _mod._generate_self_signed_cert
except Exception:                             # pragma: no cover - import guard
    logger.exception("[transport] v1 transport layer unavailable (%s)", _ORIG)
