#!/usr/bin/env python3
"""NexShell evidence package.

.. warning::

   ``from .collector import collector`` deliberately re-exports the module-level
   *singleton instance* under the name ``collector``. That name then **shadows
   the submodule** ``evidence.collector`` on the package object, so

       import evidence.collector as mod   # ← binds the INSTANCE, not the module

   silently yields an ``EvidenceCollector`` instance. Use
   ``importlib.import_module('evidence.collector')`` (or
   ``sys.modules['evidence.collector']``) when you need the module itself — for
   example to rebind ``get_db`` for a different application database.
"""

from .collector import EvidenceCollector, StoredEvidence, collector

__all__ = ['EvidenceCollector', 'StoredEvidence', 'collector']
