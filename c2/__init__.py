#!/usr/bin/env python3
"""NexShell v3 — C2 Package  (c2/__init__.py)"""

__version__ = "3.0.0"
__all__     = ['create_app']


def __getattr__(name):
    """Lazily expose create_app so `python -m c2.server` stays clean."""
    if name == "create_app":
        from c2.server import create_app
        return create_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
