#!/usr/bin/env python3
"""Compatibility launcher for the NexShell C2 server.

Prefer `python -m c2.server` or the `nexshell-c2` console script.
"""

from c2.server import main


if __name__ == "__main__":
    main()
