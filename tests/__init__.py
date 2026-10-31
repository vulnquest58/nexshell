"""NexShell test suite (stdlib unittest).

Global sandboxing, applied before any test module loads:

1. **Encryption-at-rest key** — defaults to ``~/.nexshell/atrest.key``; tests
   must never create or read the operator's real key.
2. **C2 operator config** (``c2_config.json``) — ``C2Config.save()`` writes it.
   A test that generated an API key used to overwrite the operator's real
   config, leaving ``db_path`` pointing at a deleted temp directory; the live
   server then came up against the wrong database.
3. **Default database path** — the ``NexDB`` / ``get_db()`` singleton defaults to
   ``~/.nexshell/nexshell.db``. A module-level singleton (evidence collector,
   health monitor) is constructed at import time and would otherwise touch the
   operator's real data.

Everything is redirected with environment variables that ``c2.config`` reads at
import, so the guard cannot be defeated by import order or monkeypatching.
"""

import atexit
import os
import shutil
import tempfile
from pathlib import Path

_TEST_ROOT = Path(tempfile.mkdtemp(prefix='nexshell-tests-'))
atexit.register(shutil.rmtree, str(_TEST_ROOT), True)

# 1-3. One throwaway root for keys, config and the default database.
os.environ['NEXSHELL_CONFIG_DIR'] = str(_TEST_ROOT / 'config')
os.environ.setdefault('NEXSHELL_ATREST_KEY', str(_TEST_ROOT / 'atrest.key'))
(_TEST_ROOT / 'config').mkdir(parents=True, exist_ok=True)

# Keep the attribute view in sync for code that captured the constants earlier.
try:
    from c2 import config as _c2_config

    _c2_config.CONFIG_DIR = _TEST_ROOT / 'config'
    _c2_config.CONFIG_FILE = _c2_config.CONFIG_DIR / 'c2_config.json'
    _c2_config.VAULT_KEY = _c2_config.CONFIG_DIR / 'vault.key'
except Exception:                                     # pragma: no cover
    pass
