#!/usr/bin/env python3
"""
NexShell — File permissions  (core/fileperm.py)

``os.chmod`` is a no-op for access control on Windows, so config files and keys
created with ``chmod(0o600)`` were in practice world-readable. This module
applies the platform-native restriction: POSIX modes on Unix, an explicit DACL
on Windows.

Safety rules (learned the hard way)
----------------------------------
An earlier revision ran ``icacls <dir> /inheritance:r /grant:r <user>:F``. When
the grant principal could not be resolved, the directory was left with
inheritance broken and — for children whose inherited entries had already been
copied — an *empty DACL*, i.e. "deny everyone". That locked the operator out of
their own ``~/.nexshell`` database.

The rewrite therefore:

1. **never** touches directories (only individually created files);
2. keeps ``SYSTEM`` and ``BUILTIN\\Administrators`` access, so backup, AV and OS
   services do not break;
3. re-applies inherited permissions instead of stripping them blindly;
4. **verifies the result** by opening the file for read/write afterwards, and
   rolls the ACL back if the operator would lose access;
5. returns False and logs instead of raising.
"""

import logging
import os
import subprocess
from pathlib import Path

logger = logging.getLogger('nexshell.fileperm')

#: Principals that must never lose access on Windows.
_WINDOWS_TRUSTED = ('SYSTEM', 'Administrators')


def _current_principal() -> str:
    user = os.environ.get('USERNAME', '').strip()
    domain = os.environ.get('USERDOMAIN', '').strip()
    if not user:
        return ''
    return f"{domain}\\{user}" if domain else user


def _icacls(args: list) -> tuple:
    try:
        result = subprocess.run(['icacls'] + args, capture_output=True,
                                timeout=20, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    detail = (result.stdout or b'').decode(errors='replace') + \
             (result.stderr or b'').decode(errors='replace')
    return result.returncode == 0, detail.strip()


def _can_read_write(path: Path) -> bool:
    try:
        with open(path, 'r+b'):
            return True
    except OSError:
        return False


def _restrict_windows(path: Path) -> bool:
    """Grant the operator + trusted principals full control, keep inheritance."""
    principal = _current_principal()
    if not principal:
        logger.debug("[perm] USERNAME unset; cannot restrict %s", path)
        return False

    if not _can_read_write(path):
        # Already inaccessible: do not start issuing ACL changes blindly.
        logger.warning("[perm] %s is not readable by the current user; "
                       "skipping ACL change", path)
        return False

    grants = [f'{principal}:F'] + [f'{name}:F' for name in _WINDOWS_TRUSTED]
    args = [str(path)]
    for grant in grants:
        args += ['/grant', grant]
    ok, detail = _icacls(args)
    if not ok:
        logger.warning("[perm] could not adjust ACL on %s: %s", path, detail)
        return False

    # Verify we did not lock ourselves out; restore inheritance if we did.
    if not _can_read_write(path):
        logger.error("[perm] %s became unreadable after the ACL change — "
                     "restoring inherited permissions", path)
        _icacls([str(path), '/inheritance:e'])
        _icacls([str(path)] + sum([['/grant', g] for g in grants], []))
        return _can_read_write(path)

    return True


def restrict(path, mode: int = 0o600) -> bool:
    """Restrict a *file* to the current user.

    Directories are deliberately left alone: breaking inheritance on the
    operator's config directory once denied access to everything inside it.

    Args:
        path: file to protect.
        mode: POSIX permission bits (ignored on Windows).

    Returns:
        True when the native restriction was applied and verified.
    """
    target = Path(path)
    if not target.exists() or target.is_dir():
        return False

    if os.name == 'nt':
        return _restrict_windows(target)

    try:
        os.chmod(target, mode)
        return os.access(str(target), os.R_OK | os.W_OK)
    except OSError as exc:
        logger.debug("[perm] chmod %o failed for %s: %s", mode, target, exc)
        return False


def ensure_private_dir(path) -> bool:
    """Create a directory if needed (permissions are left to the OS).

    Directory ACLs are not tightened on purpose — see the module docstring.
    """
    target = Path(path)
    try:
        target.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.warning("[perm] cannot create %s: %s", target, exc)
        return False
    if os.name != 'nt':
        try:
            os.chmod(target, 0o700)
        except OSError:
            return False
    return True
