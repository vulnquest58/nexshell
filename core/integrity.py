#!/usr/bin/env python3
"""
NexShell — Artifact Integrity  (core/integrity.py)

Signs and verifies the code NexShell loads at runtime (plugins, payload
templates).

Why this exists
---------------
``plugins/`` is an auto-discovery directory: every ``*.py`` dropped into it is
imported and executed with the operator's full privileges. That made the plugin
directory a code-execution sink — anyone able to write one file there (a
compromised workstation, a synced folder, a malicious dependency, a careless
git pull) ran arbitrary Python inside the C2 server.

The registry now verifies an Ed25519 signature over ``"<filename>:<sha256>"``
before importing a plugin, so tampering is detected *before* the code runs.

Usage
-----
    python -m core.integrity init          # create the operator key pair
    python -m core.integrity sign plugins  # write plugins/.manifest.json
    python -m core.integrity verify plugins

Enforcement is selected with ``NEXSHELL_PLUGIN_INTEGRITY``:

    off      — never verify (legacy behaviour)
    warn     — verify, log mismatches, load anyway (default)
    enforce  — refuse unsigned or mismatched files (recommended)
"""

import argparse
import base64
import hashlib
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

logger = logging.getLogger('nexshell.integrity')

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey,
    )
    HAS_CRYPTOGRAPHY = True
except ImportError:                                   # pragma: no cover
    HAS_CRYPTOGRAPHY = False

CONFIG_DIR = Path(os.environ.get('NEXSHELL_CONFIG_DIR')
                  or (Path.home() / '.nexshell'))
PRIVATE_KEY_PATH = Path(os.environ.get('NEXSHELL_INTEGRITY_KEY')
                        or CONFIG_DIR / 'integrity.key')
PUBLIC_KEY_PATH = Path(os.environ.get('NEXSHELL_INTEGRITY_PUB')
                       or CONFIG_DIR / 'integrity.pub')

#: Release public key shipped with the repository. Verification falls back to it
#: when no operator key is installed (CI, a fresh checkout), so a signed manifest
#: is checkable without the private key ever leaving the signing host.
TRUST_DIR = Path(__file__).resolve().parent.parent / 'trust'
TRUSTED_PUBLIC_KEY = TRUST_DIR / 'integrity.pub'

MANIFEST_NAME = '.manifest.json'
MANIFEST_VERSION = 1

MODES = ('off', 'warn', 'enforce')
DEFAULT_MODE = 'warn'


class IntegrityError(RuntimeError):
    """Raised when signing or verification cannot proceed safely."""


# ══════════════════════════════════════════════════════════════════════════════
#  Key management
# ══════════════════════════════════════════════════════════════════════════════

def _require_crypto() -> None:
    if not HAS_CRYPTOGRAPHY:
        raise IntegrityError(
            "Artifact signing requires the 'cryptography' package "
            "(pip install 'nexshell[c2]')."
        )


def _write_private(path: Path, data: bytes) -> None:
    """Write a secret key with the platform-native owner-only restriction."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    try:
        from core.fileperm import restrict
        restrict(path, 0o600)
    except Exception:
        logger.debug("could not restrict permissions on %s", path)


def generate_keypair(private_path=None, public_path=None,
                     overwrite: bool = False) -> Tuple[Path, Path]:
    """Create an Ed25519 signing key pair. Refuses to clobber an existing key."""
    _require_crypto()
    private_path = Path(private_path or PRIVATE_KEY_PATH).expanduser()
    public_path = Path(public_path or PUBLIC_KEY_PATH).expanduser()

    if private_path.exists() and not overwrite:
        raise IntegrityError(
            f"{private_path} already exists; pass overwrite=True to replace it "
            f"(existing plugin signatures become unverifiable)."
        )

    key = Ed25519PrivateKey.generate()
    private_bytes = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    _write_private(private_path, base64.b64encode(private_bytes))
    public_path.write_bytes(base64.b64encode(public_bytes))
    logger.info("Signing key generated: %s", private_path)
    return private_path, public_path


def load_private_key(private_path=None) -> 'Ed25519PrivateKey':
    _require_crypto()
    path = Path(private_path or PRIVATE_KEY_PATH).expanduser()
    if not path.exists():
        raise IntegrityError(
            f"No signing key at {path}. Run: python -m core.integrity init"
        )
    try:
        raw = base64.b64decode(path.read_bytes().strip(), validate=True)
        return Ed25519PrivateKey.from_private_bytes(raw)
    except Exception as exc:
        raise IntegrityError(f"Invalid signing key {path}: {exc}") from exc


def load_public_key(public_path=None,
                    private_path=None) -> Optional['Ed25519PublicKey']:
    """Load the public key used to verify manifests.

    Resolution order:

    1. an explicit ``public_path`` argument;
    2. ``PUBLIC_KEY_PATH`` (operator key in ``~/.nexshell``);
    3. the repository's release key in ``trust/integrity.pub``;
    4. derive it from the private key, when one is installed.

    Step 3 is what lets CI and a fresh checkout verify a signed manifest without
    ever holding the signing key.
    """
    _require_crypto()
    candidates = []
    if public_path:
        candidates.append(Path(public_path).expanduser())
    candidates.append(Path(PUBLIC_KEY_PATH).expanduser())
    candidates.append(TRUSTED_PUBLIC_KEY)

    for path in candidates:
        if not path.exists():
            continue
        try:
            raw = base64.b64decode(path.read_bytes().strip(), validate=True)
            return Ed25519PublicKey.from_public_bytes(raw)
        except Exception as exc:
            raise IntegrityError(
                f"Invalid public key {path}: {exc}"
            ) from exc
    try:
        return load_private_key(private_path).public_key()
    except IntegrityError:
        return None


# ══════════════════════════════════════════════════════════════════════════════
#  Primitives
# ══════════════════════════════════════════════════════════════════════════════

def file_digest(path, algorithm: str = 'sha256') -> str:
    """Streaming SHA-256 (default) of a file."""
    digest = hashlib.new(algorithm)
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def sign_message(private_key, message: str) -> str:
    """Base64 Ed25519 signature over a UTF-8 message."""
    return base64.b64encode(private_key.sign(message.encode())).decode()


def verify_message(public_key, message: str, signature_b64: str) -> bool:
    """True when ``signature_b64`` is a valid signature over ``message``."""
    if public_key is None:
        return False
    try:
        public_key.verify(base64.b64decode(signature_b64), message.encode())
        return True
    except (InvalidSignature, ValueError, TypeError, Exception):
        return False


def _signed_payload(relative_name: str, digest: str) -> str:
    """The exact string that gets signed — binds a name to a digest."""
    return f"{relative_name}:{digest}"


# ══════════════════════════════════════════════════════════════════════════════
#  Manifests
# ══════════════════════════════════════════════════════════════════════════════

def _iter_files(directory: Path, patterns: Iterable[str],
                recursive: bool = False) -> List[Tuple[str, Path]]:
    """Return ``(manifest_key, path)`` pairs for every matching file.

    ``recursive`` walks sub-directories and keys entries by their POSIX
    relative path (payload templates live in ``linux/``, ``windows/``, …).
    """
    found: List[Path] = []
    for pattern in patterns:
        globber = directory.rglob if recursive else directory.glob
        found.extend(sorted(globber(pattern)))

    root = directory.resolve()
    safe: List[Tuple[str, Path]] = []
    for path in found:
        if not path.is_file() or path.name.startswith('.'):
            continue
        # A symlink pointing outside the directory would let signing approve a
        # file we do not actually deliver.
        try:
            relative = path.resolve().relative_to(root)
        except ValueError:
            logger.warning("[integrity] skipping %s (outside %s)", path, root)
            continue
        key = relative.as_posix() if recursive else path.name
        safe.append((key, path))
    return safe


def build_manifest(directory, patterns: Iterable[str] = ('*.py',),
                   private_key=None, recursive: bool = False) -> Dict:
    """Hash (and, when a key is given, sign) every matching file."""
    directory = Path(directory)
    if not directory.is_dir():
        raise IntegrityError(f"Not a directory: {directory}")

    entries: Dict[str, Dict[str, str]] = {}
    for key, path in _iter_files(directory, patterns, recursive):
        digest = file_digest(path)
        entry = {'sha256': digest}
        if private_key is not None:
            entry['signature'] = sign_message(
                private_key, _signed_payload(key, digest)
            )
        entries[key] = entry

    return {
        'version':   MANIFEST_VERSION,
        'algorithm': 'sha256',
        'signature': 'ed25519' if private_key is not None else 'none',
        'created':   datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'files':     entries,
    }


def write_manifest(directory, manifest: Dict,
                   filename: str = MANIFEST_NAME) -> Path:
    path = Path(directory) / filename
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True),
                    encoding='utf-8')
    logger.info("[integrity] manifest written: %s (%d files)",
                path, len(manifest.get('files', {})))
    return path


def load_manifest(directory, filename: str = MANIFEST_NAME) -> Optional[Dict]:
    path = Path(directory) / filename
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise IntegrityError(f"Unreadable manifest {path}: {exc}") from exc
    if not isinstance(data, dict) or 'files' not in data:
        raise IntegrityError(f"Malformed manifest {path}")
    if data.get('version') != MANIFEST_VERSION:
        raise IntegrityError(
            f"Unsupported manifest version {data.get('version')} in {path}"
        )
    return data


class VerificationResult:
    """Outcome of verifying one file against a manifest."""

    __slots__ = ('name', 'status', 'detail', 'digest')

    OK = 'ok'
    UNSIGNED = 'unsigned'
    MISSING = 'missing'
    MISMATCH = 'mismatch'
    BAD_SIGNATURE = 'bad-signature'

    def __init__(self, name: str, status: str, detail: str = '',
                 digest: str = ''):
        self.name = name
        self.status = status
        self.detail = detail
        self.digest = digest

    @property
    def trusted(self) -> bool:
        return self.status == self.OK

    def __repr__(self) -> str:
        return f"VerificationResult({self.name!r}, {self.status!r})"

    def as_dict(self) -> Dict[str, str]:
        return {'file': self.name, 'status': self.status,
                'detail': self.detail, 'sha256': self.digest}


def verify_file(path, manifest: Optional[Dict],
                public_key=None, key: Optional[str] = None) -> VerificationResult:
    """Verify a single file: digest always, signature when the manifest has one."""
    path = Path(path)
    key = key or path.name
    try:
        digest = file_digest(path)
    except OSError as exc:
        return VerificationResult(key, VerificationResult.MISSING, str(exc))

    if manifest is None:
        return VerificationResult(key, VerificationResult.UNSIGNED,
                                  'no manifest', digest)

    entry = (manifest.get('files') or {}).get(key)
    if not isinstance(entry, dict):
        return VerificationResult(key, VerificationResult.UNSIGNED,
                                  'not listed in manifest', digest)

    expected = str(entry.get('sha256') or '')
    if not expected or expected != digest:
        return VerificationResult(
            key, VerificationResult.MISMATCH,
            f"expected {expected[:12]}…, found {digest[:12]}…", digest,
        )

    signature = entry.get('signature')
    if not signature:
        # Digest-only manifest: detects accidental edits, not a deliberate one.
        return VerificationResult(key, VerificationResult.OK,
                                  'digest only (unsigned)', digest)

    if not verify_message(public_key, _signed_payload(key, digest), signature):
        return VerificationResult(
            key, VerificationResult.BAD_SIGNATURE,
            'signature does not match the operator key', digest,
        )
    return VerificationResult(key, VerificationResult.OK, '', digest)


def verify_directory(directory, patterns: Iterable[str] = ('*.py',),
                     public_key=None,
                     manifest: Optional[Dict] = None,
                     recursive: bool = False) -> List[VerificationResult]:
    directory = Path(directory)
    manifest = manifest if manifest is not None else load_manifest(directory)
    return [verify_file(path, manifest, public_key, key)
            for key, path in _iter_files(directory, patterns, recursive)]


# ══════════════════════════════════════════════════════════════════════════════
#  Policy helper
# ══════════════════════════════════════════════════════════════════════════════

def resolve_mode(value: Optional[str] = None,
                 env_var: str = 'NEXSHELL_PLUGIN_INTEGRITY') -> str:
    """Resolve the enforcement mode from an explicit value, env, or default."""
    candidate = (value or os.environ.get(env_var, '') or DEFAULT_MODE).strip().lower()
    if candidate not in MODES:
        logger.warning("[integrity] unknown mode %r; falling back to %r",
                       candidate, DEFAULT_MODE)
        return DEFAULT_MODE
    return candidate


# ══════════════════════════════════════════════════════════════════════════════
#  CLI
# ══════════════════════════════════════════════════════════════════════════════

def _parse_patterns(raw: str) -> Tuple[str, ...]:
    return tuple(part.strip() for part in raw.split(',') if part.strip())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog='python -m core.integrity',
        description='Sign and verify NexShell artifacts (plugins, payloads).',
    )
    sub = parser.add_subparsers(dest='command', required=True)

    init = sub.add_parser('init', help='generate the operator signing key pair')
    init.add_argument('--force', action='store_true',
                      help='replace an existing key (invalidates signatures)')

    sign = sub.add_parser('sign', help='write a signed manifest for a directory')
    sign.add_argument('directory')
    sign.add_argument('--patterns', default='*.py',
                      help='comma-separated globs (default: *.py)')
    sign.add_argument('--key', default=None, help='private key path')
    sign.add_argument('--unsigned', action='store_true',
                      help='write a digest-only manifest (no key required)')
    sign.add_argument('--recursive', action='store_true',
                      help='walk sub-directories, keyed by relative path')
    sign.add_argument('--output', default=MANIFEST_NAME,
                      help=f'manifest filename (default: {MANIFEST_NAME})')

    verify = sub.add_parser('verify', help='verify a directory against its manifest')
    verify.add_argument('directory')
    verify.add_argument('--patterns', default='*.py')
    verify.add_argument('--key', default=None, help='public key path')
    verify.add_argument('--recursive', action='store_true')
    verify.add_argument('--manifest', default=MANIFEST_NAME)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format='%(message)s')

    if args.command == 'init':
        private_path, public_path = generate_keypair(overwrite=args.force)
        print(f"private key: {private_path}")
        print(f"public key:  {public_path}")
        print("Keep the private key off the C2 host when possible.")
        return 0

    if args.command == 'sign':
        key = None if args.unsigned else load_private_key(args.key)
        manifest = build_manifest(args.directory,
                                  _parse_patterns(args.patterns), key,
                                  recursive=args.recursive)
        path = write_manifest(args.directory, manifest, args.output)
        print(f"signed {len(manifest['files'])} file(s) -> {path}")
        return 0

    if args.command == 'verify':
        try:
            manifest = load_manifest(args.directory, args.manifest)
        except IntegrityError as exc:
            print(f"error: {exc}")
            return 2
        results = verify_directory(args.directory,
                                   _parse_patterns(args.patterns),
                                   load_public_key(args.key),
                                   manifest=manifest,
                                   recursive=args.recursive)
        bad = 0
        for result in results:
            if result.status == VerificationResult.OK:
                continue
            bad += 1
            print(f"{result.status.upper():14} {result.name}  {result.detail}")
        print(f"{len(results)} file(s) checked, {bad} problem(s)")
        return 0 if bad == 0 else 1

    return 2


if __name__ == '__main__':
    raise SystemExit(main())
