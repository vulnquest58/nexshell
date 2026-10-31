#!/usr/bin/env python3
"""
NexShell v3 — C2 Configuration  (c2/config.py)
Centralized configuration for the C2 backend server.
"""

import os
import json
import secrets
import logging
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List

logger = logging.getLogger('nexshell.c2.config')


# ─── Default paths ────────────────────────────────────────────────────────────
# NEXSHELL_CONFIG_DIR keeps a test run (or a side-by-side deployment) out of the
# operator's profile. Without it, a unit test that generated an API key rewrote
# the real ~/.nexshell/c2_config.json and left db_path pointing at a temp dir
# that was deleted when the test finished.
def config_root() -> Path:
    override = os.environ.get('NEXSHELL_CONFIG_DIR')
    return Path(override) if override else Path.home() / '.nexshell'


#: Policy choices persisted by the settings page (see ``c2.api.settings``).
#: ``_apply_policy_overrides`` pushes them into the environment at import time so
#: every policy reader (integrity, at-rest, scope, claims) sees them without
#: needing the operator to export anything.
POLICY_OVERRIDES: dict = {}


def _apply_policy_overrides() -> None:
    """Load persisted policy choices and apply them unless the env pins them."""
    global POLICY_OVERRIDES
    if not CONFIG_FILE.exists():
        return
    try:
        data = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))
    except Exception:
        return
    overrides = data.get('policy_overrides') or {}
    if not isinstance(overrides, dict):
        return
    POLICY_OVERRIDES = dict(overrides)

    env_map = {
        'plugin_integrity':  'NEXSHELL_PLUGIN_INTEGRITY',
        'payload_integrity': 'NEXSHELL_PAYLOAD_INTEGRITY',
        'atrest_policy':     'NEXSHELL_ATREST',
        'scope_enforce':     'NEXSHELL_SCOPE_ENFORCE',
        'claim_enforce':     'NEXSHELL_CLAIM_ENFORCE',
        'agent_key_strict':  'NEXSHELL_AGENT_KEY_STRICT',
    }
    for key, env_name in env_map.items():
        if key not in POLICY_OVERRIDES:
            continue
        if str(os.environ.get(env_name, '') or '').strip():
            continue                      # an explicit env value always wins
        value = POLICY_OVERRIDES[key]
        os.environ[env_name] = ('1' if value is True else
                                '0' if value is False else str(value))


CONFIG_DIR  = config_root()
CONFIG_FILE = CONFIG_DIR / 'c2_config.json'
VAULT_KEY   = CONFIG_DIR / 'vault.key'

_apply_policy_overrides()

# Loopback-only defaults. Operators who need remote access must opt in
# explicitly (env var or config) and should front the API with TLS.
DEFAULT_ORIGINS = [
    'http://127.0.0.1:8000',
    'http://localhost:8000',
    'http://127.0.0.1:8888',
    'http://localhost:8888',
]


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ('1', 'true', 'yes', 'on')


def _env_list(name: str) -> List[str]:
    raw = os.environ.get(name, '')
    return [item.strip() for item in raw.split(',') if item.strip()]


def _secure_chmod(path: Path, mode: int):
    """Restrict a *file* to the current user (POSIX mode or Windows DACL).

    Directories are intentionally not touched: removing inheritance on
    ``~/.nexshell`` once left the operator unable to read their own database.
    """
    try:
        from core.fileperm import restrict
        restrict(path, mode)
    except Exception:            # never block startup on a permission error
        pass


# ══════════════════════════════════════════════════════════════════════════════
#  C2Config
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class C2Config:
    """All configurable parameters for the NexShell C2 server."""

    # Server
    host: str           = '127.0.0.1'
    port: int           = 8000
    debug: bool         = False
    reload: bool        = False

    # Security
    secret_key: str     = field(default_factory=lambda: secrets.token_hex(32))
    jwt_expire_hours: int = 12
    api_keys: List[str] = field(default_factory=list)
    allowed_origins: List[str] = field(default_factory=lambda: list(DEFAULT_ORIGINS))
    agent_key: str      = field(default_factory=lambda: secrets.token_urlsafe(32))

    # Database
    db_path: str        = field(
        default_factory=lambda: str(config_root() / 'nexshell.db'))

    # Vault
    vault_key_path: str = str(VAULT_KEY)

    # Logging
    log_level: str      = 'INFO'
    log_file: str       = str(CONFIG_DIR / 'c2_server.log')

    # Beaconing defaults (applied to new agents)
    default_sleep: int  = 10      # seconds
    default_jitter: int = 20      # percent

    # Web dashboard (legacy v2 compatibility)
    dashboard_port: int = 8888

    # Default port used when a listener is created with no explicit port
    default_listener_port: int = 4444

    # ── Upstream proxy ───────────────────────────────────────────────────────
    # Applied to outbound requests the C2 makes (updates, verification probes,
    # webhook/test calls). Never applied to implant traffic, which has its own
    # transport. The password is stored in the config file and never returned
    # by the API — only a fingerprint is.
    proxy_enabled: bool = False
    proxy_type: str = 'http'          # http | https | socks5
    proxy_host: str = ''
    proxy_port: int = 8080
    proxy_username: str = ''
    proxy_password: str = ''
    proxy_no_proxy: str = 'localhost,127.0.0.1,::1'

    # ── Persistence ──────────────────────────────────────────────────────────

    def __post_init__(self):
        #: True only when this instance came from ``C2Config.load()``. An
        #: instance built in memory (tests, embedding, ``--host/--port``
        #: overrides) must never overwrite the operator's on-disk config.
        self._loaded_from_disk = False
        self._apply_env()
        self.validate()

    def _apply_env(self):
        """Apply environment overrides for headless / container deployments."""
        self.host = os.environ.get('NEXSHELL_C2_HOST', self.host)
        if os.environ.get('NEXSHELL_C2_PORT'):
            self.port = int(os.environ['NEXSHELL_C2_PORT'])
        self.debug = _env_bool('NEXSHELL_C2_DEBUG', self.debug)

        secret = os.environ.get('NEXSHELL_SECRET_KEY', '')
        if secret:
            self.secret_key = secret

        agent_key = os.environ.get('NEXSHELL_AGENT_KEY', '')
        if agent_key:
            self.agent_key = agent_key

        db_path = os.environ.get('NEXSHELL_DB_PATH', '')
        if db_path:
            self.db_path = db_path

        env_keys = _env_list('NEXSHELL_API_KEYS')
        if env_keys:
            self.api_keys = env_keys

        env_origins = _env_list('NEXSHELL_ALLOWED_ORIGINS')
        if env_origins:
            self.allowed_origins = env_origins

        self.log_level = os.environ.get('NEXSHELL_LOG_LEVEL', self.log_level).upper()

    def validate(self):
        """Fail fast on invalid security-relevant configuration."""
        if not (1 <= int(self.port) <= 65535):
            raise ValueError(f"Invalid C2 port: {self.port}")
        if self.jwt_expire_hours <= 0:
            raise ValueError("jwt_expire_hours must be greater than zero")
        if not self.host.strip():
            raise ValueError("C2 host must not be empty")
        if self.log_level not in ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'):
            raise ValueError(f"Invalid log level: {self.log_level}")
        if self.allowed_origins and any(not o for o in self.allowed_origins):
            raise ValueError("allowed_origins contains an empty entry")
        if len(self.agent_key) < 16:
            raise ValueError(
                "agent_key must be at least 16 characters; generate one with "
                "`python -c \"import secrets; print(secrets.token_urlsafe(32))\"`"
            )
        self.validate_proxy()

    def validate_proxy(self):
        """Validate the upstream proxy block only when it is enabled."""
        if not self.proxy_enabled:
            return
        if self.proxy_type not in ('http', 'https', 'socks5'):
            raise ValueError("proxy_type must be http, https or socks5")
        if not str(self.proxy_host).strip():
            raise ValueError("proxy_host is required when the proxy is enabled")
        if not (1 <= int(self.proxy_port) <= 65535):
            raise ValueError("proxy_port must be 1-65535")
        if len(str(self.proxy_password or '')) > 200:
            raise ValueError("proxy_password is too long (max 200 characters)")

    def proxy_url(self, redact: bool = True) -> str:
        """Assemble the proxy URL. Credentials are redacted by default."""
        if not self.proxy_enabled or not self.proxy_host:
            return ''
        auth = ''
        if self.proxy_username:
            shown = '***' if redact else (self.proxy_password or '')
            secret = f":{shown}" if self.proxy_password else ''
            auth = f"{self.proxy_username}{secret}@"
        return f"{self.proxy_type}://{auth}{self.proxy_host}:{self.proxy_port}"

    def proxy_env(self) -> dict:
        """Environment variables for libraries that honour the proxy contract."""
        if not self.proxy_enabled or not self.proxy_host:
            return {}
        url = self.proxy_url(redact=False)
        env = {'HTTP_PROXY': url, 'HTTPS_PROXY': url, 'http_proxy': url,
               'https_proxy': url}
        if self.proxy_no_proxy:
            env['NO_PROXY'] = self.proxy_no_proxy
            env['no_proxy'] = self.proxy_no_proxy
        return env

    @classmethod
    def load(cls) -> 'C2Config':
        """Load config from file, create defaults if missing."""
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)

        if CONFIG_FILE.exists():
            try:
                with open(CONFIG_FILE, encoding='utf-8') as f:
                    data = json.load(f)
                if not data.get('agent_key'):
                    data.pop('agent_key', None)
                cfg = cls(**{k: v for k, v in data.items()
                             if k in cls.__dataclass_fields__})
                cfg._loaded_from_disk = True
                _secure_chmod(CONFIG_FILE, 0o600)
                if not data.get('agent_key'):
                    cfg.save()
                return cfg
            except Exception as exc:
                raise RuntimeError(
                    f"Invalid C2 configuration at {CONFIG_FILE}: {exc}"
                ) from exc

        cfg = cls()
        cfg._loaded_from_disk = True      # it is about to be the on-disk state
        cfg.save()
        return cfg

    def save(self):
        """Persist config atomically with restrictive file permissions."""
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        tmp_path = CONFIG_FILE.with_name(f'.{CONFIG_FILE.name}.tmp')
        with open(tmp_path, 'w', encoding='utf-8') as f:
            json.dump(asdict(self), f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        # Restrict the temporary file before the replace so the final file never
        # exists with inherited (permissive) permissions.
        _secure_chmod(tmp_path, 0o600)
        os.replace(tmp_path, CONFIG_FILE)

    def to_dict(self) -> dict:
        d = asdict(self)
        # Redact sensitive fields
        d['secret_key'] = '***'
        d['agent_key']  = '***' if self.agent_key else ''
        d['proxy_password'] = '***' if self.proxy_password else ''
        d['api_keys']   = [
            f"***{key[-4:]}" if len(key) >= 4 else '***'
            for key in d['api_keys']
        ]
        return d

    # ── Helpers ──────────────────────────────────────────────────────────────

    def add_api_key(self) -> str:
        """Generate and store a new API key.

        The key is always added to the in-memory config; the on-disk file is
        only rewritten when this instance was loaded from it. Without that
        rule, an application built from an explicit ``C2Config`` (a test, an
        embedded deployment) would clobber the operator's real config and leave
        ``db_path`` pointing at someone else's database.
        """
        key = f"nxsh_{secrets.token_hex(24)}"
        self.api_keys.append(key)
        if self._loaded_from_disk:
            self.save()
        return key

    @property
    def is_loopback(self) -> bool:
        return self.host in ('127.0.0.1', 'localhost', '::1')

    @property
    def display_host(self) -> str:
        """Host suitable for copy-paste URLs."""
        return '127.0.0.1' if self.host in ('0.0.0.0', '::') else self.host

    @property
    def server_url(self) -> str:
        return f"http://{self.display_host}:{self.port}"

    @property
    def ws_url(self) -> str:
        return f"ws://{self.display_host}:{self.port}/ws"

    def security_warnings(self) -> List[str]:
        """Human-readable warnings for unsafe deployment choices."""
        warnings = []
        if not self.is_loopback:
            warnings.append(
                f"C2 API is bound to {self.host}; use a TLS reverse proxy and "
                "restrict access to trusted networks"
            )
        if '*' in self.allowed_origins:
            warnings.append(
                "CORS allows every origin; set NEXSHELL_ALLOWED_ORIGINS to "
                "explicit operator origins"
            )
        if not self.agent_key:
            warnings.append(
                "No NEXSHELL_AGENT_KEY configured; any host that can reach the "
                "beacon endpoint can register an agent"
            )
        if self.debug:
            warnings.append("Debug mode is enabled; API docs are exposed")
        return warnings
