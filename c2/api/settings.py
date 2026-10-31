#!/usr/bin/env python3
"""
NexShell v3 — Settings API  (c2/api/settings.py)

One surface for every operator-tunable knob, with the three things a real
deployment needs and most settings pages omit:

1. **Provenance** — where the effective value came from: the config file, an
   environment variable, or the built-in default. An environment override is
   read-only here on purpose; editing the file would be silently ignored at the
   next start, which is exactly the trap this field prevents.
2. **Restart semantics** — ``restart_required`` marks values the running process
   has already baked in (bind address, JWT secret). Everything else is applied
   live and says so.
3. **Validation** — bounds and enums are enforced server-side, not just in the
   form, so a direct API call cannot push an invalid value.

Secrets are never returned. They expose a fingerprint and an explicit rotate
action instead.
"""

import logging
import os
import re
from dataclasses import asdict
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from c2.auth import PasswordHasher, require_admin, require_operator
from c2.config import C2Config

logger = logging.getLogger('nexshell.c2.settings')

router = APIRouter(prefix="/settings", tags=["settings"],
                   dependencies=[Depends(require_admin)])

#: Environment variables that pin a policy. When one is set it wins over the
#: config file, so the UI reports the setting as environment-controlled.
POLICY_ENV = {
    'plugin_integrity':   'NEXSHELL_PLUGIN_INTEGRITY',
    'payload_integrity':  'NEXSHELL_PAYLOAD_INTEGRITY',
    'atrest_policy':      'NEXSHELL_ATREST',
    'scope_enforce':      'NEXSHELL_SCOPE_ENFORCE',
    'claim_enforce':      'NEXSHELL_CLAIM_ENFORCE',
    'agent_key_strict':   'NEXSHELL_AGENT_KEY_STRICT',
}

SECTIONS = (
    ('server',    'Server',            'Bind address, logging and runtime mode'),
    ('ports',     'Ports',             'Every port the platform binds or defaults to'),
    ('security',  'Authentication',    'Session lifetime, operator keys and fleet trust'),
    ('integrity', 'Artifact integrity', 'Whether unsigned plugins and payloads may load'),
    ('data',      'Data protection',   'Encryption at rest for harvested material'),
    ('beacon',    'Beacon defaults',   'Cadence applied to newly enrolled implants'),
    ('scope',     'Engagement control', 'Scope enforcement and multi-operator deconfliction'),
    ('proxy',     'Upstream proxy',    'Optional egress proxy for outbound requests'),
    ('secrets',   'Secrets & keys',    'Rotate the values that sign sessions and enrol implants'),
)


def _db(request: Request):
    return request.app.state.nex_db


def _cfg(request: Request) -> C2Config:
    return request.app.state.config


def _env(name: str) -> str:
    return str(os.environ.get(name, '') or '').strip()


def _is_env_set(name: str) -> bool:
    return bool(_env(name))


def _truthy(value) -> bool:
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def _policy(key: str):
    """Effective value of an env-driven policy, honouring config overrides."""
    from c2 import config as cfg_module
    env_name = POLICY_ENV[key]
    if _is_env_set(env_name):
        return _env(env_name).lower(), 'env'
    overrides = getattr(cfg_module, 'POLICY_OVERRIDES', {}) or {}
    if key in overrides:
        return str(overrides[key]), 'config'
    return '', 'default'


def _fingerprint(value: str) -> str:
    import hashlib
    if not value:
        return ''
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def _mask(value: str) -> str:
    if not value:
        return ''
    return value[:6] + '…' + value[-2:] if len(value) > 10 else '•' * len(value)


# ══════════════════════════════════════════════════════════════════════════════
#  Descriptors
# ══════════════════════════════════════════════════════════════════════════════

def _field(key: str, label: str, section: str, kind: str, value: Any,
           *, default: Any = None, source: str = 'config', env_var: str = '',
           restart: bool = False, help_text: str = '', options=None,
           minimum=None, maximum=None, step=None, read_only: bool = False,
           unit: str = '') -> Dict[str, Any]:
    return {
        'key': key, 'label': label, 'section': section, 'type': kind,
        'value': value, 'default': default, 'source': source,
        'env_var': env_var, 'restart_required': restart,
        'help': help_text, 'options': options or [],
        'min': minimum, 'max': maximum, 'step': step,
        'read_only': read_only, 'unit': unit,
    }


def _config_fields(cfg: C2Config) -> List[Dict[str, Any]]:
    """The file-backed settings, with provenance resolved per field."""
    env_map = {
        'host': 'NEXSHELL_C2_HOST',
        'port': 'NEXSHELL_C2_PORT',
        'debug': 'NEXSHELL_C2_DEBUG',
        'log_level': 'NEXSHELL_LOG_LEVEL',
        'db_path': 'NEXSHELL_DB_PATH',
        'agent_key': 'NEXSHELL_AGENT_KEY',
        'secret_key': 'NEXSHELL_SECRET_KEY',
    }
    defaults = C2Config.__dataclass_fields__

    def default_of(name):
        field_def = defaults[name]
        if field_def.default_factory is not None:      # type: ignore[misc]
            try:
                return field_def.default_factory()
            except Exception:
                return None
        return field_def.default

    def entry(name, **kwargs):
        env_var = env_map.get(name, '')
        source = 'env' if env_var and _is_env_set(env_var) else 'config'
        return _field(
            name, kwargs.pop('label'), kwargs.pop('section'),
            kwargs.pop('kind'), getattr(cfg, name),
            default=default_of(name), source=source, env_var=env_var,
            read_only=source == 'env', **kwargs,
        )

    rows = [
        entry('host', label='Bind address', section='server', kind='str',
              restart=True,
              help_text='Loopback keeps the API local. Exposing it requires a '
                        'TLS reverse proxy.'),
        entry('debug', label='Debug mode', section='server', kind='bool',
              restart=True,
              help_text='Enables API docs and verbose logging.'),
        entry('log_level', label='Log level', section='server', kind='enum',
              options=['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']),
        entry('db_path', label='Database path', section='server', kind='str',
              restart=True,
              help_text='SQLite file holding targets, loot and the audit chain.'),
        # ── Ports ──────────────────────────────────────────────────────────
        entry('port', label='C2 API port', section='ports', kind='port',
              restart=True, minimum=1, maximum=65535,
              help_text='FastAPI listener for the dashboard and REST API.'),
        entry('dashboard_port', label='Legacy dashboard port', section='ports',
              kind='port', restart=True, minimum=1, maximum=65535,
              help_text='v2 compatibility port; unused by the v3 control plane.'),
        entry('default_listener_port', label='Default listener port',
              section='ports', kind='port', restart=False, minimum=1,
              maximum=65535,
              help_text='Used when a listener is created without an explicit '
                        'port.'),
        entry('jwt_expire_hours', label='Session lifetime', section='security',
              kind='int', minimum=1, maximum=168, unit='hours',
              help_text='Tokens issued after this change use the new value.'),
        entry('default_sleep', label='Default beacon sleep', section='beacon',
              kind='int', minimum=1, maximum=86400, unit='seconds',
              help_text='Applied to implants that do not report their own.'),
        entry('default_jitter', label='Default beacon jitter', section='beacon',
              kind='int', minimum=0, maximum=100, unit='%'),
        # ── Proxy ─────────────────────────────────────────────��────────────
        entry('proxy_enabled', label='Use an upstream proxy', section='proxy',
              kind='bool',
              help_text='Applies to outbound requests made by the C2 itself. '
                        'Implant transports are unaffected.'),
        entry('proxy_type', label='Proxy protocol', section='proxy', kind='enum',
              options=['http', 'https', 'socks5']),
        entry('proxy_host', label='Proxy host', section='proxy', kind='str',
              help_text='Hostname or IP of the proxy. Required when enabled.'),
        entry('proxy_port', label='Proxy port', section='proxy', kind='port',
              minimum=1, maximum=65535),
        entry('proxy_username', label='Proxy username', section='proxy',
              kind='str', help_text='Leave empty for an unauthenticated proxy.'),
        entry('proxy_no_proxy', label='Bypass list', section='proxy', kind='str',
              help_text='Comma-separated hosts that skip the proxy.'),
    ]
    return rows


def _policy_field(key, label, section, kind, options, help_text,
                  restart=False) -> Dict[str, Any]:
    value, source = _policy(key)
    if kind == 'bool':
        enabled = _truthy(value)
        value = enabled
        default = False
    else:
        default = options[0] if options else ''
    return _field(
        key, label, section, kind, value,
        default=default, source=source,
        env_var=POLICY_ENV[key], read_only=source == 'env',
        options=options or [], help_text=help_text, restart=restart,
    )


def _secret_rows(cfg: C2Config) -> List[Dict[str, Any]]:
    # The proxy password row is always present: the "Test proxy" control lives
    # next to it, and an operator must be able to test a proxy *before*
    # enabling it. The row shows a fingerprint, never the secret.
    proxy_row = _field(
        'proxy_password', 'Proxy password', 'proxy', 'password',
        _fingerprint(cfg.proxy_password) if cfg.proxy_password else 'not set',
        default='', source='config', restart=False,
        help_text='Stored in the config file (owner-only ACL) and never returned. '
                  'Leave blank to keep the current value.',
    )
    return [
        _field('secret_key', 'JWT signing key', 'secrets', 'secret',
               _fingerprint(cfg.secret_key),
               default='', source='env' if _is_env_set('NEXSHELL_SECRET_KEY')
               else 'config', env_var='NEXSHELL_SECRET_KEY', restart=True,
               read_only=_is_env_set('NEXSHELL_SECRET_KEY'),
               help_text='Signs operator sessions. Rotating it invalidates every '
                         'issued token.'),
        _field('agent_key', 'Beacon root key', 'secrets', 'secret',
               _fingerprint(cfg.agent_key),
               default='', source='env' if _is_env_set('NEXSHELL_AGENT_KEY')
               else 'config', env_var='NEXSHELL_AGENT_KEY', restart=True,
               read_only=_is_env_set('NEXSHELL_AGENT_KEY'),
               help_text='Derives one key per implant. Rotating it invalidates '
                         'the whole fleet.'),
        _field('api_keys', 'API keys', 'secrets', 'secret_list',
               [_fingerprint(key) for key in (cfg.api_keys or [])],
               default=[], source='env' if _is_env_set('NEXSHELL_API_KEYS')
               else 'config', env_var='NEXSHELL_API_KEYS',
               read_only=_is_env_set('NEXSHELL_API_KEYS'),
               help_text='Bearer keys for automation. Issued keys are shown once.'),
    ] + [proxy_row]


def describe_settings(request: Request) -> Dict[str, Any]:
    """Full settings document: sections, fields, provenance and live state."""
    cfg = _cfg(request)
    fields = _config_fields(cfg) + [
        _policy_field('plugin_integrity', 'Plugin signing', 'integrity', 'enum',
                      ['off', 'warn', 'enforce'],
                      'enforce refuses plugins that do not match the signed manifest.'),
        _policy_field('payload_integrity', 'Payload signing', 'integrity', 'enum',
                      ['off', 'warn', 'enforce'],
                      'enforce refuses to render a template that fails verification.'),
        _policy_field('atrest_policy', 'Encryption at rest', 'data', 'enum',
                      ['off', 'sensitive', 'all'],
                      'sensitive seals credential-class loot and every evidence '
                      'preview.'),
        _policy_field('scope_enforce', 'Scope enforcement', 'scope', 'enum',
                      ['off', 'warn', 'enforce'],
                      'enforce blocks tasking a host outside the engagement scope.'),
        _policy_field('claim_enforce', 'Claim enforcement', 'scope', 'bool', [],
                      'On: a claim owned by another operator blocks tasking. '
                      'Off: conflicts are audited only.'),
        _policy_field('agent_key_strict', 'Per-agent keys only', 'security',
                      'bool', [],
                      'On: the shared root key is refused and every implant must '
                      'use its derived key.'),
    ] + _secret_rows(cfg)

    sections = []
    for key, title, description in SECTIONS:
        section_fields = [f for f in fields if f['section'] == key]
        if not section_fields:
            continue
        sections.append({
            'id': key, 'title': title, 'description': description,
            'fields': section_fields,
            'dirty_count': 0,
        })

    from c2 import claims as claims_mod
    from c2 import scope as scope_mod
    db = _db(request)
    return {
        'sections': sections,
        'runtime': {
            'host': cfg.host,
            'port': cfg.port,
            'debug': cfg.debug,
            'loopback': bool(getattr(cfg, 'is_loopback', True)),
            'config_file': str(request.app.state.config.__dict__.get(
                '_config_file', '')) or None,
            'claims_enforced': claims_mod.enforce_enabled(),
            'scope': scope_mod.describe(db),
            'proxy': {
                'enabled': bool(cfg.proxy_enabled),
                'type': cfg.proxy_type,
                'host': cfg.proxy_host,
                'port': cfg.proxy_port,
                'url': cfg.proxy_url(redact=True),
                'authenticated': bool(cfg.proxy_username),
            },
        },
        'operators': request.app.state.nex_db.list_operators()
        if request.app.state.nex_db else [],
    }


# ══════════════════════════════════════════════════════════════════════════════
#  Routes
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/")
async def get_settings(request: Request):
    """Every setting with its effective value, provenance and restart flag."""
    return describe_settings(request)


class SettingsPatch(BaseModel):
    values: Dict[str, Any] = Field(default_factory=dict)


VALIDATORS = {
    'host':        lambda v: (isinstance(v, str) and bool(v.strip()),
                              'host must be a non-empty string'),
    'port':        lambda v: (isinstance(v, int) and 1 <= v <= 65535,
                              'port must be 1-65535'),
    'dashboard_port': lambda v: (isinstance(v, int) and 1 <= v <= 65535,
                                 'dashboard_port must be 1-65535'),
    'default_listener_port': lambda v: (isinstance(v, int) and 1 <= v <= 65535,
                                        'default_listener_port must be 1-65535'),
    'proxy_port':  lambda v: (isinstance(v, int) and 1 <= v <= 65535,
                              'proxy_port must be 1-65535'),
    'debug':       lambda v: (isinstance(v, bool), 'debug must be a boolean'),
    'log_level':   lambda v: (str(v).upper() in
                              ('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'),
                              'log_level must be DEBUG/INFO/WARNING/ERROR/CRITICAL'),
    'db_path':     lambda v: (isinstance(v, str) and bool(v.strip()),
                              'db_path must be a non-empty string'),
    'jwt_expire_hours': lambda v: (isinstance(v, int) and 1 <= v <= 168,
                                   'jwt_expire_hours must be 1-168'),
    'default_sleep': lambda v: (isinstance(v, int) and 1 <= v <= 86400,
                                'default_sleep must be 1-86400'),
    'default_jitter': lambda v: (isinstance(v, int) and 0 <= v <= 100,
                                 'default_jitter must be 0-100'),
    'proxy_enabled': lambda v: (isinstance(v, bool),
                                'proxy_enabled must be a boolean'),
    'proxy_type':  lambda v: (str(v).lower() in ('http', 'https', 'socks5'),
                              'proxy_type must be http, https or socks5'),
    'proxy_host':  lambda v: (isinstance(v, str) and
                              bool(re.fullmatch(r'[A-Za-z0-9.\-:]{1,253}',
                                                str(v).strip() or '-')),
                              'proxy_host must be a hostname or IP address'),
    'proxy_username': lambda v: (isinstance(v, str) and len(str(v)) <= 128,
                                 'proxy_username is too long (max 128)'),
    'proxy_password': lambda v: (isinstance(v, str) and len(str(v)) <= 200,
                                 'proxy_password is too long (max 200)'),
    'proxy_no_proxy': lambda v: (isinstance(v, str) and len(str(v)) <= 500,
                                 'proxy_no_proxy is too long (max 500)'),
}

POLICY_CHOICES = {
    'plugin_integrity':  ['off', 'warn', 'enforce'],
    'payload_integrity': ['off', 'warn', 'enforce'],
    'atrest_policy':     ['off', 'sensitive', 'all'],
    'scope_enforce':     ['off', 'warn', 'enforce'],
    'claim_enforce':     [True, False],
    'agent_key_strict':  [True, False],
}

#: Values the running process has already used; changing them needs a restart.
RESTART_ONLY = ('host', 'port', 'debug', 'db_path', 'dashboard_port')

#: Password policy for operator accounts (checked server-side).
MIN_PASSWORD = 12


@router.put("/")
async def update_settings(body: SettingsPatch, request: Request,
                          actor: dict = Depends(require_admin)):
    """Apply a settings patch.

    Config-file values are written to ``c2_config.json``. Policy values are
    applied to the process immediately and persisted as overrides, so a restart
    keeps them without needing the environment.
    """
    from c2 import config as cfg_module

    cfg = _cfg(request)
    applied, rejected, restart_needed = [], [], []

    unknown = sorted(set(body.values) - set(VALIDATORS) - set(POLICY_CHOICES))
    if unknown:
        raise HTTPException(400, f"Unknown settings: {', '.join(unknown)}")

    for key, raw in body.values.items():
        # ── env-pinned policy ────────────────────────────────────────────────
        if key in POLICY_ENV and _is_env_set(POLICY_ENV[key]):
            rejected.append({'key': key, 'reason':
                             f"pinned by {POLICY_ENV[key]} in the environment"})
            continue

        # ── proxy password: empty means "keep the current value" ─────────────
        if key == 'proxy_password':
            value = str(raw or '')
            if value == '':
                applied.append(key)
                continue
            ok, message = VALIDATORS['proxy_password'](value)
            if not ok:
                rejected.append({'key': key, 'reason': message})
                continue
            cfg.proxy_password = value
            applied.append(key)
            continue

        # ── policy values ────────────────────────────────────────────────────
        if key in POLICY_CHOICES:
            choices = POLICY_CHOICES[key]
            if choices and isinstance(choices[0], bool):
                value = bool(raw)
            else:
                value = str(raw).strip().lower()
                if value not in choices:
                    rejected.append({'key': key,
                                     'reason': f'must be one of {choices}'})
                    continue
            os.environ[POLICY_ENV[key]] = ('1' if value is True else
                                           '0' if value is False else value)
            overrides = dict(getattr(cfg_module, 'POLICY_OVERRIDES', {}) or {})
            overrides[key] = value
            cfg_module.POLICY_OVERRIDES = overrides
            applied.append(key)
            continue

        # ── config-file values ───────────────────────────────────────────────
        validator = VALIDATORS.get(key)
        if validator is None:
            rejected.append({'key': key, 'reason': 'not editable'})
            continue
        ok, message = validator(raw)
        if not ok:
            rejected.append({'key': key, 'reason': message})
            continue

        value = str(raw).upper() if key == 'log_level' else raw
        if key in RESTART_ONLY and getattr(cfg, key, None) != value:
            restart_needed.append(key)
        setattr(cfg, key, value)
        applied.append(key)

    # Cross-field proxy validation: enabling without a host is a misconfig.
    if 'proxy_enabled' in applied and cfg.proxy_enabled:
        if not str(cfg.proxy_host).strip():
            cfg.proxy_enabled = False
            applied.remove('proxy_enabled')
            rejected.append({'key': 'proxy_enabled',
                             'reason': 'set a proxy host before enabling'})
    try:
        cfg.validate_proxy()
    except ValueError as exc:
        if applied:
            rejected.append({'key': 'proxy', 'reason': str(exc)})

    if applied:
        if getattr(cfg, '_loaded_from_disk', False):
            cfg.save()
            _persist_policy_overrides(cfg_module.POLICY_OVERRIDES)
        else:
            # An in-memory config must not overwrite the operator's file.
            logger.warning('[settings] config not loaded from disk; changes are '
                           'in-memory only')

    manager = getattr(request.app.state, 'agent_manager', None)
    if manager is not None and applied:
        manager._audit_event(
            'settings.updated', operator=str(actor.get('sub', '')),
            severity='warning',
            message=f"Settings updated: {', '.join(sorted(applied))}",
            data={'applied': applied, 'rejected': rejected,
                  'restart_required': restart_needed},
        )

    return {
        'applied': applied,
        'rejected': rejected,
        'restart_required': restart_needed,
        'settings': describe_settings(request),
    }


def _persist_policy_overrides(overrides: Dict[str, Any]) -> None:
    """Store policy choices in the config file so they survive a restart."""
    import json
    from c2.config import CONFIG_FILE
    try:
        data = {}
        if CONFIG_FILE.exists():
            data = json.loads(CONFIG_FILE.read_text(encoding='utf-8'))
        data['policy_overrides'] = overrides
        CONFIG_FILE.write_text(json.dumps(data, indent=2), encoding='utf-8')
    except Exception as exc:                    # never fail the request
        logger.error('[settings] could not persist policy overrides: %s', exc)


class RotateRequest(BaseModel):
    target: str = Field(..., pattern='^(secret_key|agent_key)$')
    confirm: str = Field(..., description="Must be the literal string ROTATE")


@router.post("/rotate")
async def rotate_secret(body: RotateRequest, request: Request,
                        actor: dict = Depends(require_admin)):
    """Rotate the JWT secret or the beacon root key.

    Both are fleet-wide: rotating ``secret_key`` signs every operator out, and
    rotating ``agent_key`` invalidates every derived implant key.
    """
    import secrets as _secrets

    if body.confirm != 'ROTATE':
        raise HTTPException(400, "Confirmation must be the literal string ROTATE")
    if _is_env_set('NEXSHELL_SECRET_KEY' if body.target == 'secret_key'
                   else 'NEXSHELL_AGENT_KEY'):
        raise HTTPException(
            409, f"{body.target} is pinned by the environment; change it there")

    cfg = _cfg(request)
    if body.target == 'secret_key':
        cfg.secret_key = _secrets.token_hex(32)
        jwt_auth = getattr(request.app.state, 'jwt_auth', None)
        if jwt_auth is not None:
            jwt_auth.secret = cfg.secret_key.encode()
    else:
        cfg.agent_key = _secrets.token_urlsafe(32)

    if getattr(cfg, '_loaded_from_disk', False):
        cfg.save()

    manager = getattr(request.app.state, 'agent_manager', None)
    if manager is not None:
        manager._audit_event(
            'settings.rotated', operator=str(actor.get('sub', '')),
            severity='critical',
            message=f"Rotated {body.target}",
            data={'target': body.target},
        )

    return {
        'rotated': body.target,
        'fingerprint': _fingerprint(getattr(cfg, body.target)),
        'consequence': ('every issued operator token is now invalid'
                        if body.target == 'secret_key'
                        else 'every derived implant key is now invalid'),
    }


@router.get("/api-keys")
async def list_api_keys(request: Request):
    cfg = _cfg(request)
    return {
        'total': len(cfg.api_keys or []),
        'keys': [{'index': index, 'fingerprint': _fingerprint(key)}
                 for index, key in enumerate(cfg.api_keys or [])],
        'environment_pinned': _is_env_set('NEXSHELL_API_KEYS'),
    }


@router.post("/api-keys", status_code=201)
async def create_api_key(request: Request,
                         actor: dict = Depends(require_admin)):
    """Issue one API key. The value is returned exactly once."""
    cfg = _cfg(request)
    if _is_env_set('NEXSHELL_API_KEYS'):
        raise HTTPException(409, "API keys are pinned by NEXSHELL_API_KEYS")
    key = cfg.add_api_key()
    manager = getattr(request.app.state, 'agent_manager', None)
    if manager is not None:
        manager._audit_event('settings.api_key_created',
                             operator=str(actor.get('sub', '')),
                             severity='warning',
                             message='API key issued')
    return {'api_key': key,
            'fingerprint': _fingerprint(key),
            'note': 'Store this now; it is not shown again.'}


@router.delete("/api-keys/{index}")
async def revoke_api_key(index: int, request: Request,
                         actor: dict = Depends(require_admin)):
    cfg = _cfg(request)
    if _is_env_set('NEXSHELL_API_KEYS'):
        raise HTTPException(409, "API keys are pinned by NEXSHELL_API_KEYS")
    if not (0 <= index < len(cfg.api_keys or [])):
        raise HTTPException(404, f"No API key at index {index}")
    removed = cfg.api_keys.pop(index)
    if getattr(cfg, '_loaded_from_disk', False):
        cfg.save()
    manager = getattr(request.app.state, 'agent_manager', None)
    if manager is not None:
        manager._audit_event('settings.api_key_revoked',
                             operator=str(actor.get('sub', '')),
                             severity='warning',
                             message=f'API key {_fingerprint(removed)} revoked')
    return {'revoked': _fingerprint(removed), 'remaining': len(cfg.api_keys)}


# ══════════════════════════════════════════════════════════════════════════════
#  Operator accounts
# ══════════════════════════════════════════════════════════════════════════════

@router.post("/operators", status_code=201)
async def create_operator(request: Request, body: Dict[str, Any],
                          actor: dict = Depends(require_admin)):
    """Create an operator account with a server-side password policy."""
    username = str(body.get('username', '')).strip()
    password = str(body.get('password', ''))
    role = str(body.get('role', 'operator')).strip().lower()

    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}', username):
        raise HTTPException(400, "Username must be 3-32 chars: letters, digits, . _ -")
    if len(password) < 12:
        raise HTTPException(400, "Password must be at least 12 characters")
    if role not in ('admin', 'operator', 'viewer'):
        raise HTTPException(400, "Role must be admin, operator or viewer")

    db = _db(request)
    try:
        op_id = db.add_operator(username, PasswordHasher.hash(password), role)
    except Exception as exc:
        if 'UNIQUE' in str(exc).upper():
            raise HTTPException(409, f"Username '{username}' already exists")
        raise HTTPException(500, f"Failed to create operator: {exc}")

    manager = getattr(request.app.state, 'agent_manager', None)
    if manager is not None:
        manager._audit_event('operator.created',
                             operator=str(actor.get('sub', '')),
                             severity='warning',
                             message=f"Operator {username} created ({role})",
                             data={'username': username, 'role': role})
    return {'id': op_id, 'username': username, 'role': role}


@router.delete("/operators/{username}")
async def delete_operator(username: str, request: Request,
                          actor: dict = Depends(require_admin)):
    """Disable an operator account.

    Refuses to remove the last active admin or the caller's own account, which
    would otherwise lock the deployment out of its own control plane.
    """
    db = _db(request)
    target = db.find_operator(username)
    if target is None:
        raise HTTPException(404, f"Operator '{username}' not found")

    if username == str(actor.get('sub', '')):
        raise HTTPException(409, "You cannot remove your own account")

    admins = [op for op in db.list_operators()
              if op.get('role') == 'admin' and op.get('active', 1)]
    if target.get('role') == 'admin' and len(admins) <= 1:
        raise HTTPException(409, "Refusing to remove the last active admin")

    db._execute("UPDATE c2_operators SET active = 0 WHERE username = ?",
                (username,))
    manager = getattr(request.app.state, 'agent_manager', None)
    if manager is not None:
        manager._audit_event('operator.disabled',
                             operator=str(actor.get('sub', '')),
                             severity='warning',
                             message=f"Operator {username} disabled",
                             data={'username': username})
    return {'disabled': username}


@router.patch("/operators/{username}")
async def update_operator(username: str, request: Request,
                          body: Dict[str, Any],
                          actor: dict = Depends(require_admin)):
    """Edit an operator: rename, change role, reset password, re-enable.

    Every change is validated the same way as creation, and the two lockout
    rules are enforced here too:

    * an admin cannot demote or disable the last active admin;
    * the caller cannot demote themselves (they would lose access mid-session).
    """
    db = _db(request)
    target = db.find_operator(username)
    if target is None:
        raise HTTPException(404, f"Operator '{username}' not found")

    updates: List[str] = []
    sql: List[str] = []
    params: List[Any] = []
    is_self = username == str(actor.get('sub', ''))

    # ── role ────────────────────────────────────────────────────────────────
    new_role = body.get('role')
    if new_role is not None and str(new_role) != target.get('role'):
        new_role = str(new_role).strip().lower()
        if new_role not in ('admin', 'operator', 'viewer'):
            raise HTTPException(400, "Role must be admin, operator or viewer")
        if is_self and new_role != 'admin':
            raise HTTPException(409, "You cannot demote your own account")
        if target.get('role') == 'admin' and new_role != 'admin':
            admins = [op for op in db.list_operators()
                      if op.get('role') == 'admin' and op.get('active', 1)]
            if len(admins) <= 1:
                raise HTTPException(409, "Refusing to demote the last active admin")
        sql.append("role = ?")
        params.append(new_role)
        updates.append('role')

    # ── username (rename) ───────────────────────────────────────────────────
    new_username = body.get('username')
    if new_username is not None and str(new_username).strip() != username:
        new_username = str(new_username).strip()
        if not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}', new_username):
            raise HTTPException(
                400, "Username must be 3-32 chars: letters, digits, . _ -")
        if db.get_operator(new_username) is not None:
            raise HTTPException(409, f"Username '{new_username}' already exists")
        sql.append("username = ?")
        params.append(new_username)
        updates.append('username')

    # ── password ────────────────────────────────────────────────────────────
    new_password = body.get('password')
    if new_password is not None and str(new_password) != '':
        password = str(new_password)
        if len(password) < MIN_PASSWORD:
            raise HTTPException(
                400, f"Password must be at least {MIN_PASSWORD} characters")
        sql.append("password_hash = ?")
        params.append(PasswordHasher.hash(password))
        updates.append('password')

    # ── active flag (re-enable a disabled account) ──────────────────────────
    if 'active' in body:
        desired = bool(body['active'])
        if is_self and not desired:
            raise HTTPException(409, "You cannot disable your own account")
        sql.append("active = ?")
        params.append(1 if desired else 0)
        updates.append('active')

    if not updates:
        return {'username': username, 'updated': [],
                'note': 'nothing to change'}

    params.append(target['id'])
    db._execute(
        f"UPDATE c2_operators SET {', '.join(sql)} WHERE id = ?", tuple(params)
    )

    final_username = new_username if 'username' in updates else username
    manager = getattr(request.app.state, 'agent_manager', None)
    if manager is not None:
        manager._audit_event(
            'operator.updated', operator=str(actor.get('sub', '')),
            severity='warning',
            message=f"Operator {username} updated: {', '.join(updates)}",
            data={'username': username, 'changed': updates,
                  'renamed_to': final_username if 'username' in updates else ''},
        )
    return {'username': username, 'updated': updates,
            'renamed_to': final_username if 'username' in updates else ''}


# ══════════════════════════════════════════════════════════════════════════════
#  Validation probes
# ══════════════════════════════════════════════════════════════════════════════

def _port_free(host: str, port: int) -> bool:
    """True when nothing is listening on ``host:port`` (bind test).

    ``SO_REUSEADDR`` must **not** be set: on Windows it permits binding a port
    that is already in ``LISTEN``, which made this probe report a busy port as
    available. Binding without it fails as soon as the port is taken, on every
    platform.
    """
    import socket
    family = socket.AF_INET6 if ':' in host else socket.AF_INET
    try:
        probe = socket.socket(family, socket.SOCK_STREAM)
    except OSError:
        return False
    try:
        probe.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        try:
            probe.close()
        except OSError:
            pass


@router.get("/probe/port")
async def probe_port(port: int, request: Request,
                     host: Optional[str] = None):
    """Report whether a port can be bound, without changing any setting.

    Lets the operator validate a port before saving instead of discovering the
    conflict at the next restart.
    """
    if not (1 <= port <= 65535):
        raise HTTPException(400, "port must be 1-65535")
    cfg = _cfg(request)
    bind_host = host or (cfg.host if getattr(cfg, 'is_loopback', True)
                         else '0.0.0.0')
    free = _port_free(bind_host, port)
    busy_with = ''
    if not free:
        import socket
        try:
            with socket.create_connection((bind_host, port), timeout=0.4):
                busy_with = 'another process is accepting connections'
        except OSError:
            busy_with = 'port is reserved or unreachable'
    return {
        'port': port, 'host': bind_host, 'available': free,
        'detail': 'available' if free else busy_with,
    }


@router.post("/probe/proxy")
async def probe_proxy(request: Request, body: Optional[Dict[str, Any]] = None):
    """Attempt a TCP connection to the configured (or supplied) proxy."""
    import socket
    import time

    cfg = _cfg(request)
    payload = body or {}
    host = str(payload.get('proxy_host') or cfg.proxy_host or '').strip()
    try:
        port = int(payload.get('proxy_port') or cfg.proxy_port or 0)
    except (TypeError, ValueError):
        port = 0
    if not host or not port:
        raise HTTPException(400, "proxy_host and proxy_port are required")

    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=5):
            elapsed = int((time.monotonic() - started) * 1000)
            return {'reachable': True, 'latency_ms': elapsed,
                    'target': f'{host}:{port}'}
    except OSError as exc:
        return {'reachable': False, 'target': f'{host}:{port}',
                'detail': str(exc)}
