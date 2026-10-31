#!/usr/bin/env python3
"""
NexShell — Plugin Base Class  (core/plugin.py)
Drop-in module system: place any NexPlugin subclass in plugins/
and it's auto-discovered on startup.

Usage:
    # plugins/my_module.py
    from core.plugin import NexPlugin

    class MyModule(NexPlugin):
        name        = "my-module"
        description = "Custom post-exploitation for XYZ"
        author      = "operator"
        version     = "1.0"
        platform    = "linux"       # linux | windows | all
        category    = "recon"       # recon | persist | lateral | exfil | custom
        mitre_id    = "T1087"       # optional MITRE ATT&CK ID

        def run(self, session, args: list):
            output = session.exec("id")
            self.loot(output, category="credentials", source="id_cmd")
            self.finding("Low privilege user", severity="info")
            return output
"""

import os
import sys
import copy
import json
import importlib
import importlib.util
import logging
import inspect
from pathlib import Path
from typing import Optional, List, Dict, Any

logger = logging.getLogger('nexshell.plugins')


# ══════════════════════════════════════════════════════════════════════════════
#  BASE PLUGIN
# ══════════════════════════════════════════════════════════════════════════════

class NexPlugin:
    """Base class for all NexShell plugins."""

    name:        str = ""           # CLI name: 'run my-module'
    description: str = ""          # Short description
    author:      str = "unknown"   # Author
    version:     str = "1.0"
    platform:    str = "all"       # linux | windows | all
    category:    str = "custom"    # recon | persist | lateral | exfil | custom
    mitre_id:    str = ""          # MITRE ATT&CK technique ID

    # Injected by PluginRegistry on load
    _session = None
    _db      = None

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def setup(self):
        """Called once when the plugin is loaded. Override to init resources."""
        pass

    def run(self, session, args: list) -> Optional[str]:
        """
        Main entry point. Override this in your plugin.
        Return output string or None.
        """
        raise NotImplementedError(f"Plugin '{self.name}' must implement run()")

    def teardown(self):
        """Called when plugin is unloaded."""
        pass

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _database(self):
        """Return the database this plugin should write to.

        In C2 mode the server injects its own :class:`NexDB` (``self._db``);
        falling back to the process singleton would send plugin loot and
        findings to a different file than the one the dashboard reads.
        """
        if self._db is not None:
            return self._db
        from db import get_db
        return get_db()

    def loot(self, data: str, category: str = "custom", source: str = "",
             confidence: str = "high", host: str = ""):
        """Convenience: add loot to the DB from within a plugin.

        Plugins report structured results (dicts and lists) as often as plain
        strings — ``network-scout`` hands over ``host.to_dict()``. The store is
        text, so anything non-string is serialised here. Without this the row
        died on ``data.encode()`` inside a bare ``except`` and structured loot
        silently never reached the database while findings did.

        ``host`` names the machine the data came from. It defaults to the
        implant's own address, but a scan of a *different* host must pass the
        scanned address, otherwise every remote finding is filed against the
        operator's box and the target's dossier shows zero loot.
        """
        if not data:
            return
        if not isinstance(data, str):
            try:
                data = json.dumps(data, default=str, ensure_ascii=False)
            except (TypeError, ValueError):
                data = str(data)
        try:
            target_host = host or (
                getattr(self._session, 'host', '') if self._session else ''
            )
            self._database().add_loot(
                category=category, data=data, source=source or self.name,
                host=target_host, session_id=self._session_fk(
                    getattr(self._session, 'id', None)
                ),
                confidence=confidence,
            )
        except Exception as e:
            logger.debug(f"Plugin loot error: {e}")

    @staticmethod
    def _session_fk(value):
        """Coerce a session reference into a valid ``sessions.id`` or None.

        ``loot.session_id`` is a foreign key onto ``sessions(id)``. Only real
        integer row ids are accepted: C2 agent ids are opaque hex strings that
        are *sometimes* all digits (``"38702537"``), and treating one of those as
        a row id violates the FK — which discarded the whole loot row inside a
        bare ``except``, so a scan that found hosts stored nothing.
        """
        if value is None or isinstance(value, bool):
            return None
        if not isinstance(value, int):
            return None
        return value if value > 0 else None

    def record_host(self, ip: str, hostname: str = "", os_name: str = "",
                    os_version: str = "", services=None, tags=None,
                    risk: str = "unknown") -> bool:
        """Persist a host found by a scan so it becomes a real target.

        A plugin that discovers hosts must not keep them inside its own output:
        the control plane builds its target list from ``hosts``/``services``, so
        without this the operator sees a scan result in a log but no target on
        the dashboard or the map. Idempotent — rescanning updates in place.
        """
        if not ip:
            return False
        try:
            db = self._database()
        except Exception as exc:
            logger.debug(f"Plugin record_host error: {exc}")
            return False

        try:
            db.upsert_host({
                'ip': ip,
                'hostname': hostname or '',
                'os': os_name or 'Unknown',
                'os_version': os_version or '',
                'tags': list(tags or []),
                'risk': risk or 'unknown',
            })
            for service in services or []:
                if isinstance(service, dict):
                    port = service.get('port')
                    protocol = service.get('protocol', 'tcp')
                    name = service.get('service') or service.get('name') or ''
                    version = service.get('version') or ''
                    banner = service.get('banner') or ''
                    state = service.get('state') or 'open'
                else:
                    (port, protocol, name, version, banner, state
                     ) = (getattr(service, 'port', 0),
                          getattr(service, 'protocol', 'tcp'),
                          getattr(service, 'name', ''),
                          getattr(service, 'version', ''),
                          getattr(service, 'banner', ''),
                          getattr(service, 'state', 'open'))
                if port:
                    db.add_service(ip, port, protocol=protocol, service=name,
                                   version=version, banner=banner, state=state)
            return True
        except Exception as exc:
            logger.debug(f"Plugin record_host error: {exc}")
            return False

    def finding(self, title: str, description: str = "", severity: str = "info",
                cvss: float = 0.0, recommendation: str = "", **kwargs):
        """Convenience: create a finding from within a plugin."""
        try:
            host = getattr(self._session, 'host', '') if self._session else ''
            db   = self._database()
            if hasattr(db, 'add_finding'):
                finding_data = {
                    'title': title,
                    'description': description,
                    'severity': severity,
                    'cvss': cvss,
                    'recommendation': recommendation,
                    'host': host,
                    'session_id': self._session_fk(
                        getattr(self._session, 'id', None)
                    ) or 0,
                    'source': self.name,
                }
                finding_data.update(kwargs)
                db.add_finding(finding_data)
        except Exception as e:
            logger.debug(f"Plugin finding error: {e}")

    def emit(self, event_name: str, **data):
        """Publish an event to the EventBus."""
        try:
            from core.event_bus import bus
            bus.emit(event_name, plugin=self.name, **data)
        except Exception:
            pass

    def info(self, msg: str):
        logger.info(f"[{self.name}] {msg}")

    def warn(self, msg: str):
        logger.warning(f"[{self.name}] {msg}")

    def error(self, msg: str):
        logger.error(f"[{self.name}] {msg}")

    @classmethod
    def meta(cls) -> dict:
        return {
            'name':        cls.name,
            'description': cls.description,
            'author':      cls.author,
            'version':     cls.version,
            'platform':    cls.platform,
            'category':    cls.category,
            'mitre_id':    cls.mitre_id,
        }

    def _exec(self, session, cmd: str, timeout: int = 10) -> str:
        """Execute a command on the remote session and return output string."""
        for method_name in ('exec', 'run', 'execute', 'send_command'):
            fn = getattr(session, method_name, None)
            if not callable(fn):
                continue
            try:
                try:
                    result = fn(cmd, timeout=timeout, value=True)
                except TypeError:
                    result = fn(cmd)
                if result is None:
                    continue
                if isinstance(result, bytes):
                    return result.decode(errors='replace')
                if isinstance(result, str):
                    return result
            except Exception:
                pass
        return ''


# ══════════════════════════════════════════════════════════════════════════════
#  PLUGIN REGISTRY
# ══════════════════════════════════════════════════════════════════════════════

class PluginRegistry:
    """
    Auto-discovers and loads NexPlugin subclasses from a plugins/ directory.
    Supports hot-reload without restarting NexShell.
    """

    def __init__(self, plugin_dir: Optional[str] = None,
                 integrity: Optional[str] = None):
        default_dir = Path(__file__).resolve().parent.parent / 'plugins'
        self._dir:     Path                  = Path(plugin_dir).resolve() if plugin_dir else default_dir
        self._plugins: Dict[str, NexPlugin]  = {}   # name → instance
        self._classes: Dict[str, type]       = {}   # name → class
        # Plugin files are imported with the operator's privileges, so what
        # gets imported is verified against a signed manifest first.
        self._integrity_mode = integrity
        self.last_report: List[dict] = []

    # ── Integrity gate ────────────────────────────────────────────────────────

    def _integrity_check(self) -> tuple:
        """Return ``(mode, manifest, public_key)``.

        On any failure to establish trust the gate degrades safely: ``off`` and
        ``warn`` still load (legacy behaviour, with a warning), while
        ``enforce`` refuses everything.
        """
        from core import integrity as _integrity

        mode = _integrity.resolve_mode(self._integrity_mode)
        if mode == 'off':
            return mode, None, None

        try:
            manifest = _integrity.load_manifest(self._dir)
        except Exception as exc:
            logger.error("[plugins] manifest unusable: %s", exc)
            return mode, None, None

        if manifest is None:
            if mode == 'enforce':
                logger.error(
                    "[plugins] integrity enforcement is ON but %s has no "
                    "manifest — refusing to load. Run: "
                    "python -m core.integrity sign %s",
                    self._dir, self._dir,
                )
                return mode, None, None
            logger.info(
                "[plugins] %d plugin(s) loaded unsigned (no manifest in %s); "
                "run `python -m core.integrity sign %s` to enable verification",
                len(list(self._dir.glob('*.py'))), self._dir, self._dir,
            )
            return mode, None, None

        public_key = None
        try:
            if any((entry or {}).get('signature')
                   for entry in (manifest.get('files') or {}).values()):
                public_key = _integrity.load_public_key()
                if public_key is None:
                    logger.warning(
                        "[plugins] signed manifest but no public key found; "
                        "signatures cannot be verified"
                    )
        except Exception as exc:
            logger.warning("[plugins] public key unavailable: %s", exc)

        return mode, manifest, public_key

    def _verify(self, path: Path, gate) -> tuple:
        """Verify one plugin. Returns ``(allowed, result_dict)``."""
        mode, manifest, public_key = gate
        if mode == 'off':
            return True, {'file': path.name, 'status': 'skipped'}

        from core import integrity as _integrity
        result = _integrity.verify_file(path, manifest, public_key)
        entry = result.as_dict()
        if result.trusted:
            return True, entry

        if mode == 'enforce':
            logger.error("[plugins] REFUSED %s: %s (%s)",
                         path.name, result.status, result.detail)
            return False, entry

        logger.warning("[plugins] untrusted %s: %s (%s) — loading anyway "
                       "(integrity mode: warn)",
                       path.name, result.status, result.detail)
        return True, entry

    def discover(self) -> List[str]:
        """Scan plugin_dir and load all NexPlugin subclasses. Returns list of loaded names.

        Every candidate file is checked against the signed manifest before it is
        imported; see :mod:`core.integrity` for the enforcement modes.
        """
        if not self._dir.exists():
            self._dir.mkdir(parents=True, exist_ok=True)
            return []

        gate = self._integrity_check()
        self.last_report = []
        loaded = []
        for path in sorted(self._dir.glob("*.py")):
            if path.name.startswith('_'):
                continue
            allowed, report = self._verify(path, gate)
            report['name'] = path.name
            self.last_report.append(report)
            if not allowed:
                continue
            try:
                names = self._load_file(path)
                loaded.extend(names)
            except Exception as e:
                logger.warning(f"Failed to load plugin {path.name}: {e}")
        return loaded

    def integrity_report(self) -> List[dict]:
        """Per-file verification outcome from the last :meth:`discover`."""
        return list(self.last_report)

    def _load_file(self, path: Path) -> List[str]:
        """Load all NexPlugin subclasses from a single .py file."""
        spec = importlib.util.spec_from_file_location(
            f"nexshell_plugin_{path.stem}", path
        )
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot create import spec for {path.name}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        loaded = []
        for _name, obj in inspect.getmembers(module, inspect.isclass):
            if (issubclass(obj, NexPlugin) and obj is not NexPlugin
                    and obj.name):
                if obj.name in self._plugins:
                    logger.warning(
                        f"Duplicate plugin name '{obj.name}' in {path.name}; "
                        "keeping the first definition"
                    )
                    continue
                instance = obj()
                try:
                    instance.setup()
                except Exception:
                    pass
                self._plugins[obj.name] = instance
                self._classes[obj.name] = obj
                loaded.append(obj.name)
                logger.debug(f"Plugin loaded: {obj.name} ({obj.platform}/{obj.category})")
        return loaded

    def reload(self) -> List[str]:
        """Hot-reload all plugins."""
        for p in self._plugins.values():
            try:
                p.teardown()
            except Exception:
                pass
        self._plugins.clear()
        self._classes.clear()
        return self.discover()

    def get(self, name: str) -> Optional[NexPlugin]:
        return self._plugins.get(name)

    def run(self, name: str, session, args: list) -> Optional[str]:
        """Execute a named plugin against a session.

        A shallow copy of the registered instance is used per run: plugins are
        long-lived singletons and two concurrent runs (e.g. auto-enum on two
        agents) must not overwrite each other's ``_session``/``_db``.
        """
        plugin = self.get(name)
        if not plugin:
            raise KeyError(f"Plugin '{name}' not found")
        instance = copy.copy(plugin)
        instance._session = session
        try:
            from db import get_db
            instance._db = get_db()
        except Exception:
            pass
        return instance.run(session, args)

    def list_all(self) -> List[Dict[str, Any]]:
        return [p.meta() for p in self._plugins.values()]

    def __contains__(self, name: str):
        return name in self._plugins

    def __len__(self):
        return len(self._plugins)


# ══════════════════════════════════════════════════════════════════════════════
#  GLOBAL REGISTRY SINGLETON
# ══════════════════════════════════════════════════════════════════════════════

registry = PluginRegistry()
