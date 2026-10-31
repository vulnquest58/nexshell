#!/usr/bin/env python3
"""
NexShell v3 — FastAPI Application Factory  (c2/server.py)
Creates and configures the main C2 FastAPI application.
"""

import argparse
import hashlib
import logging
import secrets
import sys
import os
from pathlib import Path
from contextlib import asynccontextmanager

logger = logging.getLogger('nexshell.c2.server')


# ══════════════════════════════════════════════════════════════════════════════
#  Application Factory
# ══════════════════════════════════════════════════════════════════════════════

def create_app(config=None):
    """Create and configure the FastAPI application."""
    try:
        from fastapi import FastAPI
        from fastapi.middleware.cors import CORSMiddleware
        from fastapi.staticfiles import StaticFiles
    except ImportError:
        print("[!] FastAPI not installed. Run: pip install -r requirements_c2.txt")
        sys.exit(1)

    from c2.config import C2Config
    cfg = config or C2Config.load()

    @asynccontextmanager
    async def lifespan(app):
        """Startup and shutdown lifecycle."""
        await _startup(app, cfg)
        yield
        await _shutdown(app)

    docs_enabled = bool(cfg.debug)

    app = FastAPI(
        title       = "NexShell C2",
        description = "Professional C2 Framework — NexShell v3",
        version     = "3.0.0",
        docs_url    = "/api/docs" if docs_enabled else None,
        redoc_url   = "/api/redoc" if docs_enabled else None,
        openapi_url = "/api/openapi.json" if docs_enabled else None,
        lifespan    = lifespan,
    )

    # CORS — credentials are never combined with a wildcard origin.
    wildcard = '*' in cfg.allowed_origins
    app.add_middleware(
        CORSMiddleware,
        allow_origins     = cfg.allowed_origins,
        allow_credentials = not wildcard,
        allow_methods     = ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers     = ["Authorization", "Content-Type", "X-API-Key",
                             "X-Agent-Key"],
    )

    @app.middleware("http")
    async def security_headers(request, call_next):
        # Kill switch: once sealed, everything except the status endpoints is
        # refused before any handler runs.
        switch = getattr(app.state, 'killswitch', None)
        if switch is not None and not switch.allows(request.url.path):
            from fastapi.responses import JSONResponse
            return JSONResponse(
                status_code=503,
                content={
                    'detail': 'C2 sealed by kill switch — restart the process '
                              'to recover',
                    'sealed': True,
                },
                headers={'Retry-After': '3600'},
            )

        response = await call_next(request)
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('X-Frame-Options', 'DENY')
        response.headers.setdefault('Referrer-Policy', 'no-referrer')
        response.headers.setdefault(
            'Permissions-Policy', 'geolocation=(), microphone=(), camera=()'
        )
        # The dashboard is plain HTML+JS: a strict policy is possible and stops
        # an injected string from reaching a script context. 'unsafe-inline'
        # is limited to style attributes, which the graph layout relies on.
        response.headers.setdefault(
            'Content-Security-Policy',
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self' ws: wss:; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "form-action 'self'; "
            "object-src 'none'",
        )
        if request.url.path.startswith('/api/'):
            response.headers.setdefault('Cache-Control', 'no-store')
        return response

    # Register routers
    _register_routers(app)

    # ── Static control-plane assets ──────────────────────────────────────────
    # `StaticFiles` sends ETag/Last-Modified but **no Cache-Control**, so
    # browsers apply heuristic freshness (≈10% of the file's age) and happily
    # serve a stale app.css after an upgrade. That made a freshly shipped
    # settings page render completely unstyled until a hard refresh.
    #
    # Fix: version the asset URLs with a content hash and serve the HTML as
    # `no-cache`, so the shell is always revalidated and any changed asset is a
    # different URL. Unchanged assets stay cached, which matters on a slow link.
    web_dir = Path(__file__).parent.parent / 'web' / 'templates'
    if web_dir.exists():
        app.state.dashboard_html = _build_dashboard_html(web_dir)

        @app.get('/dashboard', include_in_schema=False)
        @app.get('/dashboard/', include_in_schema=False)
        @app.get('/dashboard/index.html', include_in_schema=False)
        async def dashboard_page():
            from fastapi.responses import HTMLResponse
            return HTMLResponse(
                app.state.dashboard_html,
                headers={'Cache-Control': 'no-cache, must-revalidate'},
            )

        # Mounted after the explicit routes so those win for the HTML shell.
        app.mount("/dashboard", StaticFiles(directory=str(web_dir), html=True),
                  name="dashboard")

    return app


def _asset_version(web_dir: Path) -> str:
    """Content hash of the dashboard assets, used to bust browser caches."""
    digest = hashlib.sha256()
    for name in ('assets/app.css', 'assets/app.js', 'assets/favicon.svg'):
        path = web_dir / name
        if path.exists():
            digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def _build_dashboard_html(web_dir: Path) -> str:
    """Return index.html with every asset reference versioned by content hash."""
    html = (web_dir / 'index.html').read_text(encoding='utf-8')
    version = _asset_version(web_dir)
    for name in ('assets/app.css', 'assets/app.js', 'assets/favicon.svg'):
        # Only rewrite bare references; skip any that are already versioned.
        html = html.replace(f'"{name}"', f'"{name}?v={version}"')
    # Expose the build id so an operator can confirm which assets a browser
    # actually loaded (Settings → runtime chips shows it).
    html = html.replace(
        '<meta name="color-scheme" content="dark">',
        '<meta name="color-scheme" content="dark">\n'
        f'  <meta name="nx-build" content="{version}">',
    )
    return html


def _register_routers(app):
    """Register all API routers."""
    from c2.api import (
        agents, auth, credentials, dashboard, decisions, evidence, plugins,
        reports, settings, system, ws,
    )

    prefix = "/api/v1"
    app.include_router(agents.router,        prefix=prefix)
    app.include_router(agents.beacon_router, prefix=prefix)
    app.include_router(credentials.router,   prefix=prefix)
    app.include_router(dashboard.router,     prefix=prefix)
    app.include_router(decisions.router,     prefix=prefix)
    app.include_router(evidence.router,      prefix=prefix)
    app.include_router(plugins.router,       prefix=prefix)
    app.include_router(reports.router,      prefix=prefix)
    app.include_router(settings.router,     prefix=prefix)
    app.include_router(system.router,       prefix=prefix)
    app.include_router(auth.router,          prefix=prefix)
    app.include_router(ws.router)   # WebSocket — no prefix

    # Root health endpoint
    @app.get("/")
    async def root():
        return {
            "name":    "NexShell C2",
            "version": "3.0.0",
            "status":    "operational",
            "docs":      "/api/docs",
            "dashboard": "/dashboard/",
        }

    @app.get("/api/v1/health")
    async def health():
        return {
            "status":  "ok",
            "agents":  "see /api/v1/agents/stats/summary",
        }


async def _startup(app, cfg):
    """Initialize all server components on startup."""
    logger.info("=" * 60)
    logger.info("  NexShell C2 v3.0 starting...")
    logger.info("=" * 60)

    # 0. Record the running loop so worker threads can reach the WebSockets.
    from c2 import loop as _loop
    _loop.bind_current_loop()

    # 0b. Emergency stop, available from the first request.
    from c2.killswitch import KillSwitch
    app.state.killswitch = KillSwitch()

    # 1. Initialize NexDB (existing v2 database)
    nex_db = None
    try:
        # Add nexshell root to path so imports work
        nexshell_root = str(Path(__file__).parent.parent)
        if nexshell_root not in sys.path:
            sys.path.insert(0, nexshell_root)

        from db.database import NexDB
        db_path = cfg.db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        nex_db  = NexDB(db_path)
        app.state.nex_db = nex_db
        logger.info(f"[+] NexDB connected: {db_path}")

        # Apply v3 schema extensions
        _apply_v3_schema(nex_db)

    except Exception as e:
        logger.error(f"[!] DB init failed: {e}")
        if nex_db is not None:
            try:
                nex_db.close()
            except Exception:
                pass
        app.state.nex_db = None

    # 2. Initialize Credential Vault
    try:
        from vault.manager import CredentialVault
        vault = CredentialVault(app.state.nex_db, cfg.vault_key_path)
        app.state.vault = vault
        logger.info("[+] Credential Vault initialized")
    except Exception as e:
        logger.error(f"[!] Vault init failed: {e}")
        app.state.vault = None

    # 3. Initialize JWT Auth
    from c2.auth import JWTAuth, LoginRateLimiter, WSTicketStore
    jwt_auth = JWTAuth(cfg.secret_key, cfg.jwt_expire_hours)
    app.state.jwt_auth = jwt_auth
    app.state.login_limiter = LoginRateLimiter()
    app.state.ws_tickets = WSTicketStore(ttl_sec=30)
    logger.info("[+] JWT Auth initialized")

    # 3b. Bootstrap the first admin operator (no static default credentials)
    _ensure_admin(app, cfg)

    # 4. Initialize Agent Manager
    try:
        from c2.agents.manager import AgentManager
        from c2.audit import AuditTrail
        trail = AuditTrail(app.state.nex_db)
        app.state.audit = trail
        agent_mgr = AgentManager(db=app.state.nex_db, audit=trail)
        app.state.agent_manager = agent_mgr
        logger.info("[+] Agent Manager initialized")
        logger.info("[+] Audit trail: %d existing entries", trail.count())
    except Exception as e:
        logger.error(f"[!] Agent Manager failed: {e}")
        # Minimal fallback
        from c2.agents.manager import AgentManager
        app.state.agent_manager = AgentManager(db=None)
        app.state.audit = None

    # 5. Store config
    app.state.config = cfg

    # 6. Wire EventBus -> WebSocket bridge and -> persistent event log
    try:
        from c2.api.ws import wire_event_bus_to_ws
        app.state.ws_bridge_handler = wire_event_bus_to_ws()
        logger.info("[+] EventBus -> WebSocket bridge active")
    except Exception as e:
        logger.debug(f"[!] WS bridge: {e}")

    try:
        from c2.event_log import attach_audit, wire_event_bus_to_db
        app.state.event_log_handler = wire_event_bus_to_db(app.state.nex_db)
        attach_audit(getattr(app.state, 'audit', None))
    except Exception as e:
        logger.warning(f"[!] Event log sink: {e}")

    # 7. Load plugin registry (discover() must be called explicitly)
    try:
        from core.plugin import PluginRegistry
        plugin_dir = str(Path(__file__).parent.parent / 'plugins')
        reg = PluginRegistry(plugin_dir=plugin_dir)
        loaded = reg.discover()
        app.state.plugin_registry = reg
        count = len(loaded)
        logger.info(f"[+] Plugin Registry loaded: {count} plugins")
        _log_integrity_summary(reg)
    except Exception as e:
        logger.warning(f"[!] Plugin Registry: {e}")
        app.state.plugin_registry = None

    logger.info(f"[+] API: {cfg.server_url}/api/v1")
    if cfg.debug:
        logger.info(f"[+] API docs: {cfg.server_url}/api/docs")
    logger.info(f"[+] Dashboard: {cfg.server_url}/dashboard")
    for warning in cfg.security_warnings():
        logger.warning(f"[!] {warning}")
    logger.info("=" * 60)
    logger.info("  NexShell C2 ready for connections!")
    logger.info("=" * 60)


def _log_integrity_summary(registry) -> None:
    """Report how many plugins passed verification (and how many did not)."""
    try:
        report = registry.integrity_report()
    except Exception:
        return
    if not report:
        return

    counts = {}
    for row in report:
        status = str(row.get('status', 'unknown'))
        counts[status] = counts.get(status, 0) + 1

    trusted = counts.get('ok', 0) + counts.get('skipped', 0)
    untrusted = len(report) - trusted
    logger.info("[+] Plugin integrity: %d trusted, %d untrusted (%s)",
                trusted, untrusted,
                ', '.join(f"{k}={v}" for k, v in sorted(counts.items())))
    for row in report:
        if row.get('status') not in ('ok', 'skipped'):
            logger.warning("[!] %s: %s (%s)", row.get('name'),
                           row.get('status'), row.get('detail'))


async def _shutdown(app):
    """Cleanup on shutdown."""
    logger.info("[*] NexShell C2 shutting down...")

    # Detach bus handlers first: a sink that outlives its database keeps the
    # SQLite file open and would resurrect it on the next unrelated event.
    try:
        from c2.api.ws import unwire_event_bus_to_ws
        unwire_event_bus_to_ws(getattr(app.state, 'ws_bridge_handler', None))
    except Exception:
        pass
    try:
        from c2.event_log import unwire_event_bus_to_db
        unwire_event_bus_to_db(getattr(app.state, 'event_log_handler', None))
    except Exception:
        pass

    try:
        await app.state.agent_manager.shutdown()
    except Exception:
        pass
    try:
        if getattr(app.state, "nex_db", None) is not None:
            app.state.nex_db.close()
    except Exception:
        pass
    try:
        from c2 import loop as _loop
        _loop.reset_loop()
    except Exception:
        pass


def _ensure_admin(app, cfg):
    """
    Create the first admin operator if the database has none.

    The password is taken from NEXSHELL_ADMIN_PASSWORD. If it is not set,
    a cryptographically random password is generated and printed exactly
    once to stderr (never written to the log file).
    """
    db = app.state.nex_db
    if db is None:
        raise RuntimeError("Cannot bootstrap admin: database unavailable")

    if db.count_operators() > 0:
        return

    password = os.environ.get('NEXSHELL_ADMIN_PASSWORD', '')
    generated = not password
    if generated:
        password = secrets.token_urlsafe(18)

    if len(password) < 12:
        raise RuntimeError(
            "NEXSHELL_ADMIN_PASSWORD must be at least 12 characters"
        )

    from c2.auth import PasswordHasher
    db.add_operator('admin', PasswordHasher.hash(password), role='admin')

    if generated:
        print("\n" + "=" * 70, file=sys.stderr)
        print("  FIRST-RUN ADMIN CREDENTIALS — SHOWN ONCE", file=sys.stderr)
        print("  username: admin", file=sys.stderr)
        print(f"  password: {password}", file=sys.stderr)
        print("  Set NEXSHELL_ADMIN_PASSWORD before first start to choose "
              "your own.", file=sys.stderr)
        print("=" * 70 + "\n", file=sys.stderr)
    else:
        logger.info("[+] Admin operator created from NEXSHELL_ADMIN_PASSWORD")


def _configure_logging(cfg):
    """Console + rotating-free file logging for standalone launches."""
    level = getattr(logging, cfg.log_level, logging.INFO)
    root = logging.getLogger()
    root.setLevel(level)
    if root.handlers:
        return

    fmt = logging.Formatter(
        '%(asctime)s  %(levelname)-8s  %(name)s: %(message)s'
    )
    console = logging.StreamHandler()
    console.setFormatter(fmt)
    root.addHandler(console)

    log_path = Path(cfg.log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        file_handler = logging.FileHandler(log_path, encoding='utf-8')
        file_handler.setFormatter(fmt)
        root.addHandler(file_handler)
    except OSError as exc:
        logger.warning(f"[!] File logging disabled: {exc}")


def main(argv=None):
    """Standalone C2 entry point: python -m c2.server [options]."""
    parser = argparse.ArgumentParser(
        prog='nexshell-c2',
        description='NexShell C2 server (FastAPI)',
    )
    parser.add_argument('--host', help='Bind address (default: config/127.0.0.1)')
    parser.add_argument('--port', type=int, help='Bind port (default: 8000)')
    parser.add_argument('--debug', action='store_true', help='Enable debug mode')
    args = parser.parse_args(argv)

    from c2.config import C2Config
    cfg = C2Config.load()
    if args.host:
        cfg.host = args.host
    if args.port:
        cfg.port = args.port
    if args.debug:
        cfg.debug = True
    cfg.validate()
    _configure_logging(cfg)

    try:
        import uvicorn
    except ImportError:
        print("[!] uvicorn not installed. Run: pip install -r requirements_c2.txt",
              file=sys.stderr)
        return 2

    app = create_app(cfg)
    _filter_third_party_deprecations()
    uvicorn.run(app, host=cfg.host, port=cfg.port,
                log_level=cfg.log_level.lower())
    return 0


def _filter_third_party_deprecations():
    """Silence known upstream deprecations so ``-W error`` stays usable.

    ``uvicorn`` imports ``websockets.legacy``, which warns on import. With
    ``python -W error::DeprecationWarning`` that turns into a hard crash at
    startup — for a warning in someone else's package that we cannot fix without
    a dependency upgrade.

    Two upstream warnings surface, and they are attributed differently:

    * ``websockets.legacy`` warns from its own module (module matches
      ``websockets``);
    * ``websockets.server.WebSocketServerProtocol`` warns with
      ``stacklevel=2``, so the warning is attributed to the importer —
      ``uvicorn.protocols.websockets.websockets_impl``.

    The filter therefore covers exactly those two package trees. A
    DeprecationWarning raised by NexShell code still escapes and still fails the
    run, which is the whole point of running with ``-W error``.
    """
    import warnings

    warnings.filterwarnings(
        'ignore',
        message=r'.*is deprecated.*',
        category=DeprecationWarning,
        module=r'(websockets|uvicorn\.protocols\.websockets)(\..*)?',
    )


def _apply_v3_schema(db):
    """Apply v3 schema extensions directly to the SQLite file.

    NexDB uses threading.local() connections, so we open a direct
    sqlite3 connection to the file to ensure schema is applied once
    on the file regardless of which thread calls this.
    """
    import sqlite3 as _sq3
    from db.schema_v3 import SCHEMA_V3

    db_path = str(db.db_path)
    conn = _sq3.connect(db_path, check_same_thread=False)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.executescript(SCHEMA_V3)
        conn.commit()
    finally:
        conn.close()
    logger.info(f"[+] v3 schema applied to {db_path}")


if __name__ == '__main__':
    raise SystemExit(main())

