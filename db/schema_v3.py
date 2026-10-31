#!/usr/bin/env python3
"""
NexShell v3 — Database Schema Extension  (db/schema_v3.py)
Adds C2-specific tables on top of existing v2 SQLite DB.
Applied automatically when C2 mode starts — never modifies v2 tables.
"""

SCHEMA_V3 = """
PRAGMA foreign_keys=ON;

-- ─────────────────────────────────────────────────────────────────────────────
--  C2 Agents  (managed agents — distinct from v2 sessions)
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS c2_agents (
    id           TEXT    PRIMARY KEY,
    session_id   INTEGER REFERENCES sessions(id) ON DELETE SET NULL,
    external_id  TEXT    UNIQUE,
    hostname     TEXT    DEFAULT '',
    ip_address   TEXT    DEFAULT '',
    username     TEXT    DEFAULT '',
    os_type      TEXT    DEFAULT 'unknown',   -- windows / linux / macos
    os_version   TEXT    DEFAULT '',
    arch         TEXT    DEFAULT '',          -- x64 / x86 / arm64
    integrity    TEXT    DEFAULT 'medium',    -- low / medium / high / system
    icon_state   TEXT    DEFAULT 'default',   -- default / scanned / compromised / admin
    first_seen   TEXT    DEFAULT (datetime('now')),
    last_seen    TEXT    DEFAULT (datetime('now')),
    beacon_count INTEGER DEFAULT 0,
    status       TEXT    DEFAULT 'active',    -- active / sleeping / dead
    sleep_sec    INTEGER DEFAULT 10,
    jitter_pct   INTEGER DEFAULT 20,
    tags         TEXT    DEFAULT '[]',
    metadata     TEXT    DEFAULT '{}'
);

-- ─────────────────────────────────────────────────────────────────────────────
--  C2 Tasks  (per-agent command queue)
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS c2_tasks (
    id           TEXT    PRIMARY KEY,
    agent_id     TEXT    REFERENCES c2_agents(id) ON DELETE CASCADE,
    operator     TEXT    DEFAULT 'operator',
    task_type    TEXT    DEFAULT 'shell',     -- shell / plugin / upload / download
    command      TEXT    NOT NULL,
    output       TEXT    DEFAULT '',
    status       TEXT    DEFAULT 'pending',   -- pending / sent / running / done / failed / timeout
    priority     INTEGER DEFAULT 5,          -- 1=highest, 10=lowest
    created_at   TEXT    DEFAULT (datetime('now')),
    sent_at      TEXT    DEFAULT '',
    started_at   TEXT    DEFAULT '',
    finished_at  TEXT    DEFAULT '',
    artifacts    TEXT    DEFAULT '[]'
);

-- ─────────────────────────────────────────────────────────────────────────────
--  Credential Vault  (Fernet-encrypted secrets)
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS c2_credentials (
    id           TEXT    PRIMARY KEY,
    agent_id     TEXT    REFERENCES c2_agents(id) ON DELETE SET NULL,
    cred_type    TEXT    NOT NULL,    -- password / hash / ticket / token / key / cookie
    username     TEXT    DEFAULT '',
    domain       TEXT    DEFAULT '',
    secret_enc   BLOB    NOT NULL,    -- Fernet encrypted bytes
    hash_type    TEXT    DEFAULT '',  -- ntlm / sha1 / kerberos / bcrypt / md5
    source       TEXT    DEFAULT '',  -- plugin name / manual / browser / etc
    verified     INTEGER DEFAULT 0,
    reusable     INTEGER DEFAULT 0,
    created_at   TEXT    DEFAULT (datetime('now')),
    expires_at   TEXT    DEFAULT '',
    metadata     TEXT    DEFAULT '{}'
);

-- ─────────────────────────────────────────────────────────────────────────────
--  C2 Events  (persistent event log — mirrors in-memory event bus)
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS c2_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type   TEXT    NOT NULL,
    source       TEXT    DEFAULT '',
    agent_id     TEXT    DEFAULT '',
    operator     TEXT    DEFAULT '',
    severity     TEXT    DEFAULT 'info',  -- info / success / warning / error / critical
    message      TEXT    DEFAULT '',
    data         TEXT    DEFAULT '{}',
    ts           TEXT    DEFAULT (datetime('now'))
);

-- ─────────────────────────────────────────────────────────────────────────────
--  C2 Operators  (multi-operator support)
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS c2_operators (
    id           TEXT    PRIMARY KEY,
    username     TEXT    UNIQUE NOT NULL,
    password_hash TEXT   NOT NULL,          -- bcrypt hash
    role         TEXT    DEFAULT 'operator', -- admin / operator / viewer
    api_key      TEXT    UNIQUE,
    last_login   TEXT    DEFAULT '',
    active       INTEGER DEFAULT 1,
    created_at   TEXT    DEFAULT (datetime('now'))
);

-- ─────────────────────────────────────────────────────────────────────────────
--  C2 Listeners  (persistent listener config)
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS c2_listeners (
    id           TEXT    PRIMARY KEY,
    name         TEXT    UNIQUE NOT NULL,
    ltype        TEXT    NOT NULL,    -- http / https / tcp / ws / wss
    host         TEXT    DEFAULT '0.0.0.0',
    port         INTEGER NOT NULL,
    ssl_cert     TEXT    DEFAULT '',
    ssl_key      TEXT    DEFAULT '',
    path         TEXT    DEFAULT '/api/ping',
    xor_key      TEXT    DEFAULT '',
    status       TEXT    DEFAULT 'stopped',  -- running / stopped / error
    agents_count INTEGER DEFAULT 0,
    created_at   TEXT    DEFAULT (datetime('now')),
    metadata     TEXT    DEFAULT '{}'
);

-- ─────────────────────────────────────────────────────────────────────────────
--  C2 Audit Log  (tamper-evident hash chain)
--  Each row commits to the previous one: entry_hash = H(prev_hash || payload).
--  Editing or deleting a row breaks every subsequent link, which the
--  /api/v1/audit/verify endpoint reports.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS c2_audit (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type   TEXT    NOT NULL,
    source       TEXT    DEFAULT '',
    agent_id     TEXT    DEFAULT '',
    operator     TEXT    DEFAULT '',
    severity     TEXT    DEFAULT 'info',
    message      TEXT    DEFAULT '',
    data         TEXT    DEFAULT '{}',
    ts           TEXT    DEFAULT (datetime('now')),
    prev_hash    TEXT    NOT NULL,
    entry_hash   TEXT    NOT NULL
);

-- ─────────────────────────────────────────────────────────────────────────────
--  C2 Revocations  (per-agent identity kill switch)
--  A revoked external_id is refused even if the caller still holds a valid
--  derived key, so a stolen implant cannot re-enrol.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS c2_revocations (
    external_id  TEXT    PRIMARY KEY,
    operator     TEXT    DEFAULT '',
    revoked_at   TEXT    DEFAULT (datetime('now'))
);

-- ─────────────────────────────────────────────────────────────────────────────
--  C2 Claims  (multi-operator deconfliction)
--  A claim is an advisory lock on one target: two operators working the same
--  engagement must not task the same host simultaneously by accident. Claims
--  expire so a crashed operator session cannot freeze a target forever.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS c2_claims (
    agent_id     TEXT    PRIMARY KEY,
    operator     TEXT    NOT NULL,
    note         TEXT    DEFAULT '',
    claimed_at   TEXT    DEFAULT (datetime('now')),
    expires_at   TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_c2_claims_operator ON c2_claims(operator);

-- ─────────────────────────────────────────────────────────────────────────────
--  Performance Indexes
-- ─────────────────────────────────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_c2_agents_status   ON c2_agents(status);
CREATE INDEX IF NOT EXISTS idx_c2_agents_ip       ON c2_agents(ip_address);
CREATE INDEX IF NOT EXISTS idx_c2_tasks_agent     ON c2_tasks(agent_id, status);
CREATE INDEX IF NOT EXISTS idx_c2_tasks_priority  ON c2_tasks(priority, created_at);
CREATE INDEX IF NOT EXISTS idx_c2_creds_agent     ON c2_credentials(agent_id);
CREATE INDEX IF NOT EXISTS idx_c2_creds_username  ON c2_credentials(username);
CREATE INDEX IF NOT EXISTS idx_c2_creds_type      ON c2_credentials(cred_type);
CREATE INDEX IF NOT EXISTS idx_c2_events_type     ON c2_events(event_type, ts);
CREATE INDEX IF NOT EXISTS idx_c2_events_agent    ON c2_events(agent_id, ts);
CREATE INDEX IF NOT EXISTS idx_c2_listeners_port  ON c2_listeners(port);
CREATE INDEX IF NOT EXISTS idx_c2_audit_type      ON c2_audit(event_type, ts);
CREATE INDEX IF NOT EXISTS idx_c2_audit_agent     ON c2_audit(agent_id, ts);
"""
