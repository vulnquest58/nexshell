# Commit Plan — hardening + dashboard release

`git` is **not installed** on this machine, so nothing has been committed. This
file records exactly what is staged for review and how to land it once Git is
available.

## 1. Pre-flight (no Git required)

```bash
python -m compileall -q -x "payloads[\\/].*" .
node --check web/templates/assets/app.js
python -W error::ResourceWarning -W error::DeprecationWarning -m unittest discover -s tests -t . -v
python -m core.integrity verify plugins
python -m core.integrity verify payloads --recursive \
  --patterns "*.py,*.sh,*.ps1,*.php,*.asp,*.aspx,*.jsp,*.rb,*.pl,*.lua,*.go,*.txt,*.sct,*.vbs" \
  --manifest MANIFEST.json
```

All five pass as of this writing (288 tests, 0 failures).

## 2. What must NOT be committed

| Path | Why |
|---|---|
| `~/.nexshell/integrity.key` | signing private key — stays on the signing host |
| `~/.nexshell/vault.key`, `atrest.key` | decryption material for the vault and loot |
| `~/.nexshell/c2_config.json` | contains `secret_key` (JWT), `agent_key`, API keys |
| `~/.nexshell/nexshell.db` | engagement data: targets, loot, credentials |
| `db/*.sqlite3`, `*.log` | runtime state |

`.gitignore` now covers all of these plus `_*.py` / `_*.js` / `_*.txt` scratch
files. The only key that *does* belong in the repo is the **public** release key
`trust/integrity.pub` — it is what lets anyone verify a signed manifest.

## 3. Suggested commit sequence

Land in this order so every commit is independently valid and reviewable.

### Commit 1 — C2 correctness fixes
```
c2/agents/manager.py        upsert instead of REPLACE; scoped task_result;
                            event-driven exec; icon state; health sweep
c2/api/agents.py            redacted metadata; icon states; sleep keys
db/database.py              reconnect-safe connections; indexed get_host;
                            event log; at-rest hooks
db/schema_v3.py             c2_audit, c2_revocations, indexes
core/event_bus.py           bounded worker pool
core/plugin.py              per-run isolation; FK-safe loot/finding
vault/crypto.py             fail closed without cryptography
tests/test_task_lifecycle.py, tests/test_db_connection.py,
tests/test_agent_state.py, tests/test_vault_crypto.py
```
Message: `Fix C2 task persistence, live delivery and vault fail-closed`

### Commit 2 — Authorization and API hardening
```
c2/auth.py                  require_role / require_operator; WSTicketStore
c2/api/{agents,credentials,plugins,reports,ws}.py
c2/redact.py                shared redaction
c2/loop.py                  thread-safe event-loop bridge
c2/event_log.py             single c2_events sink
c2/server.py                CSP, Permissions-Policy, kill-switch middleware
tests/test_rbac.py, tests/test_ws_bridge.py, tests/test_event_log.py
```
Message: `Add role-based authorization, CSP and thread-safe event delivery`

### Commit 3 — Artifact integrity and encryption at rest
```
core/integrity.py           Ed25519 manifests; env + trust-key resolution
core/atrest.py              AES-256-GCM for loot and evidence
core/fileperm.py            Windows DACL hardening (never touches directories)
plugins/.manifest.json      signed
payloads/MANIFEST.json      signed
trust/integrity.pub         release verification key
payloads/__init__.py        manifest gate + input validation
tests/test_integrity.py, tests/test_atrest.py
```
Message: `Sign plugins/payloads and encrypt harvested data at rest`

### Commit 4 — Red Team control plane
```
c2/agent_keys.py            per-agent derived keys + replay window
c2/audit.py                 tamper-evident hash chain
c2/killswitch.py            emergency seal
c2/scope.py                 engagement-scope enforcement
c2/claims.py                multi-operator target leases
c2/attackpath.py            attack-path resolver
c2/api/{system,evidence}.py new endpoints
evidence/collector.py       signed bundle export
tests/test_hardening.py, tests/test_graph_groups.py, tests/test_claims.py
```
Message: `Add per-agent keys, audit chain, kill switch and scope enforcement`

### Commit 5 — Dashboard: graph presentation + operator views
```
web/templates/index.html    Plugins / Loot & Evidence / Security Posture routes
web/templates/assets/app.js folder indexes, six palettes, dust field,
                            display panel, WS tickets, role gating
web/templates/assets/app.css
web/__init__.py             package the assets into the wheel
docs/images/*.png           captured screenshots
tests/test_assets.py
```
Message: `Rebuild neural map with folder groups, curated palettes and ambience`

### Commit 6 — Build, CI and documentation
```
pyproject.toml              package data; cryptography as a c2 dependency
setup.sh                    install the full package tree
.github/workflows/ci.yml    node --check, asset gates, manifest verification,
                            wheel content assertions
README.md, docs/SECURITY.md, .gitignore
```
Message: `Ship dashboard assets, harden CI and document the security model`

## 4. Landing

```bash
git init                      # only if this tree is not already a repository
git add -A
git status --short            # confirm no key/db/log file is staged
git commit -m "…"             # one commit per group above
```

Before pushing, re-run section 1 and confirm `git status` shows **no** file
matching `*.key`, `*.db`, `*config*.json` from `~/.nexshell`.
