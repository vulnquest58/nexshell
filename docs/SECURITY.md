# NexShell — Artifact & Data Security

This document covers the protections applied to the two things an operator
cannot afford to have altered: **the code NexShell loads** and **the data it
collects**.

---

## 1. Why these layers exist

NexShell has two properties that make it an attractive target:

1. `plugins/` is an **auto-discovery directory** — every `*.py` file in it is
   imported and executed with the operator's privileges.
2. `~/.nexshell/nexshell.db` accumulates **harvested credentials, hashes, keys
   and evidence** for the duration of an engagement.

Before this hardening, a single writable file in `plugins/` meant code
execution inside the C2 server, and a copied `nexshell.db` meant handing over
the engagement's entire secret material.

---

## 2. Plugin and payload integrity

### What is signed

Each file is reduced to `sha256(name, bytes)` and, when an operator key is
present, that digest is signed with **Ed25519** over the string
`"<relative-path>:<sha256>"`. Binding the name into the signed string means a
signed entry cannot be copied from one file to another.

Manifests:

| Artifact | Manifest | Keyed by |
|---|---|---|
| `plugins/` | `plugins/.manifest.json` | file name |
| `payloads/` | `payloads/MANIFEST.json` | POSIX relative path (`linux/bash_tcp.sh`) |

### Enforcement modes

Both gates read an environment variable and support the same three modes:

| Mode | Plugins (`NEXSHELL_PLUGIN_INTEGRITY`) | Payloads (`NEXSHELL_PAYLOAD_INTEGRITY`) |
|---|---|---|
| `off` | no verification | no verification |
| `warn` *(default)* | verify, log, **load anyway** | verify, log, **render anyway** |
| `enforce` | refuse unsigned/mismatched files | refuse to render untrusted templates |

`warn` is the default so an upgrade never bricks a running deployment; it is not
a security boundary. **Use `enforce` on any host you care about.**

```bash
export NEXSHELL_PLUGIN_INTEGRITY=enforce
export NEXSHELL_PAYLOAD_INTEGRITY=enforce
python -m c2.server
```

### Operator workflow

```bash
# 1. Once per operator (private key never leaves your workstation)
python -m core.integrity init
#    -> ~/.nexshell/integrity.key  (0600 / owner-only ACL)
#    -> ~/.nexshell/integrity.pub

# 2. Sign the artifacts you ship
python -m core.integrity sign plugins
python -m core.integrity sign payloads --recursive \
    --patterns "*.py,*.sh,*.ps1,*.php,*.asp,*.aspx,*.jsp,*.rb,*.pl,*.lua,*.go,*.txt,*.sct,*.vbs" \
    --output MANIFEST.json

# 3. Verify before (or after) a deployment
python -m core.integrity verify plugins
python -m core.integrity verify payloads --recursive --manifest MANIFEST.json
```

Operators without a key can still pin **digests** (`--unsigned`). That detects
accidental edits and supply-chain drift, but not a deliberate attacker who can
recompute the hash — sign with a key for that.

### Runtime visibility

* The server logs `Plugin integrity: N trusted, M untrusted (…)` at startup and
  warns per file.
* `GET /api/v1/plugins/integrity` (admin only) returns the per-file report for
  both plugins and payload templates.
* `PayloadLibrary.verify()` returns the payload report programmatically.

---

## 3. Encryption at rest

### What is encrypted

| Data | Policy | Notes |
|---|---|---|
| `loot.data` for credential/hash/key/token/cookie/ticket categories | `sensitive` (default) | matched by substring, so `api_tokens`, `private_keys`, `creds` are covered |
| `loot.data` for every category | `all` | |
| `evidence.data_text` previews | always (unless `off`) | chain-of-custody previews often contain key material |
| Vault secrets (`c2_credentials.secret_enc`) | always | separate key, see §4 |

Set the policy with `NEXSHELL_ATREST` = `off` | `sensitive` | `all`.

### Construction

* **AES-256-GCM**, 12-byte random nonce per record (`os.urandom`) — the same
  plaintext stored twice produces two different ciphertexts, so equality leaks
  nothing.
* **AAD = `"<category>|<host>"`** — moving a ciphertext to another row, host or
  category invalidates the authentication tag. Record-swapping attacks fail.
* The key is derived with **HKDF-SHA256** from `~/.nexshell/atrest.key`
  (override with `NEXSHELL_ATREST_KEY`), domain-separated from the vault key.
* Ciphertexts carry the `enc:v1:` prefix, so the format is versioned and
  pre-existing plaintext rows keep working — migration is incremental, no
  rewrite needed.

### Failure behaviour

Decryption failures never crash a view: the value is replaced with
`<undecryptable: wrong key or corrupted record>` and a warning is logged. That
keeps a wrong-key deployment diagnosable instead of blank.

> **Losing `atrest.key` loses the encrypted loot.** Back it up with the same
> care as `vault.key`, and keep both off the engagement host when possible.

---

## 4. Key matrix

| Material | Path | Protection | Purpose |
|---|---|---|---|
| JWT signing | `~/.nexshell/c2_config.json` (`secret_key`) | file restricted to the operator | operator session tokens |
| Agent enrolment | `c2_config.json` (`agent_key`) | same | implant authentication (`X-Agent-Key`) |
| Vault (credentials) | `~/.nexshell/vault.key` | Fernet/AES-CBC+HMAC, fail-closed | `c2_credentials.secret_enc` |
| At-rest (loot/evidence) | `~/.nexshell/atrest.key` | AES-256-GCM, HKDF-derived | `loot.data`, `evidence.data_text` |
| Artifact signing | `~/.nexshell/integrity.key` / `.pub` | Ed25519, private key `0600` | plugin + payload manifests |

On Windows, `os.chmod` has no effect on access control, so `core/fileperm.py`
applies an explicit DACL (`icacls /inheritance:r`) to every key and config file
NexShell creates.

---

## 5. Transport honesty

The HTTP/WebSocket transports offer an optional XOR obfuscation layer
(`xor_key`). It is **obfuscation, not encryption**: the key is embedded in the
generated agent, so anyone who captures the agent can decode the channel. It
exists to defeat casual string matching, nothing more.

For confidential transport use `https`/`wss`, or front the HTTP tunnel with a
real TLS endpoint. Keys are validated against `[A-Za-z0-9+/=_.:-]` before being
interpolated into generated shell/PowerShell, so a key cannot inject code into
the agent.

Likewise, `PayloadLibrary.render()` rejects an `LHOST` that is not a hostname or
IP literal and an `LPORT` outside `1-65535` — the operator-supplied target is
never concatenated into generated code unvalidated.

---

## 6. Verification

```bash
python -m compileall -q -x "payloads[\\/].*" .
python -W error::ResourceWarning -W error::DeprecationWarning -m unittest discover -s tests -t . -v
```

> ``-t .`` is required: it imports ``tests`` as a package, which runs
> ``tests/__init__.py``. That module redirects ``NEXSHELL_CONFIG_DIR``,
> ``NEXSHELL_ATREST_KEY`` and the default database into a throwaway directory.
> Without it, a test that generates an API key overwrites the operator's real
> ``~/.nexshell/c2_config.json``.

Relevant suites:

| Suite | Covers |
|---|---|
| `tests/test_integrity.py` | Ed25519 primitives, manifest binding, registry enforcement, payload gate, input validation |
| `tests/test_atrest.py` | GCM round-trip, nonce uniqueness, AAD binding, policy modes, DB integration, wrong-key behaviour |
| `tests/test_vault_crypto.py` | vault fail-closed behaviour |
| `tests/test_rbac.py` | admin-only integrity endpoint, secret masking, exports |

`tests/test_integrity.py::ShippedArtifactsTests` asserts that the committed
manifests match the files on disk — a drifted template or plugin fails CI.

---

## 7. Known limits

* **`warn` is the default.** A deployment that never sets `enforce` is only
  detecting, not preventing.
* Digest-only manifests do not stop an attacker who can also rewrite the
  manifest. Sign with the operator key for a real boundary.
* Encryption at rest protects data **at rest**. A process that can read the key
  file can read the loot; run the C2 under a dedicated account.
* `search_loot(keyword=…)` matches the stored form, so keyword search does not
  see inside encrypted rows — use the category/host/session filters instead.
