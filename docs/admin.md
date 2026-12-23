# Swarm Control Plane (`swarm-server`) — Admin Configuration & Operations Guide

`swarm-server` is configured exclusively via environment variables at process startup and governed at runtime by an append-only, versioned `AdminPolicy` stored in SQLite.

---

## 1. Environment Variables

### Core Server & Storage

| Variable | Default | Required | Notes |
| --- | --- | --- | --- |
| `SWARM_BIND_ADDR` | `127.0.0.1:8090` | No | `IP:port` socket address (e.g., `0.0.0.0:8443`). Must use an unprivileged port above `1024` for non-root deploys. |
| `SWARM_DB_PATH` | `./swarm.db` | No | Path to the SQLite database. **Must reside on a local filesystem** (ext4/xfs/tmpfs); startup fails closed on NFS mounts (`statfs` check). Parent directory is created automatically and `swarm.db` is set to `0600`. |
| `SWARM_DEFAULT_UPSTREAM_URL` | `[http://127.0.0.1:8080/v1](http://127.0.0.1:8080/v1)` | No | **Empty-DB bootstrap only.** Sets `models.default_base_url` in Policy v1 and auto-adds its scheme/host/port to `models.allowed_upstreams` (alongside `127.0.0.1` and `localhost`). Ignored once a policy exists in SQLite. |
| `SWARM_BROADCAST_CAPACITY` | `1024` | No | In-memory SSE fan-out ring buffer size. Lagging nodes recover seamlessly from the SQLite `outbox_events` table without dropping events. |
| `RUST_LOG` | `swarm_server=info,tower_http=info` | No | Standard `tracing_subscriber` `EnvFilter` directive (e.g., `swarm_server=debug,sqlx=warn`). |

### mTLS & Bootstrap Access Control

| Variable | Default | Required | Notes |
| --- | --- | --- | --- |
| `SWARM_TLS_CERT` | *(unset)* | Yes (prod) | Path to the server certificate chain PEM file. |
| `SWARM_TLS_KEY` | *(unset)* | Yes (prod) | Path to the server private key PEM file (`chmod 600`). |
| `SWARM_TLS_CLIENT_CA` | *(unset)* | Yes (prod) | Path to the trusted CA bundle PEM used to verify client certificates. All three `SWARM_TLS_*` variables must be set together; partial configuration aborts startup. |
| `SWARM_BOOTSTRAP_ADMIN_USERS` | *(unset)* | Yes (when mTLS is on) | Comma-separated list of admin email addresses (e.g., `alice@corp.example,bob@corp.example`). Normalized to lowercase and validated as `local@domain`. See bootstrap behavior below. |
| `SWARM_INSECURE_DEV_USER` | *(unset)* | Dev only | Single-user escape hatch when all three `SWARM_TLS_*` vars are unset (e.g., `admin@localhost`). **Refuses to start on any non-loopback `SWARM_BIND_ADDR`.** |

### How `SWARM_BOOTSTRAP_ADMIN_USERS` Behaves on Startup

* **Fresh (empty) database:** Seeds Policy v1 with both `access.admin_users` and `access.allowed_users` initialized to the bootstrap list (`mode: "superset_of"`).
* **Existing database:** Checks whether every listed email is already present in both `access.admin_users` and `access.allowed_users`.
* If all are present: **no-op** (no policy version bump).
* If any are missing: merges them in and publishes a new policy version attributed to `system-bootstrap-env`.
* If a policy uses `mode: "subset_of"` and a bootstrap email is outside its `allowed` set, startup fails closed.

---

## 2. Non-Root `tmux` Deployment & Shared-Identity Notes

### Recommended Directory Layout & Permissions

Keep the database on local disk (never NFS) inside a `0700` directory so SQLite's `-wal` and `-shm` sidecar files inherit directory isolation:

```bash
mkdir -p /var/tmp/swarm-server/data
chmod 700 /var/tmp/swarm-server /var/tmp/swarm-server/data

```

Store environment variables in a `0600` file rather than passing them inline on a shared shell command line:

```bash
# /var/tmp/swarm-server/server.env (chmod 600)
export SWARM_BIND_ADDR="0.0.0.0:8443"
export SWARM_DB_PATH="/var/tmp/swarm-server/data/swarm.db"
export SWARM_DEFAULT_UPSTREAM_URL="https://llm.corp.internal/v1"
export SWARM_TLS_CERT="/path/to/server-chain.pem"
export SWARM_TLS_KEY="/path/to/server.key"
export SWARM_TLS_CLIENT_CA="/path/to/corp-client-ca.pem"
export SWARM_BOOTSTRAP_ADMIN_USERS="alice@corp.example,bob@corp.example"
export RUST_LOG="swarm_server=info,tower_http=info"

```

### Running & Restarting Safely in `tmux`

Launch in a detached named session and tee logs to a local file so scrollback limits don't eat diagnostics:

```bash
tmux new-session -d -s swarm-server \
  'bash -lc "source /var/tmp/swarm-server/server.env && exec /path/to/swarm-server 2>&1 | tee -a /var/tmp/swarm-server/server.log"'

```

* **Viewing logs without risking accidental kills:** Attach read-only (`tmux attach -r -t swarm-server`) or `tail -f /var/tmp/swarm-server/server.log`. Always detach with `Ctrl+b d`.
* **Graceful restarts & TLS cert rotation:** `swarm-server` reads `SWARM_TLS_*` files once at startup. To rotate certificates or deploy a new binary, send `SIGTERM` to `swarm-server` (e.g., `pkill -TERM -x swarm-server`) so it stops accepting new connections, closes SSE streams, and drains in-flight mTLS requests (up to 6s) before exiting. Connected `swarm-agent` nodes automatically reconnect using `Last-Event-ID` and retry in-flight completion POSTs.
* **Shared admin identity files:** `swarm-server` extracts caller identity from the client certificate's `rfc822Name` SAN (falling back to Subject DN `emailAddress`, OID `1.2.840.113549.1.9.1`) and ignores any `created_by` field in request bodies.
* If multiple operators share one `.pfx`/PEM admin identity file, every policy change or rollback made with that cert will be attributed to the shared cert's email in `policy_history`.
* **Best practice:** Put each admin's **individual** corporate email in `SWARM_BOOTSTRAP_ADMIN_USERS` (or grant them admin via `/ui/policy`) so operators authenticate with their own certs for day-to-day changes, and reserve shared identity files for break-glass recovery or automation scripts.


* **Health endpoint:** `GET /api/v1/health` requires a valid CA-signed mTLS client certificate, but does **not** require that certificate's email to be in `allowed_users`—useful for automated probes without granting control-plane access.

---

## 3. Managing Policy via API & Web UI

### Web UI vs. API Coverage

* **Web UI (`/ui/policy`)** supports: adding/removing `allowed_users` and `admin_users`, updating `default_base_url` and `require_upstream_mtls`, adding/removing `models.allowed_upstreams`, basic model upsert/enable/disable/delete, problem limits (`max_parallel_workers`, `max_planner_turns`, `task_timeout_secs`), and rolling back to previous versions.
* **API (`POST /api/v1/policy`) is required** to modify: `audit`, `rlimits`, `mcp`, `models.unlisted_allowed` / `unlisted_fs_access_mode`, `models.*.max_context_size`, `models.*.tls_server_name`, `models.default_tls_server_name`, or switching `PolicySet`/`PolicyScalar` modes (e.g., `locked` vs `subset_of` vs `superset_of`).

### Policy REST Endpoints

| Method & Path | Access | Description |
| --- | --- | --- |
| `GET /api/v1/policy/latest` | Any allowed user | Returns the active `AdminPolicy` JSON. |
| `GET /api/v1/policy/history?limit=50` | Admin only | Lists policy version metadata (`version`, `created_by`, `created_at`), newest first (`limit` clamped to `1..=200`). |
| `GET /api/v1/policy/{version}` | Admin only | Fetches a specific historical `AdminPolicy` JSON. |
| `POST /api/v1/policy` | Admin only | Validates and publishes a new policy version (`current + 1`). Returns `201 Created` with the published policy. |
| `POST /api/v1/policy/{version}/rollback` | Admin only | Restores historical `{version}` as a brand-new `current + 1` version. Optional body: `{"expected_version": 5}`. Returns `201 Created`. |

### `POST /api/v1/policy` Request Envelope

```json
{
  "expected_version": 1,
  "policy": { "...": "Full AdminPolicy object (see Section 4)" }
}

```

* `expected_version` is optional but strongly recommended when multiple admins operate concurrently (returns `409 Conflict` on stale writes).
* `policy.version` in the body is overwritten server-side to `current_version + 1`.
* **Live propagation:** Publishing or rolling back broadcasts `PolicyUpdated` over SSE. Connected `swarm-agent` nodes immediately refresh their cached policy, upcoming turns/tasks enforce the new rules immediately, and any SSE connection belonging to a removed user is terminated immediately.

### Example `curl` Workflow (Read → Edit → Publish)

`curl` supports mTLS using either split PEM files (`--cert` / `--key`) or a PKCS#12 archive (`--cert-type P12 --cert file.pfx:pass`), alongside `--cacert` for the server CA:

```bash
# Common mTLS flags (PEM example — or use: --cert-type P12 --cert admin.pfx:PASS)
MTLS="--cacert /path/to/corp-ca.pem --cert /path/to/admin.pem --key /path/to/admin.key"
BASE="https://swarm.corp.internal:8443/api/v1"

# 1. Fetch active policy
curl -sS $MTLS "$BASE/policy/latest" > policy.json

# 2. Inspect current version, edit policy.json, then wrap and publish with optimistic lock
CUR_VER=$(jq '.version' policy.json)
jq --argjson v "$CUR_VER" '{expected_version: $v, policy: .}' policy.json \
  | curl -sS $MTLS -X POST "$BASE/policy" \
      -H "Content-Type: application/json" \
      --data-binary @-

# 3. Roll back to version 3 if needed
curl -sS $MTLS -X POST "$BASE/policy/3/rollback" \
  -H "Content-Type: application/json" \
  -d '{"expected_version": 4}'

```

*(Note: Do not attach browser `Origin` or `Sec-Fetch-Site` headers to CLI API calls; the server rejects mismatched cross-origin headers with `403 Forbidden`.)*

---

## 4. Full `AdminPolicy` JSON Schema Reference

Every object in `AdminPolicy` enforces `deny_unknown_fields`: **unknown or misspelled keys are rejected**.

### Reusable Governance Primitives

#### `PolicyScalar<T>` (ordered values: `u64` or `FsAccessMode`)

* `{"mode": "locked", "value": <T>}` — Cannot be overridden by hosts or problems.
* `{"mode": "bounded", "default": <T>, "min": <T|null>, "max": <T|null>}` — Optional `min`/`max` ceilings (`min <= default <= max`).
* `{"mode": "default", "value": <T>}` — Default value with no admin floor/ceiling.

#### `PolicyToggle` (booleans)

* `{"mode": "locked", "value": true|false}`
* `{"mode": "default", "value": true|false}`

#### `PolicySet<T>` (ordered deduplicated sets)

* `{"mode": "locked", "values": [<T>, ...]}` — Exact set enforced.
* `{"mode": "subset_of", "default": [<T>, ...], "allowed": [<T>, ...]}` — Lower layers may narrow, never exceed `allowed` (`default` must be a subset of `allowed`).
* `{"mode": "superset_of", "default": [<T>, ...], "required": [<T>, ...]}` — Lower layers may add, never remove `required` (`required` must be a subset of `default`).

#### Shared Enum Values

* **`FsAccessMode`:** `"read_only"` | `"read_write"` (`read_only < read_write`)
* **`AgentRole`:** `"planner"` | `"worker"` | `"auditor"`
* **`ToolCategory`:** `"shell_exec"` | `"file_write"` | `"file_delete"` | `"network"` | `"subagent"` | `"mcp_tool"`
* **`AllowedScheme`:** `"https_only"` | `"http_or_https"`
* **`PortRule`:** `{"mode": "any"}` | `{"mode": "exact", "port": 443}` | `{"mode": "range", "min": 8000, "max": 8999}`
* **`McpAccessMode`:** `"read_only"` | `"mutating"` (`read_only < mutating`)
* **`McpAuthScheme`:** `{"scheme": "bearer"}` | `{"scheme": "raw_header", "name": "X-Api-Key"}`

---

### Complete `AdminPolicy` JSON Example

This example includes every valid field (with `max_planner_turns` tuned for 1,000+ turn workloads):

```json
{
  "version": 1,

  "models": {
    "default_base_url": "https://llm.corp.internal/v1",
    "default_tls_server_name": null,
    "require_upstream_mtls": true,
    "allowed_upstreams": [
      {
        "scheme": "https_only",
        "host": "llm.corp.internal",
        "port": { "mode": "exact", "port": 443 }
      },
      {
        "scheme": "http_or_https",
        "host": "127.0.0.1",
        "port": { "mode": "any" }
      },
      {
        "scheme": "http_or_https",
        "host": "localhost",
        "port": { "mode": "any" }
      }
    ],
    "unlisted_allowed": false,
    "unlisted_fs_access_mode": {
      "mode": "locked",
      "value": "read_only"
    },
    "models": {
      "claude-opus": {
        "enabled": true,
        "description": "Primary reasoning and coding model",
        "max_context_size": 200000,
        "allowed_roles": {
          "mode": "locked",
          "values": ["planner", "worker", "auditor"]
        },
        "fs_access_mode": {
          "mode": "bounded",
          "default": "read_only",
          "min": "read_only",
          "max": "read_write"
        },
        "base_url": null,
        "tls_server_name": null,
        "api_key_ref": "CORP_LLM_API_KEY"
      },
      "fast-local-auditor": {
        "enabled": true,
        "description": "Read-only fast model over SSH tunnel",
        "max_context_size": 128000,
        "allowed_roles": {
          "mode": "locked",
          "values": ["worker", "auditor"]
        },
        "fs_access_mode": {
          "mode": "locked",
          "value": "read_only"
        },
        "base_url": "https://127.0.0.1:9443/v1",
        "tls_server_name": "llm.corp.internal",
        "api_key_ref": null
      }
    }
  },

  "audit": {
    "on_task_proposed": { "mode": "locked", "value": true },
    "on_worker_tool": { "mode": "locked", "value": true },
    "reviewed_tools": {
      "mode": "superset_of",
      "default": [
        "shell_exec",
        "file_write",
        "file_delete",
        "network",
        "subagent",
        "mcp_tool"
      ],
      "required": ["shell_exec", "file_delete", "network"]
    },
    "fail_closed_on_error": true
  },

  "rlimits": {
    "max_memory_bytes": {
      "mode": "bounded",
      "default": 68719476736,
      "min": 536870912,
      "max": 137438953472
    },
    "max_cpu_secs": {
      "mode": "bounded",
      "default": 14400,
      "min": 30,
      "max": 36000
    },
    "max_open_files": {
      "mode": "bounded",
      "default": 2048,
      "min": 128,
      "max": 8192
    },
    "max_processes": {
      "mode": "bounded",
      "default": 2048,
      "min": 64,
      "max": 8192
    }
  },

  "problems": {
    "max_planner_turns": {
      "mode": "bounded",
      "default": 1000,
      "min": 1,
      "max": 2000
    },
    "max_parallel_workers": {
      "mode": "bounded",
      "default": 4,
      "min": 1,
      "max": 8
    },
    "task_timeout_secs": {
      "mode": "bounded",
      "default": 7200,
      "min": 60,
      "max": 43200
    }
  },

  "mcp": {
    "require_upstream_mtls": true,
    "allow_stdio_servers": false,
    "unlisted_allowed": false,
    "unlisted_access_tier": "mutating",
    "unlisted_allowed_roles": ["worker"],
    "allowed_upstreams": [
      {
        "scheme": "https_only",
        "host": "mcp.corp.internal",
        "port": { "mode": "exact", "port": 443 }
      }
    ],
    "servers": {
      "docs-ro": {
        "enabled": true,
        "allowed_roles": ["planner", "worker"],
        "access_tier": "read_only",
        "url": "https://mcp.corp.internal/docs",
        "auth_scheme": { "scheme": "bearer" },
        "allowed_tools": ["search_docs", "get_page"],
        "api_key_ref": null
      },
      "tickets-rw": {
        "enabled": true,
        "allowed_roles": ["worker"],
        "access_tier": "mutating",
        "url": "https://mcp.corp.internal/tickets",
        "auth_scheme": { "scheme": "raw_header", "name": "X-Tickets-Token" },
        "allowed_tools": ["get_issue", "add_comment"],
        "api_key_ref": "CORP_TICKETS_TOKEN"
      }
    }
  },

  "access": {
    "allowed_users": {
      "mode": "superset_of",
      "default": [
        "alice@corp.example",
        "bob@corp.example",
        "analyst@corp.example"
      ],
      "required": []
    },
    "admin_users": {
      "mode": "superset_of",
      "default": [
        "alice@corp.example",
        "bob@corp.example"
      ],
      "required": []
    }
  }
}

```

### Section-by-Section Field Notes & Validation Rules

* **`models`**
* `default_base_url` and every enabled model's `base_url` must match an entry in `models.allowed_upstreams`, use `http` or `https`, contain no embedded `user:pass@`, no `?query`, no `#fragment`, and resolve to an IPv4 address or domain name (**IPv6 is rejected**).
* `default_tls_server_name` / `tls_server_name` (optional): bare hostname or IPv4 (no scheme, no `:port`, no `/path`). Used when tunneling HTTPS over loopback (`[https://127.0.0.1:9443](https://127.0.0.1:9443)`) so `rustls` still validates the server cert SAN against the real upstream name.
* `max_context_size`: required `u64` strictly greater than `0`. Hosts may only cap this *lower*, never higher.
* `api_key_ref`: **never put raw secrets here**—this is the name of an environment variable resolved on the `swarm-agent` host (overridden if the host has a local `api_key` configured).


* **`audit`**
* `fail_closed_on_error: true` aborts tasks immediately if the auditor times out, errors, or returns malformed JSON.
* Unknown/new harness tool names always trigger runtime auditing regardless of `reviewed_tools`.


* **`rlimits`**
* Applied via `setrlimit` inside `pre_exec` and automatically clamped to the host OS hard limit (so non-root hosts with lower OS hard limits won't fail to spawn).
* Keep `max_memory_bytes` ≥ `8 GiB` (`8589934592`) for Node.js-based harnesses (`claude`, `codex`, `pi`) because `RLIMIT_AS` limits *virtual* address space, not RSS.
* `max_processes` (`RLIMIT_NPROC`) is accounted **per Linux UID** across all parallel workers plus the user's own processes—keep ≥ `2048` on multi-worker workstations.


* **`problems`**
* Bootstrap defaults are `max_planner_turns` = 20 (max 50), `max_parallel_workers` = 4 (max 8), `task_timeout_secs` = 7200s (min 60s, max 43200s). Update `max_planner_turns` via `/ui/policy` or API before onboarding 1,000+ turn users.
* When a problem exhausts `turn_limit` and a user sends a follow-up message, `turn_limit` refills by the current resolved `max_planner_turns`.


* **`mcp`**
* Note that `unlisted_allowed_roles` and `servers.<id>.allowed_roles` are plain arrays of `AgentRole` (not `PolicySet`).
* `access_tier: "mutating"` servers are structurally blocked from Planners, Auditors, and ReadOnly Workers.
* `allowed_tools` (`null` = unrestricted, `["tool_a", ...]` = strict allowlist) is enforced fail-closed by the host loopback proxy on every JSON-RPC `tools/call` (including batch arrays; compressed POST bodies are rejected when filtering is active).
* `auth_scheme.name` for `raw_header` allows ASCII alphanumeric, `-`, and `_`, and forbids `host`, `content-length`, `transfer-encoding`, and `connection`.


* **`access`**
* Every identity in `allowed_users` and `admin_users` must be **trimmed, lowercase, non-empty, and free of control characters** (uppercase emails are rejected by validation).
* `admin_users` implicitly grants access even if omitted from `allowed_users`, and `POST /api/v1/policy` rejects any policy whose effective `admin_users` set is empty.
