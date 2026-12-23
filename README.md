# Swarm

Swarm is a multi-agent orchestration platform built in Rust for running long-lived (1,000+ turn) AI coding and analysis workflows on bare-metal Linux workstations—without root privileges or container runtimes (`docker`, `podman`, or `kubernetes`).

A central Control Plane (`swarm-server`) manages state, versioned governance policies, audit logs, token usage, and a server-rendered Web UI, while lightweight workstation agents (`swarm-agent`) execute Planner and Worker harnesses inside unprivileged `bwrap` + `pasta` sandboxes.

---

## Design Constraints & Capabilities

* **Non-root, containerless deployment:** Single-binary Rust services using pure-Rust/`aws_lc_rs` TLS and bundled SQLite—no OpenSSL system library coupling and no root/daemon privileges required.
* **mTLS authentication & policy allowlists:** All Control Plane traffic is authenticated via mandatory client-certificate mTLS (`rfc822Name` SAN or Subject `emailAddress`) and authorized against an append-only, live-reloaded `AdminPolicy` (`allowed_users`, `admin_users`, node ownership, and per-problem collaborators).
* **Multi-harness support:** Runs **Claude Code (`claude`)**, **Codex (`codex`)**, and **Pi (`pi`)** behind a unified JSONL event parser, token ledger, and tool-call classifier.
* **Defense-in-depth sandboxing:** Isolates every harness run with `bwrap` filesystem/PID/IPC/UTS namespaces, `pasta -4` IPv4-only loopback splicing, `setrlimit` resource caps, ephemeral per-run loopback CAs, and host-side TLS/mTLS credential swapping.
* **Two-phase fail-closed auditing:** Evaluates proposed tasks before dispatch (`PreTask`) and intercepts live Worker tool calls synchronously (`RuntimeTool`) via `PreToolUse` hooks and direct HTTP Chat Completions.
* **Built for 1,000+ turn sessions:** Resumable Planner sessions, scoped context endpoints, SQLite WAL with serialized write gating, transactional SSE outbox with `Last-Event-ID` replay, and automatic startup reconciliation after agent or server restarts.

---

## Architecture

```text
  Browser / CLI (mTLS)                    Workstation Host (non-root)
          │                               ┌──────────────────────────────────────────┐
          ▼                               │  swarm-agent                             │
┌───────────────────┐   mTLS + SSE        │   ├─ ControlPlaneClient (Last-Event-ID)  │
│   swarm-server    │◄───────────────────►│   ├─ Direct HTTP Auditor (mTLS/API key)  │
│  ├─ Axum REST API │   REST callbacks    │   ├─ Loopback TLS Proxy (ephemeral CA)   │
│  ├─ Askama + HTMX │                     │   │    ├─ LLM key/mTLS swap              │
│  └─ SQLite (WAL)  │                     │   │    ├─ HTTP MCP tool-allowlist filter │
└───────────────────┘                     │   │    └─ /hook/{claude,codex,pi} audit  │
                                          │   └─ pasta -4 ──► bwrap ──► Harness CLI  │
                                          │       (isolated net, RO/RW bind mounts)  │
                                          └──────────────────────────────────────────┘
```

### Execution Lifecycle

1. **Problem Submission:** A user submits a problem targeting their registered node via `/ui/problems` or `POST /api/v1/problems`. The Control Plane resolves and validates the spec against the latest `AdminPolicy` and `HostProfile`, commits the aggregate, and emits `WakePlanner` via the transactional outbox.
2. **Planner Turn:** `swarm-agent` claims the turn atomically, runs the Planner in a strictly **Read-Only** sandbox, and submits structured `PlannerOutput` (`continue` with proposed tasks, `suspend` to ask the user a question, or `finish`).
3. **Pre-Task Audit:** When `audit.on_task_proposed` is enabled, `swarm-agent` evaluates each proposed task via the direct HTTP Auditor (zero filesystem/tool access) and records an `AuditPhase::PreTask` verdict. Denied tasks immediately report back to the Planner; approved tasks queue for Worker slots up to `max_parallel_workers`.
4. **Worker Execution & Runtime Audit:** On `DispatchWorker`, the Worker claims the task against the *latest* `AdminPolicy` (catching mid-flight policy tightening). Live tool calls matching `audit.reviewed_tools` (or any unrecognized tool) block synchronously on the host audit hook before execution.
5. **Coalescing & Resume:** Worker completions and user replies coalesce in the Planner's inbox while the Planner is running or suspended, waking the next turn cleanly.

---

## Workspace Layout

| Crate | Purpose |
|---|---|
| `swarm-core` | Pure domain types, deterministic `HostProfile` SHA-256 hashing, fail-closed `AdminPolicy` + `HostProfile` + `ProblemSpec` config resolver, and pure `ProblemAggregate` state machine (`apply` -> `Vec<Effect>`). |
| `swarm-store` | `SwarmStore` trait and `SqliteStore` implementation: WAL mode, `statfs` NFS guard, serialized in-process write gate, optimistic revision locking, transactional SSE outbox, scoped agent context queries, token ledger, and startup reconciliation. |
| `swarm-sandbox` | Linux sandbox runner (`bwrap` + `pasta -4`), startup probe, on-disk path canonicalization, `O_NOFOLLOW` home staging, per-run ephemeral CA/leaf TLS generator, host-side LLM/MCP mTLS proxy, JSON-RPC MCP tool filtering, and audit hook listener. |
| `swarm-harnesses` | Harness adapters for `claude`, `codex`, and `pi`: CLI/config synthesis, read-only hook staging, JSONL event parsing, `OutputAccumulator`, token usage normalization, benign/transient error filtering, and fail-closed `ToolCategory` classification. |
| `swarm-server` | Control Plane binary: mandatory `rustls` mTLS listener with graceful connection draining, `/api/v1` REST API, `Last-Event-ID` SSE streaming with live revocation on policy updates, CSRF/CSP guards, and Askama + HTMX Web UI. |
| `swarm-agent` | Workstation daemon binary: `host.toml` secret splitting, interactive `/dev/tty` PKCS#12 unlock, resilient SSE loop, generation-fenced Planner/Worker/Audit runners, 3-tier ReadOnly shell filter, and audit-pause deadline tracking. |

---

## Security Model

* **Zero secrets in SQLite or sandboxes:** `.pfx` passwords, LLM API keys, and MCP tokens stay strictly in memory inside `swarm-agent`. Sandboxed harnesses receive only per-run ephemeral loopback tokens and trust only the per-run ephemeral CA mounted read-only at `/run/swarm/ca.pem`.
* **Path & symlink guardrails:** Workspace mounts, `scratch_dir`, and `runtime_ro_dirs` are canonicalized on disk and checked against system trees (`/`, `/etc`, `/usr`, `/proc`, etc.), user home roots, sensitive credential directories (`.swarm`, `.ssh`, `.gnupg`, `.aws`, `.kube`), mount overlaps, and `identity.pfx_path`.
* **Fail-closed defaults:** Unlisted models, unlisted MCP servers, unrecognized harness tool names, malformed audit JSON, compressed MCP POST bodies under tool filtering, and auditor timeouts/errors all fail closed.
* **Network isolation:** `pasta -4` runs with `--no-map-gw --no-udp --no-icmp` and splices only the run's loopback proxy ports (`-T`). Upstream requests enforce `AdminPolicy` scheme/host/port allowlists, disallow IPv6 and HTTP redirects, and support `tls_server_name` SAN verification over SSH tunnels.

---

## Prerequisites

* **Build toolchain:** Rust toolchain supporting **Edition 2024** (`rustc` 1.85+).
* **Target Linux host (`swarm-agent`):**
  * Unprivileged user namespaces enabled (`bwrap` + `pasta` verified by startup smoke test).
  * `bwrap` (bubblewrap 0.4+ / 0.6+ / 0.8+) and `pasta` (passt).
  * At least one supported CLI harness (`claude`, `codex`, or `pi`).
  * Local (non-NFS) scratch directory.
* **Target Linux host (`swarm-server`):**
  * Local (non-NFS) filesystem for SQLite (`SWARM_DB_PATH`).
  * Server TLS certificate chain PEM, private key PEM, and client CA bundle PEM.

---

## Building

```bash
cargo build --release --workspace
```

Binaries are output to:
* `target/release/swarm-server`
* `target/release/swarm-agent`

> **Bare-metal portability note:** Build on a machine whose `glibc` version is less than or equal to your target hosts (or cross-compile against a matching sysroot/musl target). TLS (`aws_lc_rs`) and SQLite are compiled in, so no system OpenSSL or SQLite packages are required on target hosts.

---

## Quickstart

### 1. Local Development (Loopback Only, No mTLS)

Start `swarm-server` in single-user local dev mode (refuses non-loopback bind addresses):

```bash
export SWARM_BIND_ADDR="127.0.0.1:8090"
export SWARM_DB_PATH="/tmp/swarm-dev/swarm.db"
export SWARM_DEFAULT_UPSTREAM_URL="[http://127.0.0.1:8080/v1](http://127.0.0.1:8080/v1)"
export SWARM_INSECURE_DEV_USER="admin@localhost"

./target/release/swarm-server
```

Create a minimal `~/.swarm/host.toml` pointing at `server_url = "http://127.0.0.1:8090"` (`chmod 600 ~/.swarm/host.toml`) and launch `swarm-agent`:

```bash
./target/release/swarm-agent --config ~/.swarm/host.toml
```

Open `http://127.0.0.1:8090/ui` in your browser to configure models under **Admin Policy** and launch a problem.

### 2. Production Deployment (mTLS + `tmux`)

1. **Control Plane (`swarm-server`):** Configure `SWARM_BIND_ADDR`, `SWARM_DB_PATH` (on local disk inside a `0700` dir), `SWARM_TLS_CERT`, `SWARM_TLS_KEY`, `SWARM_TLS_CLIENT_CA`, and `SWARM_BOOTSTRAP_ADMIN_USERS`, then run inside a named `tmux` session.
2. **Policy Bootstrap:** Log into `https://<server>/ui/policy` (or `POST /api/v1/policy`) with an admin client certificate to add `allowed_users`, register models/upstreams, and tune `max_planner_turns` for your expected session length.
3. **Workstation Nodes (`swarm-agent`):** Author `~/.swarm/host.toml` (`chmod 600`), run `swarm-agent` in a `tmux` session, enter your `.pfx` password at the `/dev/tty` prompt when requested, and detach (`Ctrl+b d`).

See the companion configuration guides for complete environment variable, `AdminPolicy` JSON schema, and `host.toml` references:
* **Admins:** Admin Configuration & Operations Guide (`swarm-server` env vars, `tmux` runbook, full `AdminPolicy` schema)
* **Users:** User Configuration & Setup Guide (`host.toml` reference, SSH tunneling, sandbox guardrails)

---

## Web UI & API Overview

### Web UI (`/ui`)
* `/ui/problems` — Launch problems against owned nodes, select allowed Planner/Worker models, and monitor active/shared problems.
* `/ui/problems/{id}` — Live problem view (conversation history with pagination, tasks, audit trail, token breakdown, cancellation controls, and collaborator management).
* `/ui/usage` — Token utilization breakdowns by user (admin), model, role, problem, and task with date filters.
* `/ui/policy` — Admin-only policy management (user/admin allowlists, upstreams, models, problem limits, and one-click version rollback).

### Control Plane REST & SSE API (`/api/v1`)
* **Health:** `GET /api/v1/health` (requires CA-signed mTLS client cert; bypasses user allowlist).
* **Policy:** `GET /policy/latest`, `GET /policy/history`, `GET /policy/{version}`, `POST /policy`, `POST /policy/{version}/rollback`.
* **Nodes:** `GET /nodes`, `PUT /nodes/{node_id}`, `GET /nodes/{node_id}/events` (SSE), `GET /nodes/{node_id}/pending-work`, `POST /nodes/{node_id}/reconcile`.
* **Problems & Collaboration:** `GET/POST /problems`, `GET /problems/{id}`, `POST /problems/{id}/messages`, `POST /problems/{id}/cancel`, `GET/POST /problems/{id}/collaborators`, `DELETE /problems/{id}/collaborators/{email}`.
* **Agent Execution:** `POST /problems/{id}/planner/claim`, `GET /problems/{id}/planner/turns/{turn}/context`, `POST /problems/{id}/planner/turns/{turn}/{complete,fail}`, `GET /problems/{id}/tasks/{task_id}/{spec,context}`, `POST /problems/{id}/tasks/{task_id}/{claim,complete,audit,cancel}`.
* **Usage:** `GET /usage`.

---

## Testing

Run the full workspace test suite (state machine, SQLite lifecycle & crash reconciliation, sandbox proxy & symlink escape tests, harness adapters & filters, REST/SSE lag recovery, mTLS & UI CSRF/authz, and direct-HTTP auditor tests):

```bash
cargo test --workspace
```

Run an interactive harness smoke test against a local OpenAI/Anthropic-compatible endpoint:

```bash
cargo run -p swarm-harnesses --example smoke -- \
  <claude|codex|pi> <path-to-harness-bin> <model-name> <upstream-base-url>
```
