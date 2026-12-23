# Swarm Node Agent (`swarm-agent`) — User Configuration & Setup Guide

`swarm-agent` runs on your workstation without root permissions or containers. It connects to `swarm-server` over mTLS, probes `bwrap` and `pasta` at startup, and executes Planner, Worker, and Auditor tasks inside isolated local sandboxes.

---

## 1. Prerequisites & Running in `tmux`

### Prerequisites

* **Host binaries:** Linux with unprivileged user namespaces enabled, `bwrap` (bubblewrap), `pasta` (passt), and at least one supported harness CLI (`claude`, `codex`, or `pi`).
* **Identity files:** Your corporate CA bundle PEM (`ca_bundle_path`) and your personal PKCS#12 client certificate (`pfx_path`).
* **Account access:** Your certificate email must be added to `allowed_users` (or `admin_users`) by an admin before `swarm-agent` can register.
* **Local scratch disk:** A writable directory on a **local filesystem** (e.g., `/var/tmp/swarm-$USER`), not NFS.

### Config Path Resolution & CLI Invocation

`swarm-agent` resolves its TOML configuration in the following order:

1. CLI argument: `swarm-agent --config /path/to/host.toml` (or `-c /path/to/host.toml`, or positional `swarm-agent /path/to/host.toml`)
2. Environment variable: `SWARM_HOST_CONFIG=/path/to/host.toml`
3. Default path: `$HOME/.swarm/host.toml`

Optional logging environment variable:

* `RUST_LOG` (default: `swarm_agent=info,swarm_sandbox=info`)

### File Permissions

Restrict both the config directory and config file to owner-only access (`swarm-agent` logs a warning if `host.toml` is group- or world-readable):

```bash
mkdir -p ~/.swarm
chmod 700 ~/.swarm
chmod 600 ~/.swarm/host.toml

```

### Launching in `tmux` (Recommended for Interactive `.pfx` Unlock)

If your `.pfx` archive is encrypted and you omit `pfx_password` / `pfx_password_env` from `host.toml`, `swarm-agent` automatically prompts for the password on `/dev/tty` with echo disabled (up to 3 attempts) so the passphrase never touches disk:

```bash
# 1. Start a named tmux session and launch swarm-agent interactively
tmux new-session -s swarm-agent
/path/to/swarm-agent -c ~/.swarm/host.toml 2>&1 | tee -a ~/.swarm/agent.log

# 2. Enter your PKCS#12 password when prompted, verify "registered swarm node",
#    then detach with: Ctrl+b d

```

* **Reattaching to check logs:** `tmux attach -r -t swarm-agent` (read-only) or `tail -f ~/.swarm/agent.log`.
* **Stopping cleanly:** Send `Ctrl+c` inside the session or `pkill -TERM -x swarm-agent`. The agent terminates active sandbox process groups cleanly and drains up to 10 seconds before exiting.
* **Crash / restart recovery:** On startup, `swarm-agent` automatically cleans up stale `run-*` scratch directories, reconciles any orphaned tasks from a prior crash, fetches pending work, and reconnects its `Last-Event-ID` SSE stream.

---

## 2. Complete Annotated `host.toml` Example

Every table in `host.toml` enforces `deny_unknown_fields`: **unknown or misspelled keys fail startup immediately**.

> **TOML quoting tip:** Always wrap model IDs or MCP server IDs containing dots, slashes, or colons in double quotes (e.g., `[models."claude-sonnet-4.5"]`).

```toml
# Control Plane base URL (no trailing /api/v1)
server_url = "https://swarm.corp.internal:8443"

# Optional: defaults to true for https:// and false for http://
server_mtls = true

# Optional: set ONLY if connecting to swarm-server through an SSH tunnel / loopback
# forwarder (e.g. server_url = "https://127.0.0.1:8443") so TLS still verifies the
# real server certificate SAN. Bare hostname or IPv4 only (no scheme or port).
# server_tls_server_name = "swarm.corp.internal"

# Optional: defaults to "{username}@{hostname}"
# node_id = "analyst@workstation-01"

username = "analyst"
hostname = "workstation-01"

[identity]
ca_bundle_path = "/etc/ssl/corp-ca.pem"
pfx_path = "/home/analyst/.swarm/client.pfx"
# Optional password sources (choose at most ONE; omit both for interactive /dev/tty prompt):
# pfx_password_env = "SWARM_PFX_PASSWORD"
# pfx_password = "avoid-plaintext-if-possible"

[sandbox]
# Optional: default to /usr/bin/bwrap and /usr/bin/pasta
bwrap_bin = "/usr/bin/bwrap"
pasta_bin = "/usr/bin/pasta"
# Required: absolute path on LOCAL disk (ext4/xfs/tmpfs — avoid NFS)
default_scratch_dir = "/var/tmp/swarm-analyst"

# Configure one or more harnesses: claude, codex, pi
[harnesses.claude]
bin = "/opt/nvm/versions/node/v22.14.0/bin/claude"
# Read-only host dirs needed for the harness binary to run (e.g. NVM Node or custom libs).
# Any `bin` subdir is added to sandbox PATH; `lib64`/`lib` subdirs are added to LD_LIBRARY_PATH.
runtime_ro_dirs = ["/opt/nvm/versions/node/v22.14.0"]

[harnesses.codex]
bin = "/usr/local/bin/codex"
runtime_ro_dirs = []

[harnesses.pi]
bin = "/usr/local/bin/pi"
runtime_ro_dirs = []

[planner]
# Optional default model (must be enabled for role "planner" in AdminPolicy)
model = "claude-opus"
# Required: "claude", "codex", or "pi"
harness = "claude"

[worker]
# Host-specific worker models (can be [] if inherit_policy_models = true)
models = ["claude-opus", "fast-local-model"]
harness = "codex"
# Optional (default: true): automatically include all policy-enabled worker models
inherit_policy_models = true

[auditor]
model = "fast-local-auditor"
# Must reference a configured key under [harnesses.*]
# (Note: Auditor runs over direct HTTP Chat Completions, not the harness CLI)
harness = "pi"

# Optional: host-local model overrides, ceilings, or local API keys
[models."claude-opus"]
# Optional local ceiling (can only restrict below AdminPolicy, never elevate)
max_context_size = 200000
max_fs_access_mode = "read_write" # "read_only" or "read_write"
# Optional API key (choose at most ONE; stays in host memory, never sent to swarm-server)
api_key_env = "MY_CLAUDE_API_KEY"
# api_key = "sk-..."

[models."fast-local-auditor"]
description = "Local SSH-tunneled auditor model"
max_fs_access_mode = "read_only"
# Optional URL override (must still match AdminPolicy.models.allowed_upstreams)
base_url = "https://127.0.0.1:9443/v1"
tls_server_name = "llm.corp.internal"

# Optional: host-local MCP server overrides or stdio definitions
[mcp_servers."docs-ro"]
transport = "http"
# Optional overrides (inherits AdminPolicy URL / auth_scheme when omitted)
# url = "https://mcp.corp.internal/docs"
# auth_scheme = { scheme = "bearer" }
# auth_scheme = { scheme = "raw_header", name = "X-Docs-Token" }
token_env = "MY_DOCS_MCP_TOKEN"
# token = "..."

[mcp_servers."local-sqlite"]
# Only permitted when AdminPolicy.mcp.allow_stdio_servers = true
transport = "stdio"
bin = "/opt/mcp/sqlite-mcp"
args = ["--readonly"]
runtime_ro_dirs = ["/opt/mcp"]

# Optional: workstation-specific resource caps (can only cap BELOW AdminPolicy ceilings;
# setting a cap lower than an AdminPolicy min/locked floor will reject problem resolution)
[local_rlimits_cap]
max_memory_bytes = 34359738368 # 32 GiB virtual address space (RLIMIT_AS)
max_cpu_secs = 7200
max_open_files = 2048
max_processes = 2048

```

---

## 3. Configuration Reference & Security Rules

### Top-Level Fields

| Field | Required | Default | Rules |
| --- | --- | --- | --- |
| `server_url` | Yes | — | Valid `http://` or `https://` URL with host. |
| `server_mtls` | No | `true` for `https://`, `false` for `http://` | Cannot be `true` with `http://`. |
| `server_tls_server_name` | No | `None` | Bare hostname or IPv4 (no scheme, `:port`, `/`, or IPv6). Requires `https://`. |
| `node_id` | No | `"{username}@{hostname}"` | Cannot contain `/`, `\`, `?`, `#`, `%`, whitespace, or control chars. Bound to your cert email on first registration. |
| `username`, `hostname` | Yes | — | Same identifier rules as `node_id`. |

### Secrets & Credential Handling

All credentials in `host.toml` (`pfx_password`, `models.*.api_key`, `mcp_servers.*.token`) are split into an in-memory `HostSecrets` struct at startup:

* **Never sent to `swarm-server`** and **never persisted in SQLite** (only boolean `has_local_api_key` / `has_local_token` flags are sent in `HostProfile`).
* **Never exposed inside sandboxes.** Sandboxed harnesses receive single-run ephemeral loopback tokens and talk only to `swarm-agent`'s local TLS proxy, which swaps in your real keys and mTLS client cert outside `bwrap`.
* **Inline vs. `*_env`:** Never specify both inline (`api_key`, `token`, `pfx_password`) and its `*_env` counterpart on the same entry—startup rejects both together and rejects empty resolved values.
* **Admin-referenced secrets:** If `AdminPolicy` configures `api_key_ref = "SOME_ENV_VAR"` for a model or MCP server and you do not configure a local key/token in `host.toml`, export `SOME_ENV_VAR` in the shell environment where `swarm-agent` runs.

### `[harnesses.*]` & `runtime_ro_dirs`

* Valid harness keys are `claude`, `codex`, and `pi`.
* Every `harness` selected in `[planner]`, `[worker]`, or `[auditor]` must have a matching `[harnesses.<kind>]` table.
* `runtime_ro_dirs` must be absolute normalized paths and **cannot** be `/`, `/home`, `/root`, a user's home root, an ancestor of `identity.pfx_path`, or any sensitive credential directory (`.swarm`, `.ssh`, `.gnupg`, `.aws`, `.kube`).
* **Library paths:** If a harness binary needs non-standard shared libraries (e.g., newer `libstdc++`), list its prefix or `lib64`/`lib` directory in `runtime_ro_dirs`; `swarm-agent` passes `LD_LIBRARY_PATH` strictly inside `bwrap` (`--setenv`) so host `pasta`/`bwrap` binaries are unaffected.

### `[sandbox]` & `[local_rlimits_cap]`

* At startup, `swarm-agent` runs a live `pasta -4` + `bwrap` smoke test (`-- true`) and aborts immediately if user namespaces or flags fail on your kernel.
* `default_scratch_dir` must be an absolute non-system directory, must not expose `identity.pfx_path`, and must not overlap any `problem_directory` you launch problems against.
* If setting `[local_rlimits_cap]`, keep `max_memory_bytes` ≥ `8 GiB` for Node.js harnesses (`RLIMIT_AS` measures virtual memory, not RSS) and `max_processes` ≥ `2048` (`RLIMIT_NPROC` counts all processes owned by your Linux UID).

---

## 4. Operational Notes for Users

### Connecting Over an SSH Tunnel

If `swarm-server` or an upstream LLM endpoint is reached through an SSH local port forward (`ssh -L 8443:swarm.corp.internal:8443 jumpbox`), point `server_url` (or `models.<id>.base_url`) at `[https://127.0.0.1](https://127.0.0.1):<port>` and set `server_tls_server_name` (or `models.<id>.tls_server_name`) to the upstream certificate's hostname. `swarm-agent` still performs full CA-chain, expiry, and SAN verification against that name—TLS verification is never disabled.

### Choosing a `Project Directory` in the Web UI

When launching a problem, `problem_directory` is canonicalized on your host (following symlinks) and validated against security guardrails:

* **Allowed:** Specific project subdirectories (e.g., `/home/analyst/repos/my-service` or `/work/analyst/project-a`).
* **Rejected:** `/`, `/home`, `/home/<user>`, `/opt`, `/srv`, `/tmp`, `/var`, `/var/tmp`, `/mnt`, OS trees (`/bin`, `/etc`, `/usr`, `/proc`, `/dev`, `/sys`, etc.), any path containing `.swarm`, `.ssh`, `.gnupg`, `.aws`, or `.kube`, or anything overlapping `default_scratch_dir` or containing `identity.pfx_path`.

### Updating `host.toml`

`host.toml` is read once at `swarm-agent` startup. After editing it (for example, adding a new harness or local model), restart `swarm-agent`. It re-registers your updated `HostProfile` hash with `swarm-server`, and any newly claimed Planner turns or Worker tasks pick up the new settings immediately.

### Sharing Problems & Managing Disk Space

* **Collaborators:** Your node (`node_id`) is bound exclusively to your certificate email—no one else can dispatch work to your machine. To let teammates view progress, send follow-up messages, or cancel runaway tasks on a specific problem, add their email in the **Collaborators** panel on that problem's detail page.
* **Scratch disk cleanup:** Worker scratch directories (`run-*`) are deleted automatically when each task exits. Planner session directories persist under `<default_scratch_dir>/sessions/<problem_id>/` so multi-turn conversations resume seamlessly across hundreds or thousands of turns. You can safely delete `<default_scratch_dir>/sessions/<problem_id>` for old finished problems to reclaim disk space.
