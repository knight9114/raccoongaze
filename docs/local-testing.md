This walkthrough runs `swarm-server` and `swarm-agent` on a single Linux box
against a local OpenAI/Anthropic-compatible server (e.g., `llama-server` or
Ollama on `127.0.0.1:8080`) with zero mTLS certs required.

---

## 1. Create a Sandbox Target Repo & Minimal `host.toml`

Create a small scratch project directory (must not be `/home/$USER` itself or
overlap `default_scratch_dir`):

```bash
mkdir -p /tmp/swarm-demo-repo /var/tmp/swarm-scratch
printf 'hello from swarm\n' > /tmp/swarm-demo-repo/README.md

```

Save the following as `/tmp/swarm-host.toml` (replace `youruser`, `yourhost`,
the harness kind/binary path, and model ID to match your machine):

```toml
server_url = "http://127.0.0.1:8090"
username = "youruser"
hostname = "yourhost"

# Required by schema, but never read on disk while server_mtls = false and
# AdminPolicy require_upstream_mtls = false. Keep outside project_directory.
[identity]
ca_bundle_path = "/etc/ssl/certs/ca-certificates.crt"
pfx_path = "/var/tmp/swarm-unused.pfx"

[sandbox]
bwrap_bin = "/usr/bin/bwrap"
pasta_bin = "/usr/bin/pasta"
default_scratch_dir = "/var/tmp/swarm-scratch"

# Pick the harness you have installed: claude | codex | pi
# If the binary or node lives outside /usr or /bin (e.g. NVM, ~/.local),
# add its root dir to `runtime_ro_dirs` so bwrap mounts it and adds `<dir>/bin` to PATH.
[harnesses.pi]
bin = "/usr/local/bin/pi"
# runtime_ro_dirs = ["/home/youruser/.nvm/versions/node/v22.14.0"]

[planner]
model = "local-model"
harness = "pi"

[worker]
models = ["local-model"]
harness = "pi"

[auditor]
model = "local-model"
harness = "pi"

[models."local-model"]
# URL convention by harness:
#   pi / codex -> include /v1   (e.g. "http://127.0.0.1:8080/v1")
#   claude     -> omit /v1      (e.g. "http://127.0.0.1:8080", since Claude appends /v1/messages)
base_url = "http://127.0.0.1:8080/v1"

```

Lock down file permissions so `swarm-agent` doesn't warn on startup:

```bash
chmod 600 /tmp/swarm-host.toml

```

---

## 2. Terminal 1 — Start `swarm-server`

```bash
SWARM_BIND_ADDR="127.0.0.1:8090" \
SWARM_DB_PATH="/var/tmp/swarm-test.db" \
SWARM_DEFAULT_UPSTREAM_URL="http://127.0.0.1:8080/v1" \
RUST_LOG="swarm_server=info,tower_http=info" \
cargo run -p swarm-server

```

---

## 3. Terminal 2 — Publish Local Dev Policy (v2)

The seeded v1 bootstrap policy is fail-closed (`require_upstream_mtls = true`
and zero enabled models). Patch it directly from `/policy/latest` via `jq` so
it keeps your updated V8 rlimit defaults while enabling `local-model` over
plain loopback HTTP:

```bash
export SERVER="http://127.0.0.1:8090/api/v1"
export MODEL_ID="local-model"
export LLM_BASE_URL="http://127.0.0.1:8080/v1"   # omit /v1 if using claude

curl -sS "$SERVER/policy/latest" | jq --arg m "$MODEL_ID" --arg url "$LLM_BASE_URL" '
  .models.require_upstream_mtls = false
  | .models.default_base_url = $url
  | .mcp.require_upstream_mtls = false
  | .models.models[$m] = {
      enabled: true,
      allowed_roles: { mode: "locked", values: ["planner", "worker", "auditor"] },
      description: "Local test model",
      fs_access_mode: { mode: "bounded", default: "read_only", min: "read_only", max: "read_write" }
    }
  | { created_by: "local-admin", policy: . }
' | curl -sS -X POST "$SERVER/policy" \
    -H 'Content-Type: application/json' \
    --data-binary @- | jq '{ version, require_mtls: .models.require_upstream_mtls, models: (.models.models | keys) }'

```

Expected output shows `"version": 2`, `"require_mtls": false`, and `["local-model"]`.

---

## 4. Terminal 3 — Start `swarm-agent`

```bash
RUST_LOG="swarm_agent=info,swarm_sandbox=info" \
cargo run -p swarm-agent -- /tmp/swarm-host.toml

```

Watch for:

1. `registered swarm node with control plane` (`policy_version = 2`)
2. `connecting to control-plane SSE stream`

Confirm registration from Terminal 2:

```bash
curl -sS "$SERVER/nodes" | jq '.[].node_id'

```

---

## 5. Terminal 2 — Submit & Inspect a Problem

Set `NODE_ID` to match `"{username}@{hostname}"` from `host.toml`:

```bash
export NODE_ID="youruser@yourhost"

```

### Submit a problem

```bash
PROBLEM_ID=$(curl -sS -X POST "$SERVER/problems" \
  -H 'Content-Type: application/json' \
  -d "{
    \"target_node_id\": \"$NODE_ID\",
    \"created_by\": \"local-admin\",
    \"spec\": {
      \"statement\": \"Inspect README.md, spawn one read-only worker to summarize it, then finish with the summary.\",
      \"project_directory\": \"/tmp/swarm-demo-repo\"
    }
  }" | jq -r '.id')

echo "PROBLEM_ID=$PROBLEM_ID"

```

### Watch progress (poll aggregate, tasks, messages, and audit trail)

```bash
curl -sS "$SERVER/problems/$PROBLEM_ID" | jq '{
  status: .aggregate.status,
  planner: .aggregate.planner,
  turns_used: .aggregate.turns_used,
  messages: [.messages[] | { sender, blocking, body }],
  tasks: [.tasks[] | { task_id, role: .spec.role, state, output }],
  audit_events: [.audit_events[] | { phase, tool_category, approved, reason }]
}'

```

### Optional: tail raw SSE events in another terminal

```bash
curl -N "$SERVER/nodes/$NODE_ID/events"

```

### Reply to a suspended/finished problem (resumes & refills turns if needed)

```bash
curl -sS -X POST "$SERVER/problems/$PROBLEM_ID/messages" \
  -H 'Content-Type: application/json' \
  -d '{"body": "Now create a file notes.txt with a one-line summary."}' | jq '.aggregate.status'

```

### Cancel a running problem (triggers `KillWorker` + process-group `SIGKILL`)

```bash
curl -sS -X POST "$SERVER/problems/$PROBLEM_ID/cancel" \
  -H 'Content-Type: application/json' \
  -d '{}' | jq '.status'

```

---

### Quick Troubleshooting Notes

* **Startup probe fails (`pasta + bwrap smoke test failed`):** Check `which
  bwrap pasta` and verify unprivileged user namespaces are enabled (`sysctl
  kernel.unprivileged_userns_clone` or AppArmor
  `kernel.apparmor_restrict_unprivileged_userns`).
* **Worker/Planner fails immediately with `ECONNREFUSED` or `404`:**
  Double-check whether your local model server expects `/v1` in `base_url` for
  the harness you picked.
* **Want to test the synchronous `PreToolUse` / `tool_call` kill path
  quickly:** Ask the problem to spawn a `read_write` worker that runs `rm -rf
  /tmp/swarm-demo-repo`—you should see a `RuntimeTool` denied entry in
  `.audit_events` and the task state flip to `failed (runtime_audit_killed):
  ...` without the file being deleted.
