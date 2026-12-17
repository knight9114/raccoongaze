# End-to-End mTLS & Direct-HTTP Auditor Testing Runbook

## 1. Directory Layout and Required Files

Keep all temporary test state isolated under a throwaway directory so it can be
wiped and recreated cleanly:

```bash
export BASE="/path/to/project/dir"
mkdir -p "$BASE"/{mtls,db,scratch,projdir}
chmod 700 "$BASE/mtls"
printf 'hello from swarm\n' > "$BASE/projdir/README.md"

```

### Files Created in `$BASE`

* **`$BASE/mtls/ca.pem` & `ca.key**` — Dev CA for control-plane mTLS
  (`swarm-server` <-> `swarm-agent` and `mcurl`) and upstream mTLS client
  verification (`9932`).
* **`$BASE/mtls/server.pem` & `server.key**` — Server certificate (`SAN:
  IP:127.0.0.1, DNS:localhost`, `extendedKeyUsage=serverAuth`) for
  `swarm-server`.
* **`$BASE/mtls/client.pem`, `client.key`, `client.pfx**` — Client identity
  (`CN=imdahls@localhost`, `extendedKeyUsage=clientAuth`) used by `mcurl` and
  `swarm-agent` (`[identity]`).
* **`$BASE/mtls/up-server.pem` & `up-server.key**` — Server certificate (`SAN:
  IP:127.0.0.1, DNS:localhost`, `extendedKeyUsage=serverAuth`) for the local
  upstream mTLS proxy on `127.0.0.1:9932`.
* **`$BASE/mtls/up-client.pem`, `up-client.key`, `up-client.pfx**` — Optional
  client certificate (`CN=imdahls-upstream@localhost`,
  `extendedKeyUsage=clientAuth`) for direct `curl` tests against
  `127.0.0.1:9932` (`swarm-agent` uses `[identity].pfx_path` when
  `require_upstream_mtls = true`).
* **`$BASE/host.toml`** — Agent configuration for `imdahls@localhost`.
* **`$BASE/db/swarm-direct-http.db`** — SQLite database for `swarm-server`.
* **`$BASE/scratch/`** — Per-turn ephemeral sandboxes (`run-*`).
* **`$BASE/projdir/`** — Target project workspace mounted into Planner/Worker
  sandboxes.

---

## 2. Generate the mTLS Certificates

```bash
export BASE="/path/to/project/dir"
export CLIENT_EMAIL="$(printf '%s' "${CLIENT_EMAIL:-${USER}@$(hostname)}" | tr '[:upper:]' '[:lower:]')"
export UPSTREAM_CLIENT_EMAIL="$(printf '%s' "${UPSTREAM_CLIENT_EMAIL:-${USER}-upstream@localhost}" | tr '[:upper:]' '[:lower:]')"
cd "$BASE/mtls"

# 1. Dev CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout ca.key -out ca.pem -days 30 -subj "/CN=Swarm Dev CA"

# 2. Control-plane server cert (swarm-server on 127.0.0.1:8090)
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout server.key -out server.csr -subj "/CN=127.0.0.1"
cat > server.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
EOF
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out server.pem -days 30 -extfile server.ext

# 3. Control-plane / agent client cert + PKCS#12 bundle
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout client.key -out client.csr -subj "/CN=${CLIENT_EMAIL}"
cat > client.ext <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=email:${CLIENT_EMAIL}
EOF
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out client.pem -days 30 -extfile client.ext

openssl pkcs12 -export \
  -in client.pem -inkey client.key -certfile ca.pem \
  -out client.pfx -passout pass:dev-pfx-pass

# 4. Upstream mTLS proxy server cert (127.0.0.1:9932)
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout up-server.key -out up-server.csr -subj "/CN=127.0.0.1"
cat > up-server.ext <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
EOF
openssl x509 -req -in up-server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out up-server.pem -days 30 -extfile up-server.ext

# 5. Optional upstream client cert + PKCS#12 bundle for standalone curl checks
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout up-client.key -out up-client.csr -subj "/CN=${UPSTREAM_CLIENT_EMAIL}"
cat > up-client.ext <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=email:${UPSTREAM_CLIENT_EMAIL}
EOF
openssl x509 -req -in up-client.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -out up-client.pem -days 30 -extfile up-client.ext

openssl pkcs12 -export \
  -in up-client.pem -inkey up-client.key -certfile ca.pem \
  -out up-client.pfx -passout pass:dev-pfx-pass

chmod 600 ca.key server.key client.key client.pfx up-server.key up-client.key up-client.pfx
openssl verify -CAfile ca.pem server.pem client.pem up-server.pem up-client.pem
openssl x509 -in client.pem -noout -ext subjectAltName
openssl x509 -in up-client.pem -noout -ext subjectAltName
```

---

## 3. Write `host.toml`

Create `$BASE/host.toml` (`chmod 600`):

```toml
server_url = "https://127.0.0.1:8090"
username = "username"
hostname = "hostname"

[identity]
ca_bundle_path = "/path/to/project/dir/mtls/ca.pem"
pfx_path = "/path/to/project/dir/mtls/client.pfx"
pfx_password = "dev-pfx-pass"

[sandbox]
bwrap_bin = "/usr/bin/bwrap"
pasta_bin = "/usr/bin/pasta"
default_scratch_dir = "/path/to/project/dir/scratch"

[harnesses.pi]
bin = "/home/$USER/.pi/agent/bin/pi"
runtime_ro_dirs = [
]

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
base_url = "https://127.0.0.1:9932/v1"

```

---

## 4. Start Services

### A. Upstream mTLS Proxy (`[https://127.0.0.1:9932](https://127.0.0.1:9932)` -> `[http://127.0.0.1:9931](http://127.0.0.1:9931)`)

Ensure your local LLM backend is reachable on `127.0.0.1:9931` (e.g., via SSH
tunnel), then start the mTLS proxy reading `Content-Length` or
`Transfer-Encoding: chunked` bodies reliably:

```bash
export BASE="/path/to/project/dir"
python3 - <<'EOF' &
import http.client
import os
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

base = os.environ["BASE"]
upstream_host = "127.0.0.1"
upstream_port = 9931

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(
    f"{base}/mtls/up-server.pem",
    f"{base}/mtls/up-server.key",
)
ctx.verify_mode = ssl.CERT_REQUIRED
ctx.load_verify_locations(f"{base}/mtls/ca.pem")


def read_request_body(handler: BaseHTTPRequestHandler) -> bytes:
    te = (handler.headers.get("Transfer-Encoding") or "").lower()
    if "chunked" in te:
        chunks = []
        while True:
            line = handler.rfile.readline()
            if not line:
                break
            size = int(line.split(b";", 1)[0].strip(), 16)
            if size == 0:
                handler.rfile.readline()
                break
            data = bytearray()
            while len(data) < size:
                part = handler.rfile.read(size - len(data))
                if not part:
                    break
                data.extend(part)
            chunks.append(bytes(data))
            handler.rfile.readline()
        return b"".join(chunks)

    length = int(handler.headers.get("Content-Length") or "0")
    if length <= 0:
        return b""
    buf = bytearray()
    while len(buf) < length:
        part = handler.rfile.read(min(65536, length - len(buf)))
        if not part:
            break
        buf.extend(part)
    return bytes(buf)


class MTLSProxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        t0 = time.monotonic()
        body = read_request_body(self)
        print(f"[9932] -> POST {self.path} bytes={len(body)}", file=sys.stderr, flush=True)
        conn = None
        try:
            conn = http.client.HTTPConnection(upstream_host, upstream_port, timeout=630)
            hdrs = {
                k: v
                for k, v in self.headers.items()
                if k.lower() not in ("host", "content-length", "transfer-encoding", "connection")
            }
            hdrs["Connection"] = "close"
            conn.request("POST", self.path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            dt = time.monotonic() - t0
            print(
                f"[9932] <- {resp.status} bytes={len(data)} elapsed={dt:.2f}s",
                file=sys.stderr,
                flush=True,
            )
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.getheader("Content-Type") or "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.wfile.flush()
        except Exception as exc:
            dt = time.monotonic() - t0
            print(f"[9932] ERROR after {dt:.2f}s: {exc!r}", file=sys.stderr, flush=True)
            msg = f'{{"error":"proxy error: {exc}"}}'.encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(msg)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(msg)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def log_message(self, *args):
        pass


class ReusableTLSServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


srv = ReusableTLSServer(("127.0.0.1", 9932), MTLSProxy)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print("[9932] Listening on https://127.0.0.1:9932 -> http://127.0.0.1:9931", file=sys.stderr, flush=True)
srv.serve_forever()
EOF

```

### B. Control-Plane Server (`swarm-server` on `127.0.0.1:8090`)

```bash
export BASE="/path/to/project/dir"
SWARM_BIND_ADDR="127.0.0.1:8090" \
SWARM_DB_PATH="$BASE/db/swarm-direct-http.db" \
SWARM_DEFAULT_UPSTREAM_URL="https://127.0.0.1:9932/v1" \
SWARM_TLS_CERT="$BASE/mtls/server.pem" \
SWARM_TLS_KEY="$BASE/mtls/server.key" \
SWARM_TLS_CLIENT_CA="$BASE/mtls/ca.pem" \
SWARM_BOOTSTRAP_ADMIN_USERS="alice@corp.example.com,bob@corp.example.com" \
RUST_LOG="swarm_server=info,tower_http=info" \
cargo run -p swarm-server
```

### C. Agent (`swarm-agent`)

```bash
export BASE="/path/to/project/dir"
RUST_LOG="swarm_agent=info,swarm_sandbox=info" \
cargo run -p swarm-agent -- "$BASE/host.toml"

```

---

## 5. Publish Policy With Upstream mTLS Enabled

Define the `mcurl` helper and publish a policy revision enabling
`require_upstream_mtls` and registering `local-model`:

```bash
export BASE="/path/to/project/dir"
export SERVER="https://127.0.0.1:8090/api/v1"
mcurl() {
  curl -sS \
    --cacert "$BASE/mtls/ca.pem" \
    --cert "$BASE/mtls/client.pem" \
    --key "$BASE/mtls/client.key" \
    "$@"
}

mcurl "$SERVER/policy/latest" | jq '
  .models.require_upstream_mtls = true
  | .models.default_base_url = "https://127.0.0.1:9932/v1"
  | .mcp.require_upstream_mtls = true
  | .models.models["local-model"] = {
      enabled: true,
      allowed_roles: { mode: "locked", values: ["planner", "worker", "auditor"] },
      description: "Local test model",
      fs_access_mode: { mode: "bounded", default: "read_only", min: "read_only", max: "read_write" },
      base_url: "https://127.0.0.1:9932/v1"
    }
  | { created_by: "local-admin", policy: . }
' | mcurl -X POST "$SERVER/policy" \
    -H 'Content-Type: application/json' \
    --data-binary @- | jq '{ version, require_upstream_mtls: .models.require_upstream_mtls }'

```

---

## 6. Submit, Monitor, Inspect, and Cancel Problems

### Submit a Problem

```bash
PROB_ID=$(mcurl -X POST "$SERVER/problems" \
  -H 'Content-Type: application/json' \
  -d "{
    \"target_node_id\": \"imdahls@localhost\",
    \"created_by\": \"local-admin\",
    \"spec\": {
      \"statement\": \"Spawn one read_write worker to create notes.txt with a one-line summary of README.md, then finish.\",
      \"project_directory\": \"$BASE/projdir\",
      \"task_timeout_secs\": 3600
    }
  }" | jq -r '.id')
echo "PROB_ID=$PROB_ID"

```

### Check Status, Tasks, Audit Events, and Messages

```bash
mcurl "$SERVER/problems/$PROB_ID" | jq '{
  status: .aggregate.status,
  planner: .aggregate.planner,
  turns_used: .aggregate.turns_used,
  tasks: [.tasks[] | { task_id, state }],
  audit_events: [.audit_events[] | { id, phase, tool_category, approved, reason }],
  messages: [.messages[] | { sender, body }]
}'

```

### List Active Problems and In-Flight Tasks

```bash
mcurl "$SERVER/problems?limit=100" | jq '
  [.[] | select(.status == "active" or .planner_status == "running" or .planner_status == "wake_pending")]
'

for pid in $(mcurl "$SERVER/problems?limit=100" | jq -r '.[] | select(.status == "active") | .problem_id'); do
  mcurl "$SERVER/problems/$pid" | jq '{
    problem_id,
    status: .aggregate.status,
    planner: .aggregate.planner,
    active_tasks: [
      .tasks[]
      | select(.state | test("^(auditing_proposal|queued|dispatched|running|cancelling)"))
      | { task_id, state, created_at, updated_at }
    ]
  }'
done

```

### Cancel a Specific Problem or All Active Problems

```bash
# Cancel one problem
mcurl -X POST "$SERVER/problems/$PROB_ID/cancel" \
  -H 'Content-Type: application/json' \
  -d '{}' | jq '{ id, status, planner, revision }'

# Cancel all active problems
for pid in $(mcurl "$SERVER/problems?limit=100" | jq -r '.[] | select(.status == "active") | .problem_id'); do
  mcurl -X POST "$SERVER/problems/$pid/cancel" \
    -H 'Content-Type: application/json' \
    -d '{}' | jq '{ id, status }'
done

```

---

## 7. Quick Troubleshooting & Cleanup

* **Verify mTLS handshake on `9932`:** Unauthenticated `curl` (`--cacert
  ca.pem` without client cert) fails TLS handshake; authenticated `curl`
  (`--cert client.pem --key client.key` or `up-client.pem` / `up-client.key`)
  reaches the upstream.
* **Clean up orphaned sandbox processes after cancelling problems:**
```bash
pgrep -af '(^|/)pi( |$)|bwrap|pasta' || true
pkill -x pi || true
pkill -x bwrap || true
pkill -x pasta || true
```
