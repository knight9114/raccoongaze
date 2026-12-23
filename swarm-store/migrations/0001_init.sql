-- 1. Append-only Admin Policy versions (never UPDATE in place)
CREATE TABLE admin_policies (
    version      INTEGER PRIMARY KEY CHECK (version >= 1),
    policy_json  TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- 2. Immutable HostProfile snapshots + mutable pointer per registered node
CREATE TABLE host_profiles (
    profile_hash  TEXT PRIMARY KEY,
    node_id       TEXT NOT NULL,
    profile_json  TEXT NOT NULL,
    registered_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE nodes (
    node_id              TEXT PRIMARY KEY,
    username             TEXT NOT NULL,
    hostname             TEXT NOT NULL,
    owner_email          TEXT NOT NULL DEFAULT '', 
    current_profile_hash TEXT NOT NULL REFERENCES host_profiles(profile_hash),
    last_seen_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- 3. Problem root: immutable ProblemSpec + optimistic-locked ProblemAggregate
CREATE TABLE problems (
    id             TEXT PRIMARY KEY,
    target_node_id TEXT NOT NULL REFERENCES nodes(node_id),
    created_by     TEXT NOT NULL,
    revision       INTEGER NOT NULL DEFAULT 0,
    -- Indexed projections of aggregate state for fast Web UI filtering & startup sweeps
    status         TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'finished', 'failed')),
    planner_status TEXT NOT NULL CHECK (planner_status IN ('idle', 'wake_pending', 'running')),
    spec_json      TEXT NOT NULL,
    aggregate_json TEXT NOT NULL,
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_problems_node_status ON problems(target_node_id, status, planner_status);
CREATE INDEX idx_problems_updated ON problems(updated_at DESC, id DESC);

-- 4. Planner turns: stores frozen EffectivePlannerConfig + structured output
CREATE TABLE planner_turns (
    problem_id            TEXT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    turn_number           INTEGER NOT NULL,
    policy_version        INTEGER NOT NULL REFERENCES admin_policies(version),
    host_profile_hash     TEXT NOT NULL REFERENCES host_profiles(profile_hash),
    effective_config_json TEXT NOT NULL,
    inbox_batch_json      TEXT NOT NULL,
    output_json           TEXT,
    error_text            TEXT,
    started_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    finished_at           TEXT,
    PRIMARY KEY (problem_id, turn_number)
);

-- 5. Proposed tasks (heavy instructions live here, NOT inside ProblemAggregate)
CREATE TABLE tasks (
    id              TEXT PRIMARY KEY,
    problem_id      TEXT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    created_on_turn INTEGER NOT NULL,
    spec_json       TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_tasks_problem ON tasks(problem_id);

-- 6. Worker execution record: written atomically at Task Claim with frozen EffectiveWorkerConfig
CREATE TABLE task_runs (
    task_id               TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    problem_id            TEXT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    policy_version        INTEGER NOT NULL REFERENCES admin_policies(version),
    host_profile_hash     TEXT NOT NULL REFERENCES host_profiles(profile_hash),
    effective_config_json TEXT NOT NULL,
    output_text           TEXT,
    audit_failed          INTEGER NOT NULL DEFAULT 0 CHECK (audit_failed IN (0, 1)),
    audit_trace_json      TEXT,
    started_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    finished_at           TEXT
);

CREATE INDEX idx_task_runs_problem ON task_runs(problem_id);
CREATE INDEX idx_task_runs_open_problem ON task_runs(problem_id) WHERE finished_at IS NULL;

-- 7. Bidirectional User/Collaborator <-> Planner messages
CREATE TABLE messages (
    id           TEXT PRIMARY KEY,
    problem_id   TEXT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    sender       TEXT NOT NULL CHECK (sender IN ('user', 'planner')),
    sender_email TEXT,
    blocking     INTEGER NOT NULL DEFAULT 0 CHECK (blocking IN (0, 1)),
    body         TEXT NOT NULL,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_messages_problem_created ON messages(problem_id, created_at);

-- 8. Pre-task and runtime tool audit trail
CREATE TABLE audit_events (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    problem_id            TEXT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    task_id               TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    phase                 TEXT NOT NULL CHECK (phase IN ('pre_task', 'runtime_tool')),
    tool_category         TEXT,
    policy_version        INTEGER NOT NULL REFERENCES admin_policies(version),
    host_profile_hash     TEXT NOT NULL REFERENCES host_profiles(profile_hash),
    decision_json         TEXT NOT NULL,
    trace_json            TEXT,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_audit_events_task ON audit_events(task_id, id);
CREATE INDEX idx_audit_events_problem ON audit_events(problem_id, id);

-- 9. Transactional Outbox (doubles as Last-Event-ID replay log for SSE)
CREATE TABLE outbox_events (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    problem_id     TEXT,
    target_node_id TEXT, -- NULL means broadcast (e.g., PolicyUpdated / UI update)
    event_kind     TEXT NOT NULL,
    payload_json   TEXT NOT NULL,
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_outbox_node_seq ON outbox_events(target_node_id, seq);

-- 10. Token utilizations and bookkeeping
CREATE TABLE token_usage_events (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    problem_id     TEXT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    task_id        TEXT REFERENCES tasks(id) ON DELETE CASCADE,
    planner_turn   INTEGER,
    audit_event_id INTEGER REFERENCES audit_events(id) ON DELETE CASCADE,
    user_email     TEXT NOT NULL,
    role           TEXT NOT NULL CHECK (role IN ('planner', 'worker', 'auditor')),
    model          TEXT NOT NULL,
    input_tokens   INTEGER NOT NULL CHECK (input_tokens >= 0),
    output_tokens  INTEGER NOT NULL CHECK (output_tokens >= 0),
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_token_usage_problem ON token_usage_events(problem_id, role);
CREATE INDEX idx_token_usage_task ON token_usage_events(task_id);
CREATE INDEX idx_token_usage_user ON token_usage_events(user_email, created_at);
CREATE INDEX idx_token_usage_model ON token_usage_events(model, created_at);
CREATE INDEX idx_token_usage_created ON token_usage_events(created_at);

-- 11. Multi-user problem access
CREATE TABLE problem_collaborators (
    problem_id TEXT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    user_email TEXT NOT NULL,
    added_by   TEXT NOT NULL,
    added_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (problem_id, user_email)
);

CREATE INDEX idx_problem_collaborators_user ON problem_collaborators(user_email, problem_id);
