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
