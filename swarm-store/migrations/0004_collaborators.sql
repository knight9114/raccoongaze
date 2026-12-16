CREATE TABLE problem_collaborators (
    problem_id TEXT NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
    user_email TEXT NOT NULL,
    added_by   TEXT NOT NULL,
    added_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (problem_id, user_email)
);

CREATE INDEX idx_problem_collaborators_user ON problem_collaborators(user_email, problem_id);

ALTER TABLE messages ADD COLUMN sender_email TEXT;
