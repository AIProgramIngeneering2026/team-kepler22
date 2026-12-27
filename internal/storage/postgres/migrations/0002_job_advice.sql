-- 0002_job_advice.sql: предложения агента и решения операторов в PostgreSQL (практика 8, п. 8.4).
-- Существующие таблицы jobs, job_reports, job_transitions и idempotency_keys не меняются.

CREATE TABLE job_proposals (
    id            TEXT PRIMARY KEY,
    job_id        TEXT NOT NULL UNIQUE REFERENCES jobs(id) ON DELETE CASCADE,
    action        TEXT NOT NULL,
    reason        TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    confidence    DOUBLE PRECISION NOT NULL,
    status        TEXT NOT NULL,
    created_at    TEXT NOT NULL
);

CREATE TABLE job_decisions (
    proposal_id TEXT PRIMARY KEY REFERENCES job_proposals(id) ON DELETE CASCADE,
    job_id      TEXT NOT NULL UNIQUE REFERENCES jobs(id) ON DELETE CASCADE,
    decision    TEXT NOT NULL,
    comment     TEXT NOT NULL,
    decided_at  TEXT NOT NULL
);
