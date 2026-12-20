-- 0001_init.sql: начальная схема VulnTriage для PostgreSQL.

CREATE TABLE jobs (
    seq               BIGSERIAL PRIMARY KEY,
    id                TEXT NOT NULL UNIQUE,
    origin_request_id TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL,
    sources_json      TEXT NOT NULL,
    components_json   TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL,
    finished_at       TEXT,
    error_json        TEXT
);

CREATE INDEX idx_jobs_status_seq ON jobs(status, seq);

CREATE TABLE job_reports (
    job_id               TEXT PRIMARY KEY REFERENCES jobs(id) ON DELETE CASCADE,
    findings_json        TEXT NOT NULL,
    skipped_json         TEXT NOT NULL,
    missing_sources_json TEXT NOT NULL,
    data_date            TEXT
);

CREATE TABLE job_transitions (
    id          BIGSERIAL PRIMARY KEY,
    job_id      TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    from_status TEXT NOT NULL,
    to_status   TEXT NOT NULL,
    changed_at  TEXT NOT NULL
);

CREATE INDEX idx_job_transitions_job_id ON job_transitions(job_id, id);

CREATE TABLE idempotency_keys (
    key          TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL,
    job_id       TEXT NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL
);

CREATE INDEX idx_idempotency_keys_expires_at ON idempotency_keys(expires_at);
