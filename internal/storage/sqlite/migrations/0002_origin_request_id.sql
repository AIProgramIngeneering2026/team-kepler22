-- 0002_origin_request_id.sql: хранение correlation ID запроса создания Job.

ALTER TABLE jobs ADD COLUMN origin_request_id TEXT NOT NULL DEFAULT '';
