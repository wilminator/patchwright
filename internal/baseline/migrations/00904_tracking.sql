-- Tracking baselines: a new kind whose versions are captured from source
-- servers chosen when it is created.

-- +goose Up
ALTER TABLE baselines DROP CONSTRAINT baselines_kind_check;
ALTER TABLE baselines ADD CONSTRAINT baselines_kind_check CHECK (kind IN ('standard', 'minimum', 'deny', 'tracking'));

-- Sources are only added with the baseline; deleting a server removes it.
CREATE TABLE baseline_sources (
    baseline_id bigint NOT NULL REFERENCES baselines (id) ON DELETE CASCADE,
    server_id   bigint NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    PRIMARY KEY (baseline_id, server_id)
);
CREATE INDEX baseline_sources_server ON baseline_sources (server_id);

-- +goose Down
DROP TABLE baseline_sources;
DELETE FROM baselines WHERE kind = 'tracking';
ALTER TABLE baselines DROP CONSTRAINT baselines_kind_check;
ALTER TABLE baselines ADD CONSTRAINT baselines_kind_check CHECK (kind IN ('standard', 'minimum', 'deny'));
