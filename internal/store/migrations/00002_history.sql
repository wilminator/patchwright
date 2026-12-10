-- 00002_history.sql: package and OS change history "as detected by this app".
--
-- Patchwright never sees a package manager's own log; it only sees two
-- inventories taken at different times. SaveScanResult compares the
-- previous inventory with the new one and records each difference here,
-- so the history is exactly what this app observed between two scans (a
-- package upgraded and downgraded again between scans leaves no trace).

-- +goose Up
CREATE TABLE package_history (
    id          bigserial PRIMARY KEY,
    -- CASCADE like jobs and inventory: once a server is gone, RBAC can no
    -- longer decide who may see its rows (group membership is gone too).
    server_id   bigint NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    name        text NOT NULL,
    arch        text NOT NULL DEFAULT '',
    old_version text NOT NULL DEFAULT '',
    new_version text NOT NULL DEFAULT '',
    -- installed / upgraded / downgraded / removed are package changes.
    -- os_changed: the OS name/version changed (name = 'os').
    -- baseline: the first successful scan of a server. One marker row
    --   instead of thousands of "installed" rows that only mean "we
    --   started watching"; new_version holds the package count.
    change      text NOT NULL CHECK (change IN
                    ('installed', 'upgraded', 'downgraded', 'removed', 'os_changed', 'baseline')),
    detected_at timestamptz NOT NULL DEFAULT now(),
    -- The job whose scan detected the change, when known. SET NULL rather
    -- than CASCADE so pruning old jobs never erases history.
    job_id      bigint REFERENCES jobs (id) ON DELETE SET NULL
);
CREATE INDEX package_history_server_idx ON package_history (server_id, id DESC);
CREATE INDEX package_history_detected_idx ON package_history (detected_at);
CREATE INDEX package_history_name_idx ON package_history (name);

-- +goose Down
DROP TABLE package_history;
