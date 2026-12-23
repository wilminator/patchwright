-- Direct scans: the newest result of looking for updates from vendor data
-- (Ubuntu repository index, or Microsoft's offline scan package) instead of
-- the server's own updater. One row per server.

-- +goose Up
CREATE TABLE direct_scans (
    server_id  bigint PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    scanned_at timestamptz NOT NULL DEFAULT now(),
    source     text        NOT NULL, -- repo_index | windows_offline
    updates    jsonb       NOT NULL DEFAULT '[]',
    job_id     bigint
);

-- +goose Down
DROP TABLE direct_scans;
