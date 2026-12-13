-- Native enforcement (opt-in) and OS release scoping.

-- +goose Up
ALTER TABLE baselines
    ADD COLUMN os_release      text    NOT NULL DEFAULT '',
    ADD COLUMN native_enforce  boolean NOT NULL DEFAULT false;
ALTER TABLE baseline_holds ADD COLUMN native boolean NOT NULL DEFAULT false;

-- What Patchwright has set in a server's own package manager, so it removes
-- only its own locks.
CREATE TABLE baseline_native_locks (
    server_id  bigint      NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    kind       text        NOT NULL CHECK (kind IN ('hold', 'deny')),
    name       text        NOT NULL,
    arch       text        NOT NULL DEFAULT '',
    version    text        NOT NULL DEFAULT '',
    applied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, kind, name, arch, version)
);

-- +goose Down
DROP TABLE baseline_native_locks;
ALTER TABLE baseline_holds DROP COLUMN native;
ALTER TABLE baselines DROP COLUMN native_enforce, DROP COLUMN os_release;
