-- +goose Up
-- Built-in scripts (drain, capture, validation, resume) ship with
-- Patchwright and are seeded at start (builtin.go). builtin_key marks them
-- read-only; role lets pickers show only drain scripts in the drain slot.
ALTER TABLE validation_scripts
    ADD COLUMN builtin_key TEXT,
    ADD COLUMN role        TEXT NOT NULL DEFAULT '',
    ADD COLUMN description TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX validation_scripts_builtin_key ON validation_scripts (builtin_key) WHERE builtin_key IS NOT NULL;

-- A plan's capture scripts (state recorded before the install) run once per
-- server; their output is kept on the server's row.
ALTER TABLE deployment_servers
    ADD COLUMN captured       BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN capture_output TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE deployment_servers DROP COLUMN captured, DROP COLUMN capture_output;
DROP INDEX validation_scripts_builtin_key;
ALTER TABLE validation_scripts DROP COLUMN builtin_key, DROP COLUMN role, DROP COLUMN description;
