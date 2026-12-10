-- Uploaded update packages (artifacts) and what is deployed where.
--
-- server_id has no foreign key to servers on purpose: that table belongs
-- to the core migrations, which use a different goose version table and
-- may run in any order relative to this file. artifacts.Store.DeleteServer
-- removes rows for a deleted server.

-- +goose Up
CREATE TABLE artifacts (
    id              bigserial PRIMARY KEY,
    name            text        NOT NULL,
    version         text        NOT NULL,
    os_family       text        NOT NULL CHECK (os_family IN ('linux', 'windows')),
    file_name       text        NOT NULL,
    sha256          text        NOT NULL,
    size            bigint      NOT NULL,
    storage_key     text        NOT NULL UNIQUE,
    install_command text        NOT NULL,
    notes           text        NOT NULL DEFAULT '',
    uploaded_by     text        NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (name, version)
);

-- One row per (server, artifact name): the version most recently deployed
-- successfully. Full history lives in the jobs table.
CREATE TABLE artifact_deployments (
    server_id   bigint      NOT NULL,
    name        text        NOT NULL,
    artifact_id bigint      REFERENCES artifacts (id) ON DELETE SET NULL,
    version     text        NOT NULL,
    deployed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, name)
);

-- +goose Down
DROP TABLE artifact_deployments;
DROP TABLE artifacts;
