-- App catalog: third-party application definitions, per-server detected
-- versions, and the cached "latest version" lookups.
--
-- server_id columns intentionally have no foreign key to servers: that
-- table belongs to the core migrations, which run under a different goose
-- version table and may be applied in any order relative to this file.
-- Rows for a deleted server are removed by catalog.Store.DeleteServer.

-- +goose Up
CREATE TABLE app_definitions (
    id            bigserial PRIMARY KEY,
    key           text        NOT NULL UNIQUE,
    name          text        NOT NULL,
    built_in      boolean     NOT NULL DEFAULT false,
    enabled       boolean     NOT NULL DEFAULT true,
    os_family     text        NOT NULL CHECK (os_family IN ('linux', 'windows')),
    detect_kind   text        NOT NULL,
    detect_target text        NOT NULL,
    version_regex text        NOT NULL DEFAULT '',
    latest_kind   text        NOT NULL DEFAULT 'manual',
    latest_source text        NOT NULL DEFAULT '',
    latest_expr   text        NOT NULL DEFAULT '',
    latest_manual text        NOT NULL DEFAULT '',
    artifact_name text        NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE app_statuses (
    server_id         bigint      NOT NULL,
    app_id            bigint      NOT NULL REFERENCES app_definitions (id) ON DELETE CASCADE,
    installed_version text        NOT NULL,
    latest_version    text        NOT NULL DEFAULT '',
    update_available  boolean     NOT NULL DEFAULT false,
    checked_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, app_id)
);
CREATE INDEX app_statuses_app_idx ON app_statuses (app_id);

CREATE TABLE app_latest_cache (
    app_id     bigint      PRIMARY KEY REFERENCES app_definitions (id) ON DELETE CASCADE,
    version    text        NOT NULL DEFAULT '',
    error      text        NOT NULL DEFAULT '',
    fetched_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE app_latest_cache;
DROP TABLE app_statuses;
DROP TABLE app_definitions;
