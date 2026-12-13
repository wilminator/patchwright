-- Version baselines: named lists of version rules with immutable numbered
-- revisions, assignments to groups and servers, and holds.

-- +goose Up
CREATE TABLE baselines (
    id          bigserial PRIMARY KEY,
    name        text        NOT NULL UNIQUE,
    description text        NOT NULL DEFAULT '',
    kind        text        NOT NULL CHECK (kind IN ('standard', 'minimum', 'deny')),
    -- '' = applies to every OS family.
    os_family   text        NOT NULL DEFAULT '' CHECK (os_family IN ('', 'linux', 'windows')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Revisions are never edited; saving a change adds the next number.
CREATE TABLE baseline_revisions (
    baseline_id          bigint      NOT NULL REFERENCES baselines (id) ON DELETE CASCADE,
    rev                  int         NOT NULL,
    entries              jsonb       NOT NULL,
    note                 text        NOT NULL DEFAULT '',
    created_by           text        NOT NULL DEFAULT '',
    -- Deployment this revision was saved from (no foreign key: deleting a
    -- deployment must not touch baselines).
    source_deployment_id bigint,
    created_at           timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (baseline_id, rev)
);

-- One row per (baseline, target). pinned_rev NULL = follow the newest revision.
CREATE TABLE baseline_assignments (
    id          bigserial PRIMARY KEY,
    baseline_id bigint NOT NULL REFERENCES baselines (id) ON DELETE CASCADE,
    group_id    bigint REFERENCES groups (id) ON DELETE CASCADE,
    server_id   bigint REFERENCES servers (id) ON DELETE CASCADE,
    pinned_rev  int,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK ((group_id IS NULL) <> (server_id IS NULL))
);
CREATE UNIQUE INDEX baseline_assign_group ON baseline_assignments (baseline_id, group_id) WHERE group_id IS NOT NULL;
CREATE UNIQUE INDEX baseline_assign_server ON baseline_assignments (baseline_id, server_id) WHERE server_id IS NOT NULL;
CREATE INDEX baseline_assign_group_idx ON baseline_assignments (group_id);
CREATE INDEX baseline_assign_server_idx ON baseline_assignments (server_id);

-- A hold keeps a package (or KB) from being installed or changed by a plan.
CREATE TABLE baseline_holds (
    id            bigserial PRIMARY KEY,
    group_id      bigint REFERENCES groups (id) ON DELETE CASCADE,
    server_id     bigint REFERENCES servers (id) ON DELETE CASCADE,
    name          text        NOT NULL,
    -- Glob on the installed or offered version; '' = every version.
    version_glob  text        NOT NULL DEFAULT '',
    reason        text        NOT NULL DEFAULT '',
    created_by    text        NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK ((group_id IS NULL) <> (server_id IS NULL))
);
CREATE INDEX baseline_holds_group_idx ON baseline_holds (group_id);
CREATE INDEX baseline_holds_server_idx ON baseline_holds (server_id);

-- What a deployment decided for each server (the preflight report).
CREATE TABLE baseline_runs (
    deployment_id bigint      NOT NULL,
    server_id     bigint      NOT NULL,
    revisions     jsonb       NOT NULL DEFAULT '{}',
    decisions     jsonb       NOT NULL DEFAULT '[]',
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (deployment_id, server_id)
);

-- +goose Down
DROP TABLE baseline_runs;
DROP TABLE baseline_holds;
DROP TABLE baseline_assignments;
DROP TABLE baseline_revisions;
DROP TABLE baselines;
