-- Staging (download-only runs) and the patch cache.

-- +goose Up
ALTER TABLE baselines
    ADD COLUMN cache_mode text NOT NULL DEFAULT 'repo_first' CHECK (cache_mode IN ('repo_first', 'cache_only'));

-- One row per distinct package file, stored once whatever references it.
CREATE TABLE baseline_cache_files (
    sha256     text        PRIMARY KEY,
    name       text        NOT NULL,
    package    text        NOT NULL DEFAULT '',
    version    text        NOT NULL DEFAULT '',
    arch       text        NOT NULL DEFAULT '',
    size_bytes bigint      NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Which revisions keep which files alive.
CREATE TABLE baseline_cache_refs (
    baseline_id bigint NOT NULL REFERENCES baselines (id) ON DELETE CASCADE,
    rev         int    NOT NULL,
    sha256      text   NOT NULL REFERENCES baseline_cache_files (sha256),
    PRIMARY KEY (baseline_id, rev, sha256)
);
CREATE INDEX baseline_cache_refs_sha ON baseline_cache_refs (sha256);

-- How far staging got on each server for a baseline's newest staged revision.
CREATE TABLE baseline_staging (
    server_id   bigint      NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    baseline_id bigint      NOT NULL REFERENCES baselines (id) ON DELETE CASCADE,
    rev         int         NOT NULL,
    total       int         NOT NULL,
    done        int         NOT NULL,
    failures    jsonb       NOT NULL DEFAULT '[]',
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, baseline_id)
);

-- +goose Down
DROP TABLE baseline_staging;
DROP TABLE baseline_cache_refs;
DROP TABLE baseline_cache_files;
ALTER TABLE baselines DROP COLUMN cache_mode;
