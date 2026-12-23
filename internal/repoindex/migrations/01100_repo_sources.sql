-- Patch downloader: vendor repositories Patchwright reads directly, and the
-- package versions their signed indexes list.

-- +goose Up
CREATE TABLE repo_sources (
    id          bigserial PRIMARY KEY,
    name        text        NOT NULL UNIQUE,
    kind        text        NOT NULL CHECK (kind IN ('deb')),
    base_url    text        NOT NULL,
    suite       text        NOT NULL,
    components  text[]      NOT NULL,
    arch        text        NOT NULL,
    -- Which servers this source serves: os-release ID and VERSION_ID.
    os_id       text        NOT NULL,
    os_version  text        NOT NULL,
    -- Name of the built-in keyring that must have signed the Release file.
    keyring     text        NOT NULL,
    enabled     boolean     NOT NULL DEFAULT true,
    last_sync   timestamptz,
    last_error  text        NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE repo_packages (
    source_id  bigint NOT NULL REFERENCES repo_sources (id) ON DELETE CASCADE,
    component  text   NOT NULL,
    name       text   NOT NULL,
    version    text   NOT NULL,
    arch       text   NOT NULL,
    filename   text   NOT NULL,
    size_bytes bigint NOT NULL,
    sha256     text   NOT NULL,
    PRIMARY KEY (source_id, component, name, version, arch)
);
CREATE INDEX repo_packages_name_idx ON repo_packages (name, arch);

-- +goose Down
DROP TABLE repo_packages;
DROP TABLE repo_sources;
