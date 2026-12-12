-- Discovery: find executables that no installer or package manager owns
-- (a JDK unzipped into /opt, portable PuTTY, a stray log4j jar ...).
-- Discovery only reports; nothing here installs or updates anything.

-- +goose Up
CREATE TABLE discovery_definitions (
    id              bigserial PRIMARY KEY,
    key             text        NOT NULL UNIQUE,
    name            text        NOT NULL,
    built_in        boolean     NOT NULL DEFAULT false,
    enabled         boolean     NOT NULL DEFAULT true,
    os_family       text        NOT NULL CHECK (os_family IN ('linux', 'windows', 'any')),
    category        text        NOT NULL DEFAULT '',
    description     text        NOT NULL DEFAULT '',
    -- File name globs (base name only), e.g. {"java","java.exe"}.
    patterns        text[]      NOT NULL,
    -- Ordered list of {kind, arg, regex}; the first that yields a version wins.
    version_methods jsonb       NOT NULL DEFAULT '[]',
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE discovery_findings (
    server_id     bigint      NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    definition_id bigint      NOT NULL REFERENCES discovery_definitions (id) ON DELETE CASCADE,
    path          text        NOT NULL,
    real_path     text        NOT NULL DEFAULT '',
    version       text        NOT NULL DEFAULT '',
    version_from  text        NOT NULL DEFAULT '',
    sha256        text        NOT NULL DEFAULT '',
    size_bytes    bigint      NOT NULL DEFAULT 0,
    modified_at   timestamptz,
    -- none | dpkg | rpm | installer | os | snap | flatpak
    managed_by    text        NOT NULL DEFAULT 'none',
    managed_name  text        NOT NULL DEFAULT '',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_seen     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, definition_id, path)
);
CREATE INDEX discovery_findings_def_idx ON discovery_findings (definition_id);

-- The latest scan per server: what it looked for and whether it finished.
CREATE TABLE discovery_scans (
    server_id      bigint      PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    job_id         bigint,
    finished_at    timestamptz NOT NULL DEFAULT now(),
    complete       boolean     NOT NULL,
    note           text        NOT NULL DEFAULT '',
    definition_ids bigint[]    NOT NULL DEFAULT '{}',
    files_matched  integer     NOT NULL DEFAULT 0,
    elapsed_ms     bigint      NOT NULL DEFAULT 0
);

-- Admin-saved defaults for the scan options (one row).
CREATE TABLE discovery_settings (
    id      smallint PRIMARY KEY CHECK (id = 1),
    options jsonb    NOT NULL
);

-- +goose Down
DROP TABLE discovery_settings;
DROP TABLE discovery_scans;
DROP TABLE discovery_findings;
DROP TABLE discovery_definitions;
