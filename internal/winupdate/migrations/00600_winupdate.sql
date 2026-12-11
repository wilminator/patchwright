-- Windows update source settings (docs/windows-update-source.md) and
-- imports from the Microsoft Update Catalog.
--
-- Core migrations run before every package's, so servers and groups exist
-- and these tables can reference them (rows go with the server or group).

-- +goose Up
CREATE TABLE windows_update_server_settings (
    server_id   bigint PRIMARY KEY REFERENCES servers (id) ON DELETE CASCADE,
    source      text NOT NULL DEFAULT 'inherit'
                CHECK (source IN ('inherit', 'device', 'microsoft_update', 'windows_update')),
    -- What the last scan found on the device (osdriver.WindowsUpdateSource).
    -- NULL detected_at: never scanned since this table existed.
    detected    jsonb,
    detected_at timestamptz,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE windows_update_group_settings (
    group_id   bigint PRIMARY KEY REFERENCES groups (id) ON DELETE CASCADE,
    source     text NOT NULL DEFAULT 'inherit'
               CHECK (source IN ('inherit', 'device', 'microsoft_update', 'windows_update')),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- One row per "download this catalog file into an artifact" request. The
-- download runs in the background; the row is its progress and outcome.
CREATE TABLE mu_catalog_imports (
    id              bigserial PRIMARY KEY,
    update_id       text        NOT NULL,
    title           text        NOT NULL DEFAULT '',
    file_name       text        NOT NULL DEFAULT '',
    url             text        NOT NULL DEFAULT '',
    status          text        NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued', 'downloading', 'succeeded', 'failed')),
    bytes_done      bigint      NOT NULL DEFAULT 0,
    bytes_total     bigint      NOT NULL DEFAULT 0,
    artifact_name   text        NOT NULL,
    artifact_version text       NOT NULL,
    install_command text        NOT NULL,
    notes           text        NOT NULL DEFAULT '',
    artifact_id     bigint      REFERENCES artifacts (id) ON DELETE SET NULL,
    error           text        NOT NULL DEFAULT '',
    requested_by    text        NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz
);
CREATE INDEX mu_catalog_imports_created_idx ON mu_catalog_imports (id DESC);

-- +goose Down
DROP TABLE mu_catalog_imports;
DROP TABLE windows_update_group_settings;
DROP TABLE windows_update_server_settings;
