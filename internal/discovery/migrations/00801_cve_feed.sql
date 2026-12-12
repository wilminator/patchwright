-- CVE feed: what Patchwright knows about vulnerabilities, to flag the
-- versions that discovery finds and to suggest what to hunt for next.
-- Fed from NVD (API 2.0 or a downloaded file) and the CISA KEV catalog.

-- +goose Up
ALTER TABLE discovery_definitions ADD COLUMN cpes text[] NOT NULL DEFAULT '{}';

CREATE TABLE cve_entries (
    id          text PRIMARY KEY,
    published   timestamptz,
    cvss        real        NOT NULL DEFAULT 0,
    severity    text        NOT NULL DEFAULT '',
    description text        NOT NULL DEFAULT '',
    kev         boolean     NOT NULL DEFAULT false,
    kev_added   date,
    ransomware  boolean     NOT NULL DEFAULT false,
    -- "vendor:product" keys (lowercase) this CVE names, for lookups.
    products    text[]      NOT NULL DEFAULT '{}',
    -- [{vendor, product, version, start_incl, start_excl, end_incl, end_excl}]
    matches     jsonb       NOT NULL DEFAULT '[]',
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX cve_entries_products_idx ON cve_entries USING gin (products);

-- One row: where the data came from and when.
CREATE TABLE cve_sync (
    id          smallint PRIMARY KEY CHECK (id = 1),
    nvd_at      timestamptz,
    kev_at      timestamptz,
    nvd_count   integer NOT NULL DEFAULT 0,
    kev_count   integer NOT NULL DEFAULT 0,
    last_error  text    NOT NULL DEFAULT ''
);

-- Per discovered version: how many known CVEs it may be affected by.
-- Rebuilt after every feed update and every scan.
CREATE TABLE discovery_version_risk (
    definition_id bigint  NOT NULL REFERENCES discovery_definitions (id) ON DELETE CASCADE,
    version       text    NOT NULL,
    cve_count     integer NOT NULL,
    max_cvss      real    NOT NULL,
    kev_count     integer NOT NULL,
    cve_ids       text[]  NOT NULL,
    PRIMARY KEY (definition_id, version)
);

-- +goose Down
DROP TABLE discovery_version_risk;
DROP TABLE cve_sync;
DROP TABLE cve_entries;
ALTER TABLE discovery_definitions DROP COLUMN cpes;
