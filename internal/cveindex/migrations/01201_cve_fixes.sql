-- CVEs that affect installed OS packages: which package version fixed which
-- CVE (from vendor advisories), plus cached CVE details.

-- +goose Up
CREATE TABLE cve_fixes (
    ecosystem text NOT NULL, -- e.g. Ubuntu:24.04:LTS
    cve       text NOT NULL,
    advisory  text NOT NULL,
    package   text NOT NULL,
    fixed     text NOT NULL,
    PRIMARY KEY (ecosystem, cve, package)
);
CREATE INDEX cve_fixes_pkg_idx ON cve_fixes (ecosystem, package);

CREATE TABLE cve_records (
    id          text PRIMARY KEY,
    description text        NOT NULL DEFAULT '',
    cvss        real        NOT NULL DEFAULT 0,
    published   text        NOT NULL DEFAULT '',
    fetched_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE cve_advisory_sync (
    ecosystem  text PRIMARY KEY,
    synced_at  timestamptz NOT NULL DEFAULT now(),
    fix_count  integer     NOT NULL DEFAULT 0,
    last_error text        NOT NULL DEFAULT ''
);

-- +goose Down
DROP TABLE cve_advisory_sync;
DROP TABLE cve_records;
DROP TABLE cve_fixes;
