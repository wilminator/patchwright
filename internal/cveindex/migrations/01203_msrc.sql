-- Microsoft's security update guide: which Windows update (KB) fixes which CVE.

-- +goose Up
CREATE TABLE msrc_kb_cves (
    kb        text    NOT NULL,
    cve       text    NOT NULL,
    title     text    NOT NULL DEFAULT '',
    cvss      real    NOT NULL DEFAULT 0,
    exploited boolean NOT NULL DEFAULT false,
    PRIMARY KEY (kb, cve)
);
CREATE INDEX msrc_kb_cves_cve_idx ON msrc_kb_cves (cve);

CREATE TABLE msrc_sync (
    month     text PRIMARY KEY, -- e.g. 2024-Nov
    synced_at timestamptz NOT NULL DEFAULT now(),
    links     integer     NOT NULL DEFAULT 0
);

-- +goose Down
DROP TABLE msrc_sync;
DROP TABLE msrc_kb_cves;
