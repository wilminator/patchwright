-- +goose Up
-- Phase 2 deployments. Plans and frozen plan copies are stored as JSONB:
-- the orchestrator always reads a plan as a whole, never queries inside
-- one, and new plan options then need no migration. Server and group ids
-- deliberately have no foreign keys to the store's tables so deleting a
-- server never breaks deployment history.

CREATE TABLE deployment_plans (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    spec        JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- A script is a name plus immutable versions. Deleting a script hides it
-- (deleted_at) but keeps its versions so pinned plans and past runs still
-- resolve.
CREATE TABLE validation_scripts (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    deleted_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX validation_scripts_live_name ON validation_scripts (name) WHERE deleted_at IS NULL;

CREATE TABLE validation_script_versions (
    script_id   BIGINT NOT NULL REFERENCES validation_scripts(id) ON DELETE CASCADE,
    version     INT NOT NULL,
    os_family   TEXT NOT NULL DEFAULT '',
    shell       TEXT NOT NULL CHECK (shell IN ('posix', 'powershell')),
    script      TEXT NOT NULL,
    timeout_sec INT NOT NULL DEFAULT 300,
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (script_id, version)
);

CREATE TABLE deployments (
    id           BIGSERIAL PRIMARY KEY,
    plan_id      BIGINT REFERENCES deployment_plans(id) ON DELETE SET NULL,
    plan         JSONB NOT NULL,
    status       TEXT NOT NULL,
    started_by   TEXT NOT NULL,
    schedule_id  BIGINT,
    waves        JSONB NOT NULL DEFAULT '[]',
    prereqs      JSONB NOT NULL DEFAULT '{}',
    error        TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ
);
CREATE INDEX deployments_active ON deployments (id) WHERE status IN ('pending', 'running', 'cancelling');

CREATE TABLE deployment_servers (
    deployment_id  BIGINT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    server_id      BIGINT NOT NULL,
    position       INT NOT NULL,
    wave           INT NOT NULL,
    stage          TEXT NOT NULL,
    snapshot_id    BIGINT,
    install_job_id BIGINT,
    scan_job_id    BIGINT,
    reboot_job_id  BIGINT,
    rebooted       BOOLEAN NOT NULL DEFAULT false,
    reverted       BOOLEAN NOT NULL DEFAULT false,
    error          TEXT NOT NULL DEFAULT '',
    output         TEXT NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (deployment_id, server_id)
);

CREATE TABLE deployment_schedules (
    id                 BIGSERIAL PRIMARY KEY,
    plan_id            BIGINT NOT NULL REFERENCES deployment_plans(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    cron               TEXT NOT NULL,
    tz                 TEXT NOT NULL DEFAULT '',
    enabled            BOOLEAN NOT NULL DEFAULT true,
    maintenance_window JSONB,
    next_run_at        TIMESTAMPTZ,
    last_run_at        TIMESTAMPTZ,
    last_deployment_id BIGINT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE deployment_schedules;
DROP TABLE deployment_servers;
DROP TABLE deployments;
DROP TABLE validation_script_versions;
DROP TABLE validation_scripts;
DROP TABLE deployment_plans;
