-- 00001_init.sql: Patchwright core schema (Phase 1).
--
-- This package owns migration versions 00001..00099. Other packages keep
-- their own migrations (catalog 00100+, deploy 00200+, snapshot 00300+) and
-- their own goose version table; see store.RunGooseMigrations.

-- +goose Up

-- Credentials come first because servers reference them.
-- ciphertext and wrapped_key are produced by internal/vault (envelope
-- encryption); the plaintext secret never reaches the database.
CREATE TABLE credentials (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    kind        text NOT NULL CHECK (kind IN ('ssh_key', 'ssh_password', 'winrm_password')),
    username    text NOT NULL DEFAULT '',
    sudo        boolean NOT NULL DEFAULT false,
    ciphertext  bytea NOT NULL,
    wrapped_key bytea NOT NULL,
    created_by  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE servers (
    id                   bigserial PRIMARY KEY,
    name                 text NOT NULL UNIQUE,
    address              text NOT NULL,
    port                 integer NOT NULL DEFAULT 0,
    transports           text[] NOT NULL DEFAULT '{}',
    -- RESTRICT: deleting a credential that a server still uses must fail
    -- (the API turns that into 409 conflict).
    credential_id        bigint REFERENCES credentials (id) ON DELETE RESTRICT,
    host_key_fingerprint text NOT NULL DEFAULT '',
    winrm_https          boolean NOT NULL DEFAULT true,
    winrm_insecure       boolean NOT NULL DEFAULT false,
    os_family            text NOT NULL DEFAULT '',
    os_id                text NOT NULL DEFAULT '',
    os_version           text NOT NULL DEFAULT '',
    os_name              text NOT NULL DEFAULT '',
    driver               text NOT NULL DEFAULT '',
    tags                 text[] NOT NULL DEFAULT '{}',
    last_scan_at         timestamptz,
    last_scan_status     text NOT NULL DEFAULT '',
    last_scan_error      text NOT NULL DEFAULT '',
    reboot_required      boolean NOT NULL DEFAULT false,
    reboot_reasons       text[] NOT NULL DEFAULT '{}',
    pending_updates      integer NOT NULL DEFAULT 0,
    security_updates     integer NOT NULL DEFAULT 0,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);

-- Inventory rows are replaced wholesale on every successful scan, so they
-- have no surrogate key; they are only ever read per server.
CREATE TABLE server_packages (
    server_id bigint NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    name      text NOT NULL,
    version   text NOT NULL DEFAULT '',
    arch      text NOT NULL DEFAULT '',
    source    text NOT NULL DEFAULT ''
);
CREATE INDEX server_packages_server_idx ON server_packages (server_id, name);

CREATE TABLE server_updates (
    server_id       bigint NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    name            text NOT NULL,
    current_version text NOT NULL DEFAULT '',
    new_version     text NOT NULL DEFAULT '',
    arch            text NOT NULL DEFAULT '',
    security        boolean NOT NULL DEFAULT false,
    severity        text NOT NULL DEFAULT '',
    advisory        text NOT NULL DEFAULT '',
    kb              text NOT NULL DEFAULT '',
    title           text NOT NULL DEFAULT '',
    reboot_likely   boolean NOT NULL DEFAULT false
);
CREATE INDEX server_updates_server_idx ON server_updates (server_id, name);

-- jobs is our table of record. River only carries the job id, so job
-- history survives River's own cleanup of completed queue rows.
CREATE TABLE jobs (
    id           bigserial PRIMARY KEY,
    kind         text NOT NULL,
    server_id    bigint NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    status       text NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled')),
    params       jsonb,
    result       jsonb,
    error        text NOT NULL DEFAULT '',
    output       text NOT NULL DEFAULT '',
    requested_by text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz
);
CREATE INDEX jobs_server_idx ON jobs (server_id, id DESC);
CREATE INDEX jobs_status_idx ON jobs (status, id DESC);
-- Safety net for the "one mutating job per server" rule. CreateJob already
-- checks under a row lock; this index makes the rule hold even for writes
-- that bypass CreateJob.
CREATE UNIQUE INDEX jobs_one_active_mutation_idx ON jobs (server_id)
    WHERE status IN ('queued', 'running') AND kind <> 'scan';

-- Directed edges: after_server may reboot only once before_server has
-- rebooted and is healthy. AddRebootDependency rejects cycles.
CREATE TABLE reboot_dependencies (
    before_server_id bigint NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    after_server_id  bigint NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    PRIMARY KEY (before_server_id, after_server_id),
    CHECK (before_server_id <> after_server_id)
);
CREATE INDEX reboot_dependencies_after_idx ON reboot_dependencies (after_server_id);

CREATE TABLE users (
    id            bigserial PRIMARY KEY,
    username      text NOT NULL UNIQUE,
    display_name  text NOT NULL DEFAULT '',
    email         text NOT NULL DEFAULT '',
    source        text NOT NULL DEFAULT 'local' CHECK (source IN ('local', 'oidc', 'saml')),
    -- IdP subject; NULL for local users so UNIQUE (source, subject) does
    -- not treat every local user as a duplicate.
    subject       text,
    -- NULL for SSO users, who never log in with a local password.
    password_hash text,
    disabled      boolean NOT NULL DEFAULT false,
    last_login_at timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source, subject)
);

-- Global roles.
CREATE TABLE user_roles (
    user_id bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role    text NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    PRIMARY KEY (user_id, role)
);

CREATE TABLE groups (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE,
    description text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE group_servers (
    group_id  bigint NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    server_id bigint NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, server_id)
);
CREATE INDEX group_servers_server_idx ON group_servers (server_id);

-- Roles scoped to one group's servers.
CREATE TABLE user_group_roles (
    user_id  bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    group_id bigint NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    role     text NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    PRIMARY KEY (user_id, group_id, role)
);

CREATE TABLE role_mappings (
    id          bigserial PRIMARY KEY,
    provider    text NOT NULL,
    claim_value text NOT NULL,
    role        text NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
    scope       text NOT NULL DEFAULT ''
);

-- id is already a hex SHA-256 of the cookie value (hashed by internal/auth),
-- so a database leak does not hand out live session cookies.
CREATE TABLE sessions (
    id         text PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

CREATE TABLE audit_log (
    id      bigserial PRIMARY KEY,
    at      timestamptz NOT NULL DEFAULT now(),
    actor   text NOT NULL DEFAULT '',
    action  text NOT NULL,
    target  text NOT NULL DEFAULT '',
    details jsonb
);
CREATE INDEX audit_log_actor_idx ON audit_log (actor, id DESC);
CREATE INDEX audit_log_target_idx ON audit_log (target, id DESC);

-- Append-only: refuse UPDATE and DELETE at the database level, so even a
-- bug elsewhere in the code cannot rewrite history. (A future retention
-- job would need to drop this trigger deliberately, or use TRUNCATE /
-- partitioning, which row triggers do not fire on.)
-- +goose StatementBegin
CREATE FUNCTION audit_log_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_log_append_only
    BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

-- +goose Down
DROP TABLE audit_log;
DROP FUNCTION audit_log_append_only();
DROP TABLE sessions;
DROP TABLE role_mappings;
DROP TABLE user_group_roles;
DROP TABLE group_servers;
DROP TABLE groups;
DROP TABLE user_roles;
DROP TABLE users;
DROP TABLE reboot_dependencies;
DROP TABLE jobs;
DROP TABLE server_updates;
DROP TABLE server_packages;
DROP TABLE servers;
DROP TABLE credentials;
