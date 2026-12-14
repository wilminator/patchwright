-- +goose Up
-- Service accounts are users with source 'service' (no password, no login);
-- they get roles like any user. 'service_admin' is a global role, outside the
-- viewer/operator/admin ladder, that manages service accounts and their keys.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_source_check;
ALTER TABLE users ADD CONSTRAINT users_source_check CHECK (source IN ('local', 'oidc', 'saml', 'service'));
ALTER TABLE user_roles DROP CONSTRAINT IF EXISTS user_roles_role_check;
ALTER TABLE user_roles ADD CONSTRAINT user_roles_role_check CHECK (role IN ('viewer', 'operator', 'admin', 'service_admin'));
ALTER TABLE role_mappings DROP CONSTRAINT IF EXISTS role_mappings_role_check;
ALTER TABLE role_mappings ADD CONSTRAINT role_mappings_role_check CHECK (role IN ('viewer', 'operator', 'admin', 'service_admin'));

-- The built-in administrator keeps being able to do everything.
INSERT INTO user_roles (user_id, role)
SELECT id, 'service_admin' FROM users WHERE username = 'admin' AND source = 'local'
ON CONFLICT DO NOTHING;

-- Keys for scripts replace the short-lived per-user API tokens: they belong
-- to a service account, and their scopes cap what the account may do.
DROP TABLE IF EXISTS api_tokens;
CREATE TABLE api_keys (
    id                 bigserial PRIMARY KEY,
    service_account_id bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name               text NOT NULL,
    key_hash           text NOT NULL UNIQUE,
    last_chars         text NOT NULL,
    scopes             text[] NOT NULL,
    created_by         text NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz NOT NULL,
    last_used_at       timestamptz
);
CREATE INDEX api_keys_account_idx ON api_keys (service_account_id);

-- +goose Down
DROP TABLE api_keys;
