-- 00017_account_type.sql: credentials say where their account lives.
--
-- account_type (directory, windows_local, linux_local) decides how the one
-- login name is written for each transport. Existing credentials are sorted
-- by their kind and name; the kind (how they authenticate) is unchanged, so
-- every stored credential keeps working exactly as before.

-- +goose Up
ALTER TABLE credentials ADD COLUMN account_type text NOT NULL DEFAULT 'linux_local'
    CHECK (account_type IN ('directory', 'windows_local', 'linux_local'));
-- "Has a domain" = contains @, or contains a backslash that is not the
-- local ".\" prefix (the same rule as model.InferAccountType).
UPDATE credentials SET account_type = CASE
    WHEN kind = 'winrm_kerberos' THEN 'directory'
    WHEN kind = 'winrm_password' AND (username ~ '@' OR (username ~ '\\' AND username !~ '^\.\\') OR ssh_username <> '') THEN 'directory'
    WHEN kind = 'winrm_password' THEN 'windows_local'
    WHEN ssh_username <> '' OR username ~ '@' OR (username ~ '\\' AND username !~ '^\.\\') THEN 'directory'
    ELSE 'linux_local' END;

-- +goose Down
ALTER TABLE credentials DROP COLUMN account_type;
