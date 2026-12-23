-- 00017_account_types.sql: credentials are accounts, not transport kinds.
--
-- The five kinds (ssh_key, ssh_password, winrm_password, winrm_kerberos,
-- ssh_cert) become three columns: where the account lives (account_type),
-- how SSH signs in (ssh_auth) and how WinRM/SMB sign in with the password
-- (windows_auth). Every stored credential keeps signing in exactly as before:
-- the sealed secret is untouched and each kind maps to the same behaviour.
--
-- "Has a domain" = the name contains @, or a backslash that is not the local
-- ".\" prefix (the same rule as model.HasDomain).

-- +goose Up
ALTER TABLE credentials
    ADD COLUMN account_type text NOT NULL DEFAULT 'linux_local'
        CHECK (account_type IN ('directory', 'windows_local', 'linux_local')),
    ADD COLUMN ssh_auth text NOT NULL DEFAULT 'password'
        CHECK (ssh_auth IN ('password', 'key', 'cert')),
    ADD COLUMN windows_auth text NOT NULL DEFAULT 'ntlm'
        CHECK (windows_auth IN ('kerberos', 'ntlm'));

UPDATE credentials SET
    account_type = CASE
        WHEN kind = 'winrm_kerberos' THEN 'directory'
        WHEN kind = 'winrm_password' AND (username ~ '@' OR (username ~ '\\' AND username !~ '^\.\\') OR ssh_username <> '') THEN 'directory'
        WHEN kind = 'winrm_password' THEN 'windows_local'
        WHEN ssh_username <> '' OR username ~ '@' OR (username ~ '\\' AND username !~ '^\.\\') THEN 'directory'
        ELSE 'linux_local' END,
    ssh_auth = CASE kind WHEN 'ssh_key' THEN 'key' WHEN 'ssh_cert' THEN 'cert' ELSE 'password' END,
    windows_auth = CASE kind WHEN 'winrm_kerberos' THEN 'kerberos' ELSE 'ntlm' END;

ALTER TABLE credentials DROP COLUMN kind;

-- +goose Down
ALTER TABLE credentials ADD COLUMN kind text;
UPDATE credentials SET kind = CASE
    WHEN ssh_auth = 'key' THEN 'ssh_key'
    WHEN ssh_auth = 'cert' THEN 'ssh_cert'
    WHEN windows_auth = 'kerberos' THEN 'winrm_kerberos'
    WHEN account_type = 'linux_local' THEN 'ssh_password'
    ELSE 'winrm_password' END;
ALTER TABLE credentials ALTER COLUMN kind SET NOT NULL;
ALTER TABLE credentials DROP COLUMN windows_auth, DROP COLUMN ssh_auth, DROP COLUMN account_type;
