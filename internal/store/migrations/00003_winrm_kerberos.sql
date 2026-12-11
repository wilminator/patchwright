-- 00003_winrm_kerberos.sql: allow the winrm_kerberos credential kind.
--
-- A winrm_kerberos credential is a domain account (user@corp.example.com)
-- whose password is sealed in the vault exactly like winrm_password; only
-- the authentication protocol differs (Kerberos instead of NTLM).
--
-- Like 00310 (snapshot providers) and 00410 (import sources), the kind
-- list moves out of SQL: the API validates kinds against the Go list, and
-- a new kind should not need a schema change.

-- +goose Up
ALTER TABLE credentials DROP CONSTRAINT IF EXISTS credentials_kind_check;

-- +goose Down
ALTER TABLE credentials ADD CONSTRAINT credentials_kind_check
    CHECK (kind IN ('ssh_key', 'ssh_password', 'winrm_password'));
