-- 00016_sudo_password.sql: a credential can give sudo the account's password.
--
-- With sudo_password set, privileged commands run as `sudo -S` and the
-- stored password (the account's own, or for key and certificate logins a
-- separate sealed sudo password) answers sudo's prompt. The password stays
-- in the sealed secret; only the flag is here.

-- +goose Up
ALTER TABLE credentials ADD COLUMN sudo_password boolean NOT NULL DEFAULT false;
-- The name to sign in with over SSH when it differs from username (a
-- Kerberos account is user@realm; the Linux host may want DOMAIN\user).
ALTER TABLE credentials ADD COLUMN ssh_username text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE credentials DROP COLUMN ssh_username;
ALTER TABLE credentials DROP COLUMN sudo_password;
