-- Patch downloader: yum/dnf (rpm) repositories. Their repomd.xml is checked
-- against a public key the operator supplies with the source.

-- +goose Up
ALTER TABLE repo_sources DROP CONSTRAINT repo_sources_kind_check;
ALTER TABLE repo_sources ADD CONSTRAINT repo_sources_kind_check CHECK (kind IN ('deb', 'rpm'));
ALTER TABLE repo_sources ADD COLUMN keyring_pem text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE repo_sources DROP COLUMN keyring_pem;
ALTER TABLE repo_sources DROP CONSTRAINT repo_sources_kind_check;
ALTER TABLE repo_sources ADD CONSTRAINT repo_sources_kind_check CHECK (kind IN ('deb'));
