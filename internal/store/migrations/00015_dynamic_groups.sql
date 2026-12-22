-- +goose Up
-- A group with a rule has no member list of its own: its members are the
-- servers the Servers search expression matches (kept in group_servers,
-- recomputed on server changes, group reads and every minute).
ALTER TABLE groups ADD COLUMN rule text;
ALTER TABLE groups ADD CONSTRAINT groups_rule_nonblank CHECK (rule IS NULL OR btrim(rule) <> '');

-- A named Servers search expression, shared by everyone who can sign in.
CREATE TABLE saved_searches (
    id         bigserial PRIMARY KEY,
    name       text NOT NULL UNIQUE CHECK (btrim(name) <> ''),
    query      text NOT NULL CHECK (btrim(query) <> ''),
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE saved_searches;
ALTER TABLE groups DROP COLUMN rule;
