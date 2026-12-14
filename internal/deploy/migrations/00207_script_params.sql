-- Values for the settings a script declares (params.go), kept per group
-- (HA cluster drain, validation and resume scripts) or per server (an
-- override for that one server). Plan values live in the plan itself.

-- +goose Up
CREATE TABLE script_param_values (
    scope      TEXT   NOT NULL CHECK (scope IN ('group', 'server')),
    scope_id   BIGINT NOT NULL,
    script_id  BIGINT NOT NULL REFERENCES validation_scripts(id) ON DELETE CASCADE,
    params     JSONB  NOT NULL DEFAULT '{}',
    updated_by TEXT   NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (scope, scope_id, script_id)
);

-- +goose Down
DROP TABLE script_param_values;
