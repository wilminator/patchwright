-- Application-wide settings: one JSON document per key (docs/using-patchwright.md, Settings).

-- +goose Up
CREATE TABLE app_settings (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE app_settings;
