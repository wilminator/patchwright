-- Boot time and reboot-needed as the agent last reported them in its Hello,
-- so a reboot job can see an agent come back even when the gateway runs in
-- another process.

-- +goose Up
ALTER TABLE agents ADD COLUMN boot_time timestamptz, ADD COLUMN reboot_needed boolean;

-- +goose Down
ALTER TABLE agents DROP COLUMN boot_time, DROP COLUMN reboot_needed;
