-- Milestone 4: Add audit columns for permanent deletion of isolated files

ALTER TABLE quarantine_logs ADD COLUMN purged_at TEXT NULL;
ALTER TABLE quarantine_logs ADD COLUMN purged_by TEXT NULL;
