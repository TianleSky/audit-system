-- Migration 0019: user-selected vulnerability types for audit scheduling.
-- Empty array means use the default full vuln catalog.

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS vuln_types JSONB NOT NULL DEFAULT '[]'::jsonb;
