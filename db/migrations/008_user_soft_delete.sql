-- Migration 008: Permanent User Deletion with Immutable Ledger Preservation

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_users_not_deleted
  ON users (department_id)
  WHERE deleted_at IS NULL;
