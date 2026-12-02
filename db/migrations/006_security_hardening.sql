-- Migration 006: Security Hardening (JWT Token Versioning & Default Document Types Backfill)

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS token_version integer NOT NULL DEFAULT 0;

-- Ensure every existing organisation has default document types available out of the box
INSERT INTO document_types (org_id, name)
SELECT o.id, t.name
FROM organizations o
CROSS JOIN (VALUES ('Policy'), ('Report'), ('Contract'), ('Memo'), ('Other')) AS t(name)
WHERE NOT EXISTS (
  SELECT 1 FROM document_types dt WHERE dt.org_id = o.id AND dt.name = t.name
);
