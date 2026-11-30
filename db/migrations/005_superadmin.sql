-- =====================================================================
-- 005_superadmin.sql  (Step 11: Platform Super Admin Dashboard)
-- Platform-level governance, tenancy lifecycle, super-admin identity,
-- platform audit ledger, and system-wide broadcast notices.
-- =====================================================================

-- 1. Add tenancy status to organizations
ALTER TABLE organizations ADD COLUMN IF NOT EXISTS status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'organizations_status_check'
  ) THEN
    ALTER TABLE organizations ADD CONSTRAINT organizations_status_check
      CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DEACTIVATED'));
  END IF;
END $$;

-- 2. Platform Super Administrators (Independent of tenant identity)
CREATE TABLE IF NOT EXISTS platform_admins (
  id              UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
  email           VARCHAR(255) NOT NULL UNIQUE,
  full_name       VARCHAR(100) NOT NULL,
  password_hash   TEXT         NOT NULL,
  role            VARCHAR(30)  NOT NULL DEFAULT 'SUPER_ADMIN',
  is_active       BOOLEAN      NOT NULL DEFAULT true,
  last_login_at   TIMESTAMPTZ,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
  CONSTRAINT platform_admins_email_lowercase CHECK (email = lower(email)),
  CONSTRAINT platform_admins_name_not_blank  CHECK (length(btrim(full_name)) > 0),
  CONSTRAINT platform_admins_role_check      CHECK (role IN ('SUPER_ADMIN', 'PLATFORM_AUDITOR', 'PLATFORM_OPERATOR'))
);

-- 3. Platform-Wide Audit Security Ledger
CREATE TABLE IF NOT EXISTS platform_audit_logs (
  id           UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
  admin_id     UUID         REFERENCES platform_admins(id) ON DELETE SET NULL,
  admin_email  VARCHAR(255) NOT NULL,
  action       VARCHAR(50)  NOT NULL,
  target_type  VARCHAR(50)  NOT NULL,
  target_id    VARCHAR(100),
  details      JSONB        NOT NULL DEFAULT '{}'::jsonb,
  ip_address   VARCHAR(45),
  created_at   TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_platform_audit_created ON platform_audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_platform_audit_action  ON platform_audit_logs (action);

-- 4. Global Platform Broadcast Notices
CREATE TABLE IF NOT EXISTS platform_notices (
  id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
  title       VARCHAR(200) NOT NULL,
  message     TEXT         NOT NULL,
  severity    VARCHAR(20)  NOT NULL DEFAULT 'INFO',
  is_active   BOOLEAN      NOT NULL DEFAULT true,
  created_by  UUID         REFERENCES platform_admins(id) ON DELETE SET NULL,
  created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
  CONSTRAINT platform_notices_severity_check CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL'))
);

-- 5. Seed Initial Root Super Administrator
-- Default credentials: superadmin@docuvault.platform / SuperAdminPass123!
INSERT INTO platform_admins (email, full_name, password_hash, role)
VALUES (
  'superadmin@docuvault.platform',
  'Root Platform SuperAdmin',
  '$2b$10$pJCe/NkhSJgjpmsUILvDs.aCmfMNNFEftHGuBe1O.vzbCzSc8SyyW',
  'SUPER_ADMIN'
)
ON CONFLICT (email) DO NOTHING;

