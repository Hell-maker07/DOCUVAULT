import { query } from '../../config/db.js';

export async function findPlatformAdminByEmail(email) {
  const { rows } = await query(
    `SELECT id, email, full_name, password_hash, role, is_active, last_login_at
     FROM platform_admins
     WHERE email = $1`,
    [email.toLowerCase()],
  );
  return rows[0] || null;
}

export async function findPlatformAdminById(id) {
  const { rows } = await query(
    `SELECT id, email, full_name, password_hash, role, is_active, last_login_at, created_at
     FROM platform_admins
     WHERE id = $1`,
    [id],
  );
  return rows[0] || null;
}

export async function listPlatformAdmins() {
  const { rows } = await query(
    `SELECT id, email, full_name AS "fullName", role, is_active AS "isActive",
            last_login_at AS "lastLoginAt", created_at AS "createdAt"
     FROM platform_admins
     ORDER BY created_at ASC`,
  );
  return rows;
}

export async function createPlatformAdmin({ email, fullName, passwordHash, role }) {
  const { rows } = await query(
    `INSERT INTO platform_admins (email, full_name, password_hash, role, is_active)
     VALUES ($1, $2, $3, $4, true)
     RETURNING id, email, full_name AS "fullName", role, is_active AS "isActive", created_at AS "createdAt"`,
    [email.toLowerCase(), fullName, passwordHash, role],
  );
  return rows[0];
}

export async function updatePlatformAdminPassword(id, passwordHash) {
  await query(`UPDATE platform_admins SET password_hash = $2, updated_at = now() WHERE id = $1`, [
    id,
    passwordHash,
  ]);
}

export async function updatePlatformAdminStatusOrRole(id, { isActive, role }) {
  const sets = [];
  const params = [];
  let idx = 1;
  if (isActive !== undefined) {
    sets.push(`is_active = $${idx++}`);
    params.push(Boolean(isActive));
  }
  if (role !== undefined) {
    sets.push(`role = $${idx++}`);
    params.push(role);
  }
  if (sets.length === 0) return findPlatformAdminById(id);
  sets.push('updated_at = now()');
  params.push(id);
  const { rows } = await query(
    `UPDATE platform_admins
     SET ${sets.join(', ')}
     WHERE id = $${idx}
     RETURNING id, email, full_name AS "fullName", role, is_active AS "isActive", last_login_at AS "lastLoginAt", created_at AS "createdAt"`,
    params,
  );
  return rows[0] || null;
}

export async function countActiveSuperAdmins(excludeId) {
  const { rows } = await query(
    `SELECT count(*)::int AS cnt
     FROM platform_admins
     WHERE role = 'SUPER_ADMIN' AND is_active = true AND id <> $1`,
    [excludeId],
  );
  return rows[0]?.cnt || 0;
}

export async function updatePlatformAdminLastLogin(id) {
  await query(`UPDATE platform_admins SET last_login_at = now() WHERE id = $1`, [id]);
}

export async function getPlatformOverviewMetrics() {
  const pingStart = Date.now();
  const [orgsRes, usersRes, docsRes, versionsRes, sigsRes, auditRes, dbInfoRes] = await Promise.all(
    [
      query(`SELECT
               count(*)::int as total,
               count(*) FILTER (WHERE status = 'ACTIVE')::int as active,
               count(*) FILTER (WHERE status = 'SUSPENDED')::int as suspended,
               count(*) FILTER (WHERE status = 'DEACTIVATED')::int as deactivated
             FROM organizations`),
      query(`SELECT
               count(*)::int as total,
               count(*) FILTER (WHERE is_active = true)::int as active
             FROM users
             WHERE deleted_at IS NULL`),
      query(`SELECT count(*)::int as total FROM documents`),
      query(`SELECT
               count(*)::int as total_versions,
               COALESCE(sum(size_bytes), 0)::bigint as total_bytes
             FROM document_versions`),
      query(`SELECT count(*)::int as total FROM signatures`),
      query(`SELECT count(*)::int as total FROM audit_logs`),
      query(`SELECT current_setting('server_version') AS version`),
    ],
  );
  const latencyMs = Date.now() - pingStart;

  return {
    tenancy: orgsRes.rows[0],
    users: usersRes.rows[0],
    documents: {
      total: docsRes.rows[0].total,
      totalVersions: versionsRes.rows[0].total_versions,
      totalBytes: Number(versionsRes.rows[0].total_bytes),
    },
    signatures: sigsRes.rows[0].total,
    auditEvents: auditRes.rows[0].total,
    database: {
      connected: true,
      postgresVersion: dbInfoRes.rows[0]?.version || 'unknown',
      latencyMs,
    },
  };
}

export async function listOrganizations({ search, status, page = 1, pageSize = 20 }) {
  const offset = (page - 1) * pageSize;
  const whereClauses = [];
  const params = [];
  let paramIdx = 1;

  if (status) {
    whereClauses.push(`o.status = $${paramIdx++}`);
    params.push(status);
  }

  if (search) {
    whereClauses.push(`o.name ILIKE $${paramIdx++}`);
    params.push(`%${search}%`);
  }

  const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';

  const countQuery = `SELECT count(*)::int as total FROM organizations o ${whereSql}`;
  const countRes = await query(countQuery, params);
  const total = countRes.rows[0]?.total || 0;

  const dataQuery = `
    SELECT
      o.id,
      o.name,
      o.org_type as "orgType",
      o.status,
      o.created_at as "createdAt",
      COALESCE(u_stats.user_count, 0)::int as "userCount",
      COALESCE(d_stats.doc_count, 0)::int as "documentCount",
      admin_u.email as "adminEmail",
      admin_u.full_name as "adminName"
    FROM organizations o
    LEFT JOIN (
      SELECT d.org_id, count(u.id) as user_count
      FROM departments d
      JOIN users u ON u.department_id = d.id AND u.deleted_at IS NULL
      GROUP BY d.org_id
    ) u_stats ON u_stats.org_id = o.id
    LEFT JOIN (
      SELECT d.org_id, count(doc.id) as doc_count
      FROM departments d
      JOIN workspaces w ON w.department_id = d.id
      JOIN documents doc ON doc.workspace_id = w.id
      GROUP BY d.org_id
    ) d_stats ON d_stats.org_id = o.id
    LEFT JOIN LATERAL (
      SELECT u.email, u.full_name
      FROM users u
      JOIN departments d ON d.id = u.department_id
      JOIN positions p ON p.id = u.position_id
      JOIN position_permissions pp ON pp.position_id = p.id
      JOIN permissions perm ON perm.id = pp.permission_id
      WHERE d.org_id = o.id AND perm.code = 'MANAGE_ORG' AND u.deleted_at IS NULL
      ORDER BY u.created_at ASC
      LIMIT 1
    ) admin_u ON true
    ${whereSql}
    ORDER BY o.created_at DESC
    LIMIT $${paramIdx++} OFFSET $${paramIdx++}
  `;

  params.push(pageSize, offset);
  const dataRes = await query(dataQuery, params);

  return {
    items: dataRes.rows,
    total,
    page,
    pageSize,
    totalPages: Math.ceil(total / pageSize) || 1,
  };
}

export async function getOrganizationDetails(id) {
  const orgRes = await query(
    `SELECT id, name, org_type as "orgType", status, created_at as "createdAt"
     FROM organizations
     WHERE id = $1`,
    [id],
  );
  if (orgRes.rows.length === 0) return null;
  const org = orgRes.rows[0];

  const [deptRes, posRes, userRes, docRes] = await Promise.all([
    query(
      `SELECT d.id, d.code, d.name, count(u.id)::int as "userCount"
       FROM departments d
       LEFT JOIN users u ON u.department_id = d.id AND u.deleted_at IS NULL
       WHERE d.org_id = $1
       GROUP BY d.id
       ORDER BY d.code ASC`,
      [id],
    ),
    query(
      `SELECT p.id, p.title, p.clearance_level as "clearanceLevel", p.dept_scope as "deptScope"
       FROM positions p
       WHERE p.org_id = $1
       ORDER BY p.clearance_level DESC`,
      [id],
    ),
    query(
      `SELECT count(*)::int as total, count(*) FILTER (WHERE is_active = true)::int as active
       FROM users u
       JOIN departments d ON d.id = u.department_id
       WHERE d.org_id = $1 AND u.deleted_at IS NULL`,
      [id],
    ),
    query(
      `SELECT
         count(DISTINCT doc.id)::int as "docCount",
         count(dv.id)::int as "versionCount",
         COALESCE(sum(dv.size_bytes), 0)::bigint as "totalBytes"
       FROM departments d
       JOIN workspaces w ON w.department_id = d.id
       LEFT JOIN documents doc ON doc.workspace_id = w.id
       LEFT JOIN document_versions dv ON dv.document_id = doc.id
       WHERE d.org_id = $1`,
      [id],
    ),
  ]);

  return {
    ...org,
    departments: deptRes.rows,
    positions: posRes.rows,
    usersCount: userRes.rows[0],
    storageMetrics: {
      docCount: docRes.rows[0].docCount,
      versionCount: docRes.rows[0].versionCount,
      totalBytes: Number(docRes.rows[0].totalBytes),
    },
  };
}

export async function updateOrganizationStatus(id, status) {
  const { rows } = await query(
    `UPDATE organizations
     SET status = $1
     WHERE id = $2
     RETURNING id, name, org_type as "orgType", status`,
    [status, id],
  );
  return rows[0] || null;
}

export async function updateOrganizationMetadata(id, { name, orgType }) {
  const sets = [];
  const params = [];
  let idx = 1;

  if (name !== undefined) {
    sets.push(`name = $${idx++}`);
    params.push(name);
  }
  if (orgType !== undefined) {
    sets.push(`org_type = $${idx++}`);
    params.push(orgType);
  }

  if (sets.length === 0) return null;

  params.push(id);
  const { rows } = await query(
    `UPDATE organizations
     SET ${sets.join(', ')}
     WHERE id = $${idx}
     RETURNING id, name, org_type as "orgType", status`,
    params,
  );
  return rows[0] || null;
}

export async function insertPlatformAuditLog({
  adminId,
  adminEmail,
  action,
  targetType,
  targetId,
  details = {},
  ipAddress = null,
}) {
  const { rows } = await query(
    `INSERT INTO platform_audit_logs (
       admin_id, admin_email, action, target_type, target_id, details, ip_address
     ) VALUES ($1, $2, $3, $4, $5, $6, $7)
     RETURNING id, created_at as "createdAt"`,
    [
      adminId || null,
      adminEmail,
      action,
      targetType,
      targetId || null,
      JSON.stringify(details),
      ipAddress || null,
    ],
  );
  return rows[0];
}

export async function listPlatformAuditLogs({
  page = 1,
  pageSize = 50,
  action = null,
  search = null,
}) {
  const offset = (page - 1) * pageSize;
  const whereClauses = [];
  const params = [];
  let idx = 1;

  if (action) {
    whereClauses.push(`action = $${idx++}`);
    params.push(action);
  }

  if (search) {
    whereClauses.push(
      `(admin_email ILIKE $${idx} OR action ILIKE $${idx} OR COALESCE(target_id, '') ILIKE $${idx} OR details::text ILIKE $${idx})`,
    );
    params.push(`%${search}%`);
    idx += 1;
  }

  const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : '';
  const countRes = await query(
    `SELECT count(*)::int as total FROM platform_audit_logs ${whereSql}`,
    params,
  );
  const total = countRes.rows[0]?.total || 0;

  const dataQuery = `
    SELECT
      id,
      admin_id as "adminId",
      admin_email as "adminEmail",
      action,
      target_type as "targetType",
      target_id as "targetId",
      details,
      ip_address as "ipAddress",
      created_at as "createdAt"
    FROM platform_audit_logs
    ${whereSql}
    ORDER BY created_at DESC
    LIMIT $${idx++} OFFSET $${idx++}
  `;
  params.push(pageSize, offset);
  const { rows } = await query(dataQuery, params);

  return {
    items: rows,
    total,
    page,
    pageSize,
    totalPages: Math.ceil(total / pageSize) || 1,
  };
}

export async function insertBroadcastNotice({ title, message, severity, createdBy }) {
  const { rows } = await query(
    `INSERT INTO platform_notices (title, message, severity, created_by)
     VALUES ($1, $2, $3, $4)
     RETURNING id, title, message, severity, is_active as "isActive", created_at as "createdAt"`,
    [title, message, severity, createdBy || null],
  );
  return rows[0];
}

export async function listBroadcastNotices({ activeOnly = false }) {
  const whereSql = activeOnly ? `WHERE is_active = true` : '';
  const { rows } = await query(
    `SELECT
       id, title, message, severity, is_active as "isActive", created_at as "createdAt"
     FROM platform_notices
     ${whereSql}
     ORDER BY created_at DESC
     LIMIT 50`,
  );
  return rows;
}

export async function deactivateBroadcastNotice(id) {
  const { rows } = await query(
    `UPDATE platform_notices
     SET is_active = false
     WHERE id = $1
     RETURNING id, title, is_active as "isActive"`,
    [id],
  );
  return rows[0] || null;
}
