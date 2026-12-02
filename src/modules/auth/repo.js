import { query } from '../../config/db.js';

/**
 * Loads a user with department and organisation references by email.
 * @param {string} email
 */
export async function findUserByEmail(email) {
  const { rows } = await query(
    `SELECT u.id, u.email, u.full_name, u.password_hash, u.is_active,
            u.department_id, u.position_id, u.token_version, u.google_sub, u.auth_provider,
            d.org_id, o.status AS org_status
     FROM users u
     JOIN departments d ON d.id = u.department_id
     JOIN organizations o ON o.id = d.org_id
     WHERE u.email = $1 AND u.deleted_at IS NULL`,
    [email],
  );
  return rows[0] || null;
}

export async function findUsersForGoogleOAuth(googleSub, email) {
  const { rows } = await query(
    `SELECT u.id, u.email, u.full_name, u.is_active,
            u.department_id, u.position_id, u.token_version, u.google_sub, u.auth_provider,
            d.org_id, o.status AS org_status
     FROM users u
     JOIN departments d ON d.id = u.department_id
     JOIN organizations o ON o.id = d.org_id
     WHERE (u.google_sub = $1 OR u.email = $2) AND u.deleted_at IS NULL
     ORDER BY (u.google_sub = $1) DESC
     LIMIT 2`,
    [googleSub, email],
  );
  return rows;
}

export async function linkGoogleIdentity(userId, googleSub) {
  const { rows } = await query(
    `UPDATE users
     SET google_sub = $2,
         auth_provider = CASE WHEN auth_provider = 'local' THEN 'google+local' ELSE auth_provider END,
         updated_at = now()
     WHERE id = $1 AND (google_sub IS NULL OR google_sub = $2)
     RETURNING id, google_sub, auth_provider`,
    [userId, googleSub],
  );
  return rows[0] || null;
}

export async function countRecentFailedLogins(userId, windowMinutes = 15) {
  const { rows } = await query(
    `SELECT count(*)::int AS cnt
     FROM audit_logs
     WHERE actor_id = $1
       AND action = 'LOGIN_FAILED'
       AND created_at >= now() - ($2::text || ' minutes')::interval`,
    [userId, String(windowMinutes)],
  );
  return rows[0]?.cnt || 0;
}

export async function incrementTokenVersion(userId, client = null) {
  const exec = client ? (t, p) => client.query(t, p) : query;
  const { rows } = await exec(
    `UPDATE users SET token_version = token_version + 1, updated_at = now()
     WHERE id = $1
     RETURNING token_version`,
    [userId],
  );
  return rows[0]?.token_version ?? null;
}

export async function updatePasswordAndBumpTokenVersion(userId, passwordHash, client = null) {
  const exec = client ? (t, p) => client.query(t, p) : query;
  const { rows } = await exec(
    `UPDATE users
     SET password_hash = $2, token_version = token_version + 1, updated_at = now()
     WHERE id = $1
     RETURNING id, token_version`,
    [userId, passwordHash],
  );
  return rows[0] || null;
}

/**
 * Loads detailed user profile with associated department, position and organisation data.
 * @param {string} userId
 */
export async function findUserProfileById(userId) {
  const { rows } = await query(
    `SELECT u.id, u.email, u.employee_no, u.full_name, u.is_active, u.created_at, u.updated_at,
            d.id AS department_id, d.code AS department_code, d.name AS department_name,
            o.id AS org_id, o.name AS org_name, o.org_type,
            p.id AS position_id, p.title AS position_title, p.clearance_level, p.dept_scope
     FROM users u
     JOIN departments d ON d.id = u.department_id
     JOIN organizations o ON o.id = d.org_id
     JOIN positions p ON p.id = u.position_id
     WHERE u.id = $1 AND u.deleted_at IS NULL`,
    [userId],
  );
  return rows[0] || null;
}

/**
 * Returns the list of permission codes granted to a position.
 * @param {string} positionId
 * @returns {Promise<string[]>}
 */
export async function findPermissionsByPositionId(positionId) {
  const { rows } = await query(
    `SELECT perm.code
     FROM position_permissions pp
     JOIN permissions perm ON perm.id = pp.permission_id
     WHERE pp.position_id = $1
     ORDER BY perm.code`,
    [positionId],
  );
  return rows.map((r) => r.code);
}
