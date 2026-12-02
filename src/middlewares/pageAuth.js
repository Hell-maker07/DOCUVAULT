import jwt from 'jsonwebtoken';
import { config } from '../config/env.js';
import { query } from '../config/db.js';
import { TENANT_SESSION_COOKIE, parseCookies, clearTenantSessionCookie } from '../utils/cookies.js';

/**
 * Verifies the HttpOnly dv_session cookie against PostgreSQL, ensuring the user
 * exists, is active, has an unrevoked token_version, belongs to an active
 * organisation, and checks whether they hold MANAGE_ORG.
 */
async function resolveTenantPageSession(req) {
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies[TENANT_SESSION_COOKIE];
  if (!token) return null;

  let payload;
  try {
    payload = jwt.verify(token, process.env.JWT_SECRET || config.JWT_SECRET);
  } catch {
    return null;
  }

  // Reject platform-scoped or malformed tokens on tenant pages
  if (!payload?.sub || payload.scope === 'PLATFORM') {
    return null;
  }

  const { rows } = await query(
    `SELECT u.id, u.is_active, u.token_version, o.status AS org_status,
            EXISTS (
              SELECT 1
              FROM position_permissions pp
              JOIN permissions perm ON perm.id = pp.permission_id
              WHERE pp.position_id = u.position_id
                AND perm.code = 'MANAGE_ORG'
            ) AS can_manage_org
     FROM users u
     JOIN departments d ON d.id = u.department_id
     JOIN organizations o ON o.id = d.org_id
     WHERE u.id = $1 AND u.deleted_at IS NULL`,
    [payload.sub],
  );

  if (rows.length === 0) return null;
  const user = rows[0];
  if (!user.is_active) return null;
  if ((payload.tv ?? 0) !== Number(user.token_version ?? 0)) return null;
  if (user.org_status === 'SUSPENDED' || user.org_status === 'DEACTIVATED') return null;

  return {
    userId: user.id,
    canManageOrg: Boolean(user.can_manage_org),
  };
}

/**
 * Guards server-rendered tenant HTML routes (/home, /vault, /dashboard, /admin)
 * so unauthenticated or under-privileged visitors cannot retrieve protected HTML
 * simply by changing the URL path.
 */
export function requireTenantPageAuth({ requireManageOrg = false } = {}) {
  return async (req, res, next) => {
    try {
      res.setHeader('Cache-Control', 'no-store');
      const session = await resolveTenantPageSession(req);
      if (!session) {
        clearTenantSessionCookie(req, res);
        const targetPath = req.path && req.path.startsWith('/') ? req.path : '/home.html';
        return res.redirect(302, `/login?redirect=${encodeURIComponent(targetPath)}`);
      }
      if (requireManageOrg && !session.canManageOrg) {
        return res.redirect(302, '/home?denied=dashboard');
      }
      return next();
    } catch (err) {
      return next(err);
    }
  };
}
