import jwt from 'jsonwebtoken';
import { config } from '../config/env.js';
import { query } from '../config/db.js';
import AppError from '../utils/AppError.js';

/**
 * Authenticates requests using a Bearer JWT access token.
 * Populates req.user with fresh identity details from the database.
 */
export async function authenticate(req, _res, next) {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw new AppError('Authentication token required', 401, 'UNAUTHENTICATED');
    }

    const token = authHeader.slice(7).trim();
    if (!token) {
      throw new AppError('Authentication token required', 401, 'UNAUTHENTICATED');
    }

    let payload;
    try {
      payload = jwt.verify(token, config.JWT_SECRET);
    } catch {
      throw new AppError('Invalid or expired authentication token', 401, 'UNAUTHENTICATED');
    }

    const userId = payload.sub;
    if (!userId) {
      throw new AppError('Invalid authentication token payload', 401, 'UNAUTHENTICATED');
    }

    const { rows } = await query(
      `SELECT u.id, u.email, u.full_name, u.is_active, u.department_id, u.position_id,
              u.token_version, d.org_id, p.clearance_level, p.dept_scope, o.status as org_status
       FROM users u
       JOIN departments d ON d.id = u.department_id
       JOIN organizations o ON o.id = d.org_id
       JOIN positions p ON p.id = u.position_id
       WHERE u.id = $1 AND u.deleted_at IS NULL`,
      [userId],
    );

    if (rows.length === 0 || !rows[0].is_active) {
      throw new AppError('User not found or inactive', 401, 'UNAUTHENTICATED');
    }

    const u = rows[0];
    if ((payload.tv ?? 0) !== Number(u.token_version ?? 0)) {
      throw new AppError('Session has been revoked, please sign in again', 401, 'UNAUTHENTICATED');
    }
    if (u.org_status === 'SUSPENDED' || u.org_status === 'DEACTIVATED') {
      throw new AppError(
        `Access denied: your organisation has been ${u.org_status.toLowerCase()}`,
        403,
        `TENANT_${u.org_status}`,
      );
    }
    req.user = {
      id: u.id,
      email: u.email,
      fullName: u.full_name,
      departmentId: u.department_id,
      positionId: u.position_id,
      orgId: u.org_id,
      clearanceLevel: u.clearance_level,
      deptScope: u.dept_scope,
    };

    next();
  } catch (err) {
    next(err);
  }
}
