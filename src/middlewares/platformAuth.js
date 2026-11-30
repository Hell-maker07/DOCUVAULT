import jwt from 'jsonwebtoken';
import { config } from '../config/env.js';
import { query } from '../config/db.js';
import AppError from '../utils/AppError.js';

/**
 * Authenticates platform super-admin requests using a dedicated platform JWT.
 * Rejects standard tenant user tokens with 403 FORBIDDEN to enforce strict boundary isolation.
 */
export async function authenticatePlatformAdmin(req, _res, next) {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw new AppError('Platform authentication token required', 401, 'UNAUTHENTICATED');
    }

    const token = authHeader.slice(7).trim();
    if (!token) {
      throw new AppError('Platform authentication token required', 401, 'UNAUTHENTICATED');
    }

    let payload;
    try {
      payload = jwt.verify(token, config.JWT_SECRET);
    } catch {
      throw new AppError('Invalid or expired platform token', 401, 'UNAUTHENTICATED');
    }

    // Strict boundary isolation: tenant user tokens lack scope === 'PLATFORM'
    if (payload.scope !== 'PLATFORM' || !payload.sub) {
      throw new AppError(
        'Platform administration access denied: invalid credential scope',
        403,
        'FORBIDDEN',
      );
    }

    const { rows } = await query(
      `SELECT id, email, full_name, role, is_active
       FROM platform_admins
       WHERE id = $1`,
      [payload.sub],
    );

    if (rows.length === 0 || !rows[0].is_active) {
      throw new AppError(
        'Platform administrator account inactive or removed',
        401,
        'UNAUTHENTICATED',
      );
    }

    const admin = rows[0];
    req.platformAdmin = {
      id: admin.id,
      email: admin.email,
      fullName: admin.full_name,
      role: admin.role,
    };

    next();
  } catch (err) {
    next(err);
  }
}

/**
 * Ensures the authenticated platform admin possesses one of the required roles.
 */
export function requirePlatformRole(...allowedRoles) {
  return (req, _res, next) => {
    if (!req.platformAdmin) {
      return next(new AppError('Unauthenticated platform request', 401, 'UNAUTHENTICATED'));
    }
    if (!allowedRoles.includes(req.platformAdmin.role)) {
      return next(
        new AppError(
          `Action requires platform role: ${allowedRoles.join(', ')}`,
          403,
          'INSUFFICIENT_PERMISSIONS',
        ),
      );
    }
    next();
  };
}
