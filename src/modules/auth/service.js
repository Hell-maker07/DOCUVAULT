import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { config } from '../../config/env.js';
import { withTransaction } from '../../config/db.js';
import AppError from '../../utils/AppError.js';
import { appendAudit, writeAudit } from '../audit/auditWriter.js';
import {
  findUserByEmail,
  findUserProfileById,
  findPermissionsByPositionId,
  countRecentFailedLogins,
  incrementTokenVersion,
  updatePasswordAndBumpTokenVersion,
} from './repo.js';

// Pre-computed dummy hash so non-existent emails spend comparable CPU time during login
const DUMMY_HASH = bcrypt.hashSync('docuvault-timing-dummy-password-do-not-use', 10);

/**
 * Authenticates user credentials and issues a JWT token.
 * Appends audit entries for both successful logins and failed attempts.
 * Returns identical error message on invalid email or wrong password to prevent user enumeration.
 *
 * @param {{ email: string, password: string }} credentials
 * @param {string|null} [ip]
 * @returns {Promise<{ accessToken: string, user: object }>}
 */
export async function login({ email, password }, ip = null) {
  const user = await findUserByEmail(email);

  // Per-account brute-force protection before password comparison
  if (user && user.is_active) {
    const failedCount = await countRecentFailedLogins(user.id, 15);
    if (failedCount >= 5) {
      throw new AppError(
        'Too many failed login attempts. Please wait 15 minutes before trying again.',
        429,
        'RATE_LIMITED',
      );
    }
  }

  // Always execute bcrypt.compare to mitigate timing user enumeration
  const passwordValid = await bcrypt.compare(password, user?.password_hash ?? DUMMY_HASH);

  if (!user || !user.is_active) {
    if (user && !user.is_active) {
      await writeAudit({
        orgId: user.org_id,
        actorId: user.id,
        action: 'LOGIN_FAILED',
        outcome: 'FAILED',
        details: { reason: 'ACCOUNT_DEACTIVATED' },
        ip,
      }).catch((err) => console.error('Audit write error on login failure:', err));
    }
    throw new AppError('Invalid email or password', 401, 'UNAUTHENTICATED');
  }

  // Organisation lifecycle check (enforced by Platform Super Admin)
  if (user.org_status === 'SUSPENDED' || user.org_status === 'DEACTIVATED') {
    throw new AppError(
      `Access denied: your organisation has been ${user.org_status.toLowerCase()}`,
      403,
      `TENANT_${user.org_status}`,
    );
  }

  if (!passwordValid) {
    await writeAudit({
      orgId: user.org_id,
      actorId: user.id,
      action: 'LOGIN_FAILED',
      outcome: 'FAILED',
      details: { reason: 'INVALID_CREDENTIALS' },
      ip,
    }).catch((err) => console.error('Audit write error on login failure:', err));

    throw new AppError('Invalid email or password', 401, 'UNAUTHENTICATED');
  }

  // Audit successful authentication
  await writeAudit({
    orgId: user.org_id,
    actorId: user.id,
    action: 'LOGIN',
    outcome: 'ALLOWED',
    ip,
  }).catch((err) => console.error('Audit write error on login success:', err));

  // Generate 1-hour JWT token bound to current token_version
  const accessToken = jwt.sign(
    { sub: user.id, tv: Number(user.token_version ?? 0) },
    config.JWT_SECRET,
    { expiresIn: '1h' },
  );

  return {
    accessToken,
    user: {
      id: user.id,
      email: user.email,
      fullName: user.full_name,
      departmentId: user.department_id,
      positionId: user.position_id,
    },
  };
}

/**
 * Revokes all active access tokens for a user by bumping token_version.
 * @param {string} userId
 */
export async function logout(userId) {
  await incrementTokenVersion(userId);
  return { loggedOut: true };
}

/**
 * Changes the authenticated user's password and revokes all prior access tokens.
 */
export async function changePassword({ user, currentPassword, newPassword, ip = null }) {
  const record = await findUserByEmail(user.email);
  if (!record || !record.is_active) {
    throw new AppError('User not found or inactive', 401, 'UNAUTHENTICATED');
  }

  const matches = await bcrypt.compare(currentPassword, record.password_hash);
  if (!matches) {
    throw new AppError('Current password is incorrect', 401, 'UNAUTHENTICATED');
  }

  const newHash = await bcrypt.hash(newPassword, 10);
  const newTokenVersion = await withTransaction(async (tx) => {
    const updated = await updatePasswordAndBumpTokenVersion(user.id, newHash, tx);
    await appendAudit(tx, {
      orgId: user.orgId,
      actorId: user.id,
      action: 'ADMIN_CHANGE',
      entityType: 'USER',
      entityId: user.id,
      outcome: 'ALLOWED',
      details: { action: 'PASSWORD_CHANGE' },
      ip,
    });
    return updated?.token_version ?? 1;
  });

  const accessToken = jwt.sign({ sub: user.id, tv: Number(newTokenVersion) }, config.JWT_SECRET, {
    expiresIn: '1h',
  });

  return { accessToken };
}

/**
 * Retrieves the full profile, clearance level and effective permissions for the authenticated user.
 * @param {string} userId
 */
export async function getMe(userId) {
  const profile = await findUserProfileById(userId);

  if (!profile || !profile.is_active) {
    throw new AppError('User not found or inactive', 401, 'UNAUTHENTICATED');
  }

  const permissions = await findPermissionsByPositionId(profile.position_id);

  return {
    user: {
      id: profile.id,
      email: profile.email,
      employeeNo: profile.employee_no,
      fullName: profile.full_name,
      isActive: profile.is_active,
      createdAt: profile.created_at,
      updatedAt: profile.updated_at,
    },
    organization: {
      id: profile.org_id,
      name: profile.org_name,
      orgType: profile.org_type,
    },
    department: {
      id: profile.department_id,
      code: profile.department_code,
      name: profile.department_name,
    },
    position: {
      id: profile.position_id,
      title: profile.position_title,
      clearanceLevel: profile.clearance_level,
      deptScope: profile.dept_scope,
    },
    clearance: profile.clearance_level,
    permissions,
  };
}
