import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { config } from '../../config/env.js';
import AppError from '../../utils/AppError.js';
import * as repo from './repo.js';

export async function login({ email, password, ipAddress }) {
  const admin = await repo.findPlatformAdminByEmail(email);
  if (!admin || !admin.is_active) {
    throw new AppError('Invalid platform administrator credentials', 401, 'UNAUTHENTICATED');
  }

  const valid = await bcrypt.compare(password, admin.password_hash);
  if (!valid) {
    await repo.insertPlatformAuditLog({
      adminId: admin.id,
      adminEmail: email,
      action: 'ADMIN_LOGIN_FAILED',
      targetType: 'PLATFORM_ADMIN',
      targetId: admin.id,
      details: { reason: 'Invalid password' },
      ipAddress,
    });
    throw new AppError('Invalid platform administrator credentials', 401, 'UNAUTHENTICATED');
  }

  const accessToken = jwt.sign(
    {
      sub: admin.id,
      scope: 'PLATFORM',
      role: admin.role,
      email: admin.email,
    },
    config.JWT_SECRET,
    { expiresIn: '8h' },
  );

  await repo.updatePlatformAdminLastLogin(admin.id);

  await repo.insertPlatformAuditLog({
    adminId: admin.id,
    adminEmail: admin.email,
    action: 'ADMIN_LOGIN',
    targetType: 'PLATFORM_ADMIN',
    targetId: admin.id,
    details: { role: admin.role },
    ipAddress,
  });

  return {
    accessToken,
    admin: {
      id: admin.id,
      email: admin.email,
      fullName: admin.full_name,
      role: admin.role,
      lastLoginAt: admin.last_login_at,
    },
  };
}

export async function getOverview() {
  const metrics = await repo.getPlatformOverviewMetrics();
  return {
    ...metrics,
    platform: {
      environment: config.NODE_ENV,
      serverTime: new Date().toISOString(),
      uptimeSeconds: Math.floor(process.uptime()),
    },
  };
}

export async function listOrganizations(params) {
  return repo.listOrganizations(params);
}

export async function getOrganization(id) {
  const org = await repo.getOrganizationDetails(id);
  if (!org) {
    throw new AppError('Organisation not found', 404, 'NOT_FOUND');
  }
  return org;
}

export async function updateOrganizationStatus({ orgId, status, reason, admin, ipAddress }) {
  const current = await repo.getOrganizationDetails(orgId);
  if (!current) {
    throw new AppError('Organisation not found', 404, 'NOT_FOUND');
  }

  const updated = await repo.updateOrganizationStatus(orgId, status);

  await repo.insertPlatformAuditLog({
    adminId: admin.id,
    adminEmail: admin.email,
    action: `ORG_${status}`,
    targetType: 'ORGANIZATION',
    targetId: orgId,
    details: {
      previousStatus: current.status,
      newStatus: status,
      reason: reason || null,
      orgName: current.name,
    },
    ipAddress,
  });

  return updated;
}

export async function updateOrganizationMetadata({ orgId, updates, admin, ipAddress }) {
  const current = await repo.getOrganizationDetails(orgId);
  if (!current) {
    throw new AppError('Organisation not found', 404, 'NOT_FOUND');
  }

  const updated = await repo.updateOrganizationMetadata(orgId, updates);

  await repo.insertPlatformAuditLog({
    adminId: admin.id,
    adminEmail: admin.email,
    action: 'ORG_METADATA_UPDATE',
    targetType: 'ORGANIZATION',
    targetId: orgId,
    details: {
      previous: { name: current.name, orgType: current.orgType },
      updated: updates,
    },
    ipAddress,
  });

  return updated;
}

export async function getPlatformAuditLogs(params) {
  return repo.listPlatformAuditLogs(params);
}

export async function createBroadcastNotice({ title, message, severity, admin, ipAddress }) {
  const notice = await repo.insertBroadcastNotice({
    title,
    message,
    severity,
    createdBy: admin.id,
  });

  await repo.insertPlatformAuditLog({
    adminId: admin.id,
    adminEmail: admin.email,
    action: 'BROADCAST_CREATED',
    targetType: 'PLATFORM_NOTICE',
    targetId: notice.id,
    details: { title, severity },
    ipAddress,
  });

  return notice;
}

export async function getBroadcastNotices(activeOnly = false) {
  return repo.listBroadcastNotices({ activeOnly });
}

export async function dismissBroadcastNotice({ id, admin, ipAddress }) {
  const dismissed = await repo.deactivateBroadcastNotice(id);
  if (!dismissed) {
    throw new AppError('Notice not found', 404, 'NOT_FOUND');
  }

  await repo.insertPlatformAuditLog({
    adminId: admin.id,
    adminEmail: admin.email,
    action: 'BROADCAST_DISMISSED',
    targetType: 'PLATFORM_NOTICE',
    targetId: id,
    details: { title: dismissed.title },
    ipAddress,
  });

  return dismissed;
}

export function getPlatformConfig() {
  return {
    environment: config.NODE_ENV,
    port: config.PORT,
    storage: {
      provider: config.STORAGE_DRIVER || 'local',
      bucket: config.STORAGE_BUCKET || 'docuvault-storage',
      maxUploadBytes: (config.MAX_UPLOAD_MB || 50) * 1024 * 1024,
    },
    security: {
      sessionLifespan: '8 hours',
      signatureAlgorithm: 'Ed25519 (RFC 8032)',
      hashAlgorithm: 'SHA-256 (FIPS 180-4)',
      keyEncryption: 'AES-256-GCM',
      classificationLevels: [
        { level: 1, name: 'Public' },
        { level: 2, name: 'Internal' },
        { level: 3, name: 'Confidential' },
        { level: 4, name: 'Restricted' },
      ],
    },
    version: '1.0.0-platform',
  };
}
