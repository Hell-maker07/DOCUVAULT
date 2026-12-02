import { ok, created } from '../../utils/response.js';
import * as service from './service.js';

export async function loginHandler(req, res) {
  const result = await service.login({
    email: req.body.email,
    password: req.body.password,
    ipAddress: req.ip,
  });
  return ok(res, result, 'Platform administrator authenticated');
}

export async function meHandler(req, res) {
  return ok(res, req.platformAdmin, 'Platform administrator profile');
}

export async function changePasswordHandler(req, res) {
  const result = await service.changePlatformPassword({
    admin: req.platformAdmin,
    currentPassword: req.body.currentPassword,
    newPassword: req.body.newPassword,
    ipAddress: req.ip,
  });
  return ok(res, result, 'Platform password updated successfully');
}

export async function overviewHandler(_req, res) {
  const overview = await service.getOverview();
  return ok(res, overview, 'Platform overview metrics retrieved');
}

export async function listOrgsHandler(req, res) {
  const result = await service.listOrganizations({
    search: req.query.q ? String(req.query.q).trim() : null,
    status: req.query.status ? String(req.query.status).trim() : null,
    page: Math.max(1, parseInt(req.query.page, 10) || 1),
    pageSize: Math.min(100, Math.max(1, parseInt(req.query.pageSize, 10) || 20)),
  });
  return ok(res, result, 'Organisations retrieved');
}

export async function getOrgHandler(req, res) {
  const org = await service.getOrganization(req.params.id);
  return ok(res, org, 'Organisation details retrieved');
}

export async function updateOrgStatusHandler(req, res) {
  const result = await service.updateOrganizationStatus({
    orgId: req.params.id,
    status: req.body.status,
    reason: req.body.reason,
    admin: req.platformAdmin,
    ipAddress: req.ip,
  });
  return ok(res, result, `Organisation status updated to ${req.body.status}`);
}

export async function updateOrgMetadataHandler(req, res) {
  const result = await service.updateOrganizationMetadata({
    orgId: req.params.id,
    updates: req.body,
    admin: req.platformAdmin,
    ipAddress: req.ip,
  });
  return ok(res, result, 'Organisation metadata updated');
}

export async function getAuditLogsHandler(req, res) {
  const result = await service.getPlatformAuditLogs({
    page: Math.max(1, parseInt(req.query.page, 10) || 1),
    pageSize: Math.min(100, Math.max(1, parseInt(req.query.pageSize, 10) || 25)),
    action: req.query.action ? String(req.query.action).trim() : null,
    search: req.query.q ? String(req.query.q).trim() : null,
  });
  return ok(res, result, 'Platform audit logs retrieved');
}

export async function createBroadcastHandler(req, res) {
  const notice = await service.createBroadcastNotice({
    title: req.body.title,
    message: req.body.message,
    severity: req.body.severity,
    admin: req.platformAdmin,
    ipAddress: req.ip,
  });
  return created(res, notice, 'Platform notice broadcasted');
}

export async function getBroadcastsHandler(req, res) {
  const activeOnly = req.query.active === 'true' || req.query.active === true;
  const notices = await service.getBroadcastNotices(activeOnly);
  return ok(res, notices, 'Broadcast notices retrieved');
}

export async function dismissBroadcastHandler(req, res) {
  const result = await service.dismissBroadcastNotice({
    id: req.params.id,
    admin: req.platformAdmin,
    ipAddress: req.ip,
  });
  return ok(res, result, 'Broadcast notice dismissed');
}

export async function getConfigHandler(_req, res) {
  const conf = service.getPlatformConfig();
  return ok(res, conf, 'Platform configuration retrieved');
}

export async function listOperatorsHandler(_req, res) {
  const operators = await service.listOperators();
  return ok(res, operators, 'Platform operators retrieved');
}

export async function createOperatorHandler(req, res) {
  const createdOp = await service.createOperator({
    email: req.body.email,
    fullName: req.body.fullName,
    password: req.body.password,
    role: req.body.role,
    admin: req.platformAdmin,
    ipAddress: req.ip,
  });
  return created(res, createdOp, 'Platform operator granted access');
}

export async function updateOperatorHandler(req, res) {
  const updated = await service.updateOperator({
    targetId: req.params.id,
    isActive: req.body.isActive,
    role: req.body.role,
    admin: req.platformAdmin,
    ipAddress: req.ip,
  });
  return ok(res, updated, 'Platform operator updated');
}
