import { registerOrganization } from './service.js';
import { created } from '../../utils/response.js';
import { setTenantSessionCookie } from '../../utils/cookies.js';

export async function registerOrgHandler(req, res) {
  const data = await registerOrganization(req.body, req.ip);
  setTenantSessionCookie(req, res, data.accessToken);
  return created(res, data, 'Organisation registered successfully');
}
