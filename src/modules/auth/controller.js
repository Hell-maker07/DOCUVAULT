import { ok } from '../../utils/response.js';
import { setTenantSessionCookie, clearTenantSessionCookie } from '../../utils/cookies.js';
import { login, getMe, logout, changePassword } from './service.js';
import {
  getOAuthProvidersStatus,
  initiateGoogleOAuth,
  completeGoogleOAuthCallback,
  consumeOAuthHandoffSession,
} from './googleOAuth.js';

export async function loginHandler(req, res) {
  const data = await login(req.body, req.ip);
  setTenantSessionCookie(req, res, data.accessToken);
  return ok(res, data, 'Login successful');
}

export async function meHandler(req, res) {
  const data = await getMe(req.user.id);
  return ok(res, data, 'Current user profile');
}

export async function logoutHandler(req, res) {
  const data = await logout(req.user.id);
  clearTenantSessionCookie(req, res);
  return ok(res, data, 'Logged out successfully');
}

export async function changePasswordHandler(req, res) {
  const data = await changePassword({
    user: req.user,
    currentPassword: req.body.currentPassword,
    newPassword: req.body.newPassword,
    ip: req.ip,
  });
  return ok(res, data, 'Password updated successfully');
}

export async function oauthProvidersHandler(_req, res) {
  return ok(res, getOAuthProvidersStatus(), 'Available OAuth 2.0 providers');
}

export function googleOAuthStartHandler(req, res) {
  return initiateGoogleOAuth(req, res);
}

export async function googleOAuthCallbackHandler(req, res) {
  return completeGoogleOAuthCallback(req, res);
}

export function oauthSessionHandler(req, res) {
  const data = consumeOAuthHandoffSession(req, res);
  if (data?.status === 'authenticated' && data.accessToken) {
    setTenantSessionCookie(req, res, data.accessToken);
  }
  return ok(res, data, 'OAuth session retrieved');
}
