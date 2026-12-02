import { config } from '../config/env.js';

export const TENANT_SESSION_COOKIE = 'dv_session';
const TENANT_COOKIE_MAX_AGE_MS = 60 * 60 * 1000; // 1 hour (matches tenant JWT expiresIn)

/**
 * Parses a raw Cookie request header into a decoded key-value map.
 */
export function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader || typeof cookieHeader !== 'string') return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    try {
      cookies[key] = decodeURIComponent(rawVal);
    } catch {
      cookies[key] = rawVal;
    }
  }
  return cookies;
}

function getTenantCookieOptions(req, maxAge) {
  const isProd = (process.env.NODE_ENV ?? config.NODE_ENV) === 'production';
  const opts = {
    httpOnly: true,
    sameSite: 'lax',
    secure: Boolean(req?.secure || isProd),
    path: '/',
  };
  if (typeof maxAge === 'number') {
    opts.maxAge = maxAge;
  }
  return opts;
}

/**
 * Attaches the HttpOnly tenant session cookie used to authorize protected HTML pages.
 */
export function setTenantSessionCookie(req, res, accessToken) {
  if (!accessToken) return;
  res.cookie(
    TENANT_SESSION_COOKIE,
    accessToken,
    getTenantCookieOptions(req, TENANT_COOKIE_MAX_AGE_MS),
  );
}

/**
 * Clears the HttpOnly tenant session cookie.
 */
export function clearTenantSessionCookie(req, res) {
  res.clearCookie(TENANT_SESSION_COOKIE, getTenantCookieOptions(req));
}
