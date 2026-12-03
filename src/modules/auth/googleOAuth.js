import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { config } from '../../config/env.js';
import AppError from '../../utils/AppError.js';
import { writeAudit } from '../audit/auditWriter.js';
import { findUsersForGoogleOAuth, linkGoogleIdentity } from './repo.js';
import { parseCookies, resolveCrossSiteCookiePolicy } from '../../utils/cookies.js';

export { parseCookies };

export const OAUTH_STATE_COOKIE = 'dv_oauth_state';
export const OAUTH_HANDOFF_COOKIE = 'dv_oauth_handoff';

const SAFE_REDIRECT_PATHS = new Set([
  '/dashboard',
  '/dashboard.html',
  '/admin',
  '/home',
  '/home.html',
  '/vault',
]);

export function getGoogleOAuthConfig() {
  const isTest = config.NODE_ENV === 'test';
  const clientId = (
    isTest
      ? process.env.GOOGLE_CLIENT_ID || ''
      : (process.env.GOOGLE_CLIENT_ID ?? config.GOOGLE_CLIENT_ID ?? '')
  ).trim();
  const clientSecret = (
    isTest
      ? process.env.GOOGLE_CLIENT_SECRET || ''
      : (process.env.GOOGLE_CLIENT_SECRET ?? config.GOOGLE_CLIENT_SECRET ?? '')
  ).trim();
  const redirectUri = (
    isTest
      ? process.env.GOOGLE_REDIRECT_URI || ''
      : (process.env.GOOGLE_REDIRECT_URI ?? config.GOOGLE_REDIRECT_URI ?? '')
  ).trim();
  const appBaseUrl = (
    isTest
      ? process.env.APP_BASE_URL || ''
      : (process.env.APP_BASE_URL ?? config.APP_BASE_URL ?? '')
  ).trim();
  return {
    clientId,
    clientSecret,
    redirectUri,
    appBaseUrl,
    enabled: Boolean(clientId && clientSecret),
  };
}

export function resolveSafeRedirect(raw) {
  const candidate = typeof raw === 'string' ? raw.trim() : '';
  return SAFE_REDIRECT_PATHS.has(candidate) ? candidate : '/home.html';
}

function getCookieSecret() {
  return process.env.JWT_SECRET || config.JWT_SECRET;
}

export function signCookiePayload(payload) {
  const data = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getCookieSecret()).update(data).digest('base64url');
  return `${data}.${sig}`;
}

export function verifyCookiePayload(rawValue) {
  if (!rawValue || typeof rawValue !== 'string') return null;
  const dot = rawValue.indexOf('.');
  if (dot <= 0) return null;
  const data = rawValue.slice(0, dot);
  const sig = rawValue.slice(dot + 1);
  const expected = crypto.createHmac('sha256', getCookieSecret()).update(data).digest('base64url');

  const sigBuf = Buffer.from(sig, 'utf8');
  const expBuf = Buffer.from(expected, 'utf8');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(data, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed.exp !== 'number' || parsed.exp <= Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function cookieOptions(cookiePath, maxAgeMs, req) {
  const { sameSite, secure } = resolveCrossSiteCookiePolicy(req);
  const opts = {
    httpOnly: true,
    sameSite,
    secure,
    path: cookiePath,
  };
  if (typeof maxAgeMs === 'number') opts.maxAge = maxAgeMs;
  return opts;
}

function buildFrontendRedirectUrl(relativePath, hashFragment = '') {
  const isTest = config.NODE_ENV === 'test';
  const rawBase = isTest
    ? process.env.FRONTEND_URL || ''
    : (process.env.FRONTEND_URL ?? config.FRONTEND_URL ?? '');
  const base = rawBase.trim().replace(/\/+$/, '');
  const hash = base && hashFragment ? `#${hashFragment}` : '';
  return `${base}${relativePath}${hash}`;
}

const consumedHandoffJtis = new Map();

function pruneConsumedHandoffs(now = Date.now()) {
  for (const [jti, exp] of consumedHandoffJtis.entries()) {
    if (exp <= now) consumedHandoffJtis.delete(jti);
  }
}

function getHandoffCipherKey() {
  return crypto.createHash('sha256').update(getCookieSecret()).digest();
}

function encryptHandoffToken(payload) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getHandoffCipherKey(), iv);
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

function decryptAndConsumeHandoffToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const [ivB64, tagB64, dataB64] = parts;
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      getHandoffCipherKey(),
      Buffer.from(ivB64, 'base64url'),
    );
    decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(dataB64, 'base64url')),
      decipher.final(),
    ]);
    const obj = JSON.parse(decrypted.toString('utf8'));
    const now = Date.now();
    if (!obj || typeof obj.exp !== 'number' || obj.exp < now || !obj.jti) return null;
    pruneConsumedHandoffs(now);
    if (consumedHandoffJtis.has(obj.jti)) return null;
    consumedHandoffJtis.set(obj.jti, obj.exp);
    return obj;
  } catch {
    return null;
  }
}

export function resolveRedirectUri(req, oauthCfg) {
  if (oauthCfg.redirectUri) return oauthCfg.redirectUri;
  if (oauthCfg.appBaseUrl) {
    return `${oauthCfg.appBaseUrl.replace(/\/$/, '')}/api/v1/auth/google/callback`;
  }
  const host = req.get('host') || `localhost:${config.PORT}`;
  return `${req.protocol}://${host}/api/v1/auth/google/callback`;
}

function timingSafeMatch(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

export function buildGoogleAuthUrl({ clientId, redirectUri, state, codeChallenge }) {
  const url = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  url.searchParams.set('client_id', clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', 'openid email profile');
  url.searchParams.set('state', state);
  url.searchParams.set('code_challenge', codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  url.searchParams.set('prompt', 'select_account');
  url.searchParams.set('access_type', 'online');
  return url.toString();
}

export function getOAuthProvidersStatus() {
  const cfg = getGoogleOAuthConfig();
  return {
    google: {
      enabled: cfg.enabled,
    },
  };
}

export function initiateGoogleOAuth(req, res) {
  const cfg = getGoogleOAuthConfig();
  if (!cfg.enabled) {
    if (req.accepts(['html', 'json']) === 'json') {
      throw new AppError(
        'Google OAuth 2.0 is not configured on this server',
        503,
        'OAUTH_NOT_CONFIGURED',
      );
    }
    return res.redirect(buildFrontendRedirectUrl('/login.html?oauth_error=not_configured'));
  }

  const state = crypto.randomBytes(32).toString('hex');
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
  const redirectUri = resolveRedirectUri(req, cfg);
  const redirect = resolveSafeRedirect(req.query.redirect);

  const signedState = signCookiePayload({
    state,
    codeVerifier,
    redirectUri,
    redirect,
    exp: Date.now() + 10 * 60 * 1000,
  });

  res.cookie(OAUTH_STATE_COOKIE, signedState, cookieOptions('/api/v1/auth', 10 * 60 * 1000, req));
  return res.redirect(
    buildGoogleAuthUrl({
      clientId: cfg.clientId,
      redirectUri,
      state,
      codeChallenge,
    }),
  );
}

async function exchangeGoogleCode({ code, codeVerifier, redirectUri, clientId, clientSecret }) {
  const body = new URLSearchParams({
    code,
    client_id: clientId,
    client_secret: clientSecret,
    redirect_uri: redirectUri,
    grant_type: 'authorization_code',
    code_verifier: codeVerifier,
  });

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });

  const tokenJson = await tokenRes.json().catch(() => null);
  if (!tokenRes.ok || !tokenJson?.access_token) {
    throw new AppError(
      'Failed to exchange Google authorization code',
      502,
      'OAUTH_EXCHANGE_FAILED',
    );
  }

  const userInfoRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
    headers: { Authorization: `Bearer ${tokenJson.access_token}` },
  });
  const profile = await userInfoRes.json().catch(() => null);
  if (!userInfoRes.ok || !profile?.sub || !profile?.email) {
    throw new AppError('Failed to fetch Google user profile', 502, 'OAUTH_PROFILE_FAILED');
  }
  if (profile.email_verified !== true) {
    throw new AppError('Google email address is not verified', 403, 'OAUTH_EMAIL_UNVERIFIED');
  }

  return {
    sub: String(profile.sub),
    email: String(profile.email).trim().toLowerCase(),
    fullName: typeof profile.name === 'string' ? profile.name.trim() : '',
  };
}

function redirectWithOAuthError(res, code, hashFragment = '') {
  return res.redirect(
    buildFrontendRedirectUrl(`/login.html?oauth_error=${encodeURIComponent(code)}`, hashFragment),
  );
}

export async function completeGoogleOAuthCallback(req, res) {
  res.clearCookie(OAUTH_STATE_COOKIE, cookieOptions('/api/v1/auth', undefined, req));

  const cfg = getGoogleOAuthConfig();
  if (!cfg.enabled) {
    return redirectWithOAuthError(res, 'not_configured');
  }

  if (req.query.error) {
    return redirectWithOAuthError(
      res,
      req.query.error === 'access_denied' ? 'access_denied' : 'oauth_failed',
    );
  }

  const code = typeof req.query.code === 'string' ? req.query.code : '';
  const returnedState = typeof req.query.state === 'string' ? req.query.state : '';
  const cookies = parseCookies(req.headers.cookie);
  const statePayload = verifyCookiePayload(cookies[OAUTH_STATE_COOKIE]);

  if (
    !code ||
    !returnedState ||
    !statePayload ||
    !timingSafeMatch(returnedState, statePayload.state)
  ) {
    return redirectWithOAuthError(res, 'invalid_state');
  }

  let googleProfile;
  try {
    googleProfile = await exchangeGoogleCode({
      code,
      codeVerifier: statePayload.codeVerifier,
      redirectUri: statePayload.redirectUri,
      clientId: cfg.clientId,
      clientSecret: cfg.clientSecret,
    });
  } catch (err) {
    if (err.code === 'OAUTH_EMAIL_UNVERIFIED') {
      return redirectWithOAuthError(res, 'email_unverified');
    }
    return redirectWithOAuthError(res, 'token_exchange_failed');
  }

  const matchedUsers = await findUsersForGoogleOAuth(googleProfile.sub, googleProfile.email);
  if (matchedUsers.length > 1) {
    return redirectWithOAuthError(res, 'account_conflict');
  }

  const user = matchedUsers[0] || null;
  if (!user) {
    const unregisteredPayload = {
      status: 'unregistered',
      email: googleProfile.email,
      fullName: googleProfile.fullName,
      exp: Date.now() + 2 * 60 * 1000,
      jti: crypto.randomBytes(16).toString('hex'),
    };
    const unregisteredHandoff = signCookiePayload(unregisteredPayload);
    res.cookie(
      OAUTH_HANDOFF_COOKIE,
      unregisteredHandoff,
      cookieOptions('/api/v1/auth/oauth/session', 2 * 60 * 1000, req),
    );
    const fragment = `handoff=${encodeURIComponent(encryptHandoffToken(unregisteredPayload))}`;
    return redirectWithOAuthError(res, 'account_not_found', fragment);
  }

  if (user.google_sub && user.google_sub !== googleProfile.sub) {
    return redirectWithOAuthError(res, 'account_conflict');
  }

  if (!user.is_active) {
    await writeAudit({
      orgId: user.org_id,
      actorId: user.id,
      action: 'LOGIN_FAILED',
      outcome: 'FAILED',
      details: { reason: 'ACCOUNT_DEACTIVATED', method: 'GOOGLE_OAUTH2' },
      ip: req.ip,
    }).catch((err) => console.error('Audit write error on Google login failure:', err));
    return redirectWithOAuthError(res, 'inactive');
  }

  if (user.org_status === 'SUSPENDED' || user.org_status === 'DEACTIVATED') {
    return redirectWithOAuthError(res, 'org_suspended');
  }

  if (!user.google_sub) {
    const linked = await linkGoogleIdentity(user.id, googleProfile.sub);
    if (!linked) {
      return redirectWithOAuthError(res, 'account_conflict');
    }
  }

  await writeAudit({
    orgId: user.org_id,
    actorId: user.id,
    action: 'LOGIN',
    outcome: 'ALLOWED',
    details: { method: 'GOOGLE_OAUTH2' },
    ip: req.ip,
  }).catch((err) => console.error('Audit write error on Google login success:', err));

  const accessToken = jwt.sign(
    { sub: user.id, tv: Number(user.token_version ?? 0) },
    getCookieSecret(),
    { expiresIn: '1h' },
  );

  const authPayload = {
    status: 'authenticated',
    accessToken,
    user: {
      id: user.id,
      email: user.email,
      fullName: user.full_name,
      departmentId: user.department_id,
      positionId: user.position_id,
    },
    redirect: resolveSafeRedirect(statePayload.redirect),
    exp: Date.now() + 2 * 60 * 1000,
    jti: crypto.randomBytes(16).toString('hex'),
  };
  const authHandoff = signCookiePayload(authPayload);

  res.cookie(
    OAUTH_HANDOFF_COOKIE,
    authHandoff,
    cookieOptions('/api/v1/auth/oauth/session', 2 * 60 * 1000, req),
  );
  const fragment = `handoff=${encodeURIComponent(encryptHandoffToken(authPayload))}`;
  return res.redirect(buildFrontendRedirectUrl('/login.html?oauth=complete', fragment));
}

export function consumeOAuthHandoffSession(req, res) {
  res.clearCookie(
    OAUTH_HANDOFF_COOKIE,
    cookieOptions('/api/v1/auth/oauth/session', undefined, req),
  );
  const bodyHandoff = typeof req.body?.handoff === 'string' ? req.body.handoff.trim() : '';
  const cookies = parseCookies(req.headers.cookie);
  const payload = bodyHandoff
    ? decryptAndConsumeHandoffToken(bodyHandoff)
    : verifyCookiePayload(cookies[OAUTH_HANDOFF_COOKIE]);
  if (!payload) {
    throw new AppError('OAuth session expired or invalid', 401, 'OAUTH_SESSION_INVALID');
  }
  if (payload.status === 'unregistered') {
    return {
      status: 'unregistered',
      email: payload.email,
      fullName: payload.fullName || '',
    };
  }
  return {
    status: 'authenticated',
    accessToken: payload.accessToken,
    user: payload.user,
    redirect: resolveSafeRedirect(payload.redirect),
  };
}
