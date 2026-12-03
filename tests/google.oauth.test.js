import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import request from 'supertest';
import pg from 'pg';
import { createApp } from '../src/app.js';
import { closePool } from '../src/config/db.js';

const app = createApp();
let pool;
const q = (text, params) => pool.query(text, params);

function extractCookies(setCookieHeaders = []) {
  return setCookieHeaders.map((c) => c.split(';')[0]).join('; ');
}

beforeAll(async () => {
  execFileSync('node', ['scripts/db.js', 'reset'], {
    env: { ...process.env, NODE_ENV: 'test' },
    stdio: 'pipe',
  });
  pool = new pg.Pool({ connectionString: process.env.DATABASE_URL_TEST });
});

afterAll(async () => {
  if (pool) await pool.end();
  await closePool();
});

describe('Google OAuth 2.0 Authentication (Authorization Code + PKCE)', () => {
  const originalFetch = globalThis.fetch;
  const origClientId = process.env.GOOGLE_CLIENT_ID;
  const origClientSecret = process.env.GOOGLE_CLIENT_SECRET;
  const origRedirectUri = process.env.GOOGLE_REDIRECT_URI;

  let adminEmail;
  let adminOrgId;
  let adminUserId;
  let inactiveEmail;
  let suspendedEmail;

  beforeAll(async () => {
    const suffix = Date.now().toString();
    adminEmail = `oauth_admin_${suffix}@gauth.test`;
    inactiveEmail = `oauth_inactive_${suffix}@gauth.test`;
    suspendedEmail = `oauth_suspended_${suffix}@gauth.test`;

    const resOrg = await request(app)
      .post('/api/v1/orgs')
      .send({
        name: `Google OAuth Org ${suffix}`,
        orgType: 'CORPORATE',
        department: 'Engineering',
        departmentCode: 'ENG',
        adminName: 'OAuth Admin',
        email: adminEmail,
        password: 'StrongPassword123!',
      });
    expect(resOrg.status).toBe(201);
    const adminToken = resOrg.body.data.accessToken;
    adminUserId = resOrg.body.data.user.id;
    adminOrgId = resOrg.body.data.organization.id;

    const depts = await request(app)
      .get('/api/v1/departments')
      .set('Authorization', `Bearer ${adminToken}`);
    const positions = await request(app)
      .get('/api/v1/positions')
      .set('Authorization', `Bearer ${adminToken}`);

    const resInactive = await request(app)
      .post('/api/v1/users')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        fullName: 'Inactive User',
        email: inactiveEmail,
        password: 'StrongPassword123!',
        departmentId: depts.body.data[0].id,
        positionId: positions.body.data[0].id,
      });
    expect(resInactive.status).toBe(201);
    await q(`UPDATE users SET is_active = false WHERE id = $1`, [resInactive.body.data.id]);

    const resSuspOrg = await request(app)
      .post('/api/v1/orgs')
      .send({
        name: `Suspended OAuth Org ${suffix}`,
        orgType: 'CORPORATE',
        department: 'Legal',
        departmentCode: 'LGL',
        adminName: 'Suspended Admin',
        email: suspendedEmail,
        password: 'StrongPassword123!',
      });
    expect(resSuspOrg.status).toBe(201);
    await q(`UPDATE organizations SET status = 'SUSPENDED' WHERE id = $1`, [
      resSuspOrg.body.data.organization.id,
    ]);
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    if (origClientId === undefined) delete process.env.GOOGLE_CLIENT_ID;
    else process.env.GOOGLE_CLIENT_ID = origClientId;
    if (origClientSecret === undefined) delete process.env.GOOGLE_CLIENT_SECRET;
    else process.env.GOOGLE_CLIENT_SECRET = origClientSecret;
    if (origRedirectUri === undefined) delete process.env.GOOGLE_REDIRECT_URI;
    else process.env.GOOGLE_REDIRECT_URI = origRedirectUri;
  });

  function enableGoogleEnv() {
    process.env.GOOGLE_CLIENT_ID = 'test-client-id.apps.googleusercontent.com';
    process.env.GOOGLE_CLIENT_SECRET = 'test-client-secret';
    process.env.GOOGLE_REDIRECT_URI = 'http://localhost:3000/api/v1/auth/google/callback';
  }

  function mockGoogleEndpoints({ tokenOk = true, profile }) {
    globalThis.fetch = async (url, init = {}) => {
      if (String(url).startsWith('https://oauth2.googleapis.com/token')) {
        expect(init.method).toBe('POST');
        const params = new URLSearchParams(String(init.body || ''));
        expect(params.get('grant_type')).toBe('authorization_code');
        expect(params.get('code_verifier')).toBeTruthy();
        if (!tokenOk) {
          return new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 });
        }
        return new Response(JSON.stringify({ access_token: 'google-access-token-123' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (String(url).startsWith('https://openidconnect.googleapis.com/v1/userinfo')) {
        return new Response(JSON.stringify(profile), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return originalFetch(url, init);
    };
  }

  it('serves Google Sign-In controls and handoff hooks on /login.html', async () => {
    const res = await request(app).get('/login.html');
    expect(res.status).toBe(200);
    expect(res.text).toContain('id="google-oauth-btn"');
    expect(res.text).toContain('Continue with Google');
    expect(res.text).toContain('/api/v1/auth/oauth/providers');
    expect(res.text).toContain('/api/v1/auth/google');
    expect(res.text).toContain('/api/v1/auth/oauth/session');
  });

  it('reports Google OAuth disabled when credentials are absent and handles /google safely', async () => {
    delete process.env.GOOGLE_CLIENT_ID;
    delete process.env.GOOGLE_CLIENT_SECRET;

    const providersRes = await request(app).get('/api/v1/auth/oauth/providers');
    expect(providersRes.status).toBe(200);
    expect(providersRes.body.data.google.enabled).toBe(false);

    const htmlStart = await request(app).get('/api/v1/auth/google').set('Accept', 'text/html');
    expect(htmlStart.status).toBe(302);
    expect(htmlStart.headers.location).toBe('/login.html?oauth_error=not_configured');

    const jsonStart = await request(app)
      .get('/api/v1/auth/google')
      .set('Accept', 'application/json');
    expect(jsonStart.status).toBe(503);
    expect(jsonStart.body.error.code).toBe('OAUTH_NOT_CONFIGURED');
  });

  it('initiates Authorization Code + PKCE redirect with signed state cookie and safe redirect allowlist', async () => {
    enableGoogleEnv();

    const providersRes = await request(app).get('/api/v1/auth/oauth/providers');
    expect(providersRes.status).toBe(200);
    expect(providersRes.body.data.google.enabled).toBe(true);

    const startRes = await request(app).get('/api/v1/auth/google?redirect=https://evil.example');
    expect(startRes.status).toBe(302);

    const authUrl = new URL(startRes.headers.location);
    expect(authUrl.origin).toBe('https://accounts.google.com');
    expect(authUrl.pathname).toBe('/o/oauth2/v2/auth');
    expect(authUrl.searchParams.get('client_id')).toBe('test-client-id.apps.googleusercontent.com');
    expect(authUrl.searchParams.get('redirect_uri')).toBe(
      'http://localhost:3000/api/v1/auth/google/callback',
    );
    expect(authUrl.searchParams.get('response_type')).toBe('code');
    expect(authUrl.searchParams.get('scope')).toBe('openid email profile');
    expect(authUrl.searchParams.get('code_challenge_method')).toBe('S256');
    expect(authUrl.searchParams.get('code_challenge')).toBeTruthy();
    expect(authUrl.searchParams.get('state')).toMatch(/^[a-f0-9]{64}$/);
    expect(extractCookies(startRes.headers['set-cookie'])).toContain('dv_oauth_state=');
  });

  it('rejects missing or tampered CSRF state in callback', async () => {
    enableGoogleEnv();

    const startRes = await request(app).get('/api/v1/auth/google');
    const stateCookie = extractCookies(startRes.headers['set-cookie']);

    const badStateRes = await request(app)
      .get('/api/v1/auth/google/callback?code=abc&state=tampered-state')
      .set('Cookie', stateCookie);
    expect(badStateRes.status).toBe(302);
    expect(badStateRes.headers.location).toBe('/login.html?oauth_error=invalid_state');

    const missingCookieRes = await request(app).get(
      '/api/v1/auth/google/callback?code=abc&state=anything',
    );
    expect(missingCookieRes.status).toBe(302);
    expect(missingCookieRes.headers.location).toBe('/login.html?oauth_error=invalid_state');
  });

  it('rejects unverified Google email, unregistered email, inactive account, and suspended org', async () => {
    enableGoogleEnv();

    // 1. email_verified !== true
    let startRes = await request(app).get('/api/v1/auth/google');
    let state = new URL(startRes.headers.location).searchParams.get('state');
    mockGoogleEndpoints({
      profile: { sub: 'sub-unverified', email: adminEmail, email_verified: false },
    });
    let cb = await request(app)
      .get(`/api/v1/auth/google/callback?code=c1&state=${state}`)
      .set('Cookie', extractCookies(startRes.headers['set-cookie']));
    expect(cb.headers.location).toBe('/login.html?oauth_error=email_unverified');

    // 2. Unregistered Google email
    startRes = await request(app).get('/api/v1/auth/google');
    state = new URL(startRes.headers.location).searchParams.get('state');
    mockGoogleEndpoints({
      profile: {
        sub: 'sub-stranger',
        email: 'stranger@gmail.com',
        name: 'Stranger',
        email_verified: true,
      },
    });
    cb = await request(app)
      .get(`/api/v1/auth/google/callback?code=c2&state=${state}`)
      .set('Cookie', extractCookies(startRes.headers['set-cookie']));
    expect(cb.headers.location).toBe('/login.html?oauth_error=account_not_found');
    const unregSession = await request(app)
      .post('/api/v1/auth/oauth/session')
      .set('Cookie', extractCookies(cb.headers['set-cookie']));
    expect(unregSession.status).toBe(200);
    expect(unregSession.body.data).toEqual({
      status: 'unregistered',
      email: 'stranger@gmail.com',
      fullName: 'Stranger',
    });

    // 3. Inactive account
    startRes = await request(app).get('/api/v1/auth/google');
    state = new URL(startRes.headers.location).searchParams.get('state');
    mockGoogleEndpoints({
      profile: { sub: 'sub-inactive', email: inactiveEmail, email_verified: true },
    });
    cb = await request(app)
      .get(`/api/v1/auth/google/callback?code=c3&state=${state}`)
      .set('Cookie', extractCookies(startRes.headers['set-cookie']));
    expect(cb.headers.location).toBe('/login.html?oauth_error=inactive');

    // 4. Suspended org
    startRes = await request(app).get('/api/v1/auth/google');
    state = new URL(startRes.headers.location).searchParams.get('state');
    mockGoogleEndpoints({
      profile: { sub: 'sub-suspended', email: suspendedEmail, email_verified: true },
    });
    cb = await request(app)
      .get(`/api/v1/auth/google/callback?code=c4&state=${state}`)
      .set('Cookie', extractCookies(startRes.headers['set-cookie']));
    expect(cb.headers.location).toBe('/login.html?oauth_error=org_suspended');
  });

  it('links google_sub, issues JWT via one-time handoff, logs audit entry, and blocks mismatched sub', async () => {
    enableGoogleEnv();
    const googleSub = `google-sub-${crypto.randomUUID()}`;

    const startRes = await request(app).get('/api/v1/auth/google?redirect=%2Fdashboard');
    const state = new URL(startRes.headers.location).searchParams.get('state');
    const stateCookie = extractCookies(startRes.headers['set-cookie']);

    mockGoogleEndpoints({
      profile: {
        sub: googleSub,
        email: adminEmail.toUpperCase(),
        name: 'OAuth Admin',
        email_verified: true,
      },
    });

    const cbRes = await request(app)
      .get(`/api/v1/auth/google/callback?code=valid-code&state=${state}`)
      .set('Cookie', stateCookie);
    expect(cbRes.status).toBe(302);
    expect(cbRes.headers.location).toBe('/login.html?oauth=complete');

    const handoffCookie = extractCookies(cbRes.headers['set-cookie']);
    expect(handoffCookie).toContain('dv_oauth_handoff=');

    // One-time exchange for JWT & user payload
    const sessionRes = await request(app)
      .post('/api/v1/auth/oauth/session')
      .set('Cookie', handoffCookie);
    expect(sessionRes.status).toBe(200);
    expect(sessionRes.body.data.status).toBe('authenticated');
    expect(sessionRes.body.data.redirect).toBe('/dashboard');
    expect(sessionRes.body.data.user.email).toBe(adminEmail);

    const token = sessionRes.body.data.accessToken;
    const meRes = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${token}`);
    expect(meRes.status).toBe(200);
    expect(meRes.body.data.user.id).toBe(adminUserId);
    expect(meRes.body.data.permissions).toContain('MANAGE_ORG');

    // Verify DB binding and immutable LOGIN audit entry
    const dbUser = await q(`SELECT google_sub, auth_provider FROM users WHERE id = $1`, [
      adminUserId,
    ]);
    expect(dbUser.rows[0].google_sub).toBe(googleSub);
    expect(dbUser.rows[0].auth_provider).toBe('google+local');

    const auditRows = await q(
      `SELECT action, outcome, details FROM audit_logs
       WHERE org_id = $1 AND actor_id = $2 AND action = 'LOGIN'
       ORDER BY seq DESC LIMIT 1`,
      [adminOrgId, adminUserId],
    );
    expect(auditRows.rows[0].outcome).toBe('ALLOWED');
    expect(auditRows.rows[0].details.method).toBe('GOOGLE_OAUTH2');

    // Reject conflicting Google sub for already-linked email
    const start2 = await request(app).get('/api/v1/auth/google');
    const state2 = new URL(start2.headers.location).searchParams.get('state');
    mockGoogleEndpoints({
      profile: {
        sub: 'attacker-different-sub',
        email: adminEmail,
        email_verified: true,
      },
    });
    const cb2 = await request(app)
      .get(`/api/v1/auth/google/callback?code=code2&state=${state2}`)
      .set('Cookie', extractCookies(start2.headers['set-cookie']));
    expect(cb2.headers.location).toBe('/login.html?oauth_error=account_conflict');
  });

  it('supports cross-origin single-use #handoff exchange without cookies when FRONTEND_URL is set', async () => {
    enableGoogleEnv();
    process.env.FRONTEND_URL = 'https://app.docuvault.example';
    try {
      const startRes = await request(app).get('/api/v1/auth/google?redirect=%2Fhome.html');
      const state = new URL(startRes.headers.location).searchParams.get('state');
      const stateCookie = extractCookies(startRes.headers['set-cookie']);

      mockGoogleEndpoints({
        profile: {
          sub: 'sub-cross-origin-unregistered',
          email: 'crossorigin_unreg@example.com',
          name: 'Cross Origin',
          email_verified: true,
        },
      });

      const cbRes = await request(app)
        .get(`/api/v1/auth/google/callback?code=code-x&state=${state}`)
        .set('Cookie', stateCookie);
      expect(cbRes.status).toBe(302);
      const locUrl = new URL(cbRes.headers.location);
      expect(locUrl.origin).toBe('https://app.docuvault.example');
      expect(locUrl.pathname).toBe('/login.html');
      expect(locUrl.searchParams.get('oauth_error')).toBe('account_not_found');

      const hashParams = new URLSearchParams(locUrl.hash.replace(/^#/, ''));
      const handoff = hashParams.get('handoff');
      expect(handoff).toBeTruthy();

      // Exchange without Cookie header (simulating cross-origin with third-party cookies blocked)
      const exRes = await request(app).post('/api/v1/auth/oauth/session').send({ handoff });
      expect(exRes.status).toBe(200);
      expect(exRes.body.data.status).toBe('unregistered');
      expect(exRes.body.data.email).toBe('crossorigin_unreg@example.com');

      // Replay must be rejected
      const replayRes = await request(app).post('/api/v1/auth/oauth/session').send({ handoff });
      expect(replayRes.status).toBe(401);
    } finally {
      delete process.env.FRONTEND_URL;
    }
  });
});
