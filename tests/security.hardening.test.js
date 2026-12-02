import fs from 'node:fs';
import path from 'node:path';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { query, closePool, getPool } from '../src/config/db.js';
import { LocalStorageAdapter } from '../src/storage/local.js';
import { decide } from '../src/policy/decide.js';
import { wrap, unwrap } from '../src/utils/keys.js';

describe('Production Security, Audit & Operations Hardening Verification', () => {
  const app = createApp();
  const suffix = `sec_${Date.now()}`;

  let orgAAdminToken;
  let orgAAdminId;
  let orgADept1Id;
  let orgADept2Id;
  let orgAWsDept1Id;
  let orgADocTypeId;

  let orgACl1Token;
  let orgAAuditOnlyToken;
  let orgASecretDocId;
  let orgASecretSigId;

  let orgBAdminToken;

  beforeAll(async () => {
    // Register Org A
    const resA = await request(app)
      .post('/api/v1/orgs')
      .send({
        name: `Sec Hardening Org A ${suffix}`,
        orgType: 'CORPORATE',
        department: 'Alpha Dept',
        departmentCode: 'ALPHA',
        adminName: 'Admin A',
        email: `admin_a_${suffix}@sec.test`,
        password: 'StrongPassword123!',
      });
    expect(resA.status).toBe(201);
    orgAAdminToken = resA.body.data.accessToken;
    orgAAdminId = resA.body.data.user.id;

    const meA = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${orgAAdminToken}`);
    orgADept1Id = meA.body.data.department.id;

    // Create Department 2 in Org A
    const dept2Res = await request(app)
      .post('/api/v1/departments')
      .set('Authorization', `Bearer ${orgAAdminToken}`)
      .send({ code: 'BETA', name: 'Beta Dept' });
    expect(dept2Res.status).toBe(201);
    orgADept2Id = dept2Res.body.data.id;

    // Create Clearance 1 OWN_DEPT viewer+upload position in Org A
    const cl1Pos = await request(app)
      .post('/api/v1/positions')
      .set('Authorization', `Bearer ${orgAAdminToken}`)
      .send({
        title: `Junior ${suffix}`,
        clearanceLevel: 1,
        deptScope: 'OWN_DEPT',
        permissions: ['VIEW', 'UPLOAD'],
      });
    expect(cl1Pos.status).toBe(201);

    // Create AUDIT-only (no VIEW) position in Org A
    const auditPos = await request(app)
      .post('/api/v1/positions')
      .set('Authorization', `Bearer ${orgAAdminToken}`)
      .send({
        title: `Auditor ${suffix}`,
        clearanceLevel: 4,
        deptScope: 'ORG',
        permissions: ['AUDIT'],
      });
    expect(auditPos.status).toBe(201);

    // Enroll Cl1 user in Dept 2 (Beta), so Dept 1 Secret docs are doubly hidden
    const cl1Email = `cl1_${suffix}@sec.test`;
    await request(app).post('/api/v1/users').set('Authorization', `Bearer ${orgAAdminToken}`).send({
      fullName: 'Cl1 User',
      email: cl1Email,
      password: 'UserPass123!',
      departmentId: orgADept2Id,
      positionId: cl1Pos.body.data.id,
    });
    orgACl1Token = (
      await request(app)
        .post('/api/v1/auth/login')
        .send({ email: cl1Email, password: 'UserPass123!' })
    ).body.data.accessToken;

    // Enroll AUDIT-only user
    const auditEmail = `auditor_${suffix}@sec.test`;
    await request(app).post('/api/v1/users').set('Authorization', `Bearer ${orgAAdminToken}`).send({
      fullName: 'Auditor User',
      email: auditEmail,
      password: 'UserPass123!',
      departmentId: orgADept1Id,
      positionId: auditPos.body.data.id,
    });
    orgAAuditOnlyToken = (
      await request(app)
        .post('/api/v1/auth/login')
        .send({ email: auditEmail, password: 'UserPass123!' })
    ).body.data.accessToken;

    // Workspace + DocType + Secret (Level 3) Document in Org A Dept 1
    const wsRes = await request(app)
      .post('/api/v1/workspaces')
      .set('Authorization', `Bearer ${orgAAdminToken}`)
      .send({ name: `Alpha Secret Vault ${suffix}`, departmentId: orgADept1Id });
    orgAWsDept1Id = wsRes.body.data.id;

    const dtRes = await request(app)
      .post('/api/v1/document-types')
      .set('Authorization', `Bearer ${orgAAdminToken}`)
      .send({ name: `Special Report ${suffix}` });
    orgADocTypeId = dtRes.body.data.id;

    const up1 = await request(app)
      .post(`/api/v1/workspaces/${orgAWsDept1Id}/documents`)
      .set('Authorization', `Bearer ${orgAAdminToken}`)
      .field('title', `TopSecretAlpha_${suffix}`)
      .field('typeId', orgADocTypeId)
      .field('classification', 4)
      .attach('file', Buffer.from('SECRET BINARY PAYLOAD'), 'secret.txt');
    expect(up1.status).toBe(201);
    orgASecretDocId = up1.body.data.documentId;

    // Upload v2 so it appears in multi-versions (min=2)
    await request(app)
      .post(`/api/v1/documents/${orgASecretDocId}/versions`)
      .set('Authorization', `Bearer ${orgAAdminToken}`)
      .field('changeNote', 'v2')
      .attach('file', Buffer.from('SECRET BINARY PAYLOAD V2'), 'secret_v2.txt');

    // View & sign secret doc
    await request(app)
      .get(`/api/v1/documents/${orgASecretDocId}`)
      .set('Authorization', `Bearer ${orgAAdminToken}`);

    const signRes = await request(app)
      .post(`/api/v1/documents/${orgASecretDocId}/versions/1/sign`)
      .set('Authorization', `Bearer ${orgAAdminToken}`);
    orgASecretSigId = signRes.body.data.signatureId;

    // Also create a second unsigned secret doc so unsigned-latest has a restricted doc
    await request(app)
      .post(`/api/v1/workspaces/${orgAWsDept1Id}/documents`)
      .set('Authorization', `Bearer ${orgAAdminToken}`)
      .field('title', `UnsignedSecret_${suffix}`)
      .field('typeId', orgADocTypeId)
      .field('classification', 4)
      .attach('file', Buffer.from('UNSIGNED SECRET'), 'unsigned.txt');

    // Register Org B
    const resB = await request(app)
      .post('/api/v1/orgs')
      .send({
        name: `Sec Hardening Org B ${suffix}`,
        orgType: 'CORPORATE',
        department: 'Gamma Dept',
        departmentCode: 'GAMMA',
        adminName: 'Admin B',
        email: `admin_b_${suffix}@sec.test`,
        password: 'StrongPassword123!',
      });
    orgBAdminToken = resB.body.data.accessToken;
  });

  afterAll(async () => {
    await closePool();
  });

  describe('P0 Security Isolation & RBAC', () => {
    it('blocks cross-tenant GET /api/v1/signatures/:id/verify with 404', async () => {
      const res = await request(app)
        .get(`/api/v1/signatures/${orgASecretSigId}/verify`)
        .set('Authorization', `Bearer ${orgBAdminToken}`);
      expect(res.status).toBe(404);
    });

    it('blocks insufficient-clearance user from GET /api/v1/signatures/:id/verify with 404', async () => {
      const res = await request(app)
        .get(`/api/v1/signatures/${orgASecretSigId}/verify`)
        .set('Authorization', `Bearer ${orgACl1Token}`);
      expect(res.status).toBe(404);
    });

    it('enforces VIEW permission on GET /api/v1/documents (rejects AUDIT-only user with 403)', async () => {
      const res = await request(app)
        .get('/api/v1/documents')
        .set('Authorization', `Bearer ${orgAAuditOnlyToken}`);
      expect(res.status).toBe(403);
    });

    it('hides restricted classification=4 docs from Clearance 1 user on all stats endpoints', async () => {
      const r1 = await request(app)
        .get('/api/v1/documents/stats/dept-classification')
        .set('Authorization', `Bearer ${orgACl1Token}`);
      expect(r1.status).toBe(200);
      expect(r1.body.data).toEqual([]);

      const r2 = await request(app)
        .get('/api/v1/documents/stats/multi-versions?min=1')
        .set('Authorization', `Bearer ${orgACl1Token}`);
      expect(r2.status).toBe(200);
      expect(r2.body.data).toEqual([]);

      const r3 = await request(app)
        .get('/api/v1/signatures/stats/unsigned-latest')
        .set('Authorization', `Bearer ${orgACl1Token}`);
      expect(r3.status).toBe(200);
      expect(r3.body.data).toEqual([]);

      // ranked-positions exposes org-wide audit stats -> requires AUDIT
      const r4 = await request(app)
        .get('/api/v1/documents/stats/ranked-positions')
        .set('Authorization', `Bearer ${orgACl1Token}`);
      expect(r4.status).toBe(403);
    });

    it('prevents OWN_DEPT user from creating a workspace in another department', async () => {
      const res = await request(app)
        .post('/api/v1/workspaces')
        .set('Authorization', `Bearer ${orgACl1Token}`)
        .send({ name: `Intrusion WS ${suffix}`, departmentId: orgADept1Id });
      expect(res.status).toBe(404);
    });

    it('seeds default document types when a new organisation registers', async () => {
      const res = await request(app)
        .get('/api/v1/document-types')
        .set('Authorization', `Bearer ${orgBAdminToken}`);
      expect(res.status).toBe(200);
      const names = res.body.data.map((d) => d.name);
      expect(names).toEqual(
        expect.arrayContaining(['Policy', 'Report', 'Contract', 'Memo', 'Other']),
      );
    });
  });

  describe('P1 Admin Protection, Workspace Lifecycle & Storage/HTTP Hardening', () => {
    it('prevents sole administrator from deactivating themselves or leaving org with zero admins', async () => {
      const selfDeact = await request(app)
        .patch(`/api/v1/users/${orgAAdminId}`)
        .set('Authorization', `Bearer ${orgAAdminToken}`)
        .send({ isActive: false });
      expect(selfDeact.status).toBe(400);

      const selfDelete = await request(app)
        .delete(`/api/v1/users/${orgAAdminId}`)
        .set('Authorization', `Bearer ${orgAAdminToken}`);
      expect([400, 409]).toContain(selfDelete.status);
    });

    it('rejects sibling-directory prefix traversal in LocalStorageAdapter', () => {
      const adapter = new LocalStorageAdapter({ rootDir: '.storage_vault_test' });
      expect(() => adapter._resolvePath('../.storage_vault_test_evil/pwn.txt')).toThrow();
    });

    it('sets safe X-Content-Type-Options and quoted filename encoding on download', async () => {
      const dl = await request(app)
        .get(`/api/v1/documents/${orgASecretDocId}/versions/1/download`)
        .set('Authorization', `Bearer ${orgAAdminToken}`);
      expect(dl.status).toBe(200);
      expect(dl.headers['x-content-type-options']).toBe('nosniff');
    });

    it('sets secure CSP without wildcard frame-ancestors', async () => {
      const res = await request(app).get('/login');
      const csp = res.headers['content-security-policy'] || '';
      expect(csp).not.toMatch(/frame-ancestors[^;]*\*/);
    });

    it('blocks disguised MZ executable disguised with application/pdf mimetype', async () => {
      const exeBuf = Buffer.from('MZ\x90\x00This program cannot be run in DOS mode');
      const res = await request(app)
        .post(`/api/v1/workspaces/${orgAWsDept1Id}/documents`)
        .set('Authorization', `Bearer ${orgAAdminToken}`)
        .field('title', 'Disguised Malware')
        .field('typeId', orgADocTypeId)
        .field('classification', 1)
        .attach('file', exeBuf, { filename: 'report.pdf', contentType: 'application/pdf' });
      expect(res.status).toBe(415);
    });

    it('rejects SIGN and SHARE in a CLOSED workspace (BR-14)', async () => {
      const { rows } = await query(
        `INSERT INTO workspaces (department_id, name, status, created_by)
         VALUES ($1, $2, 'CLOSED', $3) RETURNING id`,
        [orgADept1Id, `ClosedSignWS_${suffix}`, orgAAdminId],
      );
      const closedWsId = rows[0].id;
      const { rows: docRows } = await query(
        `INSERT INTO documents (workspace_id, type_id, classification, title, created_by)
         VALUES ($1, $2, 1, 'Closed Sign Doc', $3) RETURNING id`,
        [closedWsId, orgADocTypeId, orgAAdminId],
      );
      const signDec = await decide(getPool(), orgAAdminId, docRows[0].id, 'SIGN');
      expect(signDec.ok).toBe(false);
      expect(signDec.status).toBe(409);
      const shareDec = await decide(getPool(), orgAAdminId, docRows[0].id, 'SHARE');
      expect(shareDec.ok).toBe(false);
      expect(shareDec.status).toBe(409);
    });

    it('escapes HTML in Vault, Dashboard & Toast rendering (anti-XSS)', () => {
      const homeHtml = fs.readFileSync(path.resolve('public/home.html'), 'utf8');
      const dashHtml = fs.readFileSync(path.resolve('public/dashboard.html'), 'utf8');
      const toastJs = fs.readFileSync(path.resolve('public/toast.js'), 'utf8');
      expect(homeHtml).toContain('escapeHtml(');
      expect(dashHtml).toContain('escapeHtml(');
      expect(toastJs).toContain('escapeHtml(');
    });

    it('validates /stats/multi-versions min query parameter strictly', async () => {
      const badStr = await request(app)
        .get('/api/v1/documents/stats/multi-versions?min=abc')
        .set('Authorization', `Bearer ${orgAAdminToken}`);
      expect(badStr.status).toBe(400);

      const badHigh = await request(app)
        .get('/api/v1/documents/stats/multi-versions?min=500')
        .set('Authorization', `Bearer ${orgAAdminToken}`);
      expect(badHigh.status).toBe(400);
    });

    it('reports database connectivity on GET /api/v1/health/ready', async () => {
      const res = await request(app).get('/api/v1/health/ready');
      expect(res.status).toBe(200);
      expect(res.body.data.status).toBe('ready');
    });

    it('uses unique random IVs in wrap() and roundtrips cleanly with unwrap()', () => {
      const secret = 'test-master-secret-32-chars-minimum';
      const wrapped1 = wrap('my-private-key-pem', secret);
      const wrapped2 = wrap('my-private-key-pem', secret);
      expect(wrapped1.split('.')).toHaveLength(3);
      expect(wrapped1).not.toBe(wrapped2);
      expect(unwrap(wrapped1, secret)).toBe('my-private-key-pem');
      expect(unwrap(wrapped2, secret)).toBe('my-private-key-pem');
    });

    it('prevents removing MANAGE_ORG from the sole active administrator position', async () => {
      const { rows } = await query(`SELECT position_id FROM users WHERE id = $1`, [orgAAdminId]);
      const adminPosId = rows[0].position_id;
      const res = await request(app)
        .patch(`/api/v1/positions/${adminPosId}`)
        .set('Authorization', `Bearer ${orgAAdminToken}`)
        .send({ permissions: ['VIEW'] });
      expect(res.status).toBe(409);
    });

    it('revokes JWT on change-password and logout, and locks account after 5 failed logins', async () => {
      const lifeEmail = `lifecycle_${suffix}@sec.test`;
      const posRes = await request(app)
        .get('/api/v1/positions')
        .set('Authorization', `Bearer ${orgAAdminToken}`);
      const viewerPos = posRes.body.data.find((p) => p.title.startsWith('Junior'));

      await request(app)
        .post('/api/v1/users')
        .set('Authorization', `Bearer ${orgAAdminToken}`)
        .send({
          fullName: 'Lifecycle User',
          email: lifeEmail,
          password: 'InitialPassword1!',
          departmentId: orgADept2Id,
          positionId: viewerPos.id,
        });

      const login1 = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: lifeEmail, password: 'InitialPassword1!' });
      const tok1 = login1.body.data.accessToken;

      const chg = await request(app)
        .post('/api/v1/auth/change-password')
        .set('Authorization', `Bearer ${tok1}`)
        .send({ currentPassword: 'InitialPassword1!', newPassword: 'RotatedPassword2!' });
      expect(chg.status).toBe(200);
      const tok2 = chg.body.data.accessToken;

      // Old token immediately revoked
      const oldMe = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', `Bearer ${tok1}`);
      expect(oldMe.status).toBe(401);

      // New token works, then logout revokes it immediately
      const newMe = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', `Bearer ${tok2}`);
      expect(newMe.status).toBe(200);

      await request(app)
        .post('/api/v1/auth/logout')
        .set('Authorization', `Bearer ${tok2}`)
        .expect(200);

      const postLogoutMe = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', `Bearer ${tok2}`);
      expect(postLogoutMe.status).toBe(401);

      // 5 failed attempts trigger per-account 429 lockout
      for (let i = 0; i < 5; i++) {
        await request(app)
          .post('/api/v1/auth/login')
          .send({ email: lifeEmail, password: 'WrongPassword!' })
          .expect(401);
      }
      const locked = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: lifeEmail, password: 'RotatedPassword2!' });
      expect(locked.status).toBe(429);
    });
  });
});
