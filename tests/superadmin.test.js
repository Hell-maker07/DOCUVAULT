import request from 'supertest';
import { createApp } from '../src/app.js';
import { closePool } from '../src/config/db.js';

describe('Step 11: Platform Super Admin Dashboard & Governance', () => {
  let app;
  let superAdminToken;
  let tenantAdminToken;
  let tenantEmployeeToken;
  let testOrgId;
  let testDeptId;
  let testPosId;

  const testSuffix = Date.now().toString();
  const testOrgName = `SuperAdmin Test Enclave ${testSuffix}`;
  const tenantAdminEmail = `tenant_admin_${testSuffix}@enclave.test`;
  const tenantEmployeeEmail = `tenant_emp_${testSuffix}@enclave.test`;
  const superAdminEmail = 'superadmin@docuvault.platform';
  const superAdminPassword = 'SuperAdminPass123!';

  beforeAll(async () => {
    app = createApp();

    // 1. Authenticate as Root Platform Super Admin
    const saLoginRes = await request(app).post('/api/v1/platform/auth/login').send({
      email: superAdminEmail,
      password: superAdminPassword,
    });
    expect(saLoginRes.status).toBe(200);
    expect(saLoginRes.body.success).toBe(true);
    superAdminToken = saLoginRes.body.data.accessToken;

    // 2. Register a standard Tenant Organisation
    const orgRes = await request(app).post('/api/v1/orgs').send({
      name: testOrgName,
      orgType: 'CORPORATE',
      department: 'Compliance Office',
      departmentCode: 'COMP',
      adminName: 'Chief Officer',
      email: tenantAdminEmail,
      password: 'StrongTenantPass123!',
    });
    expect(orgRes.status).toBe(201);
    tenantAdminToken = orgRes.body.data.accessToken;

    const meRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${tenantAdminToken}`);
    testOrgId = meRes.body.data.organization.id;
    testDeptId = meRes.body.data.department.id;

    // 3. Create normal employee in tenant
    const posRes = await request(app)
      .post('/api/v1/positions')
      .set('Authorization', `Bearer ${tenantAdminToken}`)
      .send({
        title: `Auditor ${testSuffix}`,
        clearanceLevel: 2,
        deptScope: 'OWN_DEPT',
        permissions: ['VIEW', 'UPLOAD'],
      });
    expect(posRes.status).toBe(201);
    testPosId = posRes.body.data.id;

    const userRes = await request(app)
      .post('/api/v1/users')
      .set('Authorization', `Bearer ${tenantAdminToken}`)
      .send({
        fullName: 'Enclave Employee',
        email: tenantEmployeeEmail,
        password: 'EmployeePass123!',
        departmentId: testDeptId,
        positionId: testPosId,
      });
    expect(userRes.status).toBe(201);

    const empLoginRes = await request(app).post('/api/v1/auth/login').send({
      email: tenantEmployeeEmail,
      password: 'EmployeePass123!',
    });
    expect(empLoginRes.status).toBe(200);
    tenantEmployeeToken = empLoginRes.body.data.accessToken;
  });

  afterAll(async () => {
    await closePool();
  });

  describe('1. Platform Super Admin Gateway & Authentication Isolation', () => {
    it('authenticates with valid root superadmin credentials', async () => {
      const res = await request(app).post('/api/v1/platform/auth/login').send({
        email: superAdminEmail,
        password: superAdminPassword,
      });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.accessToken).toBeDefined();
      expect(res.body.data.admin.email).toBe(superAdminEmail);
      expect(res.body.data.admin.role).toBe('SUPER_ADMIN');
    });

    it('rejects incorrect password with 401 UNAUTHENTICATED', async () => {
      const res = await request(app).post('/api/v1/platform/auth/login').send({
        email: superAdminEmail,
        password: 'WrongPassword999!',
      });

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('UNAUTHENTICATED');
    });

    it('rejects unauthenticated request to /api/v1/platform/auth/me with 401', async () => {
      const res = await request(app).get('/api/v1/platform/auth/me');
      expect(res.status).toBe(401);
    });

    it('strictly isolates boundaries: rejects standard tenant token on platform routes with 403 FORBIDDEN', async () => {
      const res = await request(app)
        .get('/api/v1/platform/auth/me')
        .set('Authorization', `Bearer ${tenantAdminToken}`);

      expect(res.status).toBe(403);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('FORBIDDEN');
      expect(res.body.error.message).toMatch(/invalid credential scope/i);
    });

    it('cross-boundary guardrail: platform superadmin token cannot access tenant document endpoints', async () => {
      const res = await request(app)
        .get('/api/v1/documents')
        .set('Authorization', `Bearer ${superAdminToken}`);

      expect(res.status).toBe(401);
    });
  });

  describe('2. Tenancy Registry & Lifecycle Controls', () => {
    it('GET /api/v1/platform/organizations: returns paginated list of registered tenants', async () => {
      const res = await request(app)
        .get('/api/v1/platform/organizations')
        .set('Authorization', `Bearer ${superAdminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(Array.isArray(res.body.data.items)).toBe(true);
      expect(res.body.data.total).toBeGreaterThanOrEqual(1);

      const found = res.body.data.items.find((o) => o.id === testOrgId);
      expect(found).toBeDefined();
      expect(found.name).toBe(testOrgName);
      expect(found.status).toBe('ACTIVE');
      expect(found.userCount).toBeGreaterThanOrEqual(2);
    });

    it('GET /api/v1/platform/organizations/:id: returns comprehensive tenant enclave inspector data', async () => {
      const res = await request(app)
        .get(`/api/v1/platform/organizations/${testOrgId}`)
        .set('Authorization', `Bearer ${superAdminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.name).toBe(testOrgName);
      expect(Array.isArray(res.body.data.departments)).toBe(true);
      expect(Array.isArray(res.body.data.positions)).toBe(true);
      expect(res.body.data.storageMetrics).toBeDefined();
    });

    it('PATCH /api/v1/platform/organizations/:id/status: suspends an organisation and immediately blocks tenant user access', async () => {
      // 1. Suspend organisation
      const suspendRes = await request(app)
        .patch(`/api/v1/platform/organizations/${testOrgId}/status`)
        .set('Authorization', `Bearer ${superAdminToken}`)
        .send({
          status: 'SUSPENDED',
          reason: 'Regulatory compliance audit in progress',
        });

      expect(suspendRes.status).toBe(200);
      expect(suspendRes.body.data.status).toBe('SUSPENDED');

      // 2. Attempt login by employee in suspended organisation -> BLOCKED with 403
      const loginAttempt = await request(app).post('/api/v1/auth/login').send({
        email: tenantEmployeeEmail,
        password: 'EmployeePass123!',
      });

      expect(loginAttempt.status).toBe(403);
      expect(loginAttempt.body.error.code).toBe('TENANT_SUSPENDED');

      // 3. Attempt API request with existing valid JWT -> BLOCKED with 403
      const apiAttempt = await request(app)
        .get('/api/v1/documents')
        .set('Authorization', `Bearer ${tenantEmployeeToken}`);

      expect(apiAttempt.status).toBe(403);
      expect(apiAttempt.body.error.code).toBe('TENANT_SUSPENDED');
    });

    it('PATCH /api/v1/platform/organizations/:id/status: reactivates organisation and restores tenant access', async () => {
      // 1. Reactivate organisation
      const reactivateRes = await request(app)
        .patch(`/api/v1/platform/organizations/${testOrgId}/status`)
        .set('Authorization', `Bearer ${superAdminToken}`)
        .send({
          status: 'ACTIVE',
          reason: 'Audit resolved cleanly',
        });

      expect(reactivateRes.status).toBe(200);
      expect(reactivateRes.body.data.status).toBe('ACTIVE');

      // 2. Tenant employee login succeeds again
      const loginAgain = await request(app).post('/api/v1/auth/login').send({
        email: tenantEmployeeEmail,
        password: 'EmployeePass123!',
      });

      expect(loginAgain.status).toBe(200);
      expect(loginAgain.body.data.accessToken).toBeDefined();

      // 3. Existing token works again
      const apiAgain = await request(app)
        .get('/api/v1/documents')
        .set('Authorization', `Bearer ${tenantEmployeeToken}`);

      expect(apiAgain.status).toBe(200);
    });

    it('PATCH /api/v1/platform/organizations/:id: updates organisation metadata', async () => {
      const updatedName = `${testOrgName} (Updated)`;
      const res = await request(app)
        .patch(`/api/v1/platform/organizations/${testOrgId}`)
        .set('Authorization', `Bearer ${superAdminToken}`)
        .send({
          name: updatedName,
          orgType: 'GOVERNMENT',
        });

      expect(res.status).toBe(200);
      expect(res.body.data.name).toBe(updatedName);
      expect(res.body.data.orgType).toBe('GOVERNMENT');
    });
  });

  describe('3. Platform Overview & System Configuration', () => {
    it('GET /api/v1/platform/overview: returns global infrastructure and tenancy telemetry', async () => {
      const res = await request(app)
        .get('/api/v1/platform/overview')
        .set('Authorization', `Bearer ${superAdminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.tenancy).toBeDefined();
      expect(res.body.data.tenancy.total).toBeGreaterThanOrEqual(1);
      expect(res.body.data.users.total).toBeGreaterThanOrEqual(2);
      expect(res.body.data.platform.environment).toBeDefined();
    });

    it('GET /api/v1/platform/config: returns runtime platform configuration without sensitive secrets', async () => {
      const res = await request(app)
        .get('/api/v1/platform/config')
        .set('Authorization', `Bearer ${superAdminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.data.storage).toBeDefined();
      expect(res.body.data.security.signatureAlgorithm).toMatch(/Ed25519/);
      expect(res.body.data.security.hashAlgorithm).toMatch(/SHA-256/);
    });
  });

  describe('4. Platform Security Audit Ledger', () => {
    it('GET /api/v1/platform/audit: records and retrieves operator actions', async () => {
      const res = await request(app)
        .get('/api/v1/platform/audit')
        .set('Authorization', `Bearer ${superAdminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(Array.isArray(res.body.data.items)).toBe(true);
      expect(res.body.data.total).toBeGreaterThanOrEqual(1);

      // Verify that the login and status updates we executed above were logged
      const actions = res.body.data.items.map((i) => i.action);
      expect(actions).toContain('ADMIN_LOGIN');
      expect(actions).toContain('ORG_SUSPENDED');
      expect(actions).toContain('ORG_ACTIVE');
    });
  });

  describe('5. Platform Broadcast Notices', () => {
    let noticeId;

    it('POST /api/v1/platform/broadcast: publishes a system advisory', async () => {
      const res = await request(app)
        .post('/api/v1/platform/broadcast')
        .set('Authorization', `Bearer ${superAdminToken}`)
        .send({
          title: 'Infrastructure Maintenance Notice',
          message: 'Scheduled Neon database maintenance between 02:00 and 03:00 UTC.',
          severity: 'WARNING',
        });

      expect(res.status).toBe(201);
      expect(res.body.data.title).toBe('Infrastructure Maintenance Notice');
      expect(res.body.data.severity).toBe('WARNING');
      noticeId = res.body.data.id;
    });

    it('GET /api/v1/platform/broadcast/active: public endpoint returns active advisories for tenant banners', async () => {
      const res = await request(app).get('/api/v1/platform/broadcast/active?active=true');

      expect(res.status).toBe(200);
      expect(Array.isArray(res.body.data)).toBe(true);
      const found = res.body.data.find((n) => n.id === noticeId);
      expect(found).toBeDefined();
    });

    it('DELETE /api/v1/platform/broadcast/:id: dismisses advisory notice', async () => {
      const res = await request(app)
        .delete(`/api/v1/platform/broadcast/${noticeId}`)
        .set('Authorization', `Bearer ${superAdminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.data.isActive).toBe(false);
    });
  });

  describe('6. Standalone Web Portal Serving (/super-admin, /platform)', () => {
    it('serves super-admin.html with status 200 on /super-admin, /superadmin, and /platform', async () => {
      const endpoints = ['/super-admin', '/superadmin', '/platform'];
      for (const ep of endpoints) {
        const res = await request(app).get(ep);
        expect(res.status).toBe(200);
        expect(res.headers['content-type']).toMatch(/text\/html/);
        expect(res.text).toContain('DOCUVAULT // Platform Super Admin Console');
      }
    });

    it('super-admin.html contains complete platform command center UI architecture', async () => {
      const res = await request(app).get('/super-admin');
      const html = res.text;

      // Login Gateway View
      expect(html).toContain('id="login-gateway-view"');
      expect(html).toContain('id="superadmin-login-form"');
      expect(html).toContain('id="login-email"');
      expect(html).toContain('id="login-password"');

      // Platform Dashboard View & Navigation Tabs
      expect(html).toContain('id="platform-dashboard-view"');
      expect(html).toContain('id="tab-btn-overview"');
      expect(html).toContain('id="tab-btn-tenancies"');
      expect(html).toContain('id="tab-btn-broadcasts"');
      expect(html).toContain('id="tab-btn-audit"');
      expect(html).toContain('id="tab-btn-config"');

      // Tenancies Table & Modals
      expect(html).toContain('id="orgs-table-body"');
      expect(html).toContain('id="search-orgs-input"');
      expect(html).toContain('id="filter-org-status"');
      expect(html).toContain('id="modal-tenant-details"');
      expect(html).toContain('id="modal-lifecycle-confirm"');

      // Broadcast and Audit
      expect(html).toContain('id="broadcast-form"');
      expect(html).toContain('id="broadcasts-list"');
      expect(html).toContain('id="platform-audit-table-body"');
      expect(html).toContain('id="modal-edit-org"');
      expect(html).toContain('id="tab-btn-operators"');
      expect(html).toContain('id="change-password-form"');
      expect(html).toContain('id="audit-action-filter"');

      // Ensure no hardcoded password is leaked in client HTML
      expect(html).not.toContain('SuperAdminPass123!');
    });
  });

  describe('7. Platform Operator Management & Password Rotation', () => {
    let createdOpId;
    const opEmail = `operator_${testSuffix}@platform.test`;

    it('creates, lists, updates operators and verifies password rotation', async () => {
      const createRes = await request(app)
        .post('/api/v1/platform/operators')
        .set('Authorization', `Bearer ${superAdminToken}`)
        .send({
          fullName: 'Secondary Operator',
          email: opEmail,
          password: 'TempOpPassword1!',
          role: 'PLATFORM_AUDITOR',
        });
      expect(createRes.status).toBe(201);
      createdOpId = createRes.body.data.id;

      const listRes = await request(app)
        .get('/api/v1/platform/operators')
        .set('Authorization', `Bearer ${superAdminToken}`);
      expect(listRes.status).toBe(200);
      const foundOp = listRes.body.data.find((o) => o.id === createdOpId);
      expect(foundOp).toBeDefined();
      expect(foundOp.password_hash).toBeUndefined();

      // New operator logs in and changes own password
      const opLogin = await request(app).post('/api/v1/platform/auth/login').send({
        email: opEmail,
        password: 'TempOpPassword1!',
      });
      expect(opLogin.status).toBe(200);
      const opToken = opLogin.body.data.accessToken;

      const chPwd = await request(app)
        .post('/api/v1/platform/auth/change-password')
        .set('Authorization', `Bearer ${opToken}`)
        .send({
          currentPassword: 'TempOpPassword1!',
          newPassword: 'RotatedOpPassword2!',
        });
      expect(chPwd.status).toBe(200);

      // Verify old password rejected & new password accepted
      const oldTry = await request(app).post('/api/v1/platform/auth/login').send({
        email: opEmail,
        password: 'TempOpPassword1!',
      });
      expect(oldTry.status).toBe(401);

      const newTry = await request(app).post('/api/v1/platform/auth/login').send({
        email: opEmail,
        password: 'RotatedOpPassword2!',
      });
      expect(newTry.status).toBe(200);

      // Super Admin disables operator
      const disableRes = await request(app)
        .patch(`/api/v1/platform/operators/${createdOpId}`)
        .set('Authorization', `Bearer ${superAdminToken}`)
        .send({ isActive: false });
      expect(disableRes.status).toBe(200);
      expect(disableRes.body.data.isActive).toBe(false);

      // Search platform audit stream
      const auditSearch = await request(app)
        .get(`/api/v1/platform/audit?q=${encodeURIComponent(opEmail)}`)
        .set('Authorization', `Bearer ${superAdminToken}`);
      expect(auditSearch.status).toBe(200);
      expect(auditSearch.body.data.items.some((i) => i.action === 'OPERATOR_CREATED')).toBe(true);
    });
  });

  describe('8. Production & Private Portal Route Hardening', () => {
    const origNodeEnv = process.env.NODE_ENV;
    const origPortalPath = process.env.SUPER_ADMIN_PATH;

    afterEach(() => {
      process.env.NODE_ENV = origNodeEnv;
      if (origPortalPath === undefined) delete process.env.SUPER_ADMIN_PATH;
      else process.env.SUPER_ADMIN_PATH = origPortalPath;
    });

    it('returns 404 for /super-admin, /superadmin, /platform, and /super-admin.html when SUPER_ADMIN_PATH is configured', async () => {
      process.env.SUPER_ADMIN_PATH = '/vault-ops-secret-99';
      const hardenedApp = createApp();

      for (const publicGuess of ['/super-admin', '/superadmin', '/platform', '/super-admin.html']) {
        const res = await request(hardenedApp).get(publicGuess);
        expect(res.status).toBe(404);
      }

      const secretRes = await request(hardenedApp).get('/vault-ops-secret-99');
      expect(secretRes.status).toBe(200);
      expect(secretRes.text).toContain('DOCUVAULT // Platform Super Admin Console');
    });

    it('fails closed (404 on /super-admin, /superadmin, /platform) in production if SUPER_ADMIN_PATH is unset', async () => {
      process.env.NODE_ENV = 'production';
      delete process.env.SUPER_ADMIN_PATH;
      const prodApp = createApp();

      for (const guess of ['/super-admin', '/superadmin', '/platform', '/super-admin.html']) {
        const res = await request(prodApp).get(guess);
        expect(res.status).toBe(404);
      }
    });
  });
});
