import request from 'supertest';
import { createApp } from '../src/app.js';
import { closePool } from '../src/config/db.js';

describe('Step 10: Vault UI, Document Upload Form & Audit Log Viewer (Sakshi)', () => {
  let app;
  let adminToken;
  let adminCookie;
  let employeeToken;
  let deptId;
  let posStaffId;
  let testWorkspaceId;
  let testDocTypeId;
  let testDocId;

  const testSuffix = Date.now().toString();
  const orgName = `Vault UI Org ${testSuffix}`;
  const adminEmail = `admin_vault_ui_${testSuffix}@vault.test`;
  const staffEmail = `staff_vault_ui_${testSuffix}@vault.test`;

  beforeAll(async () => {
    app = createApp();

    // 1. Register Organisation
    const resOrg = await request(app).post('/api/v1/orgs').send({
      name: orgName,
      orgType: 'GOVERNMENT',
      department: 'Cyber Operations',
      departmentCode: 'CYBER',
      adminName: 'Chief Security Officer',
      email: adminEmail,
      password: 'StrongAdminPassword123!',
    });
    expect(resOrg.status).toBe(201);
    adminToken = resOrg.body.data.accessToken;
    adminCookie = resOrg.headers['set-cookie'];

    const meRes = await request(app)
      .get('/api/v1/auth/me')
      .set('Authorization', `Bearer ${adminToken}`);
    deptId = meRes.body.data.department.id;

    // 2. Create staff position with VIEW and UPLOAD (clearance 2)
    const posRes = await request(app)
      .post('/api/v1/positions')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        title: `Security Analyst ${testSuffix}`,
        clearanceLevel: 2,
        deptScope: 'ORG',
        permissions: ['VIEW', 'UPLOAD', 'EDIT'],
      });
    expect(posRes.status).toBe(201);
    posStaffId = posRes.body.data.id;

    // 3. Create staff user
    const userRes = await request(app)
      .post('/api/v1/users')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        fullName: 'Sam Security',
        email: staffEmail,
        password: 'StaffPassword123!',
        departmentId: deptId,
        positionId: posStaffId,
      });
    expect(userRes.status).toBe(201);

    // 4. Login as staff user
    const loginRes = await request(app).post('/api/v1/auth/login').send({
      email: staffEmail,
      password: 'StaffPassword123!',
    });
    expect(loginRes.status).toBe(200);
    employeeToken = loginRes.body.data.accessToken;

    // 5. Create a test workspace
    const wsRes = await request(app)
      .post('/api/v1/workspaces')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        name: `Cyber Vault ${testSuffix}`,
        departmentId: deptId,
        description: 'Cyber Operations Enclave',
      });
    expect(wsRes.status).toBe(201);
    testWorkspaceId = wsRes.body.data.id;

    // 6. Create a Document Type
    const dtRes = await request(app)
      .post('/api/v1/document-types')
      .set('Authorization', `Bearer ${adminToken}`)
      .send({
        name: 'Technical Report',
      });
    expect(dtRes.status).toBe(201);
    testDocTypeId = dtRes.body.data.id;

    // 7. Upload a test document into workspace
    const uploadRes = await request(app)
      .post(`/api/v1/workspaces/${testWorkspaceId}/documents`)
      .set('Authorization', `Bearer ${adminToken}`)
      .field('title', 'Intelligence Threat Analysis')
      .field('classification', 2)
      .field('typeId', testDocTypeId)
      .field('description', 'Top tier classified malware telemetry')
      .attach('file', Buffer.from('CONFIDENTIAL TELEMETRY DATA'), 'threat_analysis.pdf');
    expect(uploadRes.status).toBe(201);
    testDocId = uploadRes.body.data.documentId;
  });

  afterAll(async () => {
    await closePool();
  });

  describe('Vault UI Web Client Structure (public/home.html)', () => {
    it('serves home.html with status 200 on /home and /vault endpoints when signed in', async () => {
      const resHome = await request(app).get('/home').set('Cookie', adminCookie);
      expect(resHome.status).toBe(200);
      expect(resHome.headers['content-type']).toMatch(/text\/html/);

      const resVault = await request(app).get('/vault').set('Cookie', adminCookie);
      expect(resVault.status).toBe(200);
      expect(resVault.headers['content-type']).toMatch(/text\/html/);
    });

    it('contains all Step 10 core Vault UI components and layout containers', async () => {
      const res = await request(app).get('/home.html').set('Cookie', adminCookie);
      const html = res.text;

      // Vault Explorer & Document Grid
      expect(html).toContain('id="vault-document-grid"');
      expect(html).toContain('id="vault-search-input"');
      expect(html).toContain('id="workspace-filter-select"');

      // Upload Modal & Dropzone Form
      expect(html).toContain('id="document-upload-modal"');
      expect(html).toContain('id="document-upload-dropzone"');
      expect(html).toContain('id="file-upload-input"');
      expect(html).toContain('id="upload-title-input"');
      expect(html).toContain('id="upload-workspace-select"');
      expect(html).toContain('id="upload-doc-type-select"');
      expect(html).toContain('id="upload-classification-select"');

      // Document Details & Version History Drawer
      expect(html).toContain('id="document-details-modal"');
      expect(html).toContain('id="modal-doc-title"');
      expect(html).toContain('id="modal-versions-list"');
      expect(html).toContain('id="new-version-container"');
      expect(html).toContain('id="new-version-file"');
      expect(html).toContain('id="modal-verify-btn"');

      // Audit Log Viewer & Chain Verifier
      expect(html).toContain('id="audit-log-viewer"');
      expect(html).toContain('id="audit-table-body"');
      expect(html).toContain('id="batch-verify-modal"');
    });

    it('implements official brand color palette in Tailwind styling', async () => {
      const res = await request(app).get('/home.html').set('Cookie', adminCookie);
      const html = res.text;

      expect(html).toContain('#B59778'); // Soft Fawn
      expect(html).toContain('#1E2952'); // Space Indigo
      expect(html).toContain('#2E5090'); // Dusk Blue
      expect(html).toContain('#FAF8F5'); // Warm BG
      expect(html).toContain('#E4D9CF'); // Warm Border
      expect(html).toContain('#E5DFD7'); // Warm Border (alt)
    });

    it('embeds client-side handlers for verified download, upload, and tamper detection', async () => {
      const res = await request(app).get('/home.html').set('Cookie', adminCookie);
      const html = res.text;

      // Core client JavaScript functions
      expect(html).toContain('downloadVersion');
      expect(html).toContain('X-DocuVault-Integrity');
      expect(html).toContain('X-DocuVault-SHA256');
      expect(html).toContain('INTEGRITY FAILURE');
      expect(html).toContain('signDocumentVersion');
      expect(html).toContain('verifyAuditChain');
      expect(html).toContain('verifyAllOrgFiles');
      expect(html).toContain('handleUploadSubmit');
      expect(html).toContain('handleUploadNewVersion');
    });
  });

  describe('Vault UI Backend Integration & API Verification', () => {
    it('GET /api/v1/documents returns documents list for the Vault grid', async () => {
      const res = await request(app)
        .get('/api/v1/documents')
        .set('Authorization', `Bearer ${employeeToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(Array.isArray(res.body.data.items)).toBe(true);
      expect(res.body.data.items.length).toBeGreaterThanOrEqual(1);

      const found = res.body.data.items.find((d) => d.id === testDocId);
      expect(found).toBeDefined();
      expect(found.title).toBe('Intelligence Threat Analysis');
      expect(found.classification).toBe(2);
    });

    it('GET /api/v1/documents/:id returns full version history and metadata for details modal', async () => {
      const res = await request(app)
        .get(`/api/v1/documents/${testDocId}`)
        .set('Authorization', `Bearer ${employeeToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.document.title).toBe('Intelligence Threat Analysis');
      expect(res.body.data.versions.length).toBeGreaterThanOrEqual(1);
      expect(res.body.data.versions[0].versionNo).toBe(1);
      expect(res.body.data.versions[0].sha256).toBeDefined();
    });

    it('GET /api/v1/documents/:id/versions/1/download returns verified file with headers', async () => {
      const res = await request(app)
        .get(`/api/v1/documents/${testDocId}/versions/1/download`)
        .set('Authorization', `Bearer ${employeeToken}`);

      expect(res.status).toBe(200);
      expect(res.headers['x-docuvault-integrity']).toBe('VERIFIED');
      expect(res.headers['x-docuvault-sha256']).toBeDefined();
      expect(res.text || res.body.toString()).toBe('CONFIDENTIAL TELEMETRY DATA');
    });

    it('POST /api/v1/documents/:id/versions creates version 2 with concurrency row lock', async () => {
      const res = await request(app)
        .post(`/api/v1/documents/${testDocId}/versions`)
        .set('Authorization', `Bearer ${employeeToken}`)
        .field('changeNote', 'Updated with threat vector telemetry')
        .attach('file', Buffer.from('CONFIDENTIAL TELEMETRY DATA V2'), 'threat_analysis_v2.pdf');

      expect(res.status).toBe(201);
      expect(res.body.success).toBe(true);
      expect(res.body.data.versionNo).toBe(2);
      expect(res.body.data.sha256).toBeDefined();
    });

    it('POST /api/v1/documents/:id/verify confirms clean integrity across all versions', async () => {
      const res = await request(app)
        .post(`/api/v1/documents/${testDocId}/verify`)
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.allVerified).toBe(true);
      expect(res.body.data.versions.length).toBe(2);
      expect(res.body.data.versions[0].status).toBe('VERIFIED');
      expect(res.body.data.versions[1].status).toBe('VERIFIED');
    });

    it('POST /api/v1/documents/:id/versions/1/sign records Ed25519 digital signature', async () => {
      const res = await request(app)
        .post(`/api/v1/documents/${testDocId}/versions/1/sign`)
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(201);
      expect(res.body.success).toBe(true);
      expect(res.body.data.signature).toBeDefined();
      expect(res.body.data.signatureId).toBeDefined();
    });

    it('GET /api/v1/audit returns sequential event log for Audit Log Viewer', async () => {
      const res = await request(app)
        .get('/api/v1/audit?pageSize=20')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(Array.isArray(res.body.data.items)).toBe(true);
      expect(res.body.data.items.length).toBeGreaterThanOrEqual(1);

      // Verify essential columns
      const firstLog = res.body.data.items[0];
      expect(firstLog.seq).toBeDefined();
      expect(firstLog.action).toBeDefined();
      expect(firstLog.outcome).toBeDefined();
      expect(firstLog.hash).toBeDefined();
    });

    it('GET /api/v1/audit/verify-chain verifies hash chain continuity', async () => {
      const res = await request(app)
        .get('/api/v1/audit/verify-chain')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.verified).toBe(true);
      expect(res.body.data.count).toBeGreaterThanOrEqual(1);
    });

    it('POST /api/v1/audit/verify-all runs batch file integrity check across organization', async () => {
      const res = await request(app)
        .post('/api/v1/audit/verify-all')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.allVerified).toBe(true);
      expect(res.body.data.tamperedCount).toBe(0);
      expect(res.body.data.totalChecked).toBeGreaterThanOrEqual(2);
    });
  });
});
