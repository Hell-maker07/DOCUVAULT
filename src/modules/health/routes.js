import { Router } from 'express';
import { ok } from '../../utils/response.js';
import { query } from '../../config/db.js';

const router = Router();

// Liveness only: deliberately never touches the database.
router.get('/', (_req, res) =>
  ok(res, { status: 'up', uptime: process.uptime() }, 'DocuVault API is healthy'),
);

// Readiness: verifies database connectivity before serving traffic.
router.get('/ready', async (_req, res) => {
  try {
    await query('SELECT 1');
    return ok(res, { status: 'ready', db: 'connected' }, 'DocuVault API is ready');
  } catch {
    return res.status(503).json({
      success: false,
      error: { code: 'SERVICE_UNAVAILABLE', message: 'Database unavailable', details: [] },
    });
  }
});

export default router;
