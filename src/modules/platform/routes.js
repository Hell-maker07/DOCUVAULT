import { Router } from 'express';
import { asyncHandler } from '../../utils/asyncHandler.js';
import { validate } from '../../middlewares/validate.js';
import { authRateLimiter } from '../../middlewares/rateLimit.js';
import { authenticatePlatformAdmin, requirePlatformRole } from '../../middlewares/platformAuth.js';
import {
  platformLoginSchema,
  updateOrgStatusSchema,
  updateOrgMetadataSchema,
  createBroadcastSchema,
} from './schema.js';
import {
  loginHandler,
  meHandler,
  overviewHandler,
  listOrgsHandler,
  getOrgHandler,
  updateOrgStatusHandler,
  updateOrgMetadataHandler,
  getAuditLogsHandler,
  createBroadcastHandler,
  getBroadcastsHandler,
  dismissBroadcastHandler,
  getConfigHandler,
} from './controller.js';

const router = Router();

// 1. Authentication Gateway (Public)
router.post(
  '/auth/login',
  authRateLimiter,
  validate(platformLoginSchema),
  asyncHandler(loginHandler),
);

// 2. Active Broadcast Notices (Public read for tenant banner integration)
router.get('/broadcast/active', asyncHandler(getBroadcastsHandler));

// 3. Protected Platform Super-Admin Endpoints
router.use(authenticatePlatformAdmin);

router.get('/auth/me', asyncHandler(meHandler));
router.get('/overview', asyncHandler(overviewHandler));
router.get('/config', asyncHandler(getConfigHandler));

// Tenancy Management
router.get('/organizations', asyncHandler(listOrgsHandler));
router.get('/organizations/:id', asyncHandler(getOrgHandler));
router.patch(
  '/organizations/:id/status',
  requirePlatformRole('SUPER_ADMIN'),
  validate(updateOrgStatusSchema),
  asyncHandler(updateOrgStatusHandler),
);
router.patch(
  '/organizations/:id',
  requirePlatformRole('SUPER_ADMIN'),
  validate(updateOrgMetadataSchema),
  asyncHandler(updateOrgMetadataHandler),
);

// Platform Security & Audit
router.get('/audit', asyncHandler(getAuditLogsHandler));

// Broadcast Notices Management
router.get('/broadcast', asyncHandler(getBroadcastsHandler));
router.post(
  '/broadcast',
  requirePlatformRole('SUPER_ADMIN'),
  validate(createBroadcastSchema),
  asyncHandler(createBroadcastHandler),
);
router.delete(
  '/broadcast/:id',
  requirePlatformRole('SUPER_ADMIN'),
  asyncHandler(dismissBroadcastHandler),
);

export default router;
