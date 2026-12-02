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
  changePlatformPasswordSchema,
  createOperatorSchema,
  updateOperatorSchema,
} from './schema.js';
import {
  loginHandler,
  meHandler,
  changePasswordHandler,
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
  listOperatorsHandler,
  createOperatorHandler,
  updateOperatorHandler,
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
router.post(
  '/auth/change-password',
  validate(changePlatformPasswordSchema),
  asyncHandler(changePasswordHandler),
);
router.get('/overview', asyncHandler(overviewHandler));
router.get('/config', asyncHandler(getConfigHandler));

// Operator Access Management
router.get('/operators', requirePlatformRole('SUPER_ADMIN'), asyncHandler(listOperatorsHandler));
router.post(
  '/operators',
  requirePlatformRole('SUPER_ADMIN'),
  validate(createOperatorSchema),
  asyncHandler(createOperatorHandler),
);
router.patch(
  '/operators/:id',
  requirePlatformRole('SUPER_ADMIN'),
  validate(updateOperatorSchema),
  asyncHandler(updateOperatorHandler),
);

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
