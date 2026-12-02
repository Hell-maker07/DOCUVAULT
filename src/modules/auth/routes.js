import { Router } from 'express';
import { asyncHandler } from '../../utils/asyncHandler.js';
import { validate } from '../../middlewares/validate.js';
import { authRateLimiter } from '../../middlewares/rateLimit.js';
import { authenticate } from '../../middlewares/auth.js';
import { loginSchema, changePasswordSchema } from './schema.js';
import {
  loginHandler,
  meHandler,
  logoutHandler,
  changePasswordHandler,
  oauthProvidersHandler,
  googleOAuthStartHandler,
  googleOAuthCallbackHandler,
  oauthSessionHandler,
} from './controller.js';

const router = Router();

router.post('/login', authRateLimiter, validate(loginSchema), asyncHandler(loginHandler));
router.get('/oauth/providers', asyncHandler(oauthProvidersHandler));
router.post('/oauth/session', asyncHandler(oauthSessionHandler));
router.get('/google', googleOAuthStartHandler);
router.get('/google/callback', asyncHandler(googleOAuthCallbackHandler));

router.get('/me', authenticate, asyncHandler(meHandler));
router.post('/logout', authenticate, asyncHandler(logoutHandler));
router.post(
  '/change-password',
  authenticate,
  validate(changePasswordSchema),
  asyncHandler(changePasswordHandler),
);

export default router;
