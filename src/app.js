import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import path from 'path';
import { fileURLToPath } from 'url';
import healthRoutes from './modules/health/routes.js';
import orgsRoutes from './modules/orgs/routes.js';
import authRoutes from './modules/auth/routes.js';
import usersRoutes from './modules/users/routes.js';
import departmentsRoutes from './modules/departments/routes.js';
import positionsRoutes from './modules/positions/routes.js';
import auditRoutes from './modules/audit/routes.js';
import signaturesRoutes from './modules/signatures/routes.js';
import workspacesRoutes from './modules/workspaces/routes.js';
import documentsRoutes from './modules/documents/routes.js';
import documentTypesRoutes from './modules/documents/documentTypesRoutes.js';
import platformRoutes from './modules/platform/routes.js';
import { notFound, errorHandler } from './middlewares/error.js';
import { apiRateLimiter } from './middlewares/rateLimit.js';
import { requireTenantPageAuth } from './middlewares/pageAuth.js';
import { clearTenantSessionCookie } from './utils/cookies.js';
import { config } from './config/env.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const publicDir = path.resolve(__dirname, '../public');

const RESERVED_PORTAL_PATHS = new Set([
  '/',
  '/index.html',
  '/toast.js',
  '/login',
  '/login.html',
  '/register',
  '/register.html',
  '/home',
  '/home.html',
  '/vault',
  '/dashboard',
  '/dashboard.html',
  '/admin',
  '/super-admin',
  '/superadmin',
  '/platform',
  '/super-admin.html',
  '/api',
  '/api/v1',
]);

function resolveSuperAdminPortalPath() {
  const raw = (process.env.SUPER_ADMIN_PATH ?? config.SUPER_ADMIN_PATH ?? '').trim();
  if (!raw) return null;
  const normalized = (raw.startsWith('/') ? raw : `/${raw}`).replace(/\/+$/, '');
  if (!normalized || normalized.startsWith('/api/') || RESERVED_PORTAL_PATHS.has(normalized)) {
    console.error('[DocuVault] Ignoring invalid or reserved SUPER_ADMIN_PATH value');
    return null;
  }
  return normalized;
}

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.TRUST_PROXY);
  const frameAncestors =
    config.NODE_ENV === 'production' ? ["'self'"] : ["'self'", 'vscode-webview:'];
  const rawCors = (process.env.CORS_ORIGIN ?? config.CORS_ORIGIN ?? '').trim();
  const frontendUrl = (process.env.FRONTEND_URL ?? config.FRONTEND_URL ?? '')
    .trim()
    .replace(/\/+$/, '');
  const allowedOriginSet = new Set(
    rawCors
      .split(',')
      .map((s) => s.trim().replace(/\/+$/, ''))
      .filter(Boolean),
  );
  if (frontendUrl) allowedOriginSet.add(frontendUrl);
  const corsOrigins = allowedOriginSet.size > 0 ? [...allowedOriginSet] : null;

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'", "'unsafe-inline'", "'unsafe-eval'", 'https://cdn.tailwindcss.com'],
          scriptSrcAttr: ["'unsafe-inline'"],
          styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
          fontSrc: ["'self'", 'https://fonts.gstatic.com'],
          imgSrc: ["'self'", 'data:', 'blob:'],
          connectSrc: ["'self'"],
          frameAncestors,
          upgradeInsecureRequests: config.NODE_ENV === 'production' ? [] : null,
        },
      },
      hsts: config.NODE_ENV === 'production',
      frameguard: { action: 'sameorigin' },
    }),
  );
  app.use(
    cors({
      origin: corsOrigins ?? (config.NODE_ENV === 'production' ? false : true),
      credentials: true,
      exposedHeaders: ['X-DocuVault-Integrity', 'X-DocuVault-SHA256', 'Content-Disposition'],
    }),
  );
  app.use(express.json({ limit: '100kb' }));
  app.use('/api/', apiRateLimiter);

  const sendLoginPage = (req, res) => {
    const reason = typeof req.query.reason === 'string' ? req.query.reason : '';
    if (reason === 'session_expired' || reason === 'logout') {
      clearTenantSessionCookie(req, res);
    }
    return res.sendFile(path.join(publicDir, 'login.html'));
  };

  app.get('/login', sendLoginPage);
  app.get('/login.html', sendLoginPage);
  app.get('/register', (_req, res) => res.sendFile(path.join(publicDir, 'register.html')));
  app.get('/register.html', (_req, res) => res.sendFile(path.join(publicDir, 'register.html')));

  // Protected tenant web pages (enforced server-side via HttpOnly session cookie before static serving)
  app.get(
    ['/dashboard', '/dashboard.html', '/admin'],
    requireTenantPageAuth({ requireManageOrg: true }),
    (_req, res) => res.sendFile(path.join(publicDir, 'dashboard.html')),
  );
  app.get(['/home', '/home.html', '/vault'], requireTenantPageAuth(), (_req, res) =>
    res.sendFile(path.join(publicDir, 'home.html')),
  );

  // Super Admin portal routing: never publicly guessable in production or when SUPER_ADMIN_PATH is configured
  const isProd = (process.env.NODE_ENV ?? config.NODE_ENV) === 'production';
  const customSuperAdminPath = resolveSuperAdminPortalPath();
  app.get('/super-admin.html', notFound);
  if (customSuperAdminPath) {
    app.get(['/super-admin', '/superadmin', '/platform'], notFound);
    app.get(customSuperAdminPath, (_req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      return res.sendFile(path.join(publicDir, 'super-admin.html'));
    });
  } else if (isProd) {
    app.get(['/super-admin', '/superadmin', '/platform'], notFound);
  } else {
    const sendSuperAdminPage = (_req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      return res.sendFile(path.join(publicDir, 'super-admin.html'));
    };
    app.get('/super-admin', sendSuperAdminPage);
    app.get('/superadmin', sendSuperAdminPage);
    app.get('/platform', sendSuperAdminPage);
  }

  app.use(express.static(publicDir));

  app.use('/api/v1/health', healthRoutes);
  app.use('/api/v1/orgs', orgsRoutes);
  app.use('/api/v1/auth', authRoutes);
  app.use('/api/v1/users', usersRoutes);
  app.use('/api/v1/departments', departmentsRoutes);
  app.use('/api/v1/positions', positionsRoutes);
  app.use('/api/v1/audit', auditRoutes);
  app.use('/api/v1/workspaces', workspacesRoutes);
  app.use('/api/v1/documents', documentsRoutes);
  app.use('/api/v1/document-types', documentTypesRoutes);
  app.use('/api/v1/platform', platformRoutes);
  app.use('/api/v1', signaturesRoutes);

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
