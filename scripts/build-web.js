#!/usr/bin/env node
import { cp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');
const publicDir = path.join(rootDir, 'public');
const distDir = path.join(rootDir, 'dist');

const RESERVED_PORTAL_PATHS = new Set([
  '',
  '/',
  '/index.html',
  '/toast.js',
  '/runtime-config.js',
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
]);

function resolveApiBaseUrl() {
  const raw = (
    process.env.API_BASE_URL ||
    process.env.PUBLIC_API_BASE_URL ||
    process.env.VITE_API_BASE_URL ||
    process.env.NEXT_PUBLIC_API_BASE_URL ||
    ''
  ).trim();
  return raw.replace(/\/+$/, '');
}

function resolveSuperAdminSlug() {
  const raw = (process.env.SUPER_ADMIN_PATH || '').trim();
  if (!raw) return null;
  const normalized = `/${raw.replace(/^\/+|\/+$/g, '')}`;
  if (RESERVED_PORTAL_PATHS.has(normalized) || normalized.startsWith('/api/')) {
    throw new Error(`Invalid or reserved SUPER_ADMIN_PATH: ${normalized}`);
  }
  return normalized.slice(1);
}

async function buildWeb() {
  const apiBase = resolveApiBaseUrl();
  const isHostedBuild = process.env.VERCEL === '1' || process.env.NODE_ENV === 'production';
  const superAdminSlug = resolveSuperAdminSlug();

  await rm(distDir, { recursive: true, force: true });
  await mkdir(distDir, { recursive: true });
  await cp(publicDir, distDir, { recursive: true });

  const runtimeTemplate = await readFile(path.join(publicDir, 'runtime-config.js'), 'utf8');
  const runtimeScript = `/* Generated at build time by scripts/build-web.js */\nwindow.__DOCUVAULT_API_BASE__ = ${JSON.stringify(apiBase)};\n${runtimeTemplate}`;
  await writeFile(path.join(distDir, 'runtime-config.js'), runtimeScript, 'utf8');

  const superAdminSource = path.join(distDir, 'super-admin.html');
  if (superAdminSlug) {
    const targetDir = path.join(distDir, superAdminSlug);
    await mkdir(targetDir, { recursive: true });
    await cp(superAdminSource, path.join(targetDir, 'index.html'));
    await rm(superAdminSource, { force: true });
    console.log(`Built dist/ with Super Admin portal mounted at /${superAdminSlug}`);
  } else if (isHostedBuild) {
    await rm(superAdminSource, { force: true });
    console.log('Built dist/ with Super Admin portal hidden (SUPER_ADMIN_PATH not set)');
  } else {
    console.log('Built dist/ (local mode)');
  }

  console.log(`API base configured: ${apiBase || '(same-origin /api)'}`);
}

buildWeb().catch((err) => {
  console.error(err.message);
  process.exit(1);
});
