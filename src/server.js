import { createApp } from './app.js';
import { config } from './config/env.js';
import { closePool, query } from './config/db.js';
import { storage } from './storage/index.js';

async function verifyProductionDependencies() {
  if (config.NODE_ENV !== 'production') return;
  await query('SELECT 1');
  const probeKey = '.healthcheck/probe';
  await storage.put(probeKey, Buffer.from('ok'), 'text/plain');
  await storage.get(probeKey);
  await storage.delete(probeKey).catch(() => {});
}

await verifyProductionDependencies();

const server = createApp().listen(config.PORT, '0.0.0.0', () => {
  console.log(`DocuVault API listening on 0.0.0.0:${config.PORT} (${config.NODE_ENV})`);
});

let shuttingDown = false;
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`${signal} received, shutting down`);
  const force = setTimeout(() => {
    console.error('Forced shutdown after timeout');
    process.exit(1);
  }, 10_000);
  force.unref();

  server.close(async () => {
    await closePool();
    process.exit(0);
  });
  server.closeIdleConnections?.();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
