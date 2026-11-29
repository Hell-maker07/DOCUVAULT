import dns from 'node:dns';
import pg from 'pg';
import { config } from './env.js';

// Robust DNS fallback for environments where local/cellular DNS refuses cloud hostnames
const origLookup = dns.lookup;
const resolver = new dns.promises.Resolver();
try {
  resolver.setServers(['8.8.8.8', '1.1.1.1']);
} catch {
  // Ignore if custom nameservers cannot be set
}

dns.lookup = function (hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  origLookup(hostname, options, (err, address, family) => {
    if (!err) return callback(null, address, family);
    resolver
      .resolve4(hostname)
      .then((addrs) => {
        if (options && options.all) {
          callback(
            null,
            addrs.map((a) => ({ address: a, family: 4 })),
          );
        } else {
          callback(null, addrs[0], 4);
        }
      })
      .catch(() => callback(err, address, family));
  });
};

let pool;

/** Lazily created shared pool so importing the app never requires a database (e.g. /health). */
export function getPool() {
  if (!pool) {
    if (!config.databaseUrl) throw new Error('Database URL is not configured');
    pool = new pg.Pool({
      connectionString: config.databaseUrl,
      max: 10,
      idleTimeoutMillis: 30_000,
    });
    pool.on('error', (err) => {
      // Prevent unhandled error events on idle clients when remote DB terminates them
      console.warn('Notice: idle database connection reset by server:', err.message);
    });
  }
  return pool;
}

export const query = (text, params) => getPool().query(text, params);

/** Runs fn(client) inside one transaction; commits on success, rolls back on any error. */
export async function withTransaction(fn) {
  const client = await getPool().connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

export async function closePool() {
  if (pool) await pool.end();
  pool = undefined;
}
