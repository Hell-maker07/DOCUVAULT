import 'dotenv/config';
import { z } from 'zod';

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().positive().default(3000),
  DATABASE_URL: z.string().url().optional(),
  DATABASE_URL_TEST: z.string().url().optional(),
  JWT_SECRET: z.string().min(16).default('docuvault-dev-jwt-secret-min-32-bytes-long'),
  KEY_ENC_SECRET: z.string().min(16).default('docuvault-dev-key-enc-secret-min-32-bytes'),

  // Step 4: Storage and Uploads
  STORAGE_DRIVER: z.enum(['local', 'swift', 'supabase', 's3']).default('local'),
  MAX_UPLOAD_MB: z.coerce.number().positive().default(20),
  STORAGE_LOCAL_DIR: z.string().default('.storage_vault'),

  // OpenStack Swift settings
  SWIFT_AUTH_URL: z.string().optional(),
  SWIFT_USERNAME: z.string().optional(),
  SWIFT_PASSWORD: z.string().optional(),
  SWIFT_PROJECT_NAME: z.string().optional(),
  SWIFT_PROJECT_DOMAIN_NAME: z.string().default('Default'),
  SWIFT_USER_DOMAIN_NAME: z.string().default('Default'),
  SWIFT_STORAGE_URL: z.string().optional(),
  SWIFT_AUTH_TOKEN: z.string().optional(),
  SWIFT_CONTAINER: z.string().default('docuvault'),

  // Step 11 / Operations & Security Hardening
  CORS_ORIGIN: z.string().optional(),
  TRUST_PROXY: z.coerce.number().int().min(0).default(1),
  SUPER_ADMIN_PATH: z.string().optional(),

  // Google OAuth 2.0 / OpenID Connect & Frontend origin
  GOOGLE_CLIENT_ID: z.string().optional(),
  GOOGLE_CLIENT_SECRET: z.string().optional(),
  GOOGLE_REDIRECT_URI: z.string().url().optional(),
  APP_BASE_URL: z.string().url().optional(),
  FRONTEND_URL: z.string().url().optional(),

  // Supabase Storage settings
  STORAGE_URL: z.string().optional(),
  STORAGE_KEY: z.string().optional(),
  STORAGE_BUCKET: z.string().default('docuvault'),

  // S3-compatible / Neon Object Storage settings
  AWS_ACCESS_KEY_ID: z.string().optional(),
  AWS_SECRET_ACCESS_KEY: z.string().optional(),
  AWS_ENDPOINT_URL_S3: z.string().optional(),
  AWS_REGION: z.string().default('us-east-1'),
});

const parsed = schema.safeParse(process.env);
if (!parsed.success) {
  // Fail fast at boot with a readable list; never print secret values.
  const issues = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
  throw new Error(`Invalid environment configuration -> ${issues}`);
}

const env = parsed.data;

// Tests must never touch the real database.
const databaseUrl = env.NODE_ENV === 'test' ? env.DATABASE_URL_TEST : env.DATABASE_URL;
if (
  env.NODE_ENV === 'test' &&
  env.DATABASE_URL_TEST &&
  env.DATABASE_URL_TEST === env.DATABASE_URL
) {
  throw new Error('DATABASE_URL_TEST must differ from DATABASE_URL');
}

if (env.NODE_ENV === 'production') {
  if (!process.env.JWT_SECRET) {
    throw new Error('JWT_SECRET must be explicitly set in production');
  }
  if (!process.env.KEY_ENC_SECRET) {
    throw new Error('KEY_ENC_SECRET must be explicitly set in production');
  }
  if (env.STORAGE_DRIVER === 'local') {
    throw new Error(
      'STORAGE_DRIVER=local is not permitted in production; configure swift, supabase, or s3',
    );
  }
  if (env.STORAGE_DRIVER === 'swift') {
    const hasDirect = !!(env.SWIFT_STORAGE_URL && env.SWIFT_AUTH_TOKEN);
    const hasCredentials = !!(env.SWIFT_AUTH_URL && env.SWIFT_USERNAME && env.SWIFT_PASSWORD);
    if (!hasDirect && !hasCredentials) {
      throw new Error(
        'OpenStack Swift storage requires either SWIFT_STORAGE_URL+SWIFT_AUTH_TOKEN or SWIFT_AUTH_URL+SWIFT_USERNAME+SWIFT_PASSWORD in production',
      );
    }
  } else if (env.STORAGE_DRIVER === 'supabase') {
    if (!env.STORAGE_URL || !env.STORAGE_KEY) {
      throw new Error('Supabase storage requires STORAGE_URL and STORAGE_KEY in production');
    }
  } else if (env.STORAGE_DRIVER === 's3') {
    if (!env.AWS_ACCESS_KEY_ID || !env.AWS_SECRET_ACCESS_KEY || !env.AWS_ENDPOINT_URL_S3) {
      throw new Error(
        'S3 / Neon Object Storage requires AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, and AWS_ENDPOINT_URL_S3 in production',
      );
    }
  }
  if (!env.SUPER_ADMIN_PATH) {
    console.warn(
      '[DocuVault] SUPER_ADMIN_PATH is not set in production; Super Admin web UI routes return 404.',
    );
  }
}

export const config = Object.freeze({ ...env, databaseUrl });
