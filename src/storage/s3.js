import {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  DeleteObjectCommand,
} from '@aws-sdk/client-s3';
import { config } from '../config/env.js';
import AppError from '../utils/AppError.js';

/**
 * S3-Compatible Storage Adapter (supports Neon Object Storage with forcePathStyle).
 */
export class S3StorageAdapter {
  constructor(options = {}) {
    this.endpoint = options.endpoint || config.AWS_ENDPOINT_URL_S3;
    this.region = options.region || config.AWS_REGION || 'us-east-1';
    this.accessKeyId = options.accessKeyId || config.AWS_ACCESS_KEY_ID;
    this.secretAccessKey = options.secretAccessKey || config.AWS_SECRET_ACCESS_KEY;
    this.bucket = options.bucket || config.STORAGE_BUCKET || 'docuvault';
    this._injectedClient = options.client || null;
  }

  _getClient() {
    if (this._injectedClient) return this._injectedClient;
    if (!this.endpoint || !this.accessKeyId || !this.secretAccessKey) {
      throw new AppError(
        'S3 storage is not configured (AWS_ENDPOINT_URL_S3 / AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY missing)',
        500,
        'STORAGE_ERROR',
      );
    }
    this._injectedClient = new S3Client({
      endpoint: this.endpoint,
      region: this.region,
      forcePathStyle: true,
      credentials: {
        accessKeyId: this.accessKeyId,
        secretAccessKey: this.secretAccessKey,
      },
    });
    return this._injectedClient;
  }

  _normalizeKey(storagePath) {
    const clean = String(storagePath || '')
      .replace(/\\/g, '/')
      .replace(/^\/+/, '');
    if (!clean || clean.split('/').includes('..')) {
      throw new AppError('Invalid storage path traversal detected', 400, 'VALIDATION_ERROR');
    }
    return clean;
  }

  async put(storagePath, buffer, mimeType = 'application/octet-stream') {
    const Key = this._normalizeKey(storagePath);
    try {
      await this._getClient().send(
        new PutObjectCommand({
          Bucket: this.bucket,
          Key,
          Body: buffer,
          ContentType: mimeType,
        }),
      );
      return {
        path: storagePath,
        size: buffer.length,
        mimeType,
      };
    } catch (err) {
      if (err instanceof AppError) throw err;
      throw new AppError(`S3 storage upload failed: ${err.message}`, 500, 'STORAGE_ERROR');
    }
  }

  async get(storagePath) {
    const Key = this._normalizeKey(storagePath);
    try {
      const res = await this._getClient().send(
        new GetObjectCommand({
          Bucket: this.bucket,
          Key,
        }),
      );
      const bytes = await res.Body.transformToByteArray();
      const buffer = Buffer.from(bytes);
      return {
        buffer,
        size: buffer.length,
        mimeType: res.ContentType || 'application/octet-stream',
        path: storagePath,
      };
    } catch (err) {
      if (err instanceof AppError) throw err;
      if (
        err?.name === 'NoSuchKey' ||
        err?.name === 'NotFound' ||
        err?.$metadata?.httpStatusCode === 404
      ) {
        throw new AppError(`File not found in S3 storage: ${storagePath}`, 404, 'NOT_FOUND');
      }
      throw new AppError(`S3 storage download failed: ${err.message}`, 500, 'STORAGE_ERROR');
    }
  }

  async exists(storagePath) {
    try {
      const Key = this._normalizeKey(storagePath);
      await this._getClient().send(
        new HeadObjectCommand({
          Bucket: this.bucket,
          Key,
        }),
      );
      return true;
    } catch {
      return false;
    }
  }

  async delete(storagePath) {
    const Key = this._normalizeKey(storagePath);
    try {
      await this._getClient().send(
        new DeleteObjectCommand({
          Bucket: this.bucket,
          Key,
        }),
      );
      return true;
    } catch {
      return false;
    }
  }
}
