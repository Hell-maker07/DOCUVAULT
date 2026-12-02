import rateLimit from 'express-rate-limit';
import AppError from '../utils/AppError.js';

export const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP to 100 requests per window
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, _res, next) => {
    next(new AppError('Too many requests, please try again later', 429, 'RATE_LIMITED'));
  },
  skip: () => process.env.NODE_ENV === 'test',
});

export const apiRateLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 300,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, _res, next) => {
    next(new AppError('API rate limit exceeded, please slow down', 429, 'RATE_LIMITED'));
  },
  skip: () => process.env.NODE_ENV === 'test',
});

export const heavyOpRateLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (_req, _res, next) => {
    next(
      new AppError('Too many verification or upload requests, please wait', 429, 'RATE_LIMITED'),
    );
  },
  skip: () => process.env.NODE_ENV === 'test',
});
