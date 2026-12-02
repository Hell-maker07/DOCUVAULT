import { z } from 'zod';

export const loginSchema = z
  .object({
    email: z.string().trim().email('Invalid email address'),
    password: z.string().min(1, 'Password is required').max(72, 'Password too long'),
  })
  .strict()
  .transform((data) => ({
    email: data.email.trim().toLowerCase(),
    password: data.password,
  }));

export const changePasswordSchema = z
  .object({
    currentPassword: z.string().min(1, 'Current password is required').max(72),
    newPassword: z
      .string()
      .min(8, 'New password must be at least 8 characters')
      .max(72, 'Password must not exceed 72 characters'),
  })
  .strict();
