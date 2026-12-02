import { z } from 'zod';

export const platformLoginSchema = z.object({
  email: z.string().trim().email().toLowerCase(),
  password: z.string().min(1, 'Password is required'),
});

export const updateOrgStatusSchema = z.object({
  status: z.enum(['ACTIVE', 'SUSPENDED', 'DEACTIVATED']),
  reason: z.string().trim().max(500).optional(),
});

export const updateOrgMetadataSchema = z.object({
  name: z.string().trim().min(2).max(150).optional(),
  orgType: z.string().trim().min(2).max(50).optional(),
});

export const createBroadcastSchema = z.object({
  title: z.string().trim().min(3).max(200),
  message: z.string().trim().min(5).max(2000),
  severity: z.enum(['INFO', 'WARNING', 'CRITICAL']).default('INFO'),
});

export const changePlatformPasswordSchema = z.object({
  currentPassword: z.string().min(1, 'Current password is required'),
  newPassword: z.string().min(5, 'New password must be at least 5 characters').max(128),
});

export const createOperatorSchema = z.object({
  email: z.string().trim().email().toLowerCase(),
  fullName: z.string().trim().min(2).max(100),
  password: z.string().min(5, 'Password must be at least 5 characters').max(128),
  role: z.enum(['SUPER_ADMIN', 'PLATFORM_OPERATOR', 'PLATFORM_AUDITOR']).default('SUPER_ADMIN'),
});

export const updateOperatorSchema = z.object({
  isActive: z.boolean().optional(),
  role: z.enum(['SUPER_ADMIN', 'PLATFORM_OPERATOR', 'PLATFORM_AUDITOR']).optional(),
});
