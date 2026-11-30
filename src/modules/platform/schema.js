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
