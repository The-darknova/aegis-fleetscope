import { z } from "zod";

const uuidRegex =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const targetRefRegex = /^[A-Za-z0-9_.:-]+$/;

export const loginSchema = z.object({
  email: z.string().trim().email("Enter a valid email address").max(320),
  password: z.string().min(1, "Password is required").max(256),
  org_slug: z
    .string()
    .trim()
    .max(128, "Organization slug must be at most 128 characters")
    .optional()
    .or(z.literal("")),
});
export type LoginFormValues = z.infer<typeof loginSchema>;

export const oidcStartSchema = z.object({
  org_slug: z
    .string()
    .trim()
    .min(1, "Organization slug is required for SSO")
    .max(128),
});
export type OidcStartFormValues = z.infer<typeof oidcStartSchema>;

export const createHostGroupSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, "Host group name is required")
    .max(128, "Name must be at most 128 characters"),
  description: z
    .string()
    .trim()
    .max(1024, "Description must be at most 1024 characters")
    .optional()
    .or(z.literal("")),
});
export type CreateHostGroupFormValues = z.infer<typeof createHostGroupSchema>;

export const revokeAgentSchema = z.object({
  reason: z
    .string()
    .trim()
    .min(1, "Revocation reason is required")
    .max(512, "Reason must be at most 512 characters"),
});
export type RevokeAgentFormValues = z.infer<typeof revokeAgentSchema>;

export const createScanSchema = z.object({
  agent_id: z.string().regex(uuidRegex, "Select a valid agent"),
  policy_id: z.string().regex(uuidRegex, "Select a valid policy"),
});
export type CreateScanFormValues = z.infer<typeof createScanSchema>;

export const createRemediationSchema = z.object({
  agent_id: z.string().regex(uuidRegex, "Select a valid agent"),
  kind: z.enum(["oscap_rule", "builtin_fixer"]),
  target_ref: z
    .string()
    .trim()
    .min(1, "Target reference is required")
    .max(256, "Target reference must be at most 256 characters")
    .refine((val) => !val.startsWith("-"), {
      message: "Target reference cannot start with a hyphen",
    })
    .refine((val) => !val.includes(".."), {
      message: "Target reference cannot contain '..'",
    })
    .refine((val) => targetRefRegex.test(val), {
      message:
        "Target reference may only contain letters, numbers, '_', '.', ':', and '-'",
    }),
  dry_run: z.boolean(),
});
export type CreateRemediationFormValues = z.infer<typeof createRemediationSchema>;

export const rejectRemediationSchema = z.object({
  reason: z
    .string()
    .trim()
    .min(1, "Rejection reason is required")
    .max(512, "Reason must be at most 512 characters"),
});
export type RejectRemediationFormValues = z.infer<typeof rejectRemediationSchema>;

export const createPolicySchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, "Policy name is required")
    .max(200, "Name must be at most 200 characters"),
  engine: z.enum(["openscap", "trivy"]),
  target_type: z.enum(["host", "filesystem", "image", "kubernetes"]),
  profile_id: z
    .string()
    .trim()
    .min(1, "Profile ID is required")
    .max(256, "Profile ID must be at most 256 characters"),
  content_ref: z
    .string()
    .trim()
    .min(1, "Content reference is required")
    .max(1024, "Content reference must be at most 1024 characters"),
  content_sha256: z
    .string()
    .trim()
    .refine((val) => val === "" || /^[a-fA-F0-9]{64}$/.test(val), {
      message: "SHA-256 digest must be 64 hexadecimal characters",
    })
    .optional()
    .or(z.literal("")),
  schedule_cron: z
    .string()
    .trim()
    .max(128, "Cron expression must be at most 128 characters")
    .optional()
    .or(z.literal("")),
  is_enabled: z.boolean(),
});
export type CreatePolicyFormValues = z.infer<typeof createPolicySchema>;

export const createEnrollmentTokenSchema = z.object({
  label: z
    .string()
    .trim()
    .min(1, "Token label is required")
    .max(128, "Label must be at most 128 characters"),
  host_group_id: z
    .string()
    .refine((val) => val === "" || uuidRegex.test(val), {
      message: "Invalid host group",
    })
    .optional()
    .or(z.literal("")),
  max_uses: z
    .number()
    .int("Must be a whole number")
    .min(1, "Must allow at least 1 use")
    .max(10000, "Maximum is 10,000 uses"),
  expires_in_hours: z
    .number()
    .int("Must be a whole number")
    .min(1, "Minimum expiration is 1 hour")
    .max(8760, "Maximum expiration is 8760 hours (1 year)"),
});
export type CreateEnrollmentTokenFormValues = z.infer<
  typeof createEnrollmentTokenSchema
>;

export const inviteMemberSchema = z.object({
  email: z.string().trim().email("Enter a valid email address").max(320),
  display_name: z
    .string()
    .trim()
    .min(1, "Display name is required")
    .max(200),
  role: z.enum(["auditor", "operator", "admin", "owner"]),
  initial_password: z
    .string()
    .refine((val) => val === "" || val.length >= 12, {
      message: "Initial password must be at least 12 characters if set",
    })
    .optional()
    .or(z.literal("")),
});
export type InviteMemberFormValues = z.infer<typeof inviteMemberSchema>;

export const updateOrgSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, "Organization name is required")
    .max(200),
  require_two_person_remediation: z.boolean(),
});
export type UpdateOrgFormValues = z.infer<typeof updateOrgSchema>;
