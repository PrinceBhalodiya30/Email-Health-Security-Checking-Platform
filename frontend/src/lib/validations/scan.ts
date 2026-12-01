import { z } from 'zod';

const DOMAIN_REGEX =
  /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function trimTrailingDots(value: string): string {
  let result = value;
  while (result.endsWith('.')) {
    result = result.slice(0, -1);
  }
  return result;
}

export const domainScanSchema = z.object({
  domain: z
    .string()
    .trim()
    .min(3, 'Enter a valid domain such as shop.example.com')
    .max(253, 'Domain is too long')
    .transform((val) => trimTrailingDots(val.toLowerCase()))
    .refine(
      (val) => !val.includes('://') && !val.includes('/') && !val.includes('@'),
      'Enter a bare domain only (without https://, paths, or @)',
    )
    .refine(
      (val) => DOMAIN_REGEX.test(val),
      'Enter a valid public domain name (e.g. yourdomain.com)',
    ),
  captchaToken: z.string().optional(),
});

export type DomainScanFormValues = z.infer<typeof domainScanSchema>;
