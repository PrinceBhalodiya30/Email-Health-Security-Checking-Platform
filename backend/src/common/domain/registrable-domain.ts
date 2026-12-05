import { getDomain, parse } from 'tldts';

/**
 * Single source of truth for deriving the registrable ("organisational")
 * domain from a host, using the Public Suffix List via the `tldts` package.
 * RFC 7489 §3.2 defines the Organizational Domain as the public-suffix match
 * plus one more label (e.g. "a.b.c.example.co.uk" -> "example.co.uk") and notes
 * that the list is "a list of DNS domain names reserved for registrations"
 * (RFC 7489 §3.2, see also Appendix A.6.1 on obtaining a public suffix list).
 * The Public Suffix List itself is maintained at https://publicsuffix.org.
 *
 * We use the ICANN section only (`allowPrivateDomains: false`): private
 * suffixes such as "github.io" are NOT treated as registrable boundaries, so
 * "foo.github.io" resolves to "github.io". That choice keeps the boundary
 * aligned with names an administrator registers with a registry, which is what
 * email-authentication policy is published against.
 *
 * Scans and checks run against the registrable domain because that is the name
 * an administrator actually controls: a scan of "www.shop.next.co.uk" must be
 * the scan of "next.co.uk".
 *
 * All functions return null (or true for isRegistrable) when no registrable
 * domain can be determined, e.g. "localhost", an IP literal, or a bare public
 * suffix such as "co.uk". Callers should treat null as "no registrable domain".
 */

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, '');
}

/**
 * The registrable domain of `host`, or null when none can be determined
 * (bare public suffix, single label, IP literal).
 */
export function registrableDomain(host: string): string | null {
  const normalized = normalizeHost(host);
  if (!normalized) {
    return null;
  }
  return getDomain(normalized, { allowPrivateDomains: false }) ?? null;
}

export function resolveDomainInput(host: string): {
  registrable: string | null;
  entered: string;
  wasReduced: boolean;
  isHostedAddress: boolean;
} {
  const entered = normalizeHost(host);
  const registrable =
    getDomain(entered, { allowPrivateDomains: false }) ?? null;
  const parsedWithPrivateSuffixes = parse(entered, {
    allowPrivateDomains: true,
  });

  return {
    registrable,
    entered,
    wasReduced: registrable !== null && entered !== registrable,
    isHostedAddress: parsedWithPrivateSuffixes.isPrivate === true,
  };
}

/**
 * True when `host` is already the registrable domain, or when no registrable
 * domain can be determined (in which case the name is treated as the root and
 * a subdomain fallback is pointless).
 */
export function isRegistrable(host: string): boolean {
  const normalized = normalizeHost(host);
  if (!normalized) {
    return true;
  }
  const registrable = getDomain(normalized, { allowPrivateDomains: false });
  return registrable === null || registrable === normalized;
}

/**
 * Number of labels above the registrable domain:
 * "www.shop.next.co.uk" -> 2, "next.co.uk" -> 0, "foo.github.io" -> 1.
 * Returns null when no registrable domain can be determined.
 */
export function labelsAbove(host: string): number | null {
  const normalized = normalizeHost(host);
  if (!normalized) {
    return null;
  }
  const registrable = getDomain(normalized, { allowPrivateDomains: false });
  if (!registrable) {
    return null;
  }
  if (registrable === normalized) {
    return 0;
  }
  const above = normalized.split('.').length - registrable.split('.').length;
  return above >= 0 ? above : null;
}

/**
 * True when `host` ends in a recognised (ICANN) public suffix. Unknown TLDs
 * return false, which callers treat as invalid input. This is the API the
 * domain validator uses to reject names such as "example.zzz".
 */
export function hasKnownSuffix(host: string): boolean {
  const normalized = normalizeHost(host);
  if (!normalized) {
    return false;
  }
  return parse(normalized, { allowPrivateDomains: false }).isIcann === true;
}
