import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import { Injectable } from '@nestjs/common';
import { hasKnownSuffix, registrableDomain } from './registrable-domain';

export class InvalidDomainError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidDomainError';
  }
}

export const HOSTED_ADDRESS_ERROR_MESSAGE =
  'This looks like a hosted address. Email security is set on your own domain, for example yourshop.co.uk. Please enter your own domain.';

const RESERVED_SINGLE_LABELS = new Set([
  'localhost',
  'local',
  'internal',
  'localdomain',
  'intranet',
  'corp',
  'lan',
  'home',
  'arpa',
  'invalid',
  'metadata',
]);

const RESERVED_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.arpa',
  '.lan',
  '.intranet',
  '.corp',
  '.invalid',
];

const LABEL_REGEX = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

@Injectable()
export class DomainValidatorService {
  /**
   * Validates and canonicalises a public FQDN.
   * Rejects URLs, IP literals, localhost, reserved/internal names, and malformed labels.
   */
  validateAndNormalize(rawInput: string): string {
    if (typeof rawInput !== 'string') {
      throw new InvalidDomainError('Domain must be a string');
    }

    const trimmed = rawInput.trim();
    if (trimmed.length === 0) {
      throw new InvalidDomainError('Domain must not be empty');
    }

    if (/\s/.test(trimmed)) {
      throw new InvalidDomainError('Domain must not contain whitespace');
    }

    // Reject URLs, schemes, paths, queries, fragments, ports, and credentials
    if (
      trimmed.includes('://') ||
      trimmed.includes('/') ||
      trimmed.includes('?') ||
      trimmed.includes('#') ||
      trimmed.includes('@') ||
      trimmed.includes(':')
    ) {
      throw new InvalidDomainError(
        'Enter a bare domain name (e.g. example.com), not a URL or IP:port',
      );
    }

    // Reject bracketed IPv6 literals or raw IPv4/IPv6 literals
    const unbracketed = trimmed.replace(/^\[|\]$/g, '');
    if (isIP(unbracketed) !== 0 || isIP(trimmed) !== 0) {
      throw new InvalidDomainError('IP address literals are not allowed');
    }

    // Handle single trailing dot consistently; reject empty/double dots
    if (trimmed.endsWith('..') || trimmed.includes('..')) {
      throw new InvalidDomainError('Domain contains consecutive dots');
    }

    const withoutTrailingDot = trimmed.endsWith('.')
      ? trimmed.slice(0, -1)
      : trimmed;

    if (withoutTrailingDot.length === 0) {
      throw new InvalidDomainError('Domain must not be empty');
    }

    // Convert IDN labels safely via IDNA (Punycode)
    const ascii = domainToASCII(withoutTrailingDot).toLowerCase();
    if (!ascii || ascii.length < 3 || ascii.length > 253) {
      throw new InvalidDomainError(
        'Domain must be a valid public hostname between 3 and 253 characters',
      );
    }

    if (isIP(ascii) !== 0 || /^[0-9]+$/.test(ascii)) {
      throw new InvalidDomainError('IP address literals are not allowed');
    }

    const labels = ascii.split('.');
    if (labels.length < 2) {
      throw new InvalidDomainError(
        'Domain must be a fully qualified domain name (e.g. example.com)',
      );
    }

    for (const label of labels) {
      if (!LABEL_REGEX.test(label)) {
        throw new InvalidDomainError(
          'Domain contains invalid labels or unsupported characters',
        );
      }
    }

    const tld = labels[labels.length - 1];
    if (/^[0-9]+$/.test(tld)) {
      throw new InvalidDomainError('Numeric top-level domains are not allowed');
    }

    if (
      RESERVED_SINGLE_LABELS.has(ascii) ||
      RESERVED_SINGLE_LABELS.has(tld) ||
      RESERVED_SUFFIXES.some((suffix) => ascii.endsWith(suffix))
    ) {
      throw new InvalidDomainError(
        'Local, internal, or reserved hostnames are not allowed',
      );
    }

    // Reject a name that is only a public suffix (e.g. "co.uk"): RFC 7489 §3.2
    // says a public suffix ("a list of DNS domain names reserved for
    // registrations") cannot itself be an Organizational Domain. Also reject
    // names whose TLD is not on the public suffix list (e.g. "example.zzz"),
    // which cannot be registered and are almost always typos.
    if (registrableDomain(ascii) === null || !hasKnownSuffix(ascii)) {
      throw new InvalidDomainError(
        'Domain must be a registrable name under a recognised public suffix (e.g. example.com)',
      );
    }

    return ascii;
  }
}
