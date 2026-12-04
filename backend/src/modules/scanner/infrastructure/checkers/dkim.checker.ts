import { Inject, Injectable } from '@nestjs/common';
import { createPublicKey } from 'node:crypto';
import { ConfigService } from '@nestjs/config';
import {
  DNS_RESOLVER,
  DnsResolver,
} from '../../../../infrastructure/dns/dns-resolver.interface';
import { DomainChecker } from '../../domain/checker.interface';
import { SENDER_PLATFORMS } from '../../domain/sender-platforms';
import {
  CheckerContext,
  CheckerResult,
  ObservedDnsRecord,
} from '../../domain/scanner.types';
import {
  DOMAIN_CHECKER_VERSION,
  getDnsErrorMessage,
  isDnsNotFoundError,
} from './checker.constants';

const MAX_DKIM_SELECTORS = 20;
const MAX_SPF_INCLUDE_DEPTH = 6;
const MAX_SPF_INCLUDE_LOOKUPS = 15;

const SPF_SENDER_SELECTOR_MAP = SENDER_PLATFORMS;

interface EvaluatedSpfInclude {
  domain: string;
  platform: string;
}

@Injectable()
export class DkimChecker implements DomainChecker {
  readonly checkType = 'DKIM' as const;

  constructor(
    @Inject(DNS_RESOLVER)
    private readonly dnsResolver: DnsResolver,
    private readonly configService: ConfigService,
  ) {}

  async execute(context: CheckerContext): Promise<CheckerResult> {
    const observedAt = new Date();
    const rawSelectors = this.configService.get<string>(
      'DKIM_SELECTORS',
      'default,google,selector1,selector2,k1,s1,s2,dkim,mail,zoho',
    );
    const defaultSelectors = rawSelectors
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter((s) => /^[a-z0-9._-]+$/.test(s));

    const { spfDerivedSelectors, evaluatedIncludes } =
      await this.resolveSpfDerivedSelectors(context.domain);
    const allCandidateSelectors = [
      ...new Set([...spfDerivedSelectors, ...defaultSelectors]),
    ];
    const selectorsTruncated =
      allCandidateSelectors.length > MAX_DKIM_SELECTORS;
    const selectors = allCandidateSelectors.slice(0, MAX_DKIM_SELECTORS);

    const selectorOutcomes = await Promise.all(
      selectors.map((selector) =>
        this.lookupSelector(selector, context.domain),
      ),
    );

    const { foundSelectors, dnsRecords, transientErrorCount, lastError } =
      this.summarizeSelectorOutcomes(selectorOutcomes);

    if (foundSelectors.length === 0) {
      if (transientErrorCount === selectors.length && selectors.length > 0) {
        return {
          checkType: this.checkType,
          category: 'SECURITY',
          logicalStatus: 'ERROR',
          severity: 'LOW',
          observedValue: null,
          expectedCondition: 'DKIM public key record for active selector(s)',
          evidence: { checkedSelectors: selectors, error: lastError },
          source: 'dns-txt-dkim',
          observedAt,
          explanation:
            'DKIM selector lookups failed due to DNS resolver errors.',
          recommendationCode: null,
          errorReason: lastError,
          checkerVersion: DOMAIN_CHECKER_VERSION,
          dnsRecords,
        };
      }

      // Selector discovery is inherently incomplete: never mark missing guessed selectors as FAIL
      const truncationNote = selectorsTruncated
        ? ` Selector list truncated to ${MAX_DKIM_SELECTORS} of ${allCandidateSelectors.length} candidates.`
        : '';
      return {
        checkType: this.checkType,
        category: 'SECURITY',
        logicalStatus: 'NOT_ASSESSED',
        severity: 'LOW',
        observedValue: null,
        expectedCondition:
          'Valid DKIM public key published at active selector._domainkey.domain',
        evidence: {
          checkedSelectors: selectors,
          spfDerivedSelectors,
          evaluatedIncludes,
          selectorsTruncated,
          totalCandidateSelectors: allCandidateSelectors.length,
          note: 'DKIM selectors are domain/provider-specific; absence of common selectors does not prove DKIM is missing.',
        },
        source: 'dns-txt-dkim',
        observedAt,
        explanation: `We didn't find a DKIM key among the names we tried (tried: ${selectors.join(', ')}).${truncationNote}`,
        recommendationCode: 'VERIFY_DKIM_SELECTOR',
        errorReason:
          'No matching DKIM selector discovered from common selector list',
        checkerVersion: DOMAIN_CHECKER_VERSION,
        dnsRecords,
      };
    }

    const validFound = foundSelectors.filter((f) => f.validKey);
    const invalidFound = foundSelectors.filter(
      (f) => !f.validKey && !f.revoked,
    );
    const revokedFound = foundSelectors.filter((f) => f.revoked);
    const testingFound = foundSelectors.filter((f) => f.testing);
    const advisoryNotes = foundSelectors
      .map((f) => f.keyNote)
      .filter((note): note is string => Boolean(note));
    const hasNonWeakInvalid = invalidFound.some(
      (f) => f.keyType !== 'rsa' || f.keyBits === null || f.keyBits >= 1024,
    );
    const hasInvalidOnly = validFound.length === 0 && invalidFound.length > 0;
    const hasRevokedOnly =
      validFound.length === 0 &&
      invalidFound.length === 0 &&
      revokedFound.length > 0;
    const hasWarning =
      testingFound.length > 0 || revokedFound.length > 0 || hasNonWeakInvalid;
    const logicalStatus: 'PASS' | 'WARNING' | 'FAIL' = hasInvalidOnly
      ? 'FAIL'
      : hasWarning && validFound.length === 0
        ? 'WARNING'
        : hasWarning
          ? 'WARNING'
          : 'PASS';
    const truncationNote = selectorsTruncated
      ? ` (selector list truncated to ${MAX_DKIM_SELECTORS} of ${allCandidateSelectors.length} candidates)`
      : '';

    return {
      checkType: this.checkType,
      category: 'SECURITY',
      logicalStatus,
      severity:
        logicalStatus === 'FAIL'
          ? 'HIGH'
          : logicalStatus === 'WARNING'
            ? 'MEDIUM'
            : 'LOW',
      observedValue: foundSelectors.map((f) => f.selector).join(', '),
      expectedCondition: 'Valid non-empty DKIM public key (p=...)',
      evidence: {
        checkedSelectors: selectors,
        spfDerivedSelectors,
        evaluatedIncludes,
        selectorsTruncated,
        totalCandidateSelectors: allCandidateSelectors.length,
        foundSelectors: foundSelectors.map((f) => ({
          selector: f.selector,
          validKey: f.validKey,
          keyType: f.keyType,
          keyBits: f.keyBits,
          flags: f.flags,
          revoked: f.revoked,
          hadVersionTag: f.hadVersionTag,
          testing: f.testing,
          keyNote: f.keyNote,
        })),
        keyAdvisories: advisoryNotes,
      },
      source: 'dns-txt-dkim',
      observedAt,
      explanation: hasInvalidOnly
        ? `DKIM selector record(s) contain an invalid public key.${truncationNote}`
        : hasRevokedOnly
          ? `DKIM selector record(s) found, but the public key appears empty/revoked (p=).${truncationNote}`
          : testingFound.length > 0
            ? `DKIM key found, but t=y marks it as in testing mode.${truncationNote}`
            : `Valid DKIM public key record found for selector(s): ${validFound.map((f) => f.selector).join(', ')}.${truncationNote}`,
      recommendationCode: hasInvalidOnly
        ? 'FIX_DKIM_KEY'
        : hasRevokedOnly
          ? 'ROTATE_DKIM_KEY'
          : null,
      errorReason: null,
      checkerVersion: DOMAIN_CHECKER_VERSION,
      dnsRecords,
    };
  }

  private summarizeSelectorOutcomes(
    selectorOutcomes: Array<{
      dnsRecord: ObservedDnsRecord | null;
      found: {
        selector: string;
        record: string;
        validKey: boolean;
        keyType: string | null;
        keyBits: number | null;
        flags: string | null;
        revoked: boolean;
        hadVersionTag: boolean;
        testing: boolean;
        keyNote: string | null;
      } | null;
      transientError: string | null;
    }>,
  ) {
    const foundSelectors: Array<{
      selector: string;
      record: string;
      validKey: boolean;
      keyType: string | null;
      keyBits: number | null;
      flags: string | null;
      revoked: boolean;
      hadVersionTag: boolean;
      testing: boolean;
      keyNote: string | null;
    }> = [];
    const dnsRecords: ObservedDnsRecord[] = [];
    let transientErrorCount = 0;
    let lastError: string | null = null;

    for (const outcome of selectorOutcomes) {
      if (outcome.dnsRecord) {
        dnsRecords.push(outcome.dnsRecord);
      }
      if (outcome.found) {
        foundSelectors.push(outcome.found);
      }
      if (outcome.transientError) {
        transientErrorCount += 1;
        lastError = outcome.transientError;
      }
    }

    return { foundSelectors, dnsRecords, transientErrorCount, lastError };
  }

  private async lookupSelector(
    selector: string,
    domain: string,
  ): Promise<{
    dnsRecord: ObservedDnsRecord | null;
    found: {
      selector: string;
      record: string;
      validKey: boolean;
      keyType: string | null;
      keyBits: number | null;
      flags: string | null;
      revoked: boolean;
      hadVersionTag: boolean;
      testing: boolean;
      keyNote: string | null;
    } | null;
    transientError: string | null;
  }> {
    const fqdn = `${selector}._domainkey.${domain}`;
    try {
      const txtRows = await this.dnsResolver.resolveTxt(fqdn);
      const txtRecords = txtRows.map((chunks) => chunks.join('').trim());
      const dnsRecord: ObservedDnsRecord = {
        queryName: fqdn,
        recordType: 'TXT',
        rcode: 'NOERROR',
        answers: txtRecords,
        queriedAt: new Date(),
      };

      if (txtRecords.length === 0) {
        return { dnsRecord, found: null, transientError: null };
      }

      const keyRecord = txtRecords
        .map((record) => ({ record, parsed: this.parseDkimTags(record) }))
        .find(({ parsed }) =>
          Object.prototype.hasOwnProperty.call(parsed.tags, 'p'),
        );

      if (!keyRecord) {
        return { dnsRecord, found: null, transientError: null };
      }

      const { record: dkimRecord, parsed } = keyRecord;
      const tags = parsed.tags;
      const versionIndex = parsed.entries.findIndex(
        (entry) => entry.key === 'v',
      );
      const version = versionIndex >= 0 ? parsed.entries[versionIndex] : null;
      const hadVersionTag = version !== null;
      const versionError =
        versionIndex > 0
          ? 'The v= tag must be the first DKIM key tag.'
          : version && version.value !== 'DKIM1'
            ? `Unsupported DKIM key version: ${version.value}.`
            : null;
      const keyType = (tags.k ?? 'rsa').trim().toLowerCase();
      const publicKey = (tags.p ?? '').replace(/\s+/g, '');
      const revoked = versionError === null && publicKey.length === 0;
      const testing = (tags.t ?? '')
        .split(':')
        .some((flag) => flag.trim() === 'y');
      const flags = tags.t ?? null;
      let validKey = false;
      let keyBits: number | null = null;
      let keyNote: string | null = null;

      if (versionError) {
        keyNote = versionError;
      } else if (revoked) {
        keyNote = 'The public key is revoked.';
      } else if (keyType === 'rsa') {
        try {
          const der = this.decodeStrictBase64(publicKey);
          if (!der) throw new Error('Invalid base64');
          let publicKeyObject: ReturnType<typeof createPublicKey>;
          try {
            publicKeyObject = createPublicKey({
              key: der,
              format: 'der',
              type: 'spki',
            });
          } catch {
            publicKeyObject = createPublicKey({
              key: der,
              format: 'der',
              type: 'pkcs1',
            });
          }
          const jwk = publicKeyObject.export({ format: 'jwk' });
          if (!jwk.n) throw new Error('RSA modulus missing');
          keyBits = this.decodeBase64UrlBitLength(jwk.n);
          if (keyBits < 1024) {
            keyNote = `RSA key is ${keyBits} bits; it is too short.`;
          } else if (keyBits === 1024) {
            validKey = true;
            keyNote = 'works, but 2048 bits is recommended';
          } else {
            validKey = true;
          }
        } catch {
          keyNote = 'The RSA public key could not be decoded or parsed.';
        }
      } else if (keyType === 'ed25519') {
        const der = this.decodeStrictBase64(publicKey);
        if (der && der.length === 32) {
          validKey = true;
          keyBits = 256;
        } else {
          keyNote = 'The Ed25519 public key must decode to 32 bytes.';
        }
      } else {
        keyNote = `Unknown DKIM key type: ${keyType}.`;
        validKey = true;
      }

      return {
        dnsRecord,
        found: {
          selector,
          record: dkimRecord,
          validKey,
          keyType,
          keyBits,
          flags,
          revoked,
          hadVersionTag,
          testing,
          keyNote:
            testing && keyNote === null
              ? 't=y marks this key as in testing mode.'
              : keyNote,
        },
        transientError: null,
      };
    } catch (error) {
      return {
        dnsRecord: null,
        found: null,
        transientError: isDnsNotFoundError(error)
          ? null
          : getDnsErrorMessage(error),
      };
    }
  }

  private parseDkimTags(record: string): {
    tags: Record<string, string>;
    entries: Array<{ key: string; value: string }>;
  } {
    const tags: Record<string, string> = {};
    const entries: Array<{ key: string; value: string }> = [];
    for (const part of record.split(';')) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf('=');
      if (idx <= 0) continue;
      const key = trimmed.slice(0, idx).trim().toLowerCase();
      const value = trimmed.slice(idx + 1).trim();
      entries.push({ key, value });
      tags[key] = value;
    }
    return { tags, entries };
  }

  private decodeStrictBase64(value: string): Buffer | null {
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) {
      return null;
    }
    const decoded = Buffer.from(value, 'base64');
    if (
      decoded.toString('base64').replace(/=+$/, '') !== value.replace(/=+$/, '')
    ) {
      return null;
    }
    return decoded;
  }

  private decodeBase64UrlBitLength(value: string): number {
    const paddingLength = (4 - (value.length % 4)) % 4;
    const decoded = Buffer.from(
      value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(paddingLength),
      'base64',
    );
    let firstNonZero = 0;
    while (firstNonZero < decoded.length && decoded[firstNonZero] === 0) {
      firstNonZero += 1;
    }
    const significant = decoded.subarray(firstNonZero);
    if (significant.length === 0) return 0;
    const topBitLength =
      significant[0].toString(2).length - 1 + (significant.length - 1) * 8;
    return topBitLength + 1;
  }

  private async resolveSpfDerivedSelectors(domain: string): Promise<{
    spfDerivedSelectors: string[];
    evaluatedIncludes: EvaluatedSpfInclude[];
  }> {
    const derived: string[] = [];
    const evaluatedIncludes: EvaluatedSpfInclude[] = [];
    const visited = new Set<string>();
    const state = { lookups: 0 };

    await this.collectSpfIncludesRecursive(
      domain.toLowerCase(),
      0,
      visited,
      state,
      evaluatedIncludes,
      derived,
      false,
    );

    return {
      spfDerivedSelectors: [...new Set(derived)],
      evaluatedIncludes,
    };
  }

  private async collectSpfIncludesRecursive(
    domain: string,
    depth: number,
    visited: Set<string>,
    state: { lookups: number },
    evaluatedIncludes: EvaluatedSpfInclude[],
    derived: string[],
    recordTarget: boolean,
  ): Promise<void> {
    if (
      depth > MAX_SPF_INCLUDE_DEPTH ||
      state.lookups >= MAX_SPF_INCLUDE_LOOKUPS ||
      visited.has(domain)
    ) {
      return;
    }
    visited.add(domain);

    if (recordTarget) {
      const matched = SPF_SENDER_SELECTOR_MAP.find((m) =>
        m.pattern.test(domain),
      );
      const cleanDomain = domain
        .replace(/(?:%\{[^}]+\}\.?)+/g, '')
        .replace(/^\.+/, '');
      evaluatedIncludes.push({
        domain: cleanDomain || (matched?.platform ?? 'macro-spf-include'),
        platform: matched?.platform ?? 'unknown sender',
      });
      if (matched && matched.selectors.length > 0) {
        derived.push(...matched.selectors);
      }
    }

    if (domain.includes('%{')) {
      return;
    }

    try {
      const txtRows = await this.dnsResolver.resolveTxt(domain);
      const spf = txtRows
        .map((chunks) => chunks.join(''))
        .find((s) => /^v=spf1(\s|$)/i.test(s.trim()));

      if (!spf) {
        return;
      }

      const targets = this.extractSpfTargets(spf, state);
      await Promise.all(
        targets.map((target) =>
          this.collectSpfIncludesRecursive(
            target,
            depth + 1,
            visited,
            state,
            evaluatedIncludes,
            derived,
            true,
          ),
        ),
      );
    } catch {
      // Ignore transient/missing TXT on nested SPF include during DKIM hint discovery
    }
  }

  private extractSpfTargets(spf: string, state: { lookups: number }): string[] {
    const targets: string[] = [];
    for (const token of spf.trim().split(/\s+/).slice(1)) {
      if (state.lookups >= MAX_SPF_INCLUDE_LOOKUPS) {
        break;
      }
      const stripped = token.replace(/^[+\-~?]/, '').toLowerCase();
      let target = '';
      if (stripped.startsWith('include:')) {
        target = stripped.slice('include:'.length);
      } else if (stripped.startsWith('redirect=')) {
        target = stripped.slice('redirect='.length);
      }
      if (target) {
        state.lookups += 1;
        targets.push(target);
      }
    }
    return targets;
  }
}
