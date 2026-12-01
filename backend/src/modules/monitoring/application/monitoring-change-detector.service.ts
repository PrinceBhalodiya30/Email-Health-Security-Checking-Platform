import { Injectable } from '@nestjs/common';
import {
  CheckerResult,
  ScannerCheckType,
} from '../../scanner/domain/scanner.types';

export interface MonitoredObservationSnapshot {
  [checkType: string]: {
    status: string;
    normalizedValue: string | null;
  };
}

export interface DetectedMonitoringChange {
  checkType: ScannerCheckType;
  previousStatus: string | null;
  newStatus: string;
  previousValue: string | null;
  newValue: string | null;
  kind: 'DEGRADED' | 'RECOVERED' | 'MODIFIED';
}

const MONITORED_CHECKS = new Set<ScannerCheckType>([
  'MX',
  'SPF',
  'DKIM',
  'DMARC',
  'MTA_STS',
  'TLS_RPT',
  'DNSSEC',
  'CAA',
  'BLOCKLISTS',
  'FORGOTTEN_SERVICES',
  'DOMAIN_EXPIRY',
]);

@Injectable()
export class MonitoringChangeDetectorService {
  normalizeObservedValue(
    checkType: ScannerCheckType,
    observedValue: string | null,
  ): string | null {
    if (!observedValue) {
      return null;
    }

    const collapsed = observedValue.trim().replaceAll(/\s+/g, ' ');
    if (checkType === 'MX' || checkType === 'CAA') {
      // Order of multiple MX/CAA records with equal semantics is normalized
      return collapsed
        .split(',')
        .map((part) => part.trim().toLowerCase())
        .filter((part) => part.length > 0)
        .sort((a, b) => a.localeCompare(b))
        .join(', ');
    }

    if (
      checkType === 'SPF' ||
      checkType === 'DMARC' ||
      checkType === 'TLS_RPT'
    ) {
      return collapsed.toLowerCase();
    }

    return collapsed;
  }

  buildSnapshot(
    results: CheckerResult[],
    previous: MonitoredObservationSnapshot | null,
  ): MonitoredObservationSnapshot {
    const next: MonitoredObservationSnapshot = { ...(previous ?? {}) };

    for (const r of results) {
      if (!MONITORED_CHECKS.has(r.checkType)) {
        continue;
      }
      // Never overwrite a valid previous observation when a provider/DNS lookup timed out or errored
      if (r.logicalStatus === 'ERROR' || r.logicalStatus === 'NOT_ASSESSED') {
        continue;
      }

      next[r.checkType] = {
        status: r.logicalStatus,
        normalizedValue: this.normalizeObservedValue(
          r.checkType,
          r.observedValue,
        ),
      };
    }

    return next;
  }

  detectChanges(
    results: CheckerResult[],
    previous: MonitoredObservationSnapshot | null,
  ): DetectedMonitoringChange[] {
    if (!previous) {
      return [];
    }

    const changes: DetectedMonitoringChange[] = [];

    for (const r of results) {
      if (!MONITORED_CHECKS.has(r.checkType)) {
        continue;
      }
      // Do not treat transient DNS timeout / unassessed gap as a deleted DNS record
      if (r.logicalStatus === 'ERROR' || r.logicalStatus === 'NOT_ASSESSED') {
        continue;
      }

      const prev = previous[r.checkType];
      if (!prev) {
        continue;
      }

      const newNorm = this.normalizeObservedValue(r.checkType, r.observedValue);
      const statusChanged = prev.status !== r.logicalStatus;
      const valueChanged = prev.normalizedValue !== newNorm;

      if (!statusChanged && !valueChanged) {
        continue;
      }

      let kind: DetectedMonitoringChange['kind'] = 'MODIFIED';
      if (
        (prev.status === 'PASS' &&
          (r.logicalStatus === 'FAIL' || r.logicalStatus === 'WARNING')) ||
        (prev.status === 'WARNING' && r.logicalStatus === 'FAIL')
      ) {
        kind = 'DEGRADED';
      } else if (
        (prev.status === 'FAIL' || prev.status === 'WARNING') &&
        r.logicalStatus === 'PASS'
      ) {
        kind = 'RECOVERED';
      }

      changes.push({
        checkType: r.checkType,
        previousStatus: prev.status,
        newStatus: r.logicalStatus,
        previousValue: prev.normalizedValue,
        newValue: newNorm,
        kind,
      });
    }

    return changes;
  }
}
