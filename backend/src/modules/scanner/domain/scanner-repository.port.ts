import {
  CheckerResult,
  GeneratedFinding,
  NormalizedScoreReport,
} from './scanner.types';

export const SCANNER_REPOSITORY = Symbol('SCANNER_REPOSITORY');

export interface PersistScanExecutionInput {
  scanId: string;
  domainId: string | null;
  expectedStartedAt: Date;
  checks: CheckerResult[];
  findings: GeneratedFinding[];
  scores: NormalizedScoreReport;
  detectedProviders: Record<
    string,
    string | string[] | boolean | number | null
  >;
}

export interface ScannerRepositoryPort {
  persistScanExecution(input: PersistScanExecutionInput): Promise<boolean>;
}
