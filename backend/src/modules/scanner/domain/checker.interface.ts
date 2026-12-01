import {
  CheckerContext,
  CheckerResult,
  ScannerCheckType,
} from './scanner.types';

export const SCANNER_CHECKERS = Symbol('SCANNER_CHECKERS');

export interface DomainChecker {
  readonly checkType: ScannerCheckType;
  execute(context: CheckerContext): Promise<CheckerResult>;
}
