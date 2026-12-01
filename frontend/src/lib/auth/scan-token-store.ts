const STORAGE_PREFIX = 'domainpulse:scan-token:';

export function saveScanToken(scanId: string, token: string): void {
  if (typeof window === 'undefined') {
    return;
  }
  window.sessionStorage.setItem(`${STORAGE_PREFIX}${scanId}`, token);
}

export function getScanToken(scanId: string): string | null {
  if (typeof window === 'undefined') {
    return null;
  }
  return window.sessionStorage.getItem(`${STORAGE_PREFIX}${scanId}`);
}

export function removeScanToken(scanId: string): void {
  if (typeof window === 'undefined') {
    return;
  }
  window.sessionStorage.removeItem(`${STORAGE_PREFIX}${scanId}`);
}
