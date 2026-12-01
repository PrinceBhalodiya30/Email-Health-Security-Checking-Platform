export const STORAGE_PORT = Symbol('STORAGE_PORT');

export interface StoragePutInput {
  storageKey: string;
  content: Buffer;
  contentType: string;
}

export interface StorageObjectMetadata {
  storageKey: string;
  sizeBytes: number;
  checksumSha256: string;
}

export class InvalidStorageKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidStorageKeyError';
  }
}

const SAFE_STORAGE_KEY_REGEX =
  /^[a-zA-Z0-9][a-zA-Z0-9/_-]{1,180}\.[a-zA-Z0-9]{1,12}$/;

/**
 * Validates artifact storage keys to prevent path traversal, null-byte injection,
 * or escaping the configured artifact storage root.
 */
export function validateStorageKey(storageKey: string): string {
  const trimmed = storageKey.trim();
  if (
    !trimmed ||
    trimmed.includes('..') ||
    trimmed.includes('\\') ||
    trimmed.includes('\0') ||
    trimmed.startsWith('/') ||
    !SAFE_STORAGE_KEY_REGEX.test(trimmed)
  ) {
    throw new InvalidStorageKeyError(
      'Invalid artifact storage key: path traversal or unsupported characters detected',
    );
  }
  return trimmed;
}

export interface StoragePort {
  putObject(input: StoragePutInput): Promise<StorageObjectMetadata>;
  getObject(storageKey: string): Promise<Buffer | null>;
  deleteObject(storageKey: string): Promise<void>;
}
