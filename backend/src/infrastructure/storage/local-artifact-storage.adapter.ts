import { createHash } from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { Injectable, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  InvalidStorageKeyError,
  StorageObjectMetadata,
  StoragePort,
  StoragePutInput,
  validateStorageKey,
} from './storage.port';

@Injectable()
export class LocalArtifactStorageAdapter implements StoragePort {
  private readonly rootDir: string;

  constructor(@Optional() configService?: ConfigService) {
    const configured = configService?.get<string>('ARTIFACT_STORAGE_DIR', '');
    this.rootDir = path.resolve(
      configured && configured.trim().length > 0
        ? configured.trim()
        : path.join(process.cwd(), 'storage', 'artifacts'),
    );
  }

  async putObject(input: StoragePutInput): Promise<StorageObjectMetadata> {
    const safeKey = validateStorageKey(input.storageKey);
    const fullPath = this.resolveSafePath(safeKey);

    await fs.mkdir(path.dirname(fullPath), { recursive: true });
    await fs.writeFile(fullPath, input.content);

    const checksumSha256 = createHash('sha256')
      .update(input.content)
      .digest('hex');

    return {
      storageKey: safeKey,
      sizeBytes: input.content.byteLength,
      checksumSha256,
    };
  }

  async getObject(storageKey: string): Promise<Buffer | null> {
    const safeKey = validateStorageKey(storageKey);
    const fullPath = this.resolveSafePath(safeKey);
    try {
      return await fs.readFile(fullPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
        return null;
      }
      throw error;
    }
  }

  async deleteObject(storageKey: string): Promise<void> {
    const safeKey = validateStorageKey(storageKey);
    const fullPath = this.resolveSafePath(safeKey);
    try {
      await fs.unlink(fullPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw error;
      }
    }
  }

  private resolveSafePath(safeKey: string): string {
    const resolved = path.resolve(this.rootDir, safeKey);
    const prefix = this.rootDir.endsWith(path.sep)
      ? this.rootDir
      : `${this.rootDir}${path.sep}`;
    if (!resolved.startsWith(prefix)) {
      throw new InvalidStorageKeyError(
        'Resolved storage path escaped root directory',
      );
    }
    return resolved;
  }
}
