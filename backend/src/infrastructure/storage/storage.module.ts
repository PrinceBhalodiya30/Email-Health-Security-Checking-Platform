import { Global, Module } from '@nestjs/common';
import { LocalArtifactStorageAdapter } from './local-artifact-storage.adapter';
import { STORAGE_PORT } from './storage.port';

@Global()
@Module({
  providers: [
    {
      provide: STORAGE_PORT,
      useClass: LocalArtifactStorageAdapter,
    },
  ],
  exports: [STORAGE_PORT],
})
export class StorageModule {}
