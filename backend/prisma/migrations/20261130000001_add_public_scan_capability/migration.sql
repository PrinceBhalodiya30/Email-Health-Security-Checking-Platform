-- Phase 4: Non-destructive additive columns for anonymous public scan capability access
ALTER TABLE scans
  ADD COLUMN IF NOT EXISTS access_token_hash TEXT,
  ADD COLUMN IF NOT EXISTS access_revoked_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS correlation_id TEXT;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM pg_constraint
     WHERE conname = 'scans_access_token_hash_check'
       AND conrelid = 'scans'::regclass
  ) THEN
    ALTER TABLE scans
      ADD CONSTRAINT scans_access_token_hash_check
      CHECK (access_token_hash IS NULL OR access_token_hash ~ '^[0-9a-f]{64}$');
  END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS scans_access_token_hash_key
  ON scans (access_token_hash)
  WHERE access_token_hash IS NOT NULL;
