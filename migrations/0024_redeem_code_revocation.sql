-- Support revoking/voiding redeem codes while preserving redemption history,
-- and add indexes for batch/status filtering in the admin console.

ALTER TABLE redeem_codes
  ADD COLUMN IF NOT EXISTS revoked_at timestamptz;

CREATE INDEX IF NOT EXISTS redeem_codes_batch_created_idx
  ON redeem_codes (batch, created_at DESC);

CREATE INDEX IF NOT EXISTS redeem_codes_revoked_created_idx
  ON redeem_codes (revoked_at, created_at DESC);
