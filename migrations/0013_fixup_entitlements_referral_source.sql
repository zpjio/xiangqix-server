-- Hotfix: Allow 'referral' as a valid entitlements.source value for bilateral referral rewards.

ALTER TABLE entitlements
    DROP CONSTRAINT IF EXISTS entitlements_source_check;

ALTER TABLE entitlements
    ADD CONSTRAINT entitlements_source_check
    CHECK (source IN ('redeem', 'early_bird', 'purchase', 'admin', 'trial', 'referral'));
