-- P2: Bilateral referrals, KOL/streamer CPS affiliates & channel attribution, and AI compute credits ledger.

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS referral_code TEXT UNIQUE,
    ADD COLUMN IF NOT EXISTS referred_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS acquisition_channel TEXT;

CREATE TABLE IF NOT EXISTS referral_rewards (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    inviter_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    invitee_user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    referral_code TEXT NOT NULL,
    inviter_days INTEGER NOT NULL DEFAULT 7 CHECK (inviter_days > 0),
    invitee_days INTEGER NOT NULL DEFAULT 7 CHECK (invitee_days > 0),
    status TEXT NOT NULL DEFAULT 'rewarded',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_referral_rewards_inviter
    ON referral_rewards (inviter_user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS affiliate_partners (
    code TEXT PRIMARY KEY,
    partner_name TEXT NOT NULL,
    download_channel_code TEXT,
    coupon_code TEXT,
    commission_bps INTEGER NOT NULL DEFAULT 2000 CHECK (commission_bps >= 0 AND commission_bps <= 5000),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    notes TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_affiliate_partners_coupon
    ON affiliate_partners (coupon_code)
    WHERE coupon_code IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_affiliate_partners_channel
    ON affiliate_partners (download_channel_code)
    WHERE download_channel_code IS NOT NULL;

ALTER TABLE billing_orders
    ADD COLUMN IF NOT EXISTS affiliate_code TEXT;

CREATE TABLE IF NOT EXISTS affiliate_commissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    partner_code TEXT NOT NULL REFERENCES affiliate_partners(code) ON DELETE RESTRICT,
    order_id UUID NOT NULL UNIQUE REFERENCES billing_orders(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    order_amount_cents INTEGER NOT NULL CHECK (order_amount_cents >= 0),
    commission_bps INTEGER NOT NULL CHECK (commission_bps >= 0 AND commission_bps <= 5000),
    commission_cents INTEGER NOT NULL CHECK (commission_cents >= 0),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'settled', 'reversed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    settled_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_affiliate_commissions_partner
    ON affiliate_commissions (partner_code, created_at DESC);

CREATE TABLE IF NOT EXISTS user_credit_wallets (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    balance BIGINT NOT NULL DEFAULT 0 CHECK (balance >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS credit_ledger (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    delta BIGINT NOT NULL,
    balance_after BIGINT NOT NULL CHECK (balance_after >= 0),
    reason TEXT NOT NULL,
    ref_id TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_credit_ledger_user_ref
    ON credit_ledger (user_id, ref_id)
    WHERE ref_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_credit_ledger_user_created
    ON credit_ledger (user_id, created_at DESC);
