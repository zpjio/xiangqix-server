-- Fixup: Allow inviter_days = 0 in referral_rewards when inviter has reached the annual cap,
-- so invitee still receives their 7-day welcome reward without inflating inviter reward stats.

ALTER TABLE referral_rewards
    DROP CONSTRAINT IF EXISTS referral_rewards_inviter_days_check;

ALTER TABLE referral_rewards
    ADD CONSTRAINT referral_rewards_inviter_days_check CHECK (inviter_days >= 0);
