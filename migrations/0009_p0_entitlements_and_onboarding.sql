-- P0 Commercialization Foundation:
-- 1. Explicitly declare ai_coach, ai_coach_daily, and live_broadcast in plans.features
--    so capabilities are config-driven rather than hardcoded from plan_code / link_auto_play.
-- 2. Give free accounts a gentle daily AI Coach allowance (3/day) so new users can experience
--    the product naturally without hitting a hard paywall.
-- 3. Enforce at-most-one welcome trial grant per user via partial unique index.

update plans
set features = features || '{"ai_coach":true,"ai_coach_daily":3,"live_broadcast":false,"link_auto_play":false}'::jsonb
where code = 'free';

update plans
set features = features || '{"ai_coach":true,"ai_coach_daily":50,"live_broadcast":false}'::jsonb
where code = 'member';

update plans
set features = features || '{"ai_coach":true,"ai_coach_daily":150,"live_broadcast":true,"link_auto_play":true}'::jsonb
where code = 'member_yearly';

create unique index if not exists entitlements_user_welcome_trial_uniq
  on entitlements(user_id)
  where source = 'trial' and source_ref = 'welcome_trial';
