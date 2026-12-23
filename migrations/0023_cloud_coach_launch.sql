-- Conservative launch quotas & daily budget caps for Cloud AI Coach (`coach_explain` / `game_summary`).
-- Start small to validate real user demand safely with graceful peak-hour fallback; scale quotas later as needed.

UPDATE plans
SET features = jsonb_set(
    jsonb_set(features, '{ai_coach}', 'true'::jsonb, true),
    '{ai_coach_daily}', '3'::jsonb, true
)
WHERE code = 'free';

UPDATE plans
SET features = jsonb_set(
    jsonb_set(features, '{ai_coach}', 'true'::jsonb, true),
    '{ai_coach_daily}', '15'::jsonb, true
)
WHERE code = 'member';

UPDATE plans
SET features = jsonb_set(
    jsonb_set(features, '{ai_coach}', 'true'::jsonb, true),
    '{ai_coach_daily}', '30'::jsonb, true
)
WHERE code = 'member_yearly';

UPDATE billing_skus
SET description = '5,000 局云棋谱 · 5 台设备 · 每日 15 次云端 AI 教练 · 复盘云同步',
    updated_at = now()
WHERE code = 'pro_monthly'
  AND description = '5,000 局云棋谱 · 5 台设备 · 每日 50 次 AI 教练 · 复盘云同步';

UPDATE billing_skus
SET description = '5,000 局云棋谱 · 5 台设备 · 每日 15 次云端 AI 教练 · 季度优惠',
    updated_at = now()
WHERE code = 'pro_quarterly'
  AND description = '5,000 局云棋谱 · 5 台设备 · 每日 50 次 AI 教练 · 季度优惠';

UPDATE billing_skus
SET description = '每日 30 次云端 AI 教练 · 解锁桌面版连线自动下棋与数字人直播',
    updated_at = now()
WHERE code = 'pro_yearly'
  AND description = '每日 150 次 AI 教练 · 解锁桌面版连线自动下棋与数字人直播';

-- Enable cloud coach routes with conservative initial daily budget caps (500 fen = ¥5/day, 300 fen = ¥3/day).
-- When no provider is bound yet or daily budget is reached, the API returns a friendly peak-hour busy message.
UPDATE ai_task_routes
SET enabled = TRUE,
    daily_budget_fen = CASE WHEN daily_budget_fen = 0 THEN 500 ELSE daily_budget_fen END,
    updated_at = now()
WHERE task_key = 'coach_explain';

UPDATE ai_task_routes
SET enabled = TRUE,
    daily_budget_fen = CASE WHEN daily_budget_fen = 0 THEN 300 ELSE daily_budget_fen END,
    updated_at = now()
WHERE task_key = 'game_summary';
