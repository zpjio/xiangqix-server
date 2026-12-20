-- Replace legacy high-pressure '限时5折' SKU badges/descriptions with calm, transparent copy.
-- Only updates rows that still carry the original seeded badge/description to preserve custom admin edits.

UPDATE billing_skus
SET badge = '按月灵活',
    description = '5,000 局云棋谱 · 5 台设备 · 每日 50 次 AI 教练 · 复盘云同步',
    updated_at = now()
WHERE code = 'pro_monthly' AND badge = '限时5折';

UPDATE billing_skus
SET badge = '折合 ¥5/月',
    description = '5,000 局云棋谱 · 5 台设备 · 每日 50 次 AI 教练 · 季度优惠',
    updated_at = now()
WHERE code = 'pro_quarterly' AND badge = '限时5折';

UPDATE billing_skus
SET badge = '最划算 · 折合 ¥3.67/月',
    description = '每日 150 次 AI 教练 · 解锁桌面版连线自动下棋与数字人直播',
    updated_at = now()
WHERE code = 'pro_yearly' AND badge = '5折主推 · 含自动下棋';

UPDATE billing_skus
SET badge = '限量早鸟',
    description = '一次开通永久有效 · 全量 Pro 年卡权益与桌面端高级功能',
    updated_at = now()
WHERE code = 'pro_lifetime' AND badge = '限量早鸟';
