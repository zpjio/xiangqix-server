-- Early-bird lifetime seat cap (without touching admin-managed pricing) and
-- refreshed SKU descriptions clarifying cloud AI coach & mobile points exemption.

UPDATE billing_skus
SET stock_limit = 200,
    updated_at = now()
WHERE code = 'pro_lifetime'
  AND stock_limit IS NULL;

UPDATE billing_skus
SET description = '5,000 局云棋谱 · 5 台设备 · 每日 15 次云端 AI 教练 · 手机免积分 · 复盘云同步',
    updated_at = now()
WHERE code = 'pro_monthly'
  AND description = '5,000 局云棋谱 · 5 台设备 · 每日 15 次云端 AI 教练 · 复盘云同步';

UPDATE billing_skus
SET description = '5,000 局云棋谱 · 5 台设备 · 每日 15 次云端 AI 教练 · 手机免积分 · 季度优惠',
    updated_at = now()
WHERE code = 'pro_quarterly'
  AND description = '5,000 局云棋谱 · 5 台设备 · 每日 15 次云端 AI 教练 · 季度优惠';

UPDATE billing_skus
SET description = '每日 30 次云端 AI 教练 · 手机免积分 · 解锁桌面版连线自动下棋与数字人直播',
    updated_at = now()
WHERE code = 'pro_yearly'
  AND description = '每日 30 次云端 AI 教练 · 解锁桌面版连线自动下棋与数字人直播';

UPDATE billing_skus
SET description = '一次开通永久有效 · 全量 Pro 年卡权益（含 30 次/日云端 AI、自动走棋与直播推流）',
    updated_at = now()
WHERE code = 'pro_lifetime'
  AND description = '一次开通永久有效 · 全量 Pro 年卡权益与桌面端高级功能';
