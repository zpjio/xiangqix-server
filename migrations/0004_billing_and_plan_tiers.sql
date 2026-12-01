-- Commercial plan tiers (Pro monthly/quarterly vs yearly/lifetime) and DoloPay billing tables.

-- 1. Update Pro tier quotas (5,000 synced games, 5 devices) and add yearly/lifetime tier with link_auto_play.
update plans
set
  name = '象棋X Pro',
  features = '{"max_synced_games":5000,"max_devices":5,"sync_review":true,"cloud_book_channel":"pro","vision_daily":100,"snapshot_days":30,"link_auto_play":false}'::jsonb
where code = 'member';

insert into plans (code, name, features) values
  (
    'member_yearly',
    '象棋X Pro 年卡/终身',
    '{"max_synced_games":5000,"max_devices":5,"sync_review":true,"cloud_book_channel":"pro","vision_daily":100,"snapshot_days":30,"link_auto_play":true}'::jsonb
  )
on conflict (code) do update
set
  name = excluded.name,
  features = excluded.features,
  active = true;

-- 2. Purchasable SKU catalog.
create table if not exists billing_skus (
  code text primary key,
  name text not null,
  description text not null default '',
  plan_code text not null references plans(code),
  duration_days integer check (duration_days is null or duration_days > 0),
  price_cents integer not null check (price_cents > 0),
  original_price_cents integer check (original_price_cents is null or original_price_cents >= price_cents),
  badge text,
  recommended boolean not null default false,
  sort_order integer not null default 0,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

insert into billing_skus (
  code, name, description, plan_code, duration_days,
  price_cents, original_price_cents, badge, recommended, sort_order, active
) values
  (
    'pro_monthly',
    'Pro 月卡',
    '5,000 局云棋谱 · 5 台设备 · 复盘报告同步 · Pro 谱库',
    'member',
    31,
    600,
    1200,
    '限时5折',
    false,
    10,
    true
  ),
  (
    'pro_quarterly',
    'Pro 季卡',
    '5,000 局云棋谱 · 5 台设备 · 折合 ¥5/月',
    'member',
    93,
    1500,
    3000,
    '限时5折',
    false,
    20,
    true
  ),
  (
    'pro_yearly',
    'Pro 年卡',
    '全量 Pro 权益 + 解锁桌面版连线自动下棋（折合 ¥3.67/月）',
    'member_yearly',
    366,
    4400,
    8800,
    '5折主推 · 含自动下棋',
    true,
    30,
    true
  ),
  (
    'pro_lifetime',
    '早鸟终身版',
    '一次买断永久有效 · 全量 Pro 权益 + 桌面版连线自动下棋',
    'member_yearly',
    null,
    19800,
    null,
    '限量早鸟',
    false,
    40,
    true
  )
on conflict (code) do update
set
  name = excluded.name,
  description = excluded.description,
  plan_code = excluded.plan_code,
  duration_days = excluded.duration_days,
  price_cents = excluded.price_cents,
  original_price_cents = excluded.original_price_cents,
  badge = excluded.badge,
  recommended = excluded.recommended,
  sort_order = excluded.sort_order,
  active = excluded.active,
  updated_at = now();

-- 3. User billing orders (gateway-agnostic; DoloPay is the initial provider).
create table if not exists billing_orders (
  id uuid primary key default gen_random_uuid(),
  out_trade_no text not null unique,
  user_id uuid not null references users(id) on delete cascade,
  sku_code text not null references billing_skus(code),
  sku_name text not null,
  plan_code text not null references plans(code),
  duration_days integer check (duration_days is null or duration_days > 0),
  amount_cents integer not null check (amount_cents > 0),
  channel text not null check (channel in ('alipay', 'wechat')),
  provider text not null default 'dolopay',
  provider_order_id text,
  remark_code text,
  cashier_url text,
  status text not null default 'pending'
    check (status in ('pending', 'awaiting_approval', 'paid', 'expired', 'rejected', 'refunded')),
  entitlement_id uuid references entitlements(id),
  expires_at timestamptz not null,
  paid_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists billing_orders_user_idx
  on billing_orders(user_id, created_at desc);

create index if not exists billing_orders_status_idx
  on billing_orders(status, created_at desc);

-- 4. Webhook idempotency & raw audit ledger.
create table if not exists billing_webhook_events (
  idempotency_key text primary key,
  provider text not null,
  order_id uuid references billing_orders(id),
  payload jsonb not null default '{}'::jsonb,
  processed_at timestamptz not null default now()
);
