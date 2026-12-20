-- P1 Config Center, Scheduled Campaigns & Coupons:
-- 1. Add optional campaign schedule & real stock limits to billing_skus.
-- 2. Add billing_coupons & billing_coupon_redemptions for promo codes, creator discounts, and win-back coupons.
-- 3. Track coupon_code and discount_cents on billing_orders for full auditability.

alter table billing_skus
  add column if not exists starts_at timestamptz,
  add column if not exists ends_at timestamptz,
  add column if not exists stock_limit integer check (stock_limit is null or stock_limit > 0),
  add column if not exists stock_sold integer not null default 0;

create table if not exists billing_coupons (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,
  description text not null default '',
  discount_type text not null check (discount_type in ('fixed_cents', 'percent_off')),
  discount_value integer not null check (discount_value > 0),
  min_amount_cents integer not null default 0 check (min_amount_cents >= 0),
  sku_codes jsonb not null default '[]'::jsonb,
  max_uses integer check (max_uses is null or max_uses > 0),
  used_count integer not null default 0,
  per_user_limit integer not null default 1 check (per_user_limit > 0),
  starts_at timestamptz,
  ends_at timestamptz,
  campaign_tag text not null default '',
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists billing_coupons_active_idx
  on billing_coupons(code)
  where active = true;

alter table billing_orders
  add column if not exists coupon_code text,
  add column if not exists discount_cents integer not null default 0;

create table if not exists billing_coupon_redemptions (
  id uuid primary key default gen_random_uuid(),
  coupon_id uuid not null references billing_coupons(id),
  user_id uuid not null references users(id) on delete cascade,
  order_id uuid not null unique references billing_orders(id) on delete cascade,
  discount_cents integer not null check (discount_cents >= 0),
  redeemed_at timestamptz not null default now()
);

create index if not exists billing_coupon_redemptions_user_idx
  on billing_coupon_redemptions(coupon_id, user_id);
