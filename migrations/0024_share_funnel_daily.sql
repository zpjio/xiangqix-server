-- Daily rollup table for Mini Program / H5 share conversion funnel events.
-- Compact aggregation (zero raw event bloat, no retention cron required).

create table if not exists share_funnel_daily (
  day date not null,
  direction text not null check (direction in ('outbound', 'inbound')),
  src text not null,
  channel text not null,
  platform text not null default 'weapp',
  hits bigint not null default 0,
  updated_at timestamptz not null default now(),
  primary key (day, direction, src, channel, platform)
);

create index if not exists share_funnel_daily_day_idx
  on share_funnel_daily (day desc);
