-- Site inbox messages: direct per-user messages (with dedupe) + segmented admin broadcast campaigns.

create table if not exists user_messages (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(id) on delete cascade,
  category text not null check (category in ('system', 'membership', 'promo', 'content')),
  title text not null,
  body text not null,
  platforms text[] not null default array['desktop','h5','weapp']::text[],
  action_type text not null default 'none'
    check (action_type in ('none', 'open_upgrade', 'open_url', 'open_sync')),
  action_label text,
  action_target text,
  dedupe_key text,
  read_at timestamptz,
  deleted_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists user_messages_user_idx
  on user_messages(user_id, created_at desc)
  where deleted_at is null;

create unique index if not exists user_messages_dedupe_uidx
  on user_messages(user_id, dedupe_key)
  where dedupe_key is not null;

create table if not exists inbox_campaigns (
  id uuid primary key default gen_random_uuid(),
  category text not null check (category in ('system', 'membership', 'promo', 'content')),
  title text not null,
  body text not null,
  audience text not null default 'all'
    check (audience in ('all', 'free', 'member', 'member_only', 'member_yearly', 'expiring_soon')),
  platforms text[] not null default array['desktop','h5','weapp']::text[],
  action_type text not null default 'none'
    check (action_type in ('none', 'open_upgrade', 'open_url', 'open_sync')),
  action_label text,
  action_target text,
  active boolean not null default true,
  published_at timestamptz not null default now(),
  expires_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists inbox_campaigns_active_idx
  on inbox_campaigns(published_at desc)
  where active = true;

create table if not exists inbox_campaign_reads (
  campaign_id uuid not null references inbox_campaigns(id) on delete cascade,
  user_id uuid not null references users(id) on delete cascade,
  read_at timestamptz,
  deleted_at timestamptz,
  primary key (campaign_id, user_id)
);
