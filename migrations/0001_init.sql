-- Initial schema for xiangqix-server (PostgreSQL 16)
-- Uses built-in PostgreSQL 13+ gen_random_uuid() (no pgcrypto extension required).

create table if not exists users (
  id uuid primary key default gen_random_uuid(),
  nickname text not null,
  avatar_url text,
  status text not null default 'active'
    check (status in ('active','deletion_pending','deleted','banned')),
  sync_seq bigint not null default 0,
  deletion_requested_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists identities (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(id) on delete cascade,
  provider text not null check (provider in ('wechat_weapp','wechat_union','phone','email','apple')),
  provider_uid text not null,
  provider_meta jsonb not null default '{}'::jsonb,
  secret_ciphertext bytea,
  created_at timestamptz not null default now(),
  last_used_at timestamptz,
  unique (provider, provider_uid)
);

create table if not exists sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(id) on delete cascade,
  family_id uuid not null,
  device_id text not null,
  device_name text not null default '',
  platform text not null check (platform in
    ('desktop-mac','desktop-win','desktop-linux','weapp','h5','ios','android')),
  app_version text not null default '',
  refresh_token_hash bytea not null unique,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  revoke_reason text
);

create index if not exists sessions_active_idx
  on sessions(user_id)
  where revoked_at is null;

create table if not exists sync_records (
  user_id uuid not null references users(id) on delete cascade,
  entity_type text not null,
  entity_id text not null,
  server_version bigint not null,
  schema_version smallint not null default 1,
  deleted boolean not null default false,
  client_updated_at bigint not null,
  device_id text not null,
  payload jsonb,
  payload_hash text,
  payload_bytes integer not null default 0,
  fingerprint text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (user_id, entity_type, entity_id)
);

create index if not exists sync_records_pull_idx
  on sync_records(user_id, server_version);

create index if not exists sync_records_fp_idx
  on sync_records(user_id, fingerprint)
  where fingerprint is not null and not deleted;

create table if not exists sync_mutation_log (
  user_id uuid not null references users(id) on delete cascade,
  mutation_id uuid not null,
  result jsonb not null,
  created_at timestamptz not null default now(),
  primary key (user_id, mutation_id)
);

create table if not exists plans (
  code text primary key,
  name text not null,
  features jsonb not null,
  active boolean not null default true
);

insert into plans (code, name, features) values
  (
    'free',
    '免费账号',
    '{"max_synced_games":200,"max_devices":3,"sync_review":false,"cloud_book_channel":"base","vision_daily":5,"snapshot_days":0}'::jsonb
  ),
  (
    'member',
    '象棋X 会员',
    '{"max_synced_games":20000,"max_devices":10,"sync_review":true,"cloud_book_channel":"pro","vision_daily":100,"snapshot_days":30}'::jsonb
  )
on conflict (code) do nothing;

create table if not exists entitlements (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references users(id) on delete cascade,
  plan_code text not null references plans(code),
  source text not null check (source in ('redeem','early_bird','purchase','admin','trial')),
  source_ref text,
  starts_at timestamptz not null default now(),
  ends_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists entitlements_user_idx
  on entitlements(user_id, ends_at);

create table if not exists redeem_codes (
  id uuid primary key default gen_random_uuid(),
  code_hash bytea not null unique,
  batch text not null,
  plan_code text not null references plans(code),
  duration_days integer not null check (duration_days > 0),
  max_uses integer not null default 1,
  used_count integer not null default 0,
  expires_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists redemptions (
  id uuid primary key default gen_random_uuid(),
  code_id uuid not null references redeem_codes(id),
  user_id uuid not null references users(id) on delete cascade,
  entitlement_id uuid not null references entitlements(id),
  redeemed_at timestamptz not null default now(),
  unique (code_id, user_id)
);

create table if not exists audit_log (
  id bigserial primary key,
  user_id uuid,
  actor text not null,
  action text not null,
  detail jsonb not null default '{}'::jsonb,
  ip inet,
  created_at timestamptz not null default now()
);
