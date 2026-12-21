-- Short-code snapshot table for WeChat Mini Program parameterized sun codes (`scene = s_<code>`).

create table if not exists share_snapshots (
  code text primary key,
  token text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

create index if not exists share_snapshots_expires_idx
  on share_snapshots(expires_at);
