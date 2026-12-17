-- Download statistics: one row per completed download start via /v1/download.
-- 口径：GET 且回源 200 记一次（HEAD 预检与 206 断点续传不重复计数），
-- 同 IP+文件 3 秒窗口去重（见 routes/download.rs）。

create table if not exists download_events (
  id bigint generated always as identity primary key,
  file_key text not null,
  platform text not null default 'other'
    check (platform in ('macos', 'windows', 'linux', 'other')),
  source text not null default 'other'
    check (source in ('website', 'desktop', 'other')),
  ip_hash text,
  user_agent text,
  created_at timestamptz not null default now()
);

create index if not exists download_events_created_idx on download_events (created_at desc);
create index if not exists download_events_file_idx on download_events (file_key, created_at desc);
