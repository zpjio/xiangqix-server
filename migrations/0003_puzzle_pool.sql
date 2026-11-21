-- Auto-rotating daily puzzle pool for zero-ops cloud puzzle rotation
create table if not exists puzzle_pool (
  id uuid primary key default gen_random_uuid(),
  fingerprint text not null unique,
  pool_order serial not null,
  title text not null,
  category text not null default 'tactics',
  difficulty text not null default '进阶',
  stars smallint not null default 2 check (stars between 1 and 5),
  fen text not null,
  side_to_move text not null default 'red' check (side_to_move in ('red', 'black')),
  solution_iccs jsonb not null,
  hint text not null default '',
  source_label text not null default '云端精选残局',
  enabled boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists puzzle_pool_enabled_order_idx
  on puzzle_pool (enabled, pool_order desc, id);
