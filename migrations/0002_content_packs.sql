-- Cloud curated game packs & daily puzzle catalog for xiangqix-server.

create table if not exists content_packs (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  title text not null,
  subtitle text not null default '',
  description text not null default '',
  category text not null default 'classic'
    check (category in ('classic','tournament','opening','endgame','master')),
  tier text not null default 'free'
    check (tier in ('free','member')),
  version bigint not null default 1,
  status text not null default 'draft'
    check (status in ('draft','published','archived')),
  tags jsonb not null default '[]'::jsonb,
  game_count integer not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  published_at timestamptz
);

create index if not exists content_packs_status_ver_idx
  on content_packs(status, version);

create table if not exists content_pack_games (
  id uuid primary key default gen_random_uuid(),
  pack_id uuid not null references content_packs(id) on delete cascade,
  sort_order integer not null default 0,
  title text not null,
  red_player text not null default '',
  black_player text not null default '',
  event text not null default '',
  game_date text not null default '',
  result text not null default '*',
  opening_tag text not null default '',
  start_fen text not null default '',
  moves_uci text not null default '',
  pgn text not null,
  fingerprint text not null,
  tags jsonb not null default '[]'::jsonb,
  notes text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (pack_id, fingerprint)
);

create index if not exists content_pack_games_pack_sort_idx
  on content_pack_games(pack_id, sort_order, created_at);

create table if not exists daily_puzzles (
  id uuid primary key default gen_random_uuid(),
  puzzle_date date not null unique,
  title text not null,
  category text not null default 'tactics',
  difficulty text not null default '进阶',
  stars smallint not null default 2 check (stars between 1 and 5),
  fen text not null,
  side_to_move text not null default 'red'
    check (side_to_move in ('red','black')),
  solution_iccs jsonb not null,
  hint text not null default '',
  source_label text not null default '每日精武局',
  status text not null default 'published'
    check (status in ('draft','published')),
  version bigint not null default 1,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists daily_puzzles_status_date_idx
  on daily_puzzles(status, puzzle_date desc);
