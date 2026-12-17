-- Download channel switch: ECS direct streaming vs CDN 302 redirect.
-- 单行 kv 表：mode=ecs/cdn，cdn 模式下载走 302 跳转到 cdn_base 下的同路径文件。
-- files 是「平台 -> 文件名」映射（cdn 模式白名单校验，防开放重定向/路径穿越）。

create table if not exists download_channel (
  id smallint primary key default 1 check (id = 1),
  mode text not null default 'ecs' check (mode in ('ecs', 'cdn')),
  cdn_base text not null default 'https://cdn.xiangqix.com',
  -- 阿里云 CDN URL 鉴权（A 型）主/备密钥；未设置则不启用签名。
  cdn_auth_key_a text,
  cdn_auth_key_b text,
  -- 当前发布版本号（cdn 模式校验 key 里的 version 必须匹配）
  version text,
  -- 平台 -> 文件名 JSON，如 {"windows":"XiangqiX-1.5.3-setup.exe",...}
  files jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

insert into download_channel (id, mode, cdn_base, version, files)
values (1, 'ecs', 'https://cdn.xiangqix.com', null, '{}'::jsonb)
on conflict (id) do nothing;

-- download_events.source 增加 'cdn'（302 跳 CDN 时也记一次，通道用量可比对）。
alter table download_events
  drop constraint if exists download_events_source_check;
alter table download_events
  add constraint download_events_source_check
  check (source in ('website', 'desktop', 'cdn', 'other'));
