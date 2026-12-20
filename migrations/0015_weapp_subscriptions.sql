-- WeChat Mini Program one-time subscribe message quota tracking.

create table if not exists weapp_message_subscriptions (
  user_id uuid not null references users(id) on delete cascade,
  scene text not null check (scene in ('daily_train', 'challenge', 'account')),
  template_id text not null,
  remaining_quota integer not null default 0 check (remaining_quota >= 0),
  last_subscribed_at timestamptz not null default now(),
  last_sent_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (user_id, scene, template_id)
);

create index if not exists weapp_message_subscriptions_ready_idx
  on weapp_message_subscriptions(scene, last_sent_at)
  where remaining_quota > 0;
