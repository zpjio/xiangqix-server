-- Add missing secondary/FK/retention indexes across audit, identity, billing, and inbox tables.

create index if not exists audit_log_created_idx
  on audit_log(created_at desc);

create index if not exists audit_log_user_created_idx
  on audit_log(user_id, created_at desc)
  where user_id is not null;

create index if not exists audit_log_action_created_idx
  on audit_log(action, created_at desc);

create index if not exists identities_user_id_idx
  on identities(user_id);

create index if not exists redemptions_user_id_idx
  on redemptions(user_id);

create index if not exists billing_orders_pending_expires_idx
  on billing_orders(expires_at)
  where status = 'pending';

create index if not exists billing_webhook_events_order_idx
  on billing_webhook_events(order_id)
  where order_id is not null;

create index if not exists billing_webhook_events_processed_idx
  on billing_webhook_events(processed_at);

create index if not exists inbox_campaign_reads_user_idx
  on inbox_campaign_reads(user_id, campaign_id);
