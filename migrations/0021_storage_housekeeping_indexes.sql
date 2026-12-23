-- Indexes to keep periodic cleanup of sync_mutation_log and expired/revoked sessions fast.

create index if not exists sync_mutation_log_created_idx
  on sync_mutation_log(created_at);

create index if not exists sessions_cleanup_idx
  on sessions(expires_at, revoked_at);
