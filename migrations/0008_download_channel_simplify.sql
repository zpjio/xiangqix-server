-- Download channel simplification: drop per-release whitelist columns.
-- version/files duplicated version.json (the single source of truth) and required
-- manual sync on every release. CDN redirect now relies on structural validation
-- of the object key (dl/<semver>/<installer-file>) in download_channel.rs: the
-- CDN base is fixed and back-to-source is the same OSS bucket, so the whitelist
-- added no real security. Dropping these columns makes releases maintenance-free.

alter table download_channel
  drop column if exists version,
  drop column if exists files;
