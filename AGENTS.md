# AGENTS.md — xiangqix-server

Private backend service for XiangqiX (`xiangqix` + `xiangqix-mobile`).

## Rules

- Modular monolith in Rust (`xqs_domain` + `xqs_api`); do not bypass `xq_sync_proto::policy::resolve` for conflict resolution.
- Keep `xqs_domain` free of HTTP/DB dependencies.
- Never use `sqlx::query!` compile-time macros (use runtime `sqlx::query`) so CI and local tests compile without a live database.
- Keep `openapi/openapi.json` in sync with `xqs_api` (`cargo run -p xqs_api --bin gen-openapi -- --output openapi/openapi.json`).
- Never store plaintext refresh tokens, SMS/email OTP codes, or secrets in logs or non-encrypted columns.
- Run `./scripts/check.sh` before committing.
