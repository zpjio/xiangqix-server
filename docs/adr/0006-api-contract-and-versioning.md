# ADR-0006: OpenAPI 3.1 契约生成与 `/v1` 版本策略

- **状态**：已采纳（Phase 0）

## 背景

桌面端（Rust）、服务端（Rust）与移动端（TypeScript / Taro）分属不同仓库，需要强契约避免字段拼写或枚举值漂移。

## 决策

1. 所有 HTTP DTO 统一放在开源 `xq_sync_proto`（启用 `openapi` feature 派生 `utoipa::ToSchema`），由 `xqs_api` 的 `gen-openapi` 二进制生成 `openapi/openapi.json` 并提交入库。
2. `scripts/check.sh` 自动校验当前代码生成的 OpenAPI 文档与仓库提交版本零差异（drift check）。
3. 移动端（`xiangqix-mobile`）通过 `openapi-typescript` 从 `openapi/openapi.json` 生成 TypeScript 请求/响应类型。
4. `/v1` 路径下只允许向后兼容的增量字段（`#[serde(default)]`），错误统一使用 RFC 9457 `application/problem+json`。
