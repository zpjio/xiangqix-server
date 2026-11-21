# ADR-0001: Rust 模块化单体

- **状态**：已采纳（Phase 0）

## 背景

`xiangqix` 的核心象棋规则（`xq_rules`）、PGN-XQ 变着树解析（`xq_pgn`）与本地存储（`xq_storage`）均以 Rust 编写。`xiangqix-mobile/packages/server` 中的 Express/JSON 原型缺少规范校验，且无法复用核心规则 crate。

## 决策

服务端采用 **Rust（`axum 0.8` + `sqlx 0.8` + `PostgreSQL 16` + `Redis 7`）模块化单体**：
1. 同步协议与冲突裁决提取为开源 crate `xq_sync_proto`，由服务端与桌面端共同依赖，避免两端策略漂移。
2. 服务端后期可直接引入 `xq_rules` / `xq_pgn` 在后端校验 PGN 合法性与计算指纹，无需 TS/Rust 双重实现。
3. 使用单一进程与单一 PostgreSQL 实例，通过内部模块边界隔离 `auth` / `account` / `sync` / `entitlements` / `catalog`。

## 后果

- **正面**：类型与协议单一来源；静态二进制内存占用极低（适合单台阿里云 ECS 起步）；编译期零数据库依赖（禁用 `sqlx::query!` 宏）。
- **负面**：引入 `utoipa` / `sqlx` 后首次编译时间略长，通过 workspace 共享缓存缓解。
