# xiangqix-server 架构设计

> **私有闭源仓库**（All Rights Reserved）。与开源端共享 [`xq_sync_proto`](../../xiangqix/crates/xq_sync_proto) 协议 crate 与 `openapi/openapi.json` 契约。

## 1. 模块化单体拓扑

```
xqs_api (axum 0.8 + tower-http + utoipa)
  ├── routes::meta     (/healthz, /readyz, /v1/meta, /openapi.json)
  ├── routes::auth     (weapp login, qr tickets, email OTP, sms OTP, refresh, logout)
  ├── routes::account  (/v1/me, /v1/me/entitlements, /v1/redeem)
  └── routes::sync     (/v1/sync/push, /v1/sync/pull, /v1/sync/records/...)
        │
        ├── xqs_domain      (套餐能力、有效权益叠加、额度校验)
        └── xq_sync_proto   (共享开源 crate：Payload v1、指纹、冲突裁决 policy::resolve)
```

各模块运行在同一进程、同一个 PostgreSQL 16 数据库（按业务分表），内部不跨表直接写入，后期如需拆分只按模块抽离。

## 2. 阿里云部署架构（Phase 1 → 演进）

- **Phase 1（单机高性价比）**：阿里云 ECS + Docker Compose（Nginx/Caddy TLS 终端 + `xiangqix-server` + PostgreSQL 16 + Redis 7），已备案域名 `api.xiangqix.com`；每日 `pg_dump` 加密上传阿里云 OSS。
- **Phase 2+**：邮件验证码接入阿里云 DirectMail；云端谱库与用户快照走阿里云 OSS + CDN（Ed25519 签名清单）；AI 拍照识谱走本地 `xq_link_vision` ONNX 或阿里云百炼 Qwen-VL。
- **Phase 3 扩容**：PostgreSQL 迁入阿里云 RDS，Redis 迁入阿里云 Tair，应用容器迁入阿里云 ACK 或 SAE（≥2 无状态实例）。

## 3. 决策记录（ADRs）

- [ADR-0001: Rust 模块化单体](adr/0001-rust-modular-monolith.md)
- [ADR-0002: 个人主体身份体系与小程序码扫码登录](adr/0002-personal-entity-identity-and-qr-login.md)
- [ADR-0003: 服务端裁决的多端增量同步协议](adr/0003-server-resolved-delta-sync.md)
- [ADR-0004: 轻会员分层、权益叠加与克制商业化](adr/0004-light-membership-and-entitlements.md)
- [ADR-0005: 阿里云 ECS 部署、OSS 备份与高可用演进](adr/0005-aliyun-ecs-deployment-and-backup.md)
- [ADR-0006: OpenAPI 3.1 契约生成与 `/v1` 版本策略](adr/0006-api-contract-and-versioning.md)
