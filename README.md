# xiangqix-server (Private)

象棋X（XiangqiX）后端服务，覆盖桌面端 `xiangqix` 与移动端 `xiangqix-mobile`（微信小程序 / H5）的统一账号、会员权益与多端增量同步。

> **当前状态（Phase 1A 后端就绪）**：已完成微信小程序登录、`wxacode.getUnlimited` 小程序码桌面扫码登录、邮箱验证码登录、Ed25519 JWT + Refresh Token 轮换与重放家族吊销、设备管理、权益读取、事务型增量同步（`push` / `pull` `full|summary` / 按需单条拉取）以及阿里云 ECS 生产部署套件。

## 目录结构

- `crates/xqs_domain`：纯业务逻辑（套餐能力、有效权益叠加计算、额度校验）
- `crates/xqs_api`：`axum` HTTP 服务二进制（`xiangqix-server`）与 OpenAPI 生成器（`gen-openapi`）
- `migrations/`：`sqlx` PostgreSQL 迁移脚本
- `openapi/openapi.json`：代码生成的 OpenAPI 3.1 规范（CI 检查与代码无漂移）
- `deploy/docker-compose.yml`：本地开发用 PostgreSQL 16 + Redis 7
- `deploy/prod/`：阿里云 ECS 容器化部署套件（`Dockerfile`、`docker-compose.prod.yml`、`Caddyfile`、OSS 加密备份脚本）—— **历史 docker compose 方案，当前生产为 systemd 直装**，以工作区 `docs/ops/` 运维手册为准
- `deploy/systemd/`：当前生产实际使用的 systemd 部署脚本与单元（`deploy-ecs.sh` 等）
- `docs/`：架构总览与 ADR 决策记录

## 常用命令

```bash
# 运行格式、clippy、单测与 OpenAPI 漂移校验
./scripts/check.sh

# 启动本地 Postgres & Redis
docker compose -f deploy/docker-compose.yml up -d

# 启动本地联调服务（dev 模式允许 dev:<id> 登录与日志输出邮箱验证码）
XQS_AUTO_MIGRATE=true XQS_ALLOW_DEV_AUTH=true cargo run -p xqs_api

# 含 Postgres 全链路集成测试
XQS_TEST_DATABASE_URL=postgres://xqs:xqs@localhost:5432/xqs cargo test -p xqs_api -- --include-ignored
```

## 管理端 Web UI（`/admin`）

生产与本地联调的管理控制台由同级仓库 [xiangqix-admin-pages](https://github.com/zpjio/xiangqix-admin-pages) 的 Vite 构建产物提供（`base: '/admin/'`，输出 `dist/`）。服务端通过 `XQS_ADMIN_DIST` 指向该目录（未设置时若存在 `/usr/local/share/xiangqix-admin` 则自动使用）。Docker 镜像与 `deploy/systemd/deploy-ecs.sh` 会在构建阶段打包 `dist/` 至该路径；管理 API 仍在同域 `/v1/admin/*`。
