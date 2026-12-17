# 阿里云 ECS 部署手册（Phase 1）

适用于：**阿里云 ECS + 个人主体微信小程序 + 备案中的 `xiangqix.com`**。

> **2c2g Ubuntu ECS 直装方案**：若在 2 核 2G 等轻量 ECS 上采用原生 systemd 部署（不依赖 Docker Hub 拉镜、内存占用更低），可直接使用 [../systemd/deploy-ecs.sh](../systemd/deploy-ecs.sh)、[../systemd/xiangqix-server.service](../systemd/xiangqix-server.service)、[../systemd/Caddyfile](../systemd/Caddyfile) 与 [../systemd/backup-pg-oss.sh](../systemd/backup-pg-oss.sh)。下文为 Docker Compose 容器化方案（用于 ACR / ACK / SAE 扩容）。

---

## 一、备案完成前（立即可做的联调）

1. **ECS 安全组放行端口**：仅放行 `22`（建议限定来源 IP）、`80`、`443`；PostgreSQL (`5432`) 与 Redis (`6379`) 绝不对公网暴露。
2. **安装 Docker Engine & Compose Plugin**：
   ```bash
   # Ubuntu/Debian 示例
   curl -fsSL https://get.docker.com | sh
   ```
3. **构建并上传镜像**（本机或推送到阿里云容器镜像服务 ACR 个人版）：
   ```bash
   # 在本机工作区执行（自动打包 xiangqix-server + xiangqix/crates + xiangqix-admin-pages）
   # 同级目录须包含 xiangqix-admin-pages（Vite 构建在镜像内完成，产物安装至 /usr/local/share/xiangqix-admin）
   cd /Users/zhangpengju/MyProjects/XiangqiX/xiangqix-server
   ./deploy/prod/build-image.sh registry.cn-hangzhou.aliyuncs.com/xiangqix/server:0.1.0
   docker push registry.cn-hangzhou.aliyuncs.com/xiangqix/server:0.1.0
   ```
4. **ECS 上初始化运行目录**：
   ```bash
   mkdir -p /opt/xiangqix
   # 拷贝 deploy/prod/{docker-compose.prod.yml,Caddyfile,.env.prod.example,backup-pg-oss.sh} 至 /opt/xiangqix/
   cd /opt/xiangqix
   cp .env.prod.example .env.prod
   chmod 600 .env.prod
   ```
5. **生成密钥并填入 `.env.prod`**：
   - `POSTGRES_PASSWORD` / `REDIS_PASSWORD`：`openssl rand -hex 24`
   - `XQS_JWT_PRIVATE_KEY_HEX`：`openssl rand -hex 32`（64 位十六进制，妥善保管，重启不丢失即可保持已签发 Access JWT 有效）
   - `WX_APPID` / `WX_SECRET`：填已注册微信小程序的 AppID 与 AppSecret；小程序未正式发布前，先设 `WX_ENV_VERSION=trial`（体验版），过审发布后再改为 `release`。
   - 若尚未配置阿里云 DirectMail SMTP，可先设 `XQS_FLAG_EMAIL_LOGIN_ENABLED=false`，待 DirectMail 发信域名验证通过后再开启。
6. **备案期间临时验活**：
   - 临时取消 `Caddyfile` 底部 `:80 { ... }` 注释并注释掉 `api.xiangqix.com { ... }`，启动栈：
     ```bash
     docker compose --env-file .env.prod -f docker-compose.prod.yml up -d
     curl -s http://127.0.0.1/healthz
     curl -s http://127.0.0.1/readyz
     curl -s http://127.0.0.1/v1/meta
     ```
   - 在微信开发者工具中可开启「不校验合法域名」直接联调体验版小程序与桌面端开发版。

---

## 二、域名备案通过后（正式上线切换）

1. **DNS 解析**：添加 A 记录 `api.xiangqix.com` → 阿里云 ECS 公网 IP。
2. **恢复 HTTPS `Caddyfile`**：启用 `api.xiangqix.com { ... }`、注释 `:80` 临时块，重启 Caddy 自动签发 Let's Encrypt 证书：
   ```bash
   docker compose --env-file .env.prod -f docker-compose.prod.yml up -d --force-recreate caddy
   curl -s https://api.xiangqix.com/healthz
   ```
3. **微信小程序后台配置**：
   - 开发管理 → 开发设置 → 服务器域名 → `request合法域名` 添加 `https://api.xiangqix.com`。
   - **微信扫码确认页路径**：确保小程序已发布包含 `pages/qr-confirm/index` 的版本（对应 `WX_QR_PAGE`），并将 `.env.prod` 中的 `WX_ENV_VERSION=release` 打开后重启 `api`。
4. **阿里云 DirectMail（邮件推送）**：
   - 建议使用子域 `mail.xiangqix.com` 配置 SPF / DKIM / MX 解析并申请发信地址 `noreply@mail.xiangqix.com`，SMTP 服务器 `smtpdm.aliyun.com:465`。
5. **每日加密备份至阿里云 OSS**：
   - 安装并配置 `ossutil`，在 `crontab -e` 添加：
     ```cron
     30 3 * * * OSS_BUCKET=xiangqix-backups BACKUP_ENC_PASSPHRASE=你的强口令 /opt/xiangqix/backup-pg-oss.sh >> /var/log/xiangqix-backup.log 2>&1
     ```
   - 在 OSS 控制台设置 `pg/` 前缀 30 天过期清理规则，并每月抽样执行一次 `pg_restore` 演练。

---

## 三、商业化计费：DoloPay 网关部署与接入

个人收款码免签约支付网关（`pay.xiangqix.com`）与 `xiangqix-server` 计费模块（0004 迁移、
`/v1/billing/*`、`/v1/webhooks/dolopay`）的完整上线步骤见 [../dolopay/README.md](../dolopay/README.md)。
生产密钥只需在 `.env.prod` 中填 `XQS_DOLOPAY_APP_SECRET`（其余 `XQS_DOLOPAY_*` 已预填）并
`--force-recreate api` 重启，`XQS_AUTO_MIGRATE=true` 会自动执行 0004 迁移。
