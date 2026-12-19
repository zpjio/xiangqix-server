# DoloPay 上线手册（pay.xiangqix.com + xiangqix-server 计费接入）

> **2026-12-01 实际部署记录**（与下方通用步骤的差异）：
> - ECS（`i-2ze84bo1cg54xam94q38`，北京，39.96.162.151，Ubuntu 26.04）为 **systemd 直装**，无 Docker。
> - Node 22.20.0 装在 `/usr/local`（官方 tarball）；DoloPay 克隆在 `/opt/dolopay`，
>   以 systemd 服务 `dolopay.service` 运行（`ExecStart=/opt/dolopay/node_modules/.bin/tsx server.ts`，
>   监听 127.0.0.1:3000）。直接 `node server.ts` 会因无扩展名 TS 导入报 ERR_MODULE_NOT_FOUND，必须走 tsx。
> - `npm install` 需 `--legacy-peer-deps`（上游 vite@8 与根项目 esbuild@0.25 peer 冲突）。
> - DNS：`pay.xiangqix.com A 39.96.162.151`（RecordId 2127695890042349568，ali-api.py 添加）。
> - Caddy 块已追加至 `/etc/caddy/Caddyfile`（原文件备份在 `/etc/caddy/Caddyfile.bak-dolopay`），
>   证书 Let's Encrypt 自动签发成功。
> - 收款码走**方式 B 静态目录**：`/opt/dolopay/public/qrcodes/alipay.jpg`、`wechat.jpg`。
> - 审批通道：邮件（复用 `/etc/xiangqix/server.env` 的 DirectMail SMTP，`ADMIN_EMAIL=admin@xiangqix.com`）。
> - 应用已通过管理 API 创建：`name=xiangqix_prod`，真实 `appId=dp_a31f8193`（AppId 由 DoloPay 生成，
>   不是自定义字符串），AppSecret 已写入 `/etc/xiangqix/server.env` 的 `XQS_DOLOPAY_APP_SECRET`。
> - 管理后台密码：`DOLOPAY_ADMIN_PASSWORD` 存于 `/opt/dolopay/.env`（600 权限），
>   查看：`ssh`/Workbench 后 `grep DOLOPAY_ADMIN_PASSWORD /opt/dolopay/.env`。
>
> 以下为通用步骤存档。

> 前置状态：`xiangqix-server` 商业化付费分层与 DoloPay 扫码续费已实现
> （`migrations/0004_billing_and_plan_tiers.sql`、`crates/xqs_api/src/providers/dolopay.rs`、
> `POST /v1/webhooks/dolopay` 回调验签）。本手册覆盖 DoloPay 网关自身的 ECS 部署与两端对接。
>
> ⚠️ `pay.xiangqix.com` 属于 `xiangqix.com` 主域名的子域名，与 `api.xiangqix.com` 一样要求
> 备案完成后再走 443/HTTPS（阿里云 mainland ECS 未备案域名无法签发证书放行）。

## 1. DNS 解析

在阿里云 DNS 添加 A 记录：

```
pay.xiangqix.com  A  <ECS 公网 IP>
```

安全组仅放行 `22 / 80 / 443`；DoloPay 监听的 `127.0.0.1:3000` 绝不暴露公网。

## 2. ECS 部署 DoloPay（Node ≥ 20 + PM2）

```bash
ssh <ecs>
sudo apt install -y caddy   # 若尚未安装（systemd 直装方案）

git clone https://github.com/zpjio/dolopay.git /opt/dolopay
cd /opt/dolopay
npm install
cp /path/to/xiangqix-server/deploy/dolopay/.env.example .env

# 生成三个必填密钥后填入 .env：
#   DOLOPAY_ADMIN_PASSWORD=$(openssl rand -base64 18)
#   DOLOPAY_SESSION_SECRET=$(openssl rand -hex 32)
#   DOLOPAY_APPROVAL_SECRET=$(openssl rand -hex 32)
# 并确保 PUBLIC_BASE_URL=https://pay.xiangqix.com（必须在首次启动前写死）

npm run build
NODE_ENV=production pm2 start "npm start" --name dolopay
pm2 save && pm2 startup
chmod 700 /opt/dolopay/.data
```

三条铁律（DoloPay 官方安全清单）：
1. 公网必须 HTTPS（Caddy 反代，禁明文 HTTP 暴露后台/审批页）；
2. 首次启动前固定 `PUBLIC_BASE_URL` + 强口令 `DOLOPAY_ADMIN_PASSWORD` 及
   `DOLOPAY_SESSION_SECRET` / `DOLOPAY_APPROVAL_SECRET`，避免初始化窗口被人抢占；
3. `.env` 与 `.data/`（订单流水 + 收款码原图）严禁外泄，建议加入每日备份
   （可与 `backup-pg-oss.sh` 同一 crontab 打包上传 OSS）。

## 3. Caddy 反代 HTTPS

把 `Caddyfile-pay.conf` 的 `pay.xiangqix.com { ... }` 块追加到：

- Docker Compose 方案：`/opt/xiangqix/Caddyfile`（与 `api.xiangqix.com` 块并列，注意反代目标写
  `127.0.0.1:3000` 而不是容器名，DoloPay 跑在宿主机 PM2 上）
- systemd 直装方案：`/etc/caddy/Caddyfile`

```bash
caddy validate --config /etc/caddy/Caddyfile && systemctl reload caddy
curl -s https://pay.xiangqix.com/healthz        # 或打开首页确认证书签发成功
```

> Compose 部署时 Caddy 在容器内，`127.0.0.1:3000` 指向容器自身——需改为 `host.docker.internal`
> （并在 compose 给 caddy 服务加 `extra_hosts: ["host.docker.internal:host-gateway"]`），
> 或改为把 DoloPay 也放进 compose 网络后用服务名反代。二选一，不要直接照抄。

## 4. DoloPay 后台配置

1. **收款码配置**：登录 `https://pay.xiangqix.com` 管理后台 →「收款码配置」→ 分别上传
   支付宝 / 微信「收付款 → 二维码收款 → 保存图片」导出的原图（PNG/JPG/WebP，≤ 2MB，
   魔数校验），填写脱敏收款提示（如 `张*明`）。
   - 备选方式 B：将图片直接放入 `/opt/dolopay/public/qrcodes/alipay.png` 与
     `public/qrcodes/wechat.png`（后台上传的 `.data/qrcodes/` 优先级更高）。
2. **审批与接入 → 审批通道**：按需开启邮件（QQ/163/Gmail/Resend 预设或阿里云
   DirectMail）、飞书自定义机器人（建议勾选签名校验）、钉钉自定义机器人（安全设置选
   「加签」），每填一个点「保存并发送测试」验证连通性；支持多通道并发推送。
3. **审批与接入 → 创建应用**：应用名 `xiangqix_prod`，回调地址
   `https://api.xiangqix.com/v1/webhooks/dolopay`。创建后复制 `AppID` 与 `AppSecret`
   （只显示一次，立即保存到密码管理器）。

## 5. xiangqix-server 接入

本仓库已完成模板配置，只需在生产机填密钥并重启：

- 本地开发：`.env` 已新增 DoloPay 块，`XQS_DOLOPAY_APP_SECRET` 留空待填。
- 生产（Docker Compose）：`/opt/xiangqix/.env.prod` 已在
  `deploy/prod/.env.prod.example` 增加同名块，填入：

```bash
XQS_FLAG_BILLING_ENABLED=true
XQS_DOLOPAY_BASE_URL=https://pay.xiangqix.com
XQS_DOLOPAY_APP_ID=xiangqix_prod
XQS_DOLOPAY_APP_SECRET=<第 4.3 步拿到的 AppSecret>
XQS_DOLOPAY_NOTIFY_URL=https://api.xiangqix.com/v1/webhooks/dolopay
XQS_DOLOPAY_RETURN_URL=https://xiangqix.com/billing/success
```

生效方式（compose 的 api 服务带 `XQS_AUTO_MIGRATE=true`，重启即自动执行
`0004_billing_and_plan_tiers.sql`，写入 plans / billing_skus / billing_orders /
billing_webhook_events 并幂等 upsert SKU）：

```bash
cd /opt/xiangqix
docker compose --env-file .env.prod -f docker-compose.prod.yml up -d --force-recreate api
# systemd 直装方案： sudo systemctl restart xiangqix-server
```

验签说明（与 `dolopay.rs` 对齐）：回调头 `X-DoloPay-App-Id` + `X-DoloPay-Signature`
（或 payload 内 `sign`），签名为参数 ASCII 字典序 `k=v&...&key=<AppSecret>` 的
HMAC-SHA256 小写十六进制，服务端常数时间比对；`billing_webhook_events` 做幂等去重。

## 6. 上线前验收清单

- [ ] `curl -s https://api.xiangqix.com/v1/meta` 返回 `billing_enabled: true`
- [ ] `GET /v1/billing/skus` 能列出 0004 迁移内置的 Pro/年费 SKU
- [ ] 桌面端/小程序发起一次小额（或体验价）订单 → DoloPay 收银台出现收款码 + 6 位付款口令
- [ ] 转账并备注口令 → 点「我已支付」→ 邮件/飞书/钉钉收到审批卡片
- [ ] 手机一键审批「放行」→ 回调到达 `POST /v1/webhooks/dolopay`（服务端日志 200），
      `billing_orders` 状态翻转，会员权益到账
- [ ] 测试「掉单补单」与「重发 Webhook」按钮（DoloPay 后台支持）
- [ ] DoloPay `.data/` 目录已纳入每日备份、权限 700
