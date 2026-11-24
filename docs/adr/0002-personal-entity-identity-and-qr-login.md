# ADR-0002: 个人主体身份体系与小程序码扫码登录

- **状态**：已采纳（Phase 0）

## 背景

项目前期主体资质为**个人**，已具备阿里云备案域名与 ECS。个人主体暂无法申请微信开放平台（拿不到跨应用 `unionid`，也无法开通网站应用微信扫码与微信支付商户号），但微信小程序可以个人主体发布。

## 决策

1. **多身份模型**：`users` 1—N `identities(provider, provider_uid)`，支持 `wechat_weapp`、`wechat_union`、`email`、`phone`、`apple`。
2. **小程序一键登录**：使用 `wechat_weapp`（`{appid}:{openid}`）作为个人主体阶段的主身份。
3. **桌面端 / Web 扫码登录**：采用类似 RFC 8628 的设备授权流程，服务端调用 `wxacode.getUnlimited` 生成携带 `scene=ticket_id` 的**小程序码**；用户微信扫码进入小程序确认页授权后，桌面端长轮询换取同一个 `user_id` 的令牌。
4. **邮箱绑定与可插拔开关**：邮箱验证码（阿里云 DirectMail）用于已登录账号的绑定/换绑（`purpose=bind`）；`purpose=login` / `/v1/auth/email/verify` 保留契约但默认关闭（`emailLoginEnabled`）。绑定由 `emailBindEnabled` 独立门控。手机号短信接口保留契约并通过 `smsLoginEnabled` 控制展示。
5. **平滑升级**：日后变更为企业主体并绑定开放平台后，可为已有用户补录 `wechat_union`，无需重构客户端。

## 令牌安全

- Access Token：Ed25519 JWT，15 分钟短效；
- Refresh Token：256-bit 随机串，库内仅存 SHA-256 哈希，每次刷新轮换并检测重放；
- 桌面端 Refresh Token 存系统钥匙串（`keyring`），HTTP 由 Rust 层发起。
