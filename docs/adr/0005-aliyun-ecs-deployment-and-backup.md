# ADR-0005: 阿里云 ECS 部署、OSS 备份与高可用演进

- **状态**：已采纳（Phase 0）

## 背景

当前已具备阿里云 ICP 备案域名与 ECS 云服务器，面向中国大陆用户（桌面端、微信小程序、H5）。

## 决策

1. **Phase 1 拓扑**：单台阿里云 ECS 运行 Docker Compose（Nginx/Caddy TLS + `xiangqix-server` + PostgreSQL 16 + Redis 7），配合阿里云容器镜像服务 ACR。
2. **备份**：ECS 上每日定时执行加密 `pg_dump` 并上传阿里云 OSS（开启生命周期保留 30 天），定期做恢复演练。
3. **对象分发**：云端开局库包存放阿里云 OSS 并前置 CDN，由 `xiangqix-server` 校验权益后签发 10 分钟临时下载 URL，结合 Ed25519 清单签名校验完整性。
4. **AI 识谱合规**：废弃移动端原型中的 Gemini 调用（无法从大陆直连且涉出境风险），Phase 2 改为服务端运行 `xq_link_vision` ONNX 模型或接入阿里云百炼 Qwen-VL。
5. **平滑演进**：流量增长后无需改业务代码，只需把数据库连接切向阿里云 RDS PostgreSQL、缓存切向阿里云 Tair，应用部署至 ACK 或 SAE 多副本即可。
