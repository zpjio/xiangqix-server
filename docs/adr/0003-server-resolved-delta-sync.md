# ADR-0003: 服务端裁决的多端增量同步协议

- **状态**：已采纳（Phase 0）

## 背景

桌面端使用 SQLite（`xq_storage`），移动端涵盖微信小程序（受限于 10 MB 本地缓存）与 H5。若让不同语言客户端各自做冲突合并，极易出现回声循环与数据丢失。

## 决策

1. 同步契约与裁决策略沉淀在 `xq_sync_proto::policy::resolve`，**仅服务端执行合并裁决**，11 个 golden fixtures 锁定全部边界行为。
2. 服务端为每个用户维护单调递增的 `users.sync_seq`，每条变更生成严格的 `server_version`；`/v1/sync/push` 支持最多 200 条/批与 `mutation_id` 幂等去重；`/v1/sync/pull` 支持 `mode=full | summary` 以适配微信小程序存储限制。
3. 棋谱载体统一为 `GamePayloadV1`（标准 PGN-XQ 文本 + 32 位棋谱指纹）。分歧时**保留双份**（生成 `cc-<uuidv5>` 冲突副本），编辑胜过删除，错题本按 SRS `lastReviewedAt` 与最高复习次数合并，文件夹/收藏/偏好采用时钟钳制后的 LWW。
4. 桌面端 `xq_storage` 将在 Phase 1 升级 Schema v6，增加 `sync_dirty` 与 `server_version` 列，云同步不复用离线变更包的自增 `revision`。
