# 线上故障处理

先恢复，再查原因。命令都在仓库根目录执行。

## 1. 看哪里挂了

```sh
docker compose -f deploy/compose.yaml ps -a
curl -i http://127.0.0.1:8080/health   # 进程是否活着
curl -i http://127.0.0.1:8080/ready    # 能否真正判定
docker compose -f deploy/compose.yaml logs --tail 200 runtime postgres
```

`/ready` 只给出哪一项失败，具体原因在 `runtime` 日志里，搜“就绪检查失败”。

## 2. 按现象处理

| 现象 | 处理 |
|---|---|
| 进程崩溃 | 会自动重启；反复重启时看日志 |
| 显示 `unhealthy` 但没有重启 | Compose 不会因为健康检查失败而重启。确认不是数据库问题后执行 `docker compose -f deploy/compose.yaml restart runtime` |
| `database: failed` | 查 PostgreSQL 的磁盘、连接数和日志。数据库恢复后服务会自动重连，不用重启；日志写“只读状态”时，确认连的是不是主库、磁盘是否已满；写 `schema migration required` 时，按 [POSTGRES.md](POSTGRES.md) 执行迁移 |
| `/health` 正常但 `/ready` 一直没响应 | 多半是数据库进程卡死、连接还在。执行 `docker compose -f deploy/compose.yaml restart postgres` |
| `/cases` 返回 500，日志写 `storage_version does not exist` | 升级后没有重新授权，按 [POSTGRES.md](POSTGRES.md) 第 4 步重跑 `storage-migrate` |
| `credentials: expired`、`partly_expired` 或 `failed` | 更新 `config/runtime-auth.json`，下次请求时生效 |
| `runtime_bundle: failed` | 检查签名包和公钥，按 [README.md](README.md) 重新发布或回滚 |
| `runtime_bundle: last_known_good` | 仍可判定，但结果带 `degraded`；尽快重新发布 |
| 判定返回 503 `busy`（仅 SQLite） | 等写锁超时，稍后用同一个 `event_id` 重试。持续出现时查 `/queue` 的 `waiting` 和 `timeouts`，再看日志里是排队超时还是被其他进程占锁 |
| 更新后出错 | 切回上一个正常的提交，重新 `build` 并 `up -d` 这个服务。使用签名策略包时，策略包和代码要一起回滚 |
| 只有 Agent 报错 | 查 DeepSeek 余额和网络，不影响在线判定 |

## 3. 恢复之前，调用方怎么办

- 超时或 5xx 时用**同一个 `event_id`** 重试，已经写入的判定会原样返回，不会重复。
- `/decide` 用 `FK_SERVE_TOKEN` 鉴权时，默认只收 300 秒内的事件，更早的要另行补查。
- 提前和业务方定好拿不到判定时的兜底，例如低风险放行并记录，提现和大额订单转人工。

## 不要做

- 不要执行 `docker compose down -v`，会删除数据库。
- PostgreSQL 有新写入后，不要切回旧的 SQLite 文件，会丢数据。
