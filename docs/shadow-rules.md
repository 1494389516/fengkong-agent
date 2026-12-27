# 影子规则（只审计）

影子规则只写入内部判定记录，不影响正式处置。

## 设备和图风险影子规则（只审计）

租户鉴权的判定请求在内部判定记录及其 outbox、JSONL 导出中增加 `device_graph_shadow`
（`version: 1`）。它不进入正式 `hits`、规则评分、引擎请求、账号历史、案件复核快照或判定 HTTP 响应。
同一请求重放沿用原记录，不追补旧判定。使用签名包的部署需按新代码重新准入、发布。

- `SDK_EMULATOR_BEHAVIOR`：与硬件字段一样，取绑定到当前账号和安装实例、最近入库的一份报告。
  仅 `emulator_behavior` 的 `hard` 状态且 `detected` 为布尔 `true` 时命中。
  `evidence_id` 指向该报告；这是客户端陈述，不是服务端确认。分数、机型和软信号不触发。
- `GRAPH_SHARED_DEVICE`、`GRAPH_IDENTITY_CHURN`、`GRAPH_DENSE_SUBGRAPH`：
  分别对应主图已有的设备共享、关联账号设备数超过 2、密集子图标签。
  只使用接收请求时已计算的当前完整快照；关联不等于欺诈。
- `device_status` 和 `graph_status` 分别记录覆盖情况。无报告、缺失信号、部分投影、
  刷新中或过期不能当作正常样本。`error` 表示影子计算异常，不影响正式处置。

例如，在租户 SQLite 在线库中按正式处置统计**有完整可用图**的设备共享命中率：

```sql
SELECT json_extract(record, '$.action') AS action, count(*) AS eligible,
       avg(EXISTS (SELECT 1 FROM json_each(record, '$.device_graph_shadow.hits')
                   WHERE value = 'GRAPH_SHARED_DEVICE')) AS hit_rate
FROM decisions
WHERE json_extract(record, '$.device_graph_shadow.version') = 1
  AND json_extract(record, '$.device_graph_shadow.graph_status') = 'current'
GROUP BY 1;
```

评估 SDK 时改用 `device_status = 'available'` 和对应命中码；误伤率需要按
`decision_id` 关联人工复核结果，不能用正式 `pass` 代替真实标签。

## 订单影子规则（只审计）

所有订单判定的内部记录增加 `order_shadow`（`version: 1`），边界与上面的影子规则相同：
不影响正式处置，也不进入引擎请求、账号历史、案件复核快照或 HTTP 响应。

- `ORDER_SHARED_DEVICE`：截至下单时，同一设备上出现过至少 3 个账号（含当前账号），不限时间窗。
  只统计在线库里的事件，不含注册记录。`device_trust` 为 `asserted` 时，设备号只是业务方上报的值。
- `ORDER_RIGHT_AFTER_SIGNUP`：下单距 `accounts.json` 中的注册时间不超过 5 秒。
- `account_status`、`device_status` 不是 `available` 时表示没有完整评估，不能当作正常样本。

按正式处置统计命中率：

```sql
SELECT json_extract(record, '$.action') AS action, count(*) AS orders,
       avg(EXISTS (SELECT 1 FROM json_each(record, '$.order_shadow.hits')
                   WHERE value = 'ORDER_SHARED_DEVICE')) AS shared_device,
       avg(EXISTS (SELECT 1 FROM json_each(record, '$.order_shadow.hits')
                   WHERE value = 'ORDER_RIGHT_AFTER_SIGNUP')) AS right_after_signup
FROM decisions
WHERE json_extract(record, '$.order_shadow.version') = 1
GROUP BY 1;
```

PostgreSQL 部署前要重新运行 `storage-migrate` 建 `events_device_account` 索引；
没有索引时查询会变慢，超过 50ms 的订单记为 `error`。
