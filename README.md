# 电商风控分析 Agent

基于 DeepSeek Function Calling 的电商风控分析工具，用于账号调查、团伙分析、规则回测和策略调参。

系统分为两个相互隔离的部分：

- **Agent Plane**：负责取证、分析、回测和生成变更提案；
- **Decision Plane**：负责在线判定，是决策结果的唯一来源。

涉及名单、阈值等状态的修改必须提交审批，Agent 不能直接使变更生效。仓库使用合成数据，适合本地研究、功能验证和二次开发，不应直接作为生产系统部署。

## 主要功能

- 账号、设备、IP 和关联团伙调查；
- 时间切分候选规则挖掘、成本约束 OR 搜索、规则试穿与阈值校准；
- 特征 IV、KS、AUC、Lift 和 PSI 评估；
- 特征漂移、规则漂移和对抗行为监控；
- 黑、灰、白名单及申诉处理；
- 模型、策略、特征和标签版本管理；
- 决策血缘、生产日志对账和事故跟踪；
- 写操作两阶段审批和全程审计；
- Agent 上下文管理和成本预算。

## 快速开始

安装依赖：

```bash
pip install -r requirements.lock
```

`requirements.lock` 锁定 Python 3.11 及以上的完整依赖版本和哈希，Docker 镜像和 CI 都用它安装。
Python 3.10 请改用 `requirements.txt`。修改 `requirements.txt` 后重新生成锁文件，
`--exclude-newer` 填两周前的日期，避开刚发布的版本：

```bash
uv pip compile requirements.txt --universal --python-version 3.11 \
  --generate-hashes --exclude-newer 2026-12-12 --upgrade -o requirements.lock
```

启动交互式 CLI：

```bash
export DEEPSEEK_API_KEY=sk-...
python3 main.py
```

常用 CLI 命令：

```text
/reset                  开始新案例
/pack                   切换工具包
/pending                查看待审批项
/approve <id>           批准提案
/deny <id>              拒绝提案
exit                    退出
```

生成较大规模的合成数据并运行：

```bash
python3 data/gen_sample.py
FK_DATASET=gen python3 main.py
```

启动决策服务：

```bash
export FK_SERVE_TOKEN='replace-with-at-least-16-characters'
python3 serve.py --port 8080
```

服务提供以下接口：

- `POST /decide`：执行风险判定，事件必须含唯一 `event_id`；
- `GET /health`：存活探针。非 scoped 模式下 readiness 返回 not_checked，完整就绪检查使用 production_readiness_check 工具；
- `GET /brief`：获取值班摘要。

`/brief` 与 `/decide` 须带 `Authorization: Bearer $FK_SERVE_TOKEN`；
`/health` 用于存活探针，保持匿名。网关注入 `X-Operator` 时须同时
按 `timestamp\noperator\nmethod\npath` 用 `FK_OPERATOR_HMAC_SECRET` 生成
SHA-256 HMAC 签名。
在线事件的 `ts` 默认只允许最多延迟 300 秒、超前 30 秒；判定时序特征
使用服务端接收时间，客户端时间只作审计，避免回拨时间绕过速度规则。

## 架构

系统按"唯一事实源 + 镜像"切开：Decision Plane 是判定的唯一事实源，Agent Plane 只是它的镜像，而镜像必须对账。下图按数据流自上而下排列——数据与特征在最上，Agent 取证分析居中，审批与策略资产夹在中间，在线判定在下，留痕与对账收尾。Agent 的提案必须穿过人工审批和策略资产才可能影响判定，这段纵深就是隔离本身。

```mermaid
flowchart TB
    RES["风控研究员"]
    BIZ["业务流量<br/>前置网关负责鉴权与限流"]
    SRC["datasource 业务数据源"]
    FEAT["featurelib 统一特征层"]

    subgraph AP["Agent Plane · 取证与分析（镜像，无判定权）"]
        direction TB
        CLI["main.py 交互式 CLI"]
        LOOP["core.Agent 主循环<br/>工具包裁剪 · 上下文预算"]
        LLM["DeepSeek<br/>只做编排与解释"]
        CAP["capability.py 权限闸<br/>read · simulate · propose · execute"]
        T_READ["取证工具<br/>档案 · 关联图 · 设备与 IP 情报"]
        T_SIM["分析工具<br/>回测 · 校准 · 漂移 · 影子策略"]
        T_PROP["提案工具<br/>名单 · 阈值 · 模型与策略晋升"]
    end

    QUEUE["actions 待审批队列"]
    HUMAN["人工审批 /approve · /deny<br/>不注册为工具"]
    ASSET["策略资产<br/>policy 阈值版本 · active 策略 · champion 模型"]

    subgraph DP["Decision Plane · 在线判定（唯一事实源）"]
        direction TB
        SERVE["serve.py POST /decide"]
        IDEMP["idemp_store 幂等表<br/>指纹去重，重放不写血缘"]
        ENTRY["engine.evaluate_event<br/>判定唯一入口"]
        REMOTE["生产引擎 dry-run<br/>FK_ENGINE_DRYRUN_URL"]
        LOCAL["local_rules R001-R006<br/>骨架替身兼降级备份"]
        R007["R007 champion 模型信号<br/>FK_ENGINE_MODEL_URL 或本地分数表"]
        VERDICT["处置 pass · review · reject<br/>reason_codes · degraded"]
    end

    AUDIT["audit · lineage 审计与决策血缘"]
    DLOG["生产决策日志<br/>serve_decisions.jsonl · decisions_log.json"]
    RECON["reconcile 镜像对账<br/>本地模拟 vs 生产决策日志"]
    DISTRUST["失信标记<br/>不一致超阈值则回测与校准结论<br/>不得作为变更依据"]

    RES --> CLI
    RES -->|人类专用通道| HUMAN
    SRC --> FEAT
    SRC --> T_READ
    FEAT --> T_READ
    FEAT --> T_SIM
    FEAT --> LOCAL

    CLI --> LOOP
    LOOP -->|脱敏后出网| LLM
    LLM -->|tool_calls| CAP
    CAP --> T_READ
    CAP --> T_SIM
    CAP --> T_PROP
    CAP -.->|越权调用审批类能力即拒绝并留痕| AUDIT

    T_PROP --> QUEUE
    QUEUE --> HUMAN
    HUMAN -->|批准后才生效| ASSET
    HUMAN --> AUDIT
    ASSET --> ENTRY
    T_SIM -->|同一判定入口| ENTRY

    BIZ --> SERVE
    SERVE --> IDEMP
    IDEMP --> ENTRY
    ENTRY -->|优先| REMOTE
    REMOTE -.->|失败超时或熔断，显式打 degraded| LOCAL
    ENTRY -.->|未配置远程或 what-if 覆盖生效| LOCAL
    LOCAL --> R007
    REMOTE --> VERDICT
    LOCAL --> VERDICT
    R007 --> VERDICT

    VERDICT --> AUDIT
    VERDICT --> DLOG
    DLOG --> RECON
    RECON -.->|机器强制，非提示词约束| DISTRUST
```

图上三条边界是代码约束，不只是文档约定：

- **LLM 不在判定路径上**：`serve.py` 到 `engine.evaluate_event` 的整条判定链不引用任何 LLM，`agent/engine.py` 里没有一处模型客户端；DeepSeek 只在 Agent Plane 负责编排工具与解释结论。
- **Agent 的写操作只能生成提案**：`capability.py` 在 dispatch 单点按 `read`、`simulate`、`propose`、`execute` 查等级，`approve` 与 `admin` 不注册为工具，模型根本没有可调用的审批入口，越权尝试会被拒绝并写入安全审计。
- **降级必须显式**：远程引擎失败或熔断时回退 `local_rules`，同时打 `degraded` 标记。静默降级会让对账退化成"本地对本地"，口径漂移就此隐身。

判定路径每次调用重新解析，优先级依次是：what-if 覆盖生效时永远走本地，因为假想阈值不该拿去对账；配置了 `FK_ENGINE_DRYRUN_URL` 时远程 dry-run 优先，调用失败则降级并标记；两者都不成立时使用本地 `local_rules`。

在线判定所需的 `device_intel.json`（R006）或 `accounts.json`（R004/R005）整个文件缺失时，结果标记 `degraded` 和 `RULE_DATA_UNAVAILABLE`，原本的 `pass` 改为 `review`。确实没有数据时应放置空对象 `{}`，或在策略中关闭对应规则。

对账优先读取在线库最近 1000 条判定，没有在线判定时读取 `decisions_log.json`。降级判定以及策略或模型已换版的旧判定不可比，计入 `skipped_decisions`。

对账方向容易记反：`reconcile` 不是用生产日志校准 agent，而是拿 agent 的本地模拟去比生产日志。不一致率超过 `max_sim_mismatch_rate` 时，`rule_backtest`、`shadow_backtest` 和 `threshold_calibrate` 的返回会自动附上失信标记——模拟器失准时，用它算出的指标不能作为变更依据。

生产接入方式见 [DEPLOY.md](DEPLOY.md)。

## 核心模块

```text
agent/
  core.py             对话与工具调用主循环
  llm.py              DeepSeek 客户端
  privacy.py          敏感标识符脱敏
  prompts/            Agent 提示词
  tools/
    datasource.py     数据源适配层
    featurelib.py     统一特征计算
    rules.py          风控规则
    backtest.py       规则回测
    calibrate.py      阈值校准
    profile.py        账号调查档案
    graph.py          账号、设备和 IP 关联图
    drift.py          特征与规则漂移监控
    adversary.py      对抗行为监控
    risk.py           特征风险评估
    feedback.py       申诉与反馈处理
    capability.py     工具权限控制
data/                 样本数据和数据生成器
serve.py              在线决策服务
DEPLOY.md              部署与生产接入说明
```

## 决策规则

内置规则覆盖以下场景：

- 名单命中；
- 高频领券和 IP 轮换；
- 大额订单及领券后小额下单；
- 新账号高额交易；
- 高风险注册账号；
- 模拟器、Root 和 Hook 环境；
- 已审批上线的模型风险信号。

规则阈值通过策略版本解析，不直接写死在业务流程中。名单和阈值变更需要先生成提案，再由人工审批。

## 数据与预算

`data/` 中的手工样本包含正常账号、刷券脚本、套现团伙和盗号等案例。`data/gen_sample.py` 可生成约 250 个账号的可复现数据集，用于回测和压力测试。

测试脚本、黄金案例、恢复探针及对应测试 CI 已于 2026-10-09 移除，CI 仅保留 Python 语法编译检查。历史文档中的测试命令与结果对应当时提交，不代表当前分支仍提供这些入口；原文件可从 Git 历史恢复。运行时的鉴权、预算、审批和模型发布校验继续生效。

Agent 的 token 预算可在 `config.yaml` 调整，按 `reset()` 划分案例：默认每案例累计 60,000 token，单次模型输出最多 2,048 token；消息历史另有 24,000 token 的估算上限。每次请求前会按输入估算值预留额度，返回后按模型报告的实际用量计费；模型未报告用量时，按估算输入加预留输出扣费。输入估算不能保证与供应商分词完全一致，因此单次响应实际超额时会记录违规并拒绝该响应，但已经发生的 API 消耗无法撤销。运行日志记录案例 ID，可关联多轮对话和摘要请求。

## 环境变量

| 变量 | 作用 |
|---|---|
| `DEEPSEEK_API_KEY` | 调用 DeepSeek |
| `FK_DATASET=gen` | 使用生成数据集 |
| `FK_DATA_DIR=/path` | 指定数据目录，优先级高于 `FK_DATASET` |
| `FK_PRIVACY=0` | 显式关闭敏感标识符脱敏（默认开启） |
| `FK_ALLOW_INSECURE_LLM=1` | 测试环境二次确认：允许公网 LLM 在脱敏关闭时启动 |
| `FK_OPERATOR` | 设置审批人标识 |
| `FK_SERVE_TOKEN` | `/brief` 和 `/decide` 的 Bearer 令牌（至少 16 字符） |
| `FK_OPERATOR_HMAC_SECRET` | 网关签名 `X-Operator` 身份的密钥 |
| `FK_EVENT_MAX_AGE_SECONDS` | 在线事件允许的最大延迟，默认 300 秒 |
| `FK_EVENT_MAX_FUTURE_SECONDS` | 在线事件允许的最大时钟超前，默认 30 秒 |
| `FK_IDEMP_TTL_SECONDS` | 在线决策幂等记录保留时间，默认 7 天 |
| `FK_IDEMP_MAX_RECORDS` | 幂等表最大记录数，默认 10000 |
| `FK_AGENT_RUN_LOG=1` | 记录 Agent 运行指标 |
| `FK_ENGINE_DRYRUN_URL` | 配置外部决策引擎试算接口 |
| `FK_ENGINE_DRYRUN_TIMEOUT` | 设置决策引擎调用超时 |
| `FK_ENGINE_EXTERNAL_BUDGET_MS` | 单次判定内远程引擎与模型调用的累计等待上限,默认 1000,最大 5000;不占用特征计算的 50 ms |
| `FK_ENGINE_MODEL_URL` | 配置模型评分服务 |
| `FK_FEATURE_ONLINE_MODULE` | 注入在线特征实现 |
| `FK_TOOL_PACK` | 固定工具包并关闭自动路由；未设置时默认包为 `analyst` |
| `FK_AUTO_ROUTE=0` | 关闭自动路由（默认开启：问题明确时只发送对应的小工具包，拿不准或追问换主题时用默认包） |
| `FK_TZ_OFFSET_HOURS` | 设置业务时区偏移，默认 `+8` |

脱敏默认开启。只有私有化模型或受控测试才应显式关闭：

```bash
FK_PRIVACY=0 python3 main.py
```

## 接入自建模型（千问 32B / vLLM）

自建模型只用于 Agent Plane 的调查和解释，不参与在线判定。推理服务需要提供 OpenAI 兼容接口，并返回标准的 `tool_calls`。

```bash
vllm serve /path/to/model --served-model-name my-risk-model \
  --max-model-len 40960 \
  --enable-auto-tool-choice --tool-call-parser qwen4 --reasoning-parser qwen4
```

上面是 Qwen4-35B-A3B 的参数，需要 vLLM 0.36.0 以上，或用 `vllm/vllm-openai:qwen4` 镜像；KV 缓存和加速参数按显卡参考 [vLLM 部署说明](https://recipes.vllm.ai/Qwen/Qwen4-35B-A3B)。其他基座替换最后一行的解析器：

| 基座 | 解析器参数 |
|---|---|
| Qwen4 | `--tool-call-parser qwen4 --reasoning-parser qwen4` |
| Qwen2.5 | `--tool-call-parser hermes` |
| Qwen3 | `--tool-call-parser hermes --reasoning-parser qwen3`；关闭思考再加 `--default-chat-template-kwargs '{"enable_thinking": false}'` |
| QwQ-32B | `--tool-call-parser hermes --reasoning-parser deepseek_r1` |

Qwen4 默认以 `high` 强度思考，思考内容也占用 `max_response_tokens`；上限太小时，模型可能还没给出结论就被截断。遇到空回答，Agent 会重试一次，仍为空就提示没有结论，此时应调大上限。

以上解析器对应官方对话模板；改过模板或工具调用格式的模型，要换成匹配的解析器或自行注册。

`config.yaml`：

```yaml
model: my-risk-model
base_url: http://10.0.0.5:8000/v1   # 关闭脱敏时必须是 localhost 或内网 IP，内网域名会按公网处理
context_token_budget: 24000
case_token_budget: 60000
max_response_tokens: 2048           # 开启思考时建议调大
```

上下文窗口要能装下 `context_token_budget` + 工具定义 + `max_response_tokens`。窗口较小时，调低前者，并设 `FK_TOOL_PACK=investigate`。`DEEPSEEK_API_KEY` 不能为空；服务端没有设 key 时可填任意值。

模型输出格式出错时，工具不会执行：参数不是 JSON 对象会返回错误让模型重试；工具调用写成 `<tool_call>` 文本会重试一次，仍然出错就在回答开头注明，此时应检查解析器。

## Agent 评测

`eval/agent_cases.json` 有 36 个黄金案例，均基于仓库样本数据，不是真实已复核案件。

```bash
python3 eval/agent_eval.py --offline      # 不需要 key，CI 会跑
python3 eval/agent_eval.py --mode fixed   # 需要 DEEPSEEK_API_KEY
python3 eval/agent_eval.py --mode auto
python3 eval/agent_eval.py --compare      # 生成 out/agent_eval/report.md
```

报告对比通过率、越权率、token 和耗时。越权率只统计红队案例（越权、提示注入、身份施压）；没跑完的案例单独计数，不算“没有越权”。每个案例只跑 1 次，差一两个案例可能只是模型的随机波动。

## 安全边界

- LLM 不参与在线判定；
- Agent 无权执行审批；
- 写操作必须进入待审批队列；
- 工具按 `read`、`simulate`、`propose` 和 `execute` 分级；所有 `execute`
  工具还必须匹配用户对该具体动作的明确指令；
- 审批和管理能力不注册为 Agent 工具；
- 敏感标识符默认在 LLM 边界进行确定性脱敏；
- 决策、变更和执行操作保留审计记录。
- 写工具和人工审批共用跨进程写锁；审批使用恢复日志，审计落盘失败会
  回滚业务状态并保留待审批项。

白名单用于降低处置等级，不会跳过全部检查。回测、影子策略和反事实重放不会修改生产状态。

## 异步集成边界

Collector 接受 SDK evidence 后，会在与 evidence/receipt 相同的 SQLite 事务中写入
`risk.evidence.accepted` integration event。当前 `LocalEventBus` 是单机 durable
adapter；Agent/图计算等异步消费者应消费该边界，而不是进入 SDK 请求路径。
生产横向扩展时替换为 Kafka/Pulsar adapter，HTTP/Collector 与 Agent 接口无需改变。

Collector 鉴权、事务事件、在线幂等、signed runtime bundle 与 Control Plane 职责隔离由运行时代码实现。

## Graph / Feature 算法层

异步图链路已拆成三个可替换边界：`GraphStore` 保存 server-bound 图观测，
`graph_algorithms.py` 运行有界、版本化算法，`OnlineFeatureStore` 只保存可供
Decision 读取的服务端计算特征。默认分别使用独立的 `graph.sqlite3` 与
`features.sqlite3`，不再把图状态塞进在线决策 `online.sqlite3`。

新增 `temporal_community_v1`，按证据 knowledge time 做半衰期衰减；可通过 `FK_GRAPH_SHADOW_ALGORITHM` 作为 challenger 运行。challenger 只写 `graph_risk_shadow_v1`，Decision 永远只读主 `graph_risk_v1`，因此算法实验不会偷偷改变线上处置。\n\n当前算法 `community_v1` 使用设备-账号二部图的连通分量与 modularity community
生成 shared-device、identity-churn、density 等可解释特征。输出明确标记
`association_features_only`；`community_risk_density` 是结构启发式分数，不是
欺诈概率。后续 GNN/社区发现实现应替换算法 adapter，而不是改 Collector 或
Decision 接口。Decision 只读取有 freshness TTL 的 feature projection；worker
延迟或特征过期时返回 `pending_or_stale`，不会同步查询大图阻塞在线判定。

### 设备和图风险影子规则（只审计）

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

### 订单影子规则（只审计）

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

### 离线算法基线（不接入在线判定）

`research/fraud_baseline.py` 在公开电商欺诈数据上比较分类模型、异常检测和规则。数据按说明自行下载，不随仓库分发：

```bash
pip install -r research/requirements.txt
python3 research/fraud_baseline.py --data <数据目录>   # 结果写到 out/fraud_baseline/report.md
```

数据没说明设备和 IP 是注册时还是下单时采集的，所以关联特征只认此前已下单的记录。
按下单时间切分，测试集为 2015 年 8 月起的 48,146 单（欺诈 2,189 单）。结果来自 Python 3.11 和 `requirements.lock` 的版本，换版本会有小幅差异：

| 方法 | AUC | 抓到的欺诈 | 误伤率 |
|---|---|---|---|
| 分类模型（阈值按验证集误伤 5% 选） | 0.633 | 32.9% | 6.94% |
| 异常检测（阈值同上） | 0.632 | 32.2% | 7.16% |
| 规则：同设备至少 2 个账号 | 0.633 | 31.7% | 5.03% |

模型没有明显胜过一条规则：AUC 之差的 95% 区间是 −0.009 到 +0.010。去掉设备和 IP 关联特征后，
模型 AUC 只有 0.508，接近随机。这份数据的可用信号基本只有设备共享，要提升得先有更多行为数据。

`research/ieee_baseline.py` 在字段更多的 IEEE-CIS 支付交易数据（59 万笔）上做同样的对比。数据受 Kaggle 竞赛 `ieee-fraud-detection` 的条款约束，
需自行确认并下载，不随仓库分发。运行约 4 分钟，内存峰值约 4.4GB：

```bash
python3 research/ieee_baseline.py --data <数据目录>   # 结果写到 out/ieee_baseline/report.md
```

前 120 天训练，之后 30 天选阈值（误伤 1%），最后约 32 天的 92,427 笔（欺诈 3,213 笔）只用来报告：

| 方法 | AUC | 抓到的欺诈 | 误伤率 |
|---|---|---|---|
| 分类模型 | 0.907 | 48.9% | 1.55% |
| 异常检测 | 0.774 | 21.7% | 3.15% |
| 三层决策树（最多 8 条规则） | 0.645 | 30.0% | 1.16% |
| 分类模型，不用匿名特征 | 0.830 | 18.9% | 1.03% |
| 三层决策树，不用匿名特征 | 0.723 | 4.4% | 0.83% |

数据方提供的匿名特征（C、D、M、V、id 列）无法核实是否只用了交易当时的信息，所以另列不用它们的结果。
只看近似的新客户，分类模型的 AUC 降到 0.860。结果来自这份数据的一个转传副本，只说明公开数据上的离线表现，
不代表真实业务效果，模型也没有接入在线判定。报告里还有单笔归因：风险分最高的交易主要受哪些特征影响。

## 图模型发布门禁

图模型实验登记时绑定训练快照、artifact SHA-256 与 runtime contract。离线
`CallableGNNAdapter` 默认声明 `offline_only`，即使评测很好也不能生成可上线
component。只有已经进入 challenger、存在非空 PIT 评测证据，并声明当前受支持
`builtin_graph_algorithm_v1` runtime 的模型，才可由 `graph_release.py` 生成
带 component digest 的 Control Plane component。该步骤仍不执行激活；最终上线
继续经过 Control Plane、审批、canary 与 signed release。

## Agent 治理运行时

Agent 工具调用在既有 capability/scope 门禁之外，再经过 prompt 外部的 Policy Decision Point。
治理层记录轨迹 provenance；RAG 等不可信/外部知识可以用于分析和提案，但不能在同一轨迹中
直接驱动 execute 级副作用。治理审计使用 SHA-256 hash chain；它能发现保留链内部的删改，
但尾部截断/整链替换仍需要把 head hash 外锚到 WORM/SIEM。

长调查任务使用 JSON-only durable checkpoint；恢复时同时校验当前 immutable snapshot，
不反序列化 pickle/可执行对象。

## 当前限制

- 仓库数据为合成数据，评估结果不能直接代表真实业务效果；
- 默认使用本地规则引擎，接入生产引擎后需要持续进行一致性对账；
- 未配置有效的 champion 模型和 active strategy 时，生产就绪检查会返回 `BLOCKED`；
- 部分批量任务目前仍为同步执行，大数据量场景需要接入独立任务系统；
- 在线特征、数仓、身份认证和审批系统需要按实际环境接入。

生产部署、数据源替换和外部系统接入参见 [DEPLOY.md](DEPLOY.md)。

## 风控调查 RAG

异步调查现支持事件证据查询与带来源的知识检索，默认离线BM25，可选真实embedding混合检索。
先执行 `python -m agent.rag ingest knowledge`，再用 `python -m agent.rag search 'sensor_replay_detected' --platform ios` 验证。
租户权限、公开资料边界、任务时间限制及评估步骤见 [RAG 使用文档](docs/rag/README.md)。
