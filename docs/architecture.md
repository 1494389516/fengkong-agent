# 架构与运行边界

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

生产接入方式见 [DEPLOY.md](../DEPLOY.md)。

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

新增 `temporal_community_v1`，按证据 knowledge time 做半衰期衰减；可通过 `FK_GRAPH_SHADOW_ALGORITHM` 作为 challenger 运行。challenger 只写 `graph_risk_shadow_v1`，Decision 永远只读主 `graph_risk_v1`，因此算法实验不会偷偷改变线上处置。

当前算法 `community_v1` 使用设备-账号二部图的连通分量与 modularity community
生成 shared-device、identity-churn、density 等可解释特征。输出明确标记
`association_features_only`；`community_risk_density` 是结构启发式分数，不是
欺诈概率。后续 GNN/社区发现实现应替换算法 adapter，而不是改 Collector 或
Decision 接口。Decision 只读取有 freshness TTL 的 feature projection；worker
延迟或特征过期时返回 `pending_or_stale`，不会同步查询大图阻塞在线判定。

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

## 当前限制

- 仓库数据为合成数据，评估结果不能直接代表真实业务效果；
- 默认使用本地规则引擎，接入生产引擎后需要持续进行一致性对账；
- 未配置有效的 champion 模型和 active strategy 时，生产就绪检查会返回 `BLOCKED`；
- 部分批量任务目前仍为同步执行，大数据量场景需要接入独立任务系统；
- 在线特征、数仓、身份认证和审批系统需要按实际环境接入。
