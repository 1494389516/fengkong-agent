# 电商风控分析 Agent

面向风控分析员的电商反欺诈工具：用对话完成账号调查、团伙分析、规则回测和策略调参，并提供独立的在线判定服务。

系统分为两个相互隔离的部分：

- **Agent（`main.py`）**：调用大模型取证、分析、回测，并生成变更提案。
- **决策服务（`serve.py`）**：按规则和已上线的模型信号返回 `pass`、`review` 或 `reject`，不调用大模型。

Agent 不能直接修改名单和阈值，变更须经人工审批才生效。仓库自带的是合成数据，接入真实业务前请先看[部署说明](DEPLOY.md)。

## 主要功能

- **调查**：账号档案、设备与 IP 情报、关联图和团伙分析。
- **策略**：规则回测、阈值校准、候选规则挖掘和影子策略。
- **监控**：特征漂移、规则漂移和对抗行为。
- **处置**：黑、灰、白名单管理，申诉处理和人工审批。
- **追溯**：策略与模型版本、判定依据、操作审计和生产日志对账。

## 架构

### 整体架构

```mermaid
flowchart TB
    subgraph IN["入口"]
        direction LR
        APP["业务系统<br/>下单、领券等事件"]
        SDK["客户端 SDK<br/>设备风险报告"]
        ANALYST["风控分析员"]
    end

    subgraph ONLINE["在线判定 · 不调用大模型"]
        direction TB
        COLLECT["采集服务<br/>验签后保存设备证据"]
        DECIDE["决策服务 serve.py<br/>规则 + 已上线模型"]
        GRAPH["图计算 graph_worker<br/>设备与账号关联"]
        ODB[("在线库<br/>事件 · 证据 · 判定")]
    end

    subgraph OFFLINE["Agent 调查分析 · 无判定权"]
        direction TB
        CASE["案件投影 case_worker<br/>为 review、reject 和降级判定建案"]
        WORKER["调查任务<br/>investigation_worker"]
        CLI["交互式 Agent<br/>main.py"]
        CORE["Agent 核心<br/>权限检查 · 脱敏 · token 预算"]
        LLM["大模型<br/>选择工具、解释结果"]
        TOOLS["分析工具与知识检索<br/>档案 · 关联图 · 回测 · 对账"]
    end

    subgraph RELEASE["人工审批与发布"]
        direction TB
        PENDING["待审批提案"]
        APPROVE{"人工审批"}
        PUBLISH["发布控制器与签名发布器"]
        ASSET["生效的策略资产<br/>名单 · 阈值 · 策略 · 模型"]
    end

    REVIEW["案件复核页面<br/>人工给出结论"]

    APP -->|"POST /decisions、/decide"| DECIDE
    SDK -->|"POST /reports"| COLLECT
    COLLECT --> ODB
    DECIDE <--> ODB
    ODB -->|"新证据事件"| GRAPH
    GRAPH -.->|"关联特征，只记影子命中"| DECIDE

    ODB -->|"判定 outbox"| CASE
    CASE --> WORKER
    WORKER --> CORE
    WORKER -->|"调查报告"| REVIEW
    ANALYST --> CLI
    CLI --> CORE
    CORE <--> LLM
    CORE --> TOOLS
    ODB -.->|"只读"| TOOLS

    TOOLS -->|"仅交互式 Agent 可提交提案"| PENDING
    PENDING --> APPROVE
    APPROVE -->|"本地：/approve"| ASSET
    APPROVE -->|"生产：发布申请"| PUBLISH
    PUBLISH -->|"签名策略包"| ASSET
    ASSET ==>|"判定时读取"| DECIDE

    classDef online fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef agent fill:#ede9fe,stroke:#7c3aed,color:#0f172a
    classDef human fill:#fef3c7,stroke:#d97706,color:#0f172a
    classDef entry fill:#e2e8f0,stroke:#64748b,color:#0f172a
    class COLLECT,DECIDE,GRAPH,ODB online
    class CASE,WORKER,CLI,CORE,LLM,TOOLS agent
    class PENDING,APPROVE,PUBLISH,ASSET,REVIEW human
    class APP,SDK,ANALYST entry
```

实线是主要数据流，虚线是只读查询或只记录的影子结果，粗线是策略生效的位置。图中展示完整部署；本地体验只需运行 `main.py` 或 `serve.py`。

### 单次判定流程

```mermaid
flowchart TB
    REQ["判定请求"] --> CHECK["鉴权与字段校验"]
    CHECK --> DUP{"event_id<br/>已处理过？"}
    DUP -->|"是"| OLD["返回原判定"]
    DUP -->|"否"| REMOTE{"配置了<br/>外部引擎？"}
    REMOTE -->|"是"| ENGINE["外部决策引擎"]
    REMOTE -->|"否"| LOCAL["本地规则<br/>R001–R006"]
    ENGINE -->|"成功"| RESULT["pass · review · reject"]
    ENGINE -.->|"失败、超时或熔断<br/>标记 degraded"| LOCAL
    LOCAL --> SCORE["模型信号 R007"]
    SCORE --> RESULT
    RESULT --> SAVE["同一事务保存<br/>判定和 outbox"]
    SAVE --> RESP["返回结果"]

    classDef step fill:#dbeafe,stroke:#2563eb,color:#0f172a
    classDef choice fill:#fef3c7,stroke:#d97706,color:#0f172a
    class REQ,CHECK,OLD,ENGINE,LOCAL,SCORE,RESULT,SAVE,RESP step
    class DUP,REMOTE choice
```

配置签名策略包后，每次判定使用同一份已验证的策略快照。what-if 假想阈值只用于本地模拟，不会发给外部引擎。

### 关键边界

- **大模型不参与在线判定**：判定只使用规则、阈值和已审批上线的模型信号。
- **Agent 只能提案**：工具按 `read`、`simulate`、`propose`、`execute` 分级，审批能力不注册为 Agent 工具。
- **降级必须标记**：外部引擎失败时改用本地规则，并在结果中写明 `degraded`。
- **模拟必须对账**：Agent 的模拟结果与生产判定不一致率超过阈值时，回测和校准结果会带失信标记，不能作为变更依据。
- **影子规则只记录**：设备、图关联和订单影子命中不影响正式处置。
- **敏感信息默认脱敏**：账号、IP、设备号等标识符在发送给大模型前替换。

判定缺数据时的处理、异步图计算、发布门禁和审计机制见[架构与运行边界](docs/architecture.md)。

## 决策规则

| 规则 | 检查内容 |
|---|---|
| R001 | 账号、IP 和设备是否命中名单 |
| R002 | 高频领券和 IP 轮换 |
| R003 | 大额订单，以及领券后很快下小额订单 |
| R004 | 新账号大额交易 |
| R005 | 高风险注册账号的新号交易 |
| R006 | 模拟器、Root 和 Hook 环境 |
| R007 | 已审批上线的模型风险分；默认阈值下不启用 |

规则阈值按策略版本读取。白名单只降低处置等级，不会跳过全部检查。

## 快速开始

需要 Python 3.11 及以上；Python 3.10 请改装 `requirements.txt`。

```bash
pip install -r requirements.lock
export DEEPSEEK_API_KEY=sk-...
python3 main.py
```

常用命令：

| 命令 | 作用 |
|---|---|
| `/reset` | 开始新案例 |
| `/pack <name>` | 切换工具包 |
| `/history <uid>` | 查看账号以往自动调查的结论和人工复核结果（只读） |
| `/save` | 保存当前对话，之后每次回答自动更新，7 天未更新则过期 |
| `/resume [id]`、`/forget <id>` | 列出或恢复、立即删除保存的对话 |
| `/pending` | 查看待审批项 |
| `/approve <id>`、`/deny <id>` | 批准或拒绝提案 |
| `exit` | 退出 |

使用约 250 个账号的生成数据：

```bash
python3 data/gen_sample.py
FK_DATASET=gen python3 main.py
```

启动决策服务：

```bash
export FK_SERVE_TOKEN='replace-with-at-least-16-characters'
python3 serve.py --port 8080
```

使用 SQLite 且有并发请求时，建议在虚拟环境中安装 Rust 并发扩展（需要 Rust 1.83 或更新版本，Docker 镜像已内置）：

```bash
pip install ./native
```

同一进程内的写请求会按到达顺序排队，并发请求共用一次审计日志落盘。未安装时服务照常运行，但高并发下部分请求会长时间抢不到写锁。

## 决策服务接口

| 接口 | 用途 |
|---|---|
| `POST /decide` | 判定业务事件，必须带唯一 `event_id` |
| `POST /decisions` | 按固定格式判定，可引用 SDK 设备报告 |
| `POST /reports` | 接收 SDK 设备报告 |
| `GET /cases`、`GET /evidence/{id}` | 查询案件和证据 |
| `GET /brief` | 获取值班摘要 |
| `GET /health` | 存活探针，匿名访问；只说明进程活着 |
| `GET /ready` | 就绪探针，匿名访问；检查凭证、在线库和策略包，异常时返回 503 |
| `GET /queue` | 查询 SQLite 写入排队人数、等待时长和超时次数 |

`/decide`、`/brief` 和 `/queue` 可用 `FK_SERVE_TOKEN` 鉴权；`/decisions`、`/reports`、`/cases` 和 `/evidence/{id}` 需要用 `FK_AUTH_CONFIG` 配置租户凭证。在线事件的时间默认最多延迟 300 秒、超前 30 秒。

使用 SQLite 时，等写锁超时返回 503 和 `Retry-After`，本次没有写入，用同一个 `event_id` 重试即可。

## 主要配置

| 变量 | 作用 |
|---|---|
| `DEEPSEEK_API_KEY` | 调用 DeepSeek |
| `FK_DATASET=gen` | 使用生成数据集 |
| `FK_DATA_DIR=/path` | 指定数据目录，优先级高于 `FK_DATASET` |
| `FK_PRIVACY=0` | 显式关闭敏感标识符脱敏（默认开启） |
| `FK_OPERATOR` | 设置审批人标识 |
| `FK_SERVE_TOKEN` | `/brief` 和 `/decide` 的 Bearer 令牌（至少 16 字符） |
| `FK_OPERATOR_HMAC_SECRET` | 网关签名 `X-Operator` 身份的密钥 |
| `FK_ENGINE_DRYRUN_URL` | 配置外部决策引擎试算接口 |
| `FK_ENGINE_MODEL_URL` | 配置模型评分服务 |
| `FK_TOOL_PACK` | 固定工具包并关闭自动路由；未设置时默认包为 `analyst` |
| `FK_AUTO_ROUTE=0` | 关闭自动路由（默认开启：问题明确时只发送对应的小工具包，拿不准或追问换主题时用默认包） |
| `FK_TZ_OFFSET_HOURS` | 设置业务时区偏移，默认 `+8` |

模型地址和 token 预算在 `config.yaml` 中设置，默认每个案例最多 500,000 token。全部变量、网关签名、自建模型（千问 / vLLM）和外部 MCP 服务接入、依赖锁定方法见[配置说明](docs/configuration.md)。

## 目录说明

| 路径 | 内容 |
|---|---|
| `main.py` | Agent 命令行入口 |
| `serve.py` | 在线决策服务入口 |
| `config.yaml` | 模型地址和 token 预算 |
| `agent/` | 核心代码：对话循环、判定引擎、脱敏、图计算和案件调查 |
| `agent/core.py` | Agent 对话与工具调用主循环 |
| `agent/engine.py` | 判定统一入口，负责外部引擎、降级和模型信号 |
| `agent/collector.py` | SDK 报告验签与证据入库 |
| `agent/investigations.py` | 自动建案与调查任务 |
| `agent/control_plane.py`、`agent/release_publisher.py` | 策略发布与签名 |
| `agent/tools/` | Agent 工具：取证、回测、监控、名单和审批提案 |
| `agent/rag/` | 风控知识检索 |
| `agent/mcp_tools.py` | 外部 MCP 服务接成只读工具，默认不启用 |
| `agent/storage/` | 数据库表结构与迁移 |
| `agent/web/` | 案件复核页面 |
| `native/` | Rust 并发扩展：写入排队与审计日志合并导出 |
| `data/` | 样本数据、阈值和数据生成器 |
| `knowledge/` | 检索用的风控知识条目 |
| `deploy/` | Docker Compose、PostgreSQL 和配置示例 |
| `docs/` | 架构、配置和专题文档 |
| `research/` | 离线算法研究，不接入在线判定 |
| `experiments/` | 已归档的技术实验 |
| `scripts/` | SDK 契约文件同步脚本 |
| `eval/`、`tests/` | CI 使用的检查 |

## 当前限制

- 仓库数据为合成数据，评估结果不能直接代表真实业务效果；
- 默认使用本地规则引擎，接入生产引擎后需要持续进行一致性对账；
- 未配置有效的 champion 模型和 active strategy 时，生产就绪检查会返回 `BLOCKED`；
- 部分批量任务目前仍为同步执行，大数据量场景需要接入独立任务系统；
- 在线特征、数仓、身份认证和审批系统需要按实际环境接入。

## 文档

- [架构与运行边界](docs/architecture.md)
- [配置说明](docs/configuration.md)
- [影子规则](docs/shadow-rules.md)
- [知识检索](docs/rag/README.md)
- [生产接入路线](DEPLOY.md)
- [容器部署](deploy/README.md)与 [PostgreSQL 配置](deploy/POSTGRES.md)
