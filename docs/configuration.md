# 配置说明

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
| `FK_AGENT_RUN_LOG=1` | 记录 Agent 运行指标，`cache_breaks` 列出每次没能沿用模型缓存的原因 |
| `FK_SESSION_TTL_DAYS` | `/save` 保存的对话在最后一次更新后保留的天数，默认 7，范围 1 到 90 |
| `FK_ENGINE_DRYRUN_URL` | 配置外部决策引擎试算接口 |
| `FK_ENGINE_DRYRUN_TIMEOUT` | 设置决策引擎调用超时 |
| `FK_ENGINE_EXTERNAL_BUDGET_MS` | 单次判定内远程引擎与模型调用的累计等待上限,默认 1000,最大 5000;不占用特征计算的 50 ms |
| `FK_ENGINE_MODEL_URL` | 配置模型评分服务 |
| `FK_FEATURE_ONLINE_MODULE` | 注入在线特征实现 |
| `FK_TOOL_PACK` | 固定工具包并关闭自动路由；未设置时默认包为 `analyst` |
| `FK_AUTO_ROUTE=0` | 关闭自动路由（默认开启：问题明确时只发送对应的小工具包，拿不准或追问换主题时用默认包） |
| `FK_TZ_OFFSET_HOURS` | 设置业务时区偏移，默认 `+8` |

脱敏开启时，模型能读到工具结果里的规则编号、固定状态和风险档位、策略阈值、统计数值（含按类型汇总的 IP 数量）、申诉编号、日期分桶和策略生效时间，规则命中理由里的固定措辞和设备标记（root、hook、模拟器），以及工具自带的固定提示。引擎模式、接入开关、图谱限制和对账告警只保留已审查的模板，不公开服务地址。白名单可显示有效格式的到期时间和已知事件范围，是否实际降档以事件时点的判定为准。

账号、设备号、IP 地址、联系方式、人名、位置、客户价值金额和自由文本（含策略备注、名单理由、申诉与举报原文）仍脱敏。未通过 `agent/result_schemas.py` 审查的内容换成占位符或省略。

脱敏默认开启。只有私有化模型或受控测试才应显式关闭：

```bash
FK_PRIVACY=0 python3 main.py
```

## 决策服务接口

服务提供以下接口：

- `POST /decide`：执行风险判定，事件必须含唯一 `event_id`；
- `GET /health`：存活探针。非 scoped 模式下 readiness 返回 not_checked，完整就绪检查使用 production_readiness_check 工具；
- `GET /ready`：就绪探针。逐个租户检查凭证是否过期、在线库能否连接且可写、策略包能否验签，任一失败返回 503。只有部分租户的凭证过期时仍返回 200，`credentials` 显示 `partly_expired`。策略包损坏但能用上一个有效版本时仍返回 200，`runtime_bundle` 显示 `last_known_good`。结果缓存 2 秒，失败原因只写服务日志；
- `GET /queue`：SQLite 写入排队状态。`waiting` 是正在等的请求数（不含正在写的），`oldest_wait_ms` 是其中等得最久的时长；`acquired`、`timeouts`、`wait_ms_total`、`wait_ms_max` 从进程启动开始累计，等待时长包含超时的请求。只统计本进程；未安装 Rust 扩展或使用 PostgreSQL 时返回 `{"enabled": false}`；
- `GET /brief`：获取值班摘要。

使用 SQLite 时，POST 接口等写锁超时返回 503 和 `Retry-After` 响应头，响应体含 `"error": "busy"`、`"retry_after_seconds": 5` 和重试说明 `detail`。本次没有写入，用同一个 `event_id`（设备报告用同一个 `report_id`）重试即可。其他进程占住写锁也会返回 503，但不计入 `timeouts`，原因见服务日志。

`/brief`、`/queue` 与 `/decide` 须带 `Authorization: Bearer $FK_SERVE_TOKEN`；使用租户凭证时，
`/queue` 需要 `queue.read` 权限，只返回该租户自己的数据；
`/health` 和 `/ready` 保持匿名。网关注入 `X-Operator` 时须同时
按 `timestamp\noperator\nmethod\npath` 用 `FK_OPERATOR_HMAC_SECRET` 生成
SHA-256 HMAC 签名。
在线事件的 `ts` 默认只允许最多延迟 300 秒、超前 30 秒；判定时序特征
使用服务端接收时间，客户端时间只作审计，避免回拨时间绕过速度规则。

## DeepSeek 多轮调用

Agent 使用 DeepSeek 官方端点（含 beta）时显式关闭思考模式，避免多轮工具调用要求回传历史思考内容。对话历史和调查账本都不保存这部分内容。自建端点仍由推理服务决定是否开启思考。

单案 token 预算只够再请求一次时，Agent 禁止继续调用工具，要求模型根据已有证据给出结论并写明缺口。

模型明确报告输出被截断时，该次回复里的工具都不执行。在剩余轮数和预算允许时，Agent 会要求模型缩短回复，和空回答、文本格式工具调用共用一次重试。无完整结论的评测记作未跑完；自动调查缺少草稿或最终报告不符合格式时，案件转人工复核。

## 失败重试

一次模型调用最多重试 `max_retries` 次，连同重试总共等 `max_total_wait` 秒（默认 120），每次重试前命令行会提示。只重试断网、超时、限流和服务端错误；余额不足、API key 无效等直接报错并说明怎么处理。

图谱事件处理失败后，间隔 15 秒、1 分钟、4 分钟、16 分钟重试，共尝试 5 次，仍失败则搁置，健康状态显示 `dead_letters_present`。排除故障后重新入队（在图谱 worker 的同一环境里运行）：

```bash
python -m agent.graph_worker --requeue-dead --limit 100
```

## Token 预算

Agent 的 token 预算可在 `config.yaml` 调整，按 `reset()` 划分案例：默认每案例累计 500,000 token，单次模型输出最多 2,048 token；消息历史另有 24,000 token 的估算上限。每次请求前会按输入估算值预留额度，返回后按模型报告的实际用量计费；模型未报告用量时，按估算输入加预留输出扣费。输入估算不能保证与供应商分词完全一致，因此单次响应实际超额时会记录违规并拒绝该响应，但已经发生的 API 消耗无法撤销。运行日志记录案例 ID，可关联多轮对话和摘要请求。

## 保存对话和历史调查

`/save` 把当前案例写入 Agent 状态目录的 `agent_sessions/`，文件权限 0600。文件只有脱敏后的对话和生成 token 的盐，不写入真实账号、设备号和 IP 的对照表。恢复时按本地数据集重新匹配；数据集里没有的标识符和自由文本保持 token 形态，再次提到同一账号即可继续查。盐可用来逐个试出格式简单的账号，不要把文件外传。脱敏关闭时不能保存。过期文件在命令行启动、保存或列出对话时删除；长期不启动命令行时，须由运维清理该目录。

恢复要求同一身份、租户和数据集，且当前权限不小于保存时的权限。案例预算和不可信内容标记会一并恢复；工具证据摘要不保存，依赖它授权的操作须重新取证。

`/history` 和 `account_profile` 只返回结构化结论与人工复核结果，不返回模型报告和复核备注。生产环境的 Agent 身份需要 `cases.read` 权限，没有该权限时不提供历史。自动调查任务只使用自己固定的历史，看不到之后的新结果。

## 接入外部 MCP 服务

命令行 Agent 可以调用外部 MCP 服务查询 IP 信誉、威胁情报、工单等，支持远程 HTTP（Streamable HTTP）和本地命令行（stdio）。默认不接。在线判定和自动调查任务不使用外部服务。

先在 `config.yaml` 只写连接方式，查看服务提供的工具、参数和定义指纹：

```yaml
mcp_servers:
  threat_intel:
    url: https://mcp.example.com/mcp     # 公网地址必须用 https；内网 http 不加密，带令牌时建议也用 https
    token_env: THREAT_INTEL_TOKEN        # 可选，从这个环境变量读 Bearer 令牌
  tickets:
    command: python                      # 本地命令行方式
    args: [/opt/mcp/tickets.py]
    env: [TICKETS_TOKEN]                 # 可选，传给子进程的环境变量名；其余变量（如模型 key）不会传
    timeout: 15                          # 可选，单次查询等待秒数，含连接时间
```

```bash
python -m agent.mcp_tools                # 需要 DEEPSEEK_API_KEY，不会调用模型
```

核对定义后，再逐个列出要用的工具，重启 Agent 生效：

```yaml
    tools:
      ip_reputation:
        description: 查询 IP 的外部信誉分和类别   # 必填，给模型看；服务端自带的说明不采用
        fingerprint: 3f1c...                    # 必填，上一步输出的 64 位指纹，表示这份定义你审过
        send_identifiers: {ip: ip}               # 可选，参数名: 标识类型（uid/device_id/ip/email/phone）
        confirm: true                           # 可选，默认 true；false 表示发送标识前不询问
        readable: [score, category]              # 可选，模型能看到的返回字段；纯文本结果的字段名是 text
```

- **只接只读工具：** 是否只读由配置人确认；服务声明会修改数据的工具拒绝接入。
- **定义变了就停用：** 启动时和每次调用前，都核对工具的说明、参数、返回和只读声明。和 `fingerprint` 不一致就停用；用上面的命令重新核对，确认后换成新指纹。
- **外传前确认：** 调用会带上 `send_identifiers` 放行的参数时，命令行先显示发给谁、发什么，输入 `y` 才发送。查询量大又信得过的工具，可以设 `confirm: false`。
- **标识默认不外传：** 参数里有账号、设备号、IP、邮箱、手机号或脱敏占位符时不发送，除非 `send_identifiers` 放行了该参数的这一类标识。人名等没有固定格式的内容识别不出来，不要接入要求填写这类内容的工具。
- **返回内容默认不给模型：** 脱敏开启时，模型只能看到 `readable` 里的字段，其中的标识仍会脱敏。每一层要看的字段都要列出；没列出的上层字段，名字会换成编号。
- **不可信：** 外部结果标为不可信。读过外部结果的那一轮不能提交提案，用户看过回答后可以另发消息要求提交。
- **故障：** 超时、断线或报错时告诉模型没有查到，不自动重试，其他工具不受影响。启动时连不上的服务会跳过并提示原因，修好后需重启 Agent。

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
case_token_budget: 500000
max_response_tokens: 2048           # 开启思考时建议调大
```

上下文窗口要能装下 `context_token_budget` + 工具定义 + `max_response_tokens`。窗口较小时，调低前者，并设 `FK_TOOL_PACK=investigate`。`DEEPSEEK_API_KEY` 不能为空；服务端没有设 key 时可填任意值。

模型输出格式出错时，工具不会执行：参数不是 JSON 对象会返回错误让模型重试；工具调用写成 `<tool_call>` 文本会重试一次，仍然出错就在回答开头注明，此时应检查解析器。

## 依赖锁定

`requirements.lock` 锁定 Python 3.11 及以上的完整依赖版本和哈希，Docker 镜像和 CI 都用它安装。
Python 3.10 请改用 `requirements.txt`。修改 `requirements.txt` 后重新生成锁文件，
`--exclude-newer` 填两周前的日期，避开刚发布的版本：

```bash
uv pip compile requirements.txt --universal --python-version 3.11 \
  --generate-hashes --exclude-newer 2026-12-12 --upgrade -o requirements.lock
```
