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

接口、环境变量和自建模型的接入方法见[配置说明](docs/configuration.md)。

## 目录说明

| 路径 | 内容 |
|---|---|
| `main.py` | Agent 命令行入口 |
| `serve.py` | 在线决策服务入口 |
| `config.yaml` | 模型地址和 token 预算 |
| `agent/` | 核心代码：对话循环、判定引擎、脱敏、图计算和案件调查 |
| `agent/tools/` | Agent 工具：取证、回测、监控、名单和审批提案 |
| `agent/rag/` | 风控知识检索 |
| `agent/storage/` | 数据库表结构与迁移 |
| `agent/web/` | 案件复核页面 |
| `data/` | 样本数据、阈值和数据生成器 |
| `knowledge/` | 检索用的风控知识条目 |
| `deploy/` | Docker Compose、PostgreSQL 和配置示例 |
| `docs/` | 架构、配置和专题文档 |
| `research/` | 离线算法研究，不接入在线判定 |
| `experiments/` | 已归档的技术实验 |
| `scripts/` | SDK 契约文件同步脚本 |
| `eval/`、`tests/` | CI 使用的检查 |

## 文档

- [架构与运行边界](docs/architecture.md)
- [配置说明](docs/configuration.md)
- [影子规则](docs/shadow-rules.md)
- [知识检索](docs/rag/README.md)
- [生产接入路线](DEPLOY.md)
- [容器部署](deploy/README.md)与 [PostgreSQL 配置](deploy/POSTGRES.md)
