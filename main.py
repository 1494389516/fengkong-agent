# -*- coding: utf-8 -*-
"""CLI 入口:python3 main.py 进入交互式对话。

命令:
  /reset        开一个干净案例(清空对话上下文,session token 计数保留)—— ③ 案例隔离
  /pack <name>  切换工具包并 reset(investigate/duty/graph/strategy/analyst/full)
  /pending      查看 agent 提交的待审批处置(名单写入申请)
  /approve <id> 批准一条申请,写入名单库并记审计日志
  /deny <id>    驳回一条申请(同样留审计记录)
  /history <uid> 查看某账号以往自动调查的结论和人工复核结果(只读)
  /save         保存当前对话,之后每次回答自动更新;默认 7 天后删除
  /resume [id]  列出或恢复保存的对话
  /forget <id>  立即删除一份保存的对话
  exit / quit   退出(Ctrl-D 亦可)

工具调用与每轮 token 用量会实时打印,便于观察 agent 的取证过程与上下文成本。
审批命令是人类专用通道:agent 只能提交申请(blacklist_add),批准/驳回
不是注册工具,模型无法触达。
"""
import sys
import argparse
import getpass
import os
from pathlib import Path
import time
from contextlib import contextmanager

from agent import mcp_tools, sessions
from agent.core import Agent
from agent.investigation_memory import investigation_history
from agent.llm import explain_model_error, load_config
from agent.tools import actions, schemas
from agent.tools.datasource import data_dir


def _fmt_round_usage(u):
    """① 单轮用量:突出 DeepSeek 缓存命中/未命中(命中计费远低于未命中)。"""
    line = "  [tokens] 本轮 prompt=%d(缓存命中 %d / 未命中 %d)· completion=%d" % (
        u["prompt"], u["cache_hit"], u["cache_miss"], u["completion"])
    reason = u.get("cache_reason")
    return line + "\n  [缓存] 未沿用上次缓存:" + reason if reason else line


def _fmt_session_usage(agent):
    """① 全会话累计:含缓存命中率,这是本 agent 最关键的成本指标。"""
    s = agent.session_usage
    return "  [session] API %d 次 · prompt %d · completion %d · 总 %d · 缓存命中率 %.0f%%" % (
        s["api_calls"], s["prompt"], s["completion"], s["total"], 100.0 * agent.cache_hit_rate())


_VERDICTS = {"evidence_gap": "证据不足", "needs_review": "需要复核", "risk_supported": "支持有风险",
             "benign_explanation_supported": "支持正常解释", "unknown": "无模型结论"}
_REVIEWS = {"unreviewed": "未复核", "pending": "已复核,标签未到生效时间", "disputed": "复核有分歧",
            "insufficient": "复核认为证据不足"}
_LABELS = {"confirmed_risk": "人工确认有风险", "benign": "人工确认正常"}


def _time(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


def _show_history(uid):
    entries = investigation_history(uid, limit=10)
    if entries is None:
        print("  [拒绝] 当前身份没有查看历史调查的权限(需要 cases.read)。")
    elif not entries:
        print("  [历史调查] %s 没有已结束的自动调查。" % uid)
    else:
        for e in entries:
            print("  [历史调查] %s | 当时判定 %s | 模型建议:%s | %s%s" % (
                _time(e["as_of"]), e["decision_action"], _VERDICTS[e["investigation_verdict"]],
                _LABELS[e["human_verdict"]] if e["human_confirmed"] else _REVIEWS[e["review_status"]],
                " | 已转人工" if e["investigation_status"] == "needs_human" else ""))
        print("  历史结论仅供参考,不是当前证据。")


def _session_command(agent, scope, saved, name, argument):
    """执行 /save、/resume、/forget,返回当前绑定的存档。"""
    if name == "/save":
        target = saved or sessions.SavedSession.new(agent)
        target.save(agent, scope)
        print("  [已保存] %s,之后每次回答自动更新,%d 天未更新则删除。恢复:/resume %s" % (
            target.id, sessions.ttl_days(), target.id))
        return target
    if name == "/forget":
        if not argument:
            raise ValueError("用法:/forget <id>,id 见 /resume")
        sessions.forget(scope, argument)
        print("  [已删除] %s" % argument)
        return None if saved and saved.id == argument else saved
    if argument:
        if saved is None and len(agent.messages) > 1:
            raise ValueError("当前对话还没保存,先 /save 或 /reset 再恢复")
        saved = sessions.resume(agent, scope, argument)
        print("  [已恢复] %s,可以继续提问。对话里的旧数据可能已变化,要最新结果请让它重新查询。" % argument)
        return saved
    items = sessions.available(scope)
    for item in items:
        print("  [可恢复] %s | %s | %s" % (item["id"], _time(item["saved_at"]), item["question"]))
    if not items:
        print("  没有保存的对话,/save 可保存当前对话。")
    return saved


@contextmanager
def cli_scope(tenant, dataset, capabilities):
    """Trusted launcher context; model arguments cannot select authorization."""
    from agent.tools.capability import RequestScope, request_scope
    if os.environ.get('FK_ENV', '').lower() in ('prod', 'production'):
        from agent.tenancy import authenticate, data_context
        ctx = authenticate('Bearer ' + os.environ.get('FK_AGENT_TOKEN', ''))
        ctx.require('agent.run')
        allowed = ctx.attributes.get('capabilities', ['read'])
        if not isinstance(allowed, list) or not allowed or any(c not in ('read','simulate','propose','execute') for c in allowed):
            raise PermissionError('invalid agent capability grant')
        scope = RequestScope(ctx.principal, ctx.tenant, ctx.dataset, (), ctx.expires_at, levels=tuple(allowed))
        with data_context(ctx), request_scope(scope):
            yield scope
    else:
        caps = [c.strip() for c in capabilities if c and c.strip()]
        if not tenant or not dataset or not caps or any(c not in ('read','simulate','propose','execute') for c in caps):
            raise ValueError('explicit local tenant, dataset and agent capabilities required')
        scope = RequestScope('os:%s:%s' % (os.getuid(), getpass.getuser()), tenant,
                             str(Path(dataset).resolve()), (), time.time()+3600, levels=tuple(caps))
        previous = {key: os.environ.get(key) for key in ('FK_DATA_DIR','FK_SCOPE_TENANT')}
        os.environ['FK_DATA_DIR'] = scope.dataset
        os.environ['FK_SCOPE_TENANT'] = scope.tenant
        try:
            with request_scope(scope):
                yield scope
        finally:
            for key, value in previous.items():
                if value is None: os.environ.pop(key, None)
                else: os.environ[key] = value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--tenant', default='local')
    parser.add_argument('--dataset', default=str(data_dir()))
    parser.add_argument('--capabilities', default='read,simulate')
    args = parser.parse_args(argv)
    with cli_scope(args.tenant, args.dataset, args.capabilities.split(',')) as scope:
        return _session(scope)


def _session(scope):
    production = os.environ.get('FK_ENV', '').lower() in ('prod', 'production')
    if not production and actions.recover_approval_transaction():
        print("[恢复] 检测到未完成审批事务,已回滚到审批前状态。")
    for note in mcp_tools.connect(load_config(), mcp_tools.ask_user):  # 先注册,Agent 的工具集指纹才包含外部工具
        print("[MCP] " + note)
    agent = Agent()
    print("风控分析 agent(模型: %s%s)。" % (
        agent.model, ", strict mode" if agent.strict_mode else "",
    ))
    if agent._run_log_enabled:
        print("运行日志已开启: out/agent_runs.jsonl(指标聚合:eval/agent_metrics.py)")
    print("工具包: %s(%d 个工具)。/pack 切换 investigate/duty/graph/strategy/analyst/full。" % (
        agent.tool_pack, len(schemas(pack=agent.tool_pack)),
    ))
    print("命令:/reset 开新案例 · /pack <包> 切工具 · /pending 待审批 · /approve|/deny <id> 审批 · exit 退出。")
    print("      /history <uid> 历史调查 · /save 保存对话 · /resume [id] 恢复 · /forget <id> 删除存档。")
    print("工具调用与 token 用量会实时打印。")
    saved = None
    try:
        sessions.purge()
    except (OSError, ValueError) as e:
        print("  [错误] 清理过期对话失败:%s" % e)
    while True:
        try:
            user_input = input("\n> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not user_input:
            continue
        low = user_input.lower()
        if low in ("exit", "quit"):
            break
        if low == "/reset":  # ③ 案例隔离
            agent.reset()
            saved = None
            print("  [已重置] 开一个干净案例上下文;session token 计数保留。")
            continue
        if low == "/pack" or low.startswith("/pack "):
            parts = user_input.split(None, 1)
            if len(parts) != 2:
                print("  用法:/pack investigate|duty|graph|strategy|analyst|full")
                continue
            try:
                info = agent.set_pack(parts[1].strip())
            except ValueError as e:
                print("  [错误] %s" % e)
                continue
            saved = None
            print("  [工具包] %s · %d 个工具(已 reset 上下文,schema 前缀已变)" % (
                info["pack"], info["tool_count"]))
            continue
        command, _, argument = user_input.partition(" ")
        command, argument = command.lower(), argument.strip()
        if command == "/history":
            if not argument:
                print("  用法:/history <uid>")
                continue
            try:
                _show_history(argument)
            except Exception as e:  # noqa: BLE001  存储不可用不该掀翻整个 CLI
                print("  [错误] 读取历史调查失败:%s" % e)
            continue
        if command in ("/save", "/resume", "/forget"):
            try:
                saved = _session_command(agent, scope, saved, command, argument)
            except (OSError, ValueError) as e:
                if command == "/save":
                    saved = None  # 原存档不能再写,下次 /save 另存一份
                print("  [错误] %s" % e)
            continue
        if low == "/pending":
            try:
                items = actions.list_pending()
            except Exception as e:  # noqa: BLE001  队列文件损坏不该掀翻整个 CLI
                print("  [错误] 读取待审批队列失败:%s" % e)
                continue
            if not items:
                print("  [待审批] 队列为空。")
            for a in items:
                kind = a.get("kind", "blacklist_add")
                if kind == "threshold_change":
                    print("  [待审批] #%d 阈值变更 %s(现值 %s)| %s" % (
                        a["action_id"], a["values"], a.get("current", {}), a["reason"]))
                elif kind == "blacklist_remove":
                    print("  [待审批] #%d 移出%s名单 %s=%s | %s" % (
                        a["action_id"], a["list"], a["dimension"], a["value"], a["reason"]))
                elif kind == "appeal_resolve":
                    print("  [待审批] #%d 申诉决议 appeal#%d uid=%s -> %s | %s" % (
                        a["action_id"], a["appeal_id"], a["uid"], a["decision"], a["reason"]))
                elif kind in ("model_promote", "model_rollback"):
                    print("  [待审批] #%d 模型%s %s %s | %s" % (
                        a["action_id"], "晋升" if kind == "model_promote" else "回滚",
                        a["name"], a["version"], a.get("reason", "")))
                elif kind in ("strategy_promote", "strategy_rollback"):
                    print("  [待审批] #%d 策略%s %s %s | %s" % (
                        a["action_id"], "晋升" if kind == "strategy_promote" else "回滚",
                        a["strategy_name"], a["version"], a.get("reason", "")))
                elif kind == "blacklist_add":
                    print("  [待审批] #%d %s=%s -> %s名单%s | %s" % (
                        a["action_id"], a["dimension"], a["value"], a["list"],
                        "(观察期 %d 天)" % a["expires_days"] if a.get("expires_days") else "",
                        a["reason"]))
                else:  # 未知类型:宁可展示原始内容,不能让 CLI 崩掉
                    print("  [待审批] #%d %s | %s" % (
                        a["action_id"], kind, a.get("reason", a)))
            continue
        if low.startswith("/approve") or low.startswith("/deny"):
            if production:
                print("  [拒绝] 生产审批须通过独立 release controller，Agent 会话不持发布权限。")
                continue
            approve = low.startswith("/approve")
            parts = user_input.split()
            if len(parts) != 2 or not parts[1].isdigit():
                print("  用法:/approve <id> 或 /deny <id>,id 见 /pending")
                continue
            try:
                a = actions.decide(int(parts[1]), approve=approve)
            except Exception as e:  # noqa: BLE001  落盘失败时申请仍留在队列,可重试
                print("  [错误] 审批未完成(申请仍在队列,可重试):%s" % e)
                continue
            if a is None:
                print("  查无此申请,/pending 查看当前队列。")
            elif a.get("kind", "blacklist_add") == "threshold_change":
                print("  [%s] #%d 阈值变更 %s(已记审计日志)" % (
                    "已批准,新策略版本生效" if approve else "已驳回",
                    a["action_id"], a["values"]))
            elif a.get("kind") == "blacklist_remove":
                # 移除申请不能复用"写入"文案:方向说反会让值班误判名单现状
                print("  [%s] #%d %s=%s 移出%s名单(已记审计日志)" % (
                    "已批准并移出" if approve else "已驳回",
                    a["action_id"], a["dimension"], a["value"], a["list"]))
            elif a.get("kind") == "appeal_resolve":
                print("  [%s] #%d 申诉决议 appeal#%d uid=%s -> %s(已记审计日志)" % (
                    "已批准并落盘" if approve else "已驳回",
                    a["action_id"], a["appeal_id"], a["uid"], a["decision"]))
            elif a.get("kind") in ("model_promote", "model_rollback"):
                print("  [%s] #%d 模型%s %s %s(已记审计日志)" % (
                    "已批准并生效" if approve else "已驳回",
                    a["action_id"], "晋升" if a["kind"] == "model_promote" else "回滚",
                    a["name"], a["version"]))
            elif a.get("kind") in ("strategy_promote", "strategy_rollback"):
                print("  [%s] #%d 策略%s %s %s(已记审计日志)" % (
                    "已批准并生效" if approve else "已驳回",
                    a["action_id"], "晋升" if a["kind"] == "strategy_promote" else "回滚",
                    a["strategy_name"], a["version"]))
            elif a.get("kind", "blacklist_add") == "blacklist_add":
                print("  [%s] #%d %s=%s -> %s名单(已记审计日志)" % (
                    "已批准并写入" if approve else "已驳回",
                    a["action_id"], a["dimension"], a["value"], a["list"]))
            else:
                print("  [%s] #%d %s(已记审计日志)" % (
                    "已批准" if approve else "已驳回", a["action_id"], a.get("kind")))
            continue
        try:
            answer = agent.ask(
                user_input,
                on_tool=lambda name, args: print("  [工具] %s(%s)" % (name, args)),
                on_usage=lambda u: print(_fmt_round_usage(u)),
                on_notice=lambda msg: print("  [提示] %s" % msg),
                scope=scope,
            )
        except Exception as exc:
            print("\n  [错误] %s" % (explain_model_error(exc) or "%s: %s" % (type(exc).__name__, exc)))
            continue
        print("\n%s" % answer)
        if saved:
            try:
                saved.save(agent, scope)
            except (OSError, ValueError) as e:
                saved = None
                print("  [错误] 对话没有自动保存:%s" % e)
        print(_fmt_session_usage(agent))


if __name__ == "__main__":
    sys.exit(main())
