# -*- coding: utf-8 -*-
"""模拟一致性对账:agent 本地规则模拟 vs 生产决策日志。

架构军规:风控系统是唯一事实源,agent 的规则/阈值只是镜像 —— 镜像必须
对账。本地 rule_eval 与生产引擎必然存在实现差异(窗口边界/口径/阈值同步
时序),对不上时诚实的行为是把模拟类结论降级,而不是继续输出。

decisions_log.json 设定由生产引擎写入(骨架里手工模拟,并故意埋了三条
不一致,演练"生产侧改了策略没同步"的场景)。不一致率超过
max_sim_mismatch_rate(policy)时:
- consistency_check 给出失信判定与警告;
- rule_backtest / shadow_backtest / threshold_calibrate 的返回自动附
  sim_consistency 失信标记 —— 模拟器失准时,用它算出的指标不可作为
  变更依据。这是机器强制,不只是提示词约束。
无日志的数据集(如生成集)优雅降级:对账不可用,工具不附标记,
但模拟结论应标注"未对账"。
"""
import json
from datetime import datetime, timezone
from typing import Dict, Optional

from . import tool
from .datasource import data_dir, file_sig, load_accounts, load_decisions, load_events
from .policy import active_policy, known_version, replay_version

QUEUE_CAUSES = ("policy_sync_lag", "sim_bug", "data_lag", "known_diff", "other")
QUEUE_STATES = ("open", "resolved", "stale")

_cache: Dict = {}

# 缓存失效键必须覆盖 rule_eval 的全部数据输入,漏一个就会返回陈旧对账结果:
# events(特征)、blacklist(R001)、thresholds(策略版本)、accounts(R004/R005
# 注册分)、device_intel(R006 设备指纹硬拦截)。device_intel 曾遗漏 —— 改了
# 设备指纹但对账仍吐旧的一致率,失信标记全部失真。
_STATE_FILES = ("events_sample.json", "decisions_log.json", "thresholds.json",
                "blacklist.json", "accounts.json", "device_intel.json",
                "strategy_registry.json", "model_registry.json", "model_scores.json")


def _state_key():
    # 键必须含数据集路径:FK_DATA_DIR 切换后若各文件 mtime 恰好相同,
    # 纯 mtime 元组会把另一个数据集的对账结果当缓存命中吐回来;
    # 还必须含引擎模式:FK_ENGINE_DRYRUN_URL 的切换会改变 rule_eval 的
    # 判定来源(引擎 vs 本地备份),数据没动但结论源变了,陈旧缓存会吐出
    # 与当前通道不符的信任判定。
    import os
    from ..engine import DRYRUN_URL_ENV
    base = data_dir()
    out = [str(base), "engine:" + (os.environ.get(DRYRUN_URL_ENV) or "local")]
    for name in _STATE_FILES:
        p = base / name
        out.append(file_sig(p) if p.exists() else 0)
    return tuple(out)


def _online_versions():
    """当前本地口径的 (policy, strategy, model) 版本,与在线判定记录同格式。"""
    from ..engine import _active_strategy, _champion
    champion = _champion()
    return (active_policy()["_version"], _active_strategy().get("strategy_version"),
            "%s %s" % (champion["name"], champion["version"]) if champion.get("name") else None)


def _online_replay_version(record, versions, bundle):
    """重放该在线判定应使用的 policy 版本;None=不可比。

    降级判定不代表生产口径;策略/模型换版后旧口径无法还原。硬比会把正常发布
    误报成模拟器失信。"""
    policy, strategy, model = versions
    if record.get("degraded") or record.get("action") not in ("pass", "review", "reject"):
        return None
    remote = record.get("source") == "remote_engine"
    used_strategy = record.get("expected_strategy_version" if remote else "strategy_version")
    used_model = record.get("expected_model_version") or record.get("model_version")
    if used_strategy != strategy or used_model != model:
        return None
    if bundle is not None:
        used = ((record.get("runtime_bundle_versions") or {}).get("policy") if remote
                else record.get("policy_version"))
        return policy if used == policy else None
    if remote:  # 引擎的版本号不属于本地版本表,取判定时刻的本地镜像版本
        return active_policy(record["event"]["received_at"])["_version"]
    used = record.get("policy_version")
    return used if known_version(used) else None


def _replay_online(decisions):
    """逐条重放在线判定,历史取数与判定时同一条 SQL。产出 (record, local 或 None)。"""
    from ..engine import simulate_local
    from ..runtime_bundle import current_bundle
    from ..storage import online_reader
    from .datasource import account_evidence_reader
    from .online_store import account_history
    versions, bundle = _online_versions(), current_bundle()
    db = online_reader()
    try:
        for d in decisions:
            version = _online_replay_version(d, versions, bundle)
            if version is None:
                yield d, None
                continue
            event = {k: v for k, v in d["event"].items() if k != "_source_ts"}

            def read(uid, as_of, window, d=d, event=event):
                return account_history(db, d["tenant_id"], d["app_id"], uid, as_of,
                                       window, event["received_at"])
            with account_evidence_reader(read), replay_version(version):
                local = simulate_local(event, use_current_policy=True)
            yield d, local
    finally:
        db.close()


def _replay_log(decisions, events):
    from ..engine import simulate_local
    for d in decisions:
        ev = events.get((d["uid"], d["ts"]))
        # 默认回放口径:当时的特征 + 当时的本地策略版本
        yield d, simulate_local(ev) if ev is not None else None


def reconcile() -> Optional[Dict]:
    """全量对账。无可比日志返回 None。结果按数据/策略文件 mtime 缓存;
    覆盖(what-if)生效期间不读也不写缓存。"""
    from ..runtime_bundle import request_bundle
    with request_bundle():
        return _reconcile()


def _reconcile() -> Optional[Dict]:
    decisions = load_decisions()
    if decisions is None:
        return None
    online = bool(decisions) and bool(decisions[0].get("_online"))
    from ..runtime_bundle import current_bundle
    bundle = current_bundle()
    key = _state_key() + (json.dumps(bundle["versions"], sort_keys=True) if bundle else None,)
    if online:
        key += (len(decisions), decisions[0]["decision_id"], decisions[-1]["decision_id"])
    overridden = active_policy()["_overridden"]
    hit = None if overridden else _cache.get("r")
    if hit and hit[0] == key:
        return hit[1]
    events: Dict = {}
    if not online:
        for e in load_events():
            events.setdefault((e["uid"], e["ts"]), e)
    accounts = load_accounts()
    compared = agree = orphan = skipped = 0
    replayed = set()
    covered = set()
    counted = set()
    mismatches = []
    master_mismatches = []
    for d, local in (_replay_online(decisions) if online else _replay_log(decisions, events)):
        if local is None:
            if online:
                skipped += 1
            else:
                orphan += 1  # 日志有、事件表没有:数据面就没对齐
            continue
        # 主档完整性:注册分是注册时刻的历史事实,生产决策当时记录的分
        # 必须与现在主档一致 —— 不一致意味着主档被事后改写、或生产用了
        # 另一版打分,历史被动过,R005 这类消费分数的规则地基就不稳
        log_score = d.get("register_risk_score")
        acct = accounts.get(d["uid"])
        if log_score is not None and acct is not None \
                and acct.get("register_risk_score") != log_score:
            master_mismatches.append({
                "uid": d["uid"], "ts": d["ts"],
                "log_score": log_score,
                "master_score": acct.get("register_risk_score"),
            })
        ticket = d["decision_id"] if online else "%s:%s" % (d["uid"], d["ts"])
        covered.add(ticket)
        row = (ticket, d["action"], d.get("decision_id"))
        if row in counted:  # 日志重复行不能摊薄不一致率;判定 ID 不同则是两笔判定
            continue
        counted.add(row)
        if local.get("degraded"):  # 重放降级 = 本地没真正评估,不可比
            skipped += 1
            continue
        compared += 1
        replayed.add(ticket)
        if local["action"] == d["action"]:
            agree += 1
        else:
            mismatches.append({
                "key": ticket, "uid": d["uid"], "ts": d["ts"],
                "local": local["action"], "prod": d["action"],
                "local_rules": [h["rule_id"] for h in local["hits"]],
                "prod_rules": d.get("rules", []),
            })
    unverified = not compared
    if unverified and not master_mismatches and not orphan:
        return None  # 零样本不能给出"可信"
    rate = round(len(mismatches) / compared, 4) if compared else None
    threshold = active_policy()["max_sim_mismatch_rate"]
    result = {
        "compared": compared,
        "agree": agree,
        "mismatch_rate": rate,
        "max_sim_mismatch_rate": threshold,
        "trusted": not unverified and rate <= threshold,
        "mismatches": mismatches,
        "master_mismatches": master_mismatches,
        "orphan_decisions": orphan,
        # 在线事件与判定同事务提交,不存在只有事件没有判定的情况
        "uncovered_events": 0 if online else len(events) - len(covered),
        "skipped_decisions": skipped,
    }
    if unverified:
        result["warning"] = "没有可比样本,无法判断本地模拟是否与生产一致"
    elif not result["trusted"]:
        result["warning"] = (
            "模拟器失信:本地模拟与生产决策不一致率 %.1f%% 超过阈值 %.1f%%,"
            "回测/影子/校准等模拟类结论不可作为变更依据,先排查规则与阈值是否与生产同步"
            % (100 * rate, 100 * threshold))
    if master_mismatches:
        result["integrity_warning"] = (
            "主档完整性告警:%d 处决策日志记录的注册风险分与当前主档不一致 —— "
            "分数是注册时刻的历史事实,不一致意味着主档被事后改写或生产打分版本"
            "未同步,先对齐数据面再信任 R005 等消费分数的规则"
            % len(master_mismatches))
    if not overridden:
        _cache["r"] = (key, result)
        # 差异工单:只在非 what-if 覆盖时落盘(开单/销单/重开)。
        # 覆盖期间的 rule_eval 用的是假想阈值,差异没有生产语义,不能进工单。
        # 语义注意:fresh_open 是本轮对账发现的差异数(不随销单变化),
        # 队列实际状态以 mismatch_queue 工具为准。
        try:
            qstats = _update_mismatch_queue(mismatches, replayed)
        except OSError:  # 生产 Agent 只读挂载数据目录:对账结论仍要给出
            result["mismatch_queue_note"] = "数据目录不可写,差异未入工单"
            return result
        result["mismatch_queue"] = {"fresh_open": len(mismatches), **qstats}
        result["mismatch_queue_note"] = (
            "差异已自动入工单(open/对账恢复自动 stale/复发自动重开);"
            "用 mismatch_queue 查看,mismatch_resolve 销单")
    return result


# ---------------------------------------------------------------------------
# 差异工单:对账发现不一致只是第一步,生产中这些差异必须有人销单。
# 之前 consistency_check 只"提醒"(失信标注),没有闭环 —— 差异会不会被
# 排查、谁在处理、结论是什么,全无记录。工单把对账闭环补上:
#   open     = 待排查(consistency_check 每次跑都会刷新证据)
#   resolved = 已销单(记录根因分类 cause + 处置说明 note)
#   stale    = 对账恢复后自动销单(数据/策略修好了,无需人工)
# 已销单的差异若复发(再次出现在对账结果里)自动重开 —— 修复无效必须可见。
# 工单文件不在对账缓存键里,销单不污染 reconcile 缓存。
# ---------------------------------------------------------------------------

def mismatch_queue_path():
    return data_dir() / "mismatch_queue.json"


def _load_queue():
    p = mismatch_queue_path()
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else []


def _save_queue(items) -> None:
    from .datasource import atomic_write_json
    atomic_write_json(mismatch_queue_path(), items)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _queue_stats(items) -> Dict[str, int]:
    out = {"open": 0, "resolved": 0, "stale": 0}
    for it in items:
        s = it.get("status")
        if s in out:
            out[s] += 1
    out["total"] = len(items)
    return out


def _update_mismatch_queue(mismatches, replayed) -> Dict[str, int]:
    """把本轮对账差异并入工单队列,返回队列统计。
    键:在线判定用 decision_id(同账号同一时刻可有多笔),文件日志用 "uid:ts"。
    replayed:本轮实际重放过的键;没重放到的旧单保持原状,不算恢复。"""
    current = {m["key"]: m for m in mismatches}
    items = _load_queue()
    by_key = {it["key"]: it for it in items}
    out = []
    for key, m in current.items():
        it = by_key.get(key)
        if it is None:  # 新差异:开单
            out.append({
                "key": key, "uid": m["uid"], "ts": m["ts"],
                "prod": m["prod"], "local": m["local"],
                "prod_rules": m["prod_rules"], "local_rules": m["local_rules"],
                "status": "open", "opened_at": _now_iso(),
                "resolved_at": None, "cause": None, "note": "",
            })
        else:  # 既有单:刷新证据;已销单的复发自动重开
            it.update({"prod": m["prod"], "local": m["local"],
                       "prod_rules": m["prod_rules"],
                       "local_rules": m["local_rules"]})
            if it.get("status") != "open":
                it["status"] = "open"
                it["resolved_at"] = None
                it["cause"] = None
                it["note"] = "复发重开:" + it.get("note", "")
            out.append(it)
    for it in items:
        if it["key"] not in current:
            if it.get("status") == "open" and it["key"] in replayed:  # 重放成功且一致 = 自动销单
                it["status"] = "stale"
                it["resolved_at"] = _now_iso()
                it["cause"] = "auto_stale"
            out.append(it)
    _save_queue(out)
    return _queue_stats(out)


@tool(
    name="mismatch_queue",
    description=(
        "查询对账差异工单:open=待排查 / resolved=已销单(带根因分类)/ "
        "stale=对账恢复自动销单。返回统计与明细,销单用 mismatch_resolve。"
    ),
    parameters={
        "type": "object",
        "properties": {
            "status": {"type": "string", "enum": list(QUEUE_STATES) + [""],
                       "description": "可选:按状态过滤"},
            "limit": {"type": "integer", "description": "最多返回条数"},
        },
    },
)
def mismatch_queue(status: str = "", limit: int = 20):
    limit = max(1, min(int(limit or 20), 100))
    items = _load_queue()
    stats = _queue_stats(items)
    if status:
        items = [i for i in items if i.get("status") == status]
    items = sorted(items, key=lambda x: x.get("opened_at") or "", reverse=True)
    return {"stats": stats, "returned": min(limit, len(items)),
            "items": items[:limit]}


@tool(
    name="mismatch_resolve",
    description=(
        "销单:给一条对账差异工单记根因分类与说明。cause 取 policy_sync_lag/"
        "sim_bug/data_lag/known_diff/other;修复无效复发时对账会自动重开。"
    ),
    parameters={
        "type": "object",
        "properties": {
            "key": {"type": "string", "description": "工单键,取 mismatch_queue 返回的 key"},
            "cause": {"type": "string", "enum": list(QUEUE_CAUSES),
                      "description": "差异根因分类"},
            "note": {"type": "string", "description": "处置说明,写入工单"},
        },
        "required": ["key", "cause"],
    },
)
def mismatch_resolve(key: str, cause: str, note: str = ""):
    if cause not in QUEUE_CAUSES:
        return {"error": "cause 必须是 %s 之一" % list(QUEUE_CAUSES)}
    items = _load_queue()
    for it in items:
        if it.get("key") == key:
            it["status"] = "resolved"
            it["cause"] = cause
            it["resolved_at"] = _now_iso()
            it["note"] = note
            _save_queue(items)
            return {"status": "resolved", "key": key, "cause": cause}
    return {"error": "工单不存在: %s(用 mismatch_queue 查当前队列)" % key}


def sim_trust() -> Optional[Dict]:
    """给模拟类工具附带的紧凑失信标记。无日志返回 None(不附)。"""
    r = reconcile()
    if r is None:
        return None
    out = {"mismatch_rate": r["mismatch_rate"], "trusted": r["trusted"]}
    if not r["trusted"]:
        out["warning"] = r["warning"]
    if r.get("integrity_warning"):
        out["integrity_warning"] = r["integrity_warning"]
    return out


@tool(
    name="consistency_check",
    description=(
        "对账:agent 本地规则模拟 vs 生产决策日志,逐事件比对处置结论。返回"
        "一致率、不一致清单(本地/生产的动作与命中规则)、失信判定与告警。"
        "差异自动写入工单队列(mismatch_queue 查看、mismatch_resolve 销单)。"
        "任何基于模拟的结论(rule_backtest/shadow_backtest/threshold_calibrate)"
        "之前都应确认对账可信;失信时先排查规则与阈值同步,不要继续输出模拟指标。"
    ),
    parameters={"type": "object", "properties": {}},
)
def consistency_check():
    r = reconcile()
    if r is None:
        return {"available": False,
                "note": "当前数据集无可比对的生产决策日志,对账不可用;模拟结论请标注'未对账'"}
    return {"available": r["mismatch_rate"] is not None, **r}
