# -*- coding: utf-8 -*-
"""账号调查档案工具:一次调用拿齐调查一个账号需要的全部维度。

维度构成(为什么是这几块):
- 注册上下文:账号的"出生证明" —— 事后行为可以伪装,出生环境洗不掉;
  注册 IP/设备联查名单,批量注册/渠道包一眼可见。
- 账龄错配:注册->首单间隔。新号做老号的事(R004 的档案版视角)。
- 价值与误伤代价:LTV 分档。风控原则是"拦截收益 vs 误伤代价",高价值
  老客与零消费新号命中同一规则,处置建议应完全不同 —— 这里把原则变成字段。
- 当前判定 / 监控信号 / 关联分量:现有工具的汇总视图。
- 处置历史:audit.jsonl 里该 uid 的名单审批记录("前科"与误伤申诉的雏形;
  目前只查 uid 维度的名单条目,ip/设备维度的关联处置暂不归并)。
"""
import json
from typing import Dict, List, Optional

from . import tool
from .ask_state import NON_ORDER_TYPES, PROFILE_HINT, WHITELIST_HINT
from .backtest import account_verdicts
from .blacklist import blacklist_query
from .datasource import audit_log_path, distinct_values, load_accounts, load_events, load_reports
from .features import feature_stats
from .graph import component_summary
from .intel import ip_type_summary
from .monitor import account_monitor

# LTV 分档:误伤代价的粗颗粒度量。档位只影响"处置建议措辞",不改判定 ——
# 判定归规则,代价归人权衡,两者在输出里分开呈现。
LTV_HIGH = 1000.0
LTV_MEDIUM = 100.0


def _value_tier(ltv: float) -> Dict:
    if ltv >= LTV_HIGH:
        return {"ltv": ltv, "tier": "high",
                "note": "高价值账号:误伤代价高,reject 需要强证据,优先 review + 人工联系"}
    if ltv >= LTV_MEDIUM:
        return {"ltv": ltv, "tier": "medium",
                "note": "有消费历史:处置前核对自身基线偏离,避免误伤存量用户"}
    return {"ltv": ltv, "tier": "low",
            "note": "低/零价值账号:误伤代价低,可按规则从严处置"}


def _latest_events(mine: List[Dict]) -> List[Dict]:
    """登录等事件各取最近一次,供 rule_eval 回放;订单不给,避免拿旧单试算新单。"""
    latest = {e["type"]: e for e in mine if e["type"] in NON_ORDER_TYPES}
    return [{k: e[k] for k in ("type", "ts", "device_id", "ip") if e.get(k) is not None}
            for e in latest.values()]


def _disposal_history(uid: str) -> List[Dict]:
    path = audit_log_path()
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        a = rec.get("action", {})
        if (a.get("kind", "blacklist_add") == "blacklist_add"
                and a.get("dimension") == "uid" and a.get("value") == uid):
            out.append({"ts": rec.get("ts"), "decision": rec.get("decision"),
                        "list": a.get("list"), "reason": a.get("reason")})
    return out


def _with_history(result: Dict, uid: str) -> Dict:
    """附上后台自动调查的历史结论;没有记录或无权查看时不加字段。"""
    from ..investigation_memory import investigation_history
    history = investigation_history(uid)
    if history:
        result["investigation_history"] = history
    return result


@tool(
    name="account_profile",
    description=(
        "账号一站式调查档案:主档、账龄/首单间隔、最近登录、LTV、当前判定与命中规则、"
        "监控与地理跳变、IP 类型统计、uid 名单含失效记录、设备关联、举报及审批史、历史自动调查(仅供参考,不是当前证据)。调查账号先调用。"
        "若返回 next_action=stop,停止调查,勿再拆查名单/特征/监控/体检。"
        "档案已有字段勿重复调 blacklist_query/ip_intel/device_intel,缺失时才补。"
        "关联分量内勿逐个查账号,用 graph_relations/device_intel 的 member_verdicts。"
    ),
    parameters={
        "type": "object",
        "properties": {"uid": {"type": "string", "description": "用户 ID"}},
        "required": ["uid"],
    },
)
def account_profile(uid: str):
    events = load_events()
    mine = sorted((e for e in events if e["uid"] == uid), key=lambda e: e["ts"])
    acct: Optional[Dict] = load_accounts().get(uid)
    if acct is None and not mine:
        # 查无此号:把模型可能接着拆的维度一次带上,并给硬停指令。
        # 只改 description 不够 —— 下一轮决策看的是返回值,不是 schema 末尾那句。
        bl = blacklist_query("uid", uid)
        against = [r for r in load_reports() if r.get("reported_uid") == uid]
        return _with_history({
            "next_action": "stop",
            "stop_reason": (
                "主档与事件均不存在,该 uid 在本数据集查无此号。"
                "继续调 blacklist_query/feature_stats/account_monitor/"
                "data_health_check 不会产出该 uid 的证据。"
                "直接告知未找到。禁止写「刷券」二字(含否定句),"
                "改说查无此号、无法定性。不要用体检解释查无。"
            ),
            "uid": uid,
            "found_account": False,
            "found_events": False,
            "uid_blacklist": {"hit": bl["hit"], "records": bl["records"]},
            "reports_against": {
                "count": len(against),
                "verified": sum(1 for r in against if r.get("status") == "verified"),
                "categories": sorted({r.get("category") for r in against}),
            } if against else {"count": 0},
            "disposal_history": _disposal_history(uid),
        }, uid)

    result: Dict = {"uid": uid, "found_account": acct is not None,
                    "found_events": bool(mine)}

    if acct:
        # 数据集时钟:离线数据没有"现在",用全数据集最新事件时间当参照
        clock = max((e["ts"] for e in events), default=acct["registered_at"])
        age_days = round((clock - acct["registered_at"]) / 86400, 1)
        reg_flags = []
        for dim, val in (("ip", acct.get("register_ip")), ("device_id", acct.get("register_device"))):
            if val:
                for rec in blacklist_query(dim, val)["records"]:
                    if rec["list"] == "white" or rec.get("expired"):
                        continue  # 白名单/过期记录不是注册风险
                    reg_flags.append("注册%s=%s 命中%s名单: %s" % (dim, val, rec["list"], rec["reason"]))
        first_order = next((e for e in mine if e["type"] == "order"), None)
        result["account"] = acct
        result["age_days"] = age_days
        result["registration_flags"] = reg_flags
        result["first_order_gap_seconds"] = (
            first_order["ts"] - acct["registered_at"] if first_order else None)
        # 案发设备 vs 注册设备:老号突然全换环境是盗用信号(自身基线的档案版)
        if mine and acct.get("register_device"):
            used_devices = distinct_values(mine, "device_id")
            if used_devices and acct["register_device"] not in used_devices:
                gaps = sum(not distinct_values([e], "device_id") for e in mine)
                scope = "近期有设备号的事件(另有 %d 条缺设备号)" % gaps if gaps else "近期事件"
                result["registration_flags"] = reg_flags + [
                    "%s全部来自非注册设备(注册 %s,近期 %s)" % (
                        scope, acct["register_device"], "、".join(sorted(used_devices)))]
        result["value"] = _value_tier(acct.get("ltv", 0.0))

    # 当前名单状态与历史事件的实际降档分开。保留失效记录，避免把“不适用”误当作“从未加白”。
    bl = blacklist_query("uid", uid)
    result["uid_blacklist"] = {
        "hit": bl["hit"],
        "records": [{k: r[k] for k in ("list", "expired", "inactive_reason", "expires_at", "scope") if k in r}
                    for r in bl["records"]],
    }
    wl = [r for r in bl["records"] if r["list"] == "white" and not r.get("expired")]
    if wl:
        result["whitelist"] = {"records": wl, "note": WHITELIST_HINT}

    if mine:
        result["current_verdict"] = account_verdicts([uid], events)[uid]
        result["latest_events"] = _latest_events(mine)
        feats = feature_stats(uid)
        result["features"] = feats
        result["behavior_paths"] = feats.get("behavior")  # 序列签名,档案顶层直读
        # IP 质量:distinct_ip 是数量,这里是物种(家宽/基站/机房/代理)
        result["ip_types"] = ip_type_summary(distinct_values(mine, "ip"))
        result["speak"] = PROFILE_HINT
        mon = account_monitor(uid)
        result["monitor"] = {k: mon[k] for k in
                             ("signal_types", "anomalous_windows", "shared_devices",
                              "blacklist_signals", "self_baseline_signals", "geo_jumps",
                              "risky_devices")}
        result["relations"] = component_summary(uid)
        rel = result.get("relations") or {}
        if (rel.get("account_count") or 0) >= 2:
            result["next_action"] = "answer"
            result["stop_reason"] = (
                "关联分量其余成员见 relations.accounts,"
                "不要再逐个调 account_profile。"
            )

    # 举报摘要:verified 是强证据;dismissed 是"曾被误举报"的澄清证据,不作处置依据
    against = [r for r in load_reports() if r.get("reported_uid") == uid]
    result["reports_against"] = {
        "count": len(against),
        "verified": sum(1 for r in against if r.get("status") == "verified"),
        "categories": sorted({r.get("category") for r in against}),
    } if against else {"count": 0}

    result["disposal_history"] = _disposal_history(uid)
    return _with_history(result, uid)
