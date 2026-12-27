# -*- coding: utf-8 -*-
"""名单查询工具:黑 / 灰 / 白三色名单的统一存取。

三色语义(风控名单的正确打开方式):
  black  人工确认的强证据(盗号工单、代理池)—— R001 直接 reject。
  gray   嫌疑观察(设备指纹可疑等)—— R001 给 review 留人工兜底。
  white  误伤抑制:申诉通过的老客、内部测试号、合作方出口 —— 有效且范围匹配时
         各命中降一档(同值黑白冲突则不降):白名单账号被盗/被收买时
         仍有人工闸门,不是免死金牌。白名单本身是攻击面,进出必须走
         两阶段审批,白名单强制 scope/owner/reason/expires_at 有效期。

expires_at(黑灰可选,白必填,"YYYY-MM-DD"):到期后该记录视为不存在。判定按**事件
时点**比较(回放历史事件用当时的有效性,不是现在的)—— 与特征/策略的
point-in-time 口径一致。added_at 目前不参与回放过滤(全名单库的已知简化:
名单被视为"从来如此",接真实名单服务时应换成带版本的快照查询)。
"""
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import tool
from .ask_state import WHITELIST_HINT
from .datasource import data_dir, load_blacklist

VALID_LISTS = ("black", "gray", "white")


def _inactive_reason(record: Dict, as_of_ts: Optional[float]) -> Optional[str]:
    if record.get("list") == "white" and (
            not record.get("scope") or record.get("scope") == "*"
            or not record.get("owner") or not record.get("reason")):
        return "白名单无效:范围、负责人或理由不符合要求"
    exp = record.get("expires_at")
    if not exp:
        return "白名单无效:缺少到期时间" if record.get("list") == "white" else None
    try:
        if "T" in exp:
            parsed = datetime.fromisoformat(exp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("timezone required")
            exp_ts = parsed.timestamp()
        else:
            exp_ts = datetime.strptime(exp, "%Y-%m-%d").replace(
                tzinfo=timezone.utc).timestamp() + 86400  # legacy day-precision records
    except (ValueError, TypeError):
        return "到期时间格式无效"
    return "已到期" if (as_of_ts if as_of_ts is not None else time.time()) >= exp_ts else None


def _expired(record: Dict, as_of_ts: Optional[float]) -> bool:
    return _inactive_reason(record, as_of_ts) is not None


# 数据集目录 -> (名单对象, 条数, 索引)。名单更新会换成新对象,旧索引随之被替换。
_index_cache: Dict[str, tuple] = {}


def _candidates(dimension: str, value: str) -> List[Dict]:
    """同维度同值的记录,保持名单顺序。每单要查多次,不能每次扫全名单。"""
    records = load_blacklist()
    if not isinstance(value, str):
        return [r for r in records if r["dimension"] == dimension and r["value"] == value]
    key = str(data_dir())
    hit = _index_cache.get(key)
    if hit is None or hit[0] is not records or hit[1] != len(records):
        index: Dict[tuple, List[Dict]] = {}
        for r in records:
            if isinstance(r["dimension"], str) and isinstance(r["value"], str):
                index.setdefault((r["dimension"], r["value"]), []).append(r)
        hit = _index_cache[key] = (records, len(records), index)
    return hit[2].get((dimension, value), [])


def active_records(dimension: str, value: str, as_of_ts: Optional[float] = None,
                   lists: Optional[tuple] = None, scope: Optional[str] = None) -> List[Dict]:
    """未过期的名单记录(规则引擎口径)。lists 过滤名单颜色,None=全部。"""
    return [r for r in _candidates(dimension, value)
            if not _expired(r, as_of_ts)
            and (r.get("list") != "white" or (
                r.get("scope") and r.get("scope") != "*" and r.get("owner") and r.get("reason")
                and (scope is None or r["scope"] == scope)))
            and (lists is None or r["list"] in lists)]


@tool(
    name="blacklist_query",
    description=(
        "查询名单库。传入维度(uid/ip/device_id)和值,返回命中的名单记录。"
        "list 字段:black(黑,强证据硬拦)/ gray(灰,嫌疑观察)/ white(白,"
        "适用时命中降一档,黑白冲突不降)。失效看 inactive_reason。"
        "未命中时 hit=false,勿同参重查。"
        "查询不是变更。移除须点名后走待审批,回答用「须 /approve」,不要写「已生效」。"
        "account_profile 已判目标 uid 不存在时不要再调本工具核同一 uid。"
    ),
    parameters={
        "type": "object",
        "properties": {
            "dimension": {
                "type": "string",
                "enum": ["uid", "ip", "device_id"],
                "description": "查询维度",
            },
            "value": {"type": "string", "description": "要查询的值"},
        },
        "required": ["dimension", "value"],
    },
)
def blacklist_query(dimension: str, value: str):
    hits = []
    for record in _candidates(dimension, value):
        row = dict(record)
        row.pop("inactive_reason", None)
        inactive = _inactive_reason(record, None)
        if inactive:
            row.update(expired=True, inactive_reason=inactive)
        hits.append(row)
    out = {"hit": any(not h.get("expired") for h in hits), "records": hits,
           "speak": "查询不是变更。移除须点名后走待审批,回答用「须 /approve」,"
                    "不要写「已生效」。"}
    if any(h.get("list") == "white" for h in hits):
        out["speak"] += " " + WHITELIST_HINT
    return out
