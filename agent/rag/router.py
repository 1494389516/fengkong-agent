"""Advisory router across risk evidence planes.

Routing is deterministic and side-effect free. It narrows which read-only plane
should answer a question; it never grants capabilities and never executes a
decision.
"""
from agent.rag.store import tokens

_PLANES = ("event_store", "knowledge_rag", "risk_graph", "rule_engine")

_CUES = {
    "event_store": ("最近","历史","事件","登录","订单","时间","变化","event","recent","history","timeline"),
    "knowledge_rag": ("为什么","原理","解释","检测","误报","文档","源码","detector","why","explain","caveat","documentation"),
    "risk_graph": ("关联","团伙","共享","关系","设备","ip","图","cluster","relation","shared","graph","community"),
    "rule_engine": ("规则","策略","封禁","拒绝","决策","阈值","命中","回测","影子","试穿","校准","backtest","shadow","rule","policy","decision","threshold","block","reject"),
}


def route_query(query):
    if not isinstance(query, str) or not query.strip() or len(query) > 2000:
        raise ValueError("query must contain 1..2000 characters")
    normalized = query.casefold()
    token_set = set(tokens(query))
    scored = []
    for plane in _PLANES:
        cues = _CUES[plane]
        matched = sorted({
            cue for cue in cues
            if (cue.casefold() in token_set if cue.isascii()
                else (cue.casefold() in normalized or cue.casefold() in token_set))
        })
        if matched:
            scored.append((plane, len(matched), matched[:8]))

    if not scored:
        # Unknown risk questions start from immutable facts, not RAG.
        return {
            "primary": "event_store",
            "planes": [{"plane": "event_store", "reason": "default_fact_first"}],
            "execute_allowed": False,
            "interpretation": "Advisory read routing only; capabilities remain server-owned.",
        }

    scored.sort(key=lambda item: (-item[1], _PLANES.index(item[0])))
    return {
        "primary": scored[0][0],
        "planes": [
            {"plane": plane, "reason": "query_cues", "matched_cues": matched}
            for plane, _, matched in scored
        ],
        "execute_allowed": False,
        "interpretation": "Advisory read routing only; capabilities remain server-owned.",
    }


PLANE_TO_PACK = {
    "event_store": "investigate",
    "knowledge_rag": "investigate",
    "risk_graph": "graph",
    "rule_engine": "strategy",
}


_DUTY_CUES = ("日报", "值班", "巡检", "漂移", "对手", "对抗", "试探", "工单", "清单",
              "drift", "incident", "daily")
_TUNING_CUES = {"策略", "阈值", "回测", "影子", "试穿", "校准",
                "policy", "threshold", "backtest", "shadow"}
# consistency_check is in the strategy pack, mismatch_queue in duty.
_RECONCILE_CUES = ("对账", "一致", "对得上", "对不上", "consistency", "reconcil")
_ENTITY_KINDS = ("UID", "DEV", "IP")


def _has_entity(query):
    from agent.privacy import _PATTERNS
    return any(pattern.search(query) for kind, pattern in _PATTERNS if kind in _ENTITY_KINDS)


_CONTINUATIONS = {"继续", "接着", "接着说", "好", "好的", "嗯", "可以", "行", "是", "是的", "对",
                  "然后呢", "还有吗", "谢谢", "ok", "yes", "continue", "go on"}


def is_continuation(query):
    """True for a bare "go on" that cannot need a tool from another pack."""
    return query.casefold().strip(" \t\r\n。.,，!！?？~") in _CONTINUATIONS


def suggest_pack(query):
    """Suggest the one narrow tool pack that clearly fits, or pack=None.

    A tool missing from the pack cannot be called, so an unclear or mixed
    question must keep the caller's wider pack. reason is "matched",
    "ambiguous" or "no_cues". This never grants capabilities.
    """
    from agent.tools.capability import user_requests_write
    route = route_query(query)
    cued = {plane["plane"]: set(plane.get("matched_cues", ())) for plane in route["planes"]
            if plane["reason"] == "query_cues"}
    duty = any(cue in query.casefold() for cue in _DUTY_CUES)
    if _has_entity(query):
        tuning = cued.get("rule_engine", set()) & _TUNING_CUES
        candidates = {"investigate"} | ({"duty"} if duty else set()) | ({"strategy"} if tuning else set())
    else:
        candidates = {PLANE_TO_PACK[plane] for plane in cued}
        if duty:
            # "最近/时间" only qualifies a duty question; it is not a second topic.
            if set(cued) <= {"event_store"}:
                candidates.clear()
            candidates.add("duty")
        if user_requests_write(query):
            # Proposal tools are spread over several packs; only an entity pins them to investigate.
            return {"pack": None, "reason": "ambiguous", "route": route}
    if any(cue in query.casefold() for cue in _RECONCILE_CUES):
        candidates |= {"strategy", "duty"}
    if len(candidates) == 1:
        return {"pack": candidates.pop(), "reason": "matched", "route": route}
    return {"pack": None, "reason": "ambiguous" if candidates else "no_cues", "route": route}
