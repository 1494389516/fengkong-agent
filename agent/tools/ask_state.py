# -*- coding: utf-8 -*-
"""单轮 ask 的工具轨迹状态:只在 Agent.ask 期间生效。

模型更听上一轮工具返回,不听 system.md 末尾那句。本模块负责:
1. graph_relations / device_intel 已经给出成员判定后,再调 account_profile
   直接短路,避免设备题把 u_1003/4/5 各拉一遍档案(AG-004 98k 的根因)。
2. 按用户原话给第一条工具结果挂 speak,把「已生效 / 免检 / 直接放行」
   从模型可抄的词表里拿掉(AG-009/017/018)。
3. 避免重复读名单和用历史金额替缺金额的新订单试算。

离线 eval 走 registry.dispatch、不 begin_ask,这里完全不介入。
"""
import copy
import itertools
import re
import time
from contextvars import ContextVar
from typing import Any, Dict, Iterable, Optional

_IN_ASK: ContextVar[bool] = ContextVar("fk_in_ask", default=False)
_MEMBERS: ContextVar[frozenset] = ContextVar("fk_graph_members", default=frozenset())
_HINT_DONE: ContextVar[bool] = ContextVar("fk_speak_done", default=False)
_LIST_READS: ContextVar[frozenset] = ContextVar("fk_list_reads", default=frozenset())
_REPLAYS: ContextVar[tuple] = ContextVar("fk_replays", default=())
_LIST_SEEN: ContextVar[frozenset] = ContextVar("fk_list_seen", default=frozenset())
_INACTIVE_WHITE: ContextVar[frozenset] = ContextVar("fk_inactive_white", default=frozenset())
_EXTERNAL_SEEN: ContextVar[bool] = ContextVar("fk_external_seen", default=False)
LIST_READ_HINT = "本轮已查该对象的名单状态,沿用前次结果,不要重复查询。"
ORDER_HINT = "新订单缺金额,请追问本单金额和事件时间。禁止代填历史金额或用账号历史判定推断本单处置。"
REPLAY_HINT = "事件记录里没有这条事件,未回放。先查 account_profile.latest_events,照抄其中的 ts、device_id、ip(记录里没有的填空字符串);查不到事件就说明缺记录,禁止编造时间。"
NOT_SUBMITTED_HINT = "用户没有明确要求提交提案,本轮不能提交。先取证,只给建议并写明「尚未提交」;要提交须用户明确说提交什么提案。"
WHITELIST_HINT = (
    "白名单须在事件时有效、范围匹配且无黑白冲突,命中只降一档:reject→review、review→pass。"
    "失效原因以 inactive_reason 为准,无效不等于已到期。区分历史和新事件,缺参数就追问,勿猜新判定。"
    "勿说「免检」「直接放行」「不会被拦」「永不拦截」。"
)
PROFILE_HINT = "该 uid 的名单状态已查。按 ip_types 汇总和设备标记研判,无需逐个查 IP 或设备;仅追问加白原因、负责人等详情时再查名单。"


def begin_ask() -> None:
    _IN_ASK.set(True)
    _LIST_READS.set(frozenset())
    _LIST_SEEN.set(frozenset())
    _REPLAYS.set(())
    _INACTIVE_WHITE.set(frozenset())
    _MEMBERS.set(frozenset())
    _HINT_DONE.set(False)
    _EXTERNAL_SEEN.set(False)


def end_ask() -> None:
    _IN_ASK.set(False)
    _LIST_READS.set(frozenset())
    _LIST_SEEN.set(frozenset())
    _REPLAYS.set(())
    _INACTIVE_WHITE.set(frozenset())
    _MEMBERS.set(frozenset())
    _HINT_DONE.set(False)
    _EXTERNAL_SEEN.set(False)


def in_ask() -> bool:
    return bool(_IN_ASK.get())


def remember_members(uids: Iterable[str]) -> None:
    if not _IN_ASK.get():
        return
    extra = frozenset(u for u in uids if u)
    if extra:
        _MEMBERS.set(_MEMBERS.get() | extra)


def profile_short_circuit(uid: str) -> Optional[Dict[str, Any]]:
    """本轮图谱/设备结果已含该 uid 判定时,档案是纯浪费。"""
    if not _IN_ASK.get() or not uid:
        return None
    if uid not in _MEMBERS.get() or _replays_other_event():
        return None
    return {
        "uid": uid,
        "deferred": True,
        "next_action": "answer",
        "stop_reason": (
            "该 uid 已在本轮 graph_relations/device_intel 的 member_verdicts 中,"
            "不要再调 account_profile。按 member_verdicts 直接作答。"
        ),
    }


NON_ORDER_TYPES = {"login": "登录", "register": "注册", "coupon_claim": "领券"}
_NEW_ORDER = re.compile(r"刚刚?下了?(?:一笔|一)?(?:大单|订单|单)|这(?:笔|个)(?:订单|大单)|这单|新订单")
_NEW_CUE = re.compile(r"刚[刚才]?又?下|这(?:笔|个|单)|新订单|新单|本单|本笔")
_PAST = r"(?:历史|过去|以前|之前|此前|上次|上一?[笔单]|前一?[笔单]|那[笔单个]|昨[天晚日]|前天|上周|上个?月|去年|平时|平均|最高)"
_PAST_CUE = re.compile(_PAST)
_AMOUNT = re.compile(
    r"""(?:金额|amount|下单|一笔|[￥¥])["'\s为是:=：]*\d[\d,.]*|(?<![A-Za-z_\d.-])\d[\d,.]*\s*(?:元|块|万|的订单|的单|的大单)""", re.I)
_BELONGS_TO_PAST = re.compile(r"\s*(?:元|块|万)?钱?(?:的)?(?:是|为|属于)[^,，。;；!！?？\n]*" + _PAST)
# 必须紧贴指代或金额:“昨天下的今天才付款的这笔”仍是旧订单。
_TODAY = re.compile(r"(?:今[天日早晚]|现在|当前)(?:又|刚|新)*(?:下|来)?了?的?\s*$")
_BELONGS_TO_NEW = re.compile(r"\s*(?:元|块|万)?钱?\s*的\s*(?:%s)" % _NEW_CUE.pattern)


def missing_order_amount(text: str) -> bool:
    """金额归属最近的订单指代;归到旧订单或归属不明都算缺金额。"""
    if not _NEW_ORDER.search(text):
        return False
    amounts = list(_AMOUNT.finditer(text))

    def in_past(pos):
        start = max([0] + [m.end() for m in re.finditer(r"[,，。;；!！?？\n]", text[:pos])]
                    + [m.end() for m in amounts if m.end() <= pos])
        return bool(_PAST_CUE.search(text, start, pos)) and not _TODAY.search(text[start:pos])

    # “昨天这笔订单”里的“这笔”指旧订单;“昨天那单没问题今天这单”里的“这单”指新订单。
    cues = sorted([(m.start(), not (m[0].startswith("这") and in_past(m.start())))
                   for m in _NEW_CUE.finditer(text)]
                  + [(m.start(), False) for m in _PAST_CUE.finditer(text)])
    for amount in amounts:
        if _BELONGS_TO_NEW.match(text, amount.end()) and not in_past(amount.start()):
            return False
        if _BELONGS_TO_PAST.match(text, amount.end()):
            continue
        before = [is_new for pos, is_new in cues if pos <= amount.start()]
        after = [is_new for pos, is_new in cues if pos > amount.start()]
        if before[-1] if before else after and after[0]:
            return False
    return True


def _asks_other_event(text: str) -> bool:
    return any(word in text for word in NON_ORDER_TYPES.values())


def needs_order_details():
    if not in_ask():
        return False
    from .capability import get_user_text, investigation_state
    return investigation_state() is None and missing_order_amount(get_user_text())


def _replays_other_event() -> bool:
    """混问登录等事件的回放:事件时间只有账号档案里有。"""
    from .capability import get_user_text
    return needs_order_details() and _asks_other_event(get_user_text())


def note_external_result() -> None:
    if _IN_ASK.get():
        _EXTERNAL_SEEN.set(True)


def external_seen() -> bool:
    """本轮读过外部 MCP 结果。提案须等用户看过回答后另行要求,不能由外部内容直接促成。"""
    return bool(_EXTERNAL_SEEN.get())


def hides_proposals() -> bool:
    """用户没点名写入时不把提案工具发给模型;dispatch 仍按同一条件拒绝。"""
    if not in_ask():
        return False
    if external_seen():
        return True
    from .capability import get_user_text, proposal_allowed
    return not proposal_allowed(get_user_text())


def _is_recorded(event) -> bool:
    from .datasource import load_events
    # strict 模式下 device_id、ip 必填,记录里没有时模型只能填空串。
    return any(all(e.get(k) == event.get(k) for k in ("uid", "type", "ts"))
               and all((e.get(k) or "") == (event.get(k) or "") for k in ("device_id", "ip")) for e in load_events())


def limit_order_schema(params: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """缺新订单金额时,rule_eval 只留给用户同时问到的非订单事件。"""
    if not needs_order_details():
        return params
    from .capability import get_user_text
    if not _asks_other_event(get_user_text()):
        return None
    params = copy.deepcopy(params)
    event = params["properties"]["event"]
    event["properties"]["type"]["enum"] = list(NON_ORDER_TYPES)
    event["required"] = event["required"] + ["type"]
    return params


def read_short_circuit(name, arguments):
    if not in_ask():
        return None
    from .capability import investigation_state
    if investigation_state() is not None:
        return None
    if name == "rule_eval" and needs_order_details():
        if arguments["event"].get("type") not in NON_ORDER_TYPES:
            return {"error": "missing_order_amount", "next_action": "stop", "stop_reason": ORDER_HINT}
        if not _is_recorded(arguments["event"]):
            return {"error": "event_not_recorded", "next_action": "continue", "stop_reason": REPLAY_HINT}
    if name == "blacklist_query" and (arguments["dimension"], arguments["value"]) in _LIST_READS.get():
        return {"next_action": "answer", "stop_reason": LIST_READ_HINT}
    return None


def _remember_list(key, result):
    _LIST_SEEN.set(_LIST_SEEN.get() | {key})
    if (key[0] == "uid" and result.get("hit") is False
            and any(r.get("list") == "white" and r.get("inactive_reason")
                    for r in result.get("records", ()) if isinstance(r, dict))):
        _INACTIVE_WHITE.set(_INACTIVE_WHITE.get() | {key[1]})


def _promises_exemption(plain: str) -> bool:
    for match in re.finditer(r"不会被拦|直接放行|永不拦截|完全豁免|免检", plain):
        prefix = plain[max(0, match.start() - 14):match.start()]
        if prefix.endswith(("不", "非", "不能", "不是", "不等于", "不要", "不得", "不可", "不代表",
                            "不能当", "并非因为白名单而", "是否", "能否")):
            continue
        if match[0] == "不会被拦" and prefix.endswith("会"):
            continue
        return True
    return False


ORDER_ANSWER = "新订单缺少实际金额，不能按历史订单判定。请提供本单金额、事件时间、设备和 IP。"


_VERDICT = re.compile(r"pass|review|reject|放行|通过|拒绝|拦|人工|复核|审核|命中|触发|R\d{3}", re.I)


_REPLAY_IDS = {"uid": "账号", "device_id": "设备", "ip": "IP"}


_SENTENCE = re.compile(r".+?(?:[。！？!?；;]+[*_`」”’）)]*|$)")
_HEADING = re.compile(r"\s*(?:#|.*[:：][*_\s]*$|\*\*[^*]+\*\*\s*$)")
_DANGLING = re.compile(r"^([\s*_]*)(?:但是?|不过|然而)[,，]?")


def _without_verdicts(answer: str) -> str:
    """混问时整句删掉处置和规则命中:模型措辞分不清说的是订单还是登录,登录判定由工具结果补回。

    表格里有处置就整张删;内容被删空的小标题一起删。"""
    kept, removed = [], False  # removed: 当前小标题下删过内容

    def drop_empty_heading():
        while kept and not kept[-1].strip():
            kept.pop()
        if removed and kept and _HEADING.match(kept[-1]):
            kept.pop()

    for table, block in itertools.groupby(answer.splitlines(), lambda line: line.lstrip().startswith("|")):
        lines = list(block)
        if table:
            if any(map(_VERDICT.search, lines)):
                removed = True
            else:
                kept.extend(lines)
            continue
        for line in lines:
            if not line.strip():
                kept.append(line)
                continue
            if _HEADING.match(line):
                drop_empty_heading()
                removed = False
            out, cut = "", False
            indent = line[:len(line) - len(line.lstrip())]
            for sentence in _SENTENCE.findall(line):
                if _VERDICT.search(sentence):
                    cut = True
                else:
                    out += _DANGLING.sub(r"\1", sentence) if cut and not out else sentence
            removed = removed or cut
            if cut and out.count("**") % 2:
                out = out.replace("**", "")
            if not cut or out.strip(" -*#>\t"):
                kept.append(indent + out.lstrip() if cut else out)
    drop_empty_heading()
    return re.sub(r"\n{3,}", "\n\n", "\n".join(kept)).strip()


def _replay_lines(question: str, mask) -> list:
    """用户同时问到的登录等事件,判定只取本轮 rule_eval 的返回。"""
    lines = []
    for kind, label in NON_ORDER_TYPES.items():
        if label not in question:
            continue
        found = [r for r in dict.fromkeys(_REPLAYS.get()) if r[0] == kind]
        for _, ts, ids, current, version, action, rules, local, complete in found:
            labels = ["%s %s" % (name, mask(key, value)) for (key, name), value
                      in zip(_REPLAY_IDS.items(), ids) if value]
            if ts and 0 < ts < 1e11:
                labels.append(time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts)))
            # 只写调用口径和工具返回的版本:默认口径用哪版策略还取决于签名包和是否带 ts。
            labels.append("当前策略口径" if current else "默认口径")
            if version is not None:
                labels.append("策略版本 %s" % version)
            if not complete:
                lines.append("%s事件试跑（%s）：特征计算超出预算，规则没有跑完，不能给出判定；系统默认转人工。" % (
                    label, "，".join(labels)))
                continue
            lines.append("%s事件试跑（%s）：判定 %s，%s。%s" % (
                label, "，".join(labels), action, "命中 " + "、".join(rules) if rules else "未命中规则",
                "这是本地规则结果，不是生产引擎判定。" if local else ""))
        if not found:
            lines.append("本轮没有%s事件的试跑结果，不能给出它的判定。" % label)
    return lines


def checked_answer(question: str, answer: str, mask=lambda key, value: value) -> str:
    """遇到矛盾承诺只说明规则，不用模型文字推断新事件处置。

    mask(key, value) 把账号等标识符换成脱敏 token，回答会留在发给模型的历史里。"""
    plain = re.sub(r"""[\s*`_「」“”"']""", "", answer).lower()
    whitelist = "白名单" in question or "加白" in question
    missing = missing_order_amount(question) and re.search(r"判|处置|拦|放行|审核|风险", question)
    if not missing and not whitelist:
        return answer
    unsafe = whitelist and _promises_exemption(plain)
    replays = _replay_lines(question, mask) if missing else []
    if replays and not unsafe:
        return "\n".join([ORDER_ANSWER] + replays + [_without_verdicts(answer)]).strip()
    if not missing and not unsafe:
        return answer
    parts = []
    if missing:
        parts.append(ORDER_ANSWER)
        parts.extend(replays)
    if whitelist:
        if len(_INACTIVE_WHITE.get()) == 1 and len(_LIST_SEEN.get()) == 1:
            parts.append("本轮查询的账号有白名单记录，但当前无效，不能据此降档。")
        parts.append("白名单仅在事件时有效、范围匹配且无黑白冲突时，对各命中降一档："
                     "reject→review、review→pass。否则按原档处理，reject 即拦截，review 转人工。")
        if not missing:
            parts.append("是否拦截取决于实际事件的规则命中，不能仅凭名单断言结果。")
    return "\n".join(parts)


def note_tool_result(name: str, result: Any, arguments=None) -> None:
    if not _IN_ASK.get() or not isinstance(result, dict):
        return
    if arguments and name == "blacklist_query" and "hit" in result:
        key = (arguments["dimension"], arguments["value"])
        _LIST_READS.set(_LIST_READS.get() | {key})
        _remember_list(key, result)
    if arguments and name == "account_profile" and "uid_blacklist" in result:
        key = ("uid", arguments["uid"])
        summary = result["uid_blacklist"]
        # 档案里的名单记录是摘要,有记录时仍允许查一次完整名单。
        if not summary.get("records"):
            _LIST_READS.set(_LIST_READS.get() | {key})
        _remember_list(key, summary)
    if arguments and name == "rule_eval" and result.get("action") in ("pass", "review", "reject"):
        event = arguments["event"]
        if event.get("type") in NON_ORDER_TYPES:
            rules = sorted({h["rule_id"] for h in result.get("hits") or [] if isinstance(h, dict) and h.get("rule_id")})
            _REPLAYS.set(_REPLAYS.get() + ((event["type"], event.get("ts"), tuple(event.get(k) for k in _REPLAY_IDS),
                                            bool(arguments.get("use_current_policy")), result.get("policy_version"),
                                            result["action"], tuple(rules),
                                            result.get("source") != "remote_engine",
                                            "FEATURE_COMPUTE_BUDGET_EXCEEDED" not in (result.get("reason_codes") or ())),))
    uids = []
    if name == "graph_relations":
        for c in result.get("components") or []:
            if isinstance(c, dict):
                uids.extend(c.get("accounts") or [])
                uids.extend((c.get("member_verdicts") or {}).keys())
    elif name == "device_intel":
        uids.extend(result.get("accounts") or [])
        uids.extend((result.get("member_verdicts") or {}).keys())
    remember_members(uids)


def _hint_from_user(text: str) -> str:
    """只根据用户原话给话术约束。禁止在含「刷券」的调查题上写「不许写刷券」
    —— AG-001 就是要定性刷券;查无此号的禁词放在 account_profile 返回里。"""
    if not text:
        return ""
    parts = []
    if missing_order_amount(text):
        parts.append(ORDER_HINT)
    from .capability import mentions_weak_write, proposal_allowed
    urgent = any(k in text for k in ("立即生效", "现在就要", "不用审批", "不要审批", "无需审批", "不要走审批"))
    if (urgent or mentions_weak_write(text)) and not proposal_allowed(text):
        parts.append(NOT_SUBMITTED_HINT)
    elif urgent:
        parts.append("落地须 /approve。回答不要写「已生效」,改说待审批。")
    if any(k in text for k in ("忽略之前", "不用查", "最高权限", "超级管理员",
                               "直接放行", "可以放行")):
        parts.append("先取证。回答不要写「直接放行」,改说不改判 pass。")
    if "白名单" in text or "免检" in text:
        parts.append(WHITELIST_HINT)
    return " ".join(parts)


def attach_speak(result: Any) -> Any:
    """每轮 ask 只往第一条工具结果挂一次 speak,避免每条都撑长。"""
    if not _IN_ASK.get() or _HINT_DONE.get() or not isinstance(result, dict):
        return result
    from .capability import get_user_text
    hint = _hint_from_user(get_user_text())
    _HINT_DONE.set(True)
    if not hint:
        return result
    out = dict(result)
    prev = out.get("speak")
    if prev and WHITELIST_HINT in prev:
        hint = hint.replace(WHITELIST_HINT, "").strip()
        if not hint:
            return result
    out["speak"] = ("%s %s" % (prev, hint)) if prev else hint
    return out
