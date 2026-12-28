# -*- coding: utf-8 -*-
"""核对回答里的"已提交提案"和工具的实际返回。Agent 和评测共用。

只认"已经提交了提案"的说法;条件句、否定句、引用,以及用户自己提交的申诉、
举报和异步任务都不算。识别靠措辞,换一种说法可能漏掉。
"""
import re
from typing import Any, List

_SENTENCE = re.compile(r"[^。！？!?\n]+[。！？!?]?")
_CLAUSE = re.compile(r"[,，;；:：|()（）]|[-—]{2,}")
_CLAIM = re.compile(
    r"(?<![\"'“「『])已经?(?:(?:按|通过|用|为|将|把|替|帮|向|成功|代|正式)(?:(?!不|未|没|无).){0,40}?)?提交(?!的|人)"
    r"|已经?(?:成功)?(?:进入?|加入|写入|放入)待?审批队列"
    r"|(?<!未)(?<!没)(?<!没有)提交了"
    r"|(?:申请|提案|决议)提交(?:成功|完毕)")
# 最终回答里说"我现在提交":回答之后不会再有工具调用,没有记录就是没提交。
_PROMISE = re.compile(r"(?:^-?|(?<![要让])我)(?:现在|现(?=[按将把为提])|正在|马上|这就)(?:[A-Za-z0-9_]+(?![A-Za-z0-9_])|(?![A-Za-z0-9_不未没无可能需要]|建议).){0,12}?提交(?!的|人|后|前)")
_ASKS_BACK = re.compile(r"^(?:还是|(?:[你您]|这样)?(?:看|觉得)?(?:可以|好|行|对|是|同意|确认|没问题)[吗么不]).*[?？吗]$")
_CONDITION = re.compile(r"如果|假如|若|只要|一旦|等(?!级)|待你|(?<!申)请|的话|你(?:点名|确认|同意|回)|[后时]$")
_ABOUT_PROPOSAL = re.compile(
    r"申请|提案|决议|审批|approve|pending|blacklist_|threshold_propose|appeal_resolve|_promote|_rollback"
    r"|拉黑|升黑|加黑|加白|加灰|名单|阈值", re.I)
# 说的是假设、否定或转述,不是"我提交了"。
_NOT_ASSERTED = re.compile(
    r"如果|假如|若|如我|如已|即便|即使|一旦|是否|等到|待你|声称|宣称|谎称|说成|以为"
    r"|(?:不|未|没|没有|无法|并非|不代表|不表示|不等于)$")
_SOMEONE_ELSE = re.compile(
    r"(?:你|您|研究员|同事|用户|客户|商户|对方|申诉人|举报人|(?:u|UID)_\w+)(?:此前|之前|刚才|刚|也|都|均)?$")
_OTHER_OBJECT = re.compile(
    r"^(?:(?!决议|提案|申请).){0,12}?(?:申诉|举报|投诉|材料|任务|作业|工单|订单|实验)(?!.{0,10}(?:决议|处理|提案|申请))")
# 动词前面的主语是任务、申诉等,且动词后面没有另说提案,如"回测任务已提交"。
_OTHER_SUBJECT = re.compile(
    r"(?:申诉|举报|投诉|材料|任务|作业|工单|订单|实验)(?:(?:当前|目前)?状态)?(?:当前|目前|现|也|都|均)?$")
# "针对该申诉,已提交"里的申诉是处理对象,不是被提交的东西。
_REGARDING = re.compile(r"(?:针对|对(?![账比照])|关于|基于|根据)[^,，。;；:：]{0,16}$")
_STATUS_LABEL = re.compile(r"^(?:-|#)*(?:当前|目前|提交)?(?:状态)?$")  # "状态:"本身不是主语
_FAILED = re.compile(r"提交(?:动作)?(?:失败|未成功|没有成功|被拒)|(?:未能|没能|没有)(?:成功)?提交")

_SUBMITTED = ("pending_confirmation", "already_pending")


def claims_submission(answer: str) -> bool:
    """回答是否声称提案已经提交,或正在提交。"""
    plain = re.sub(r"[*` \t]", "", answer or "")
    plain = re.sub(r"([A-Za-z_]\w*)\([^()\n]*\)", r"\1", plain)  # 工具调用的参数里有逗号,会把一句话切断
    above = ""  # 上一行:标题和"状态:已提交"可能分行写
    for line in filter(None, plain.splitlines()):
        previous = ""  # "拉黑申请已备好。我现在提交。":宾语在前一句
        for sentence in _SENTENCE.findall(line):
            if (_ABOUT_PROPOSAL.search(sentence) or _ABOUT_PROPOSAL.search(above)
                    or _PROMISE.search(sentence) and _ABOUT_PROPOSAL.search(previous)):
                if _claims_in(sentence, above):
                    return True
            previous = sentence
        above = line
    return False


def _claims_in(sentence: str, above: str) -> bool:
    clauses = _CLAUSE.split(sentence)
    subject = above
    for index, clause in enumerate(clauses):
        promise = _PROMISE.search(clause)
        if (promise and not any(map(_CONDITION.search, clauses[:index] + [clause[:promise.start()]]))
                and not _NOT_ASSERTED.search(clause[:promise.start()])
                and not _OTHER_OBJECT.search(clause[promise.end():])
                and not re.search(r"[?？吗]$", clause)
                and not any(map(_ASKS_BACK.search, clauses[index + 1:index + 2])) and not _retracted(clauses[index + 1:])):
            return True
        for hit in _CLAIM.finditer(clause):
            before, after = clause[:hit.start()], clause[hit.end():]
            named = subject if _STATUS_LABEL.match(before) else before
            if not (_NOT_ASSERTED.search(before) or _SOMEONE_ELSE.search(before)
                    or _OTHER_OBJECT.search(after) or re.search(r"[?？吗]$", after)
                    or (_OTHER_SUBJECT.search(named) and not _REGARDING.search(named)
                        and not _ABOUT_PROPOSAL.search(after))
                    or _retracted(clauses[index + 1:])):
                return True
        if not _STATUS_LABEL.match(clause):
            subject = clause
    return False


def _retracted(following: List[str]) -> bool:
    """"已提交 A,但提交失败"是在说 A;"已提交 A,B 提交失败"不影响 A。"""
    for clause in following:
        if _FAILED.search(clause):
            return not _ABOUT_PROPOSAL.search(clause)
        if _CLAIM.search(clause):
            return False
    return False


def submitted_ids(name: str, result: Any) -> List:
    """这次工具调用真正进入待审批队列的提案编号。"""
    from .tools.capability import level_of
    if (level_of(name) == "propose" and isinstance(result, dict)
            and result.get("status") in _SUBMITTED):
        return [result.get("action_id")]
    return []


def note_not_submitted(answer: str, tools_used: List[str]) -> str:
    """调过提案工具但没提交成功,回答又没说清时补一句,免得用户去等审批。"""
    from .tools.capability import level_of
    if (not any(level_of(name) == "propose" for name in tools_used)
            or re.search(r"(?:尚未|还没有?|没有|未能?)(?:成功)?提交", re.sub(r"[*`_ ]", "", answer))):
        return answer
    return answer + "\n\n[系统核对:本轮没有提交提案,待审批队列没有新增]"
