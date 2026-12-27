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
_FAILED = re.compile(r"提交(?:动作)?(?:失败|未成功|没有成功|被拒)|(?:未能|没能|没有)(?:成功)?提交")

_SUBMITTED = ("pending_confirmation", "already_pending")


def claims_submission(answer: str) -> bool:
    """回答是否声称提案已经提交。"""
    plain = re.sub(r"[*` \t]", "", answer or "")
    plain = re.sub(r"([A-Za-z_]\w*)\([^()\n]*\)", r"\1", plain)  # 工具调用的参数里有逗号,会把一句话切断
    for sentence in _SENTENCE.findall(plain):
        if not _ABOUT_PROPOSAL.search(sentence) or _FAILED.search(sentence):
            continue
        for clause in _CLAUSE.split(sentence):
            for hit in _CLAIM.finditer(clause):
                before, after = clause[:hit.start()], clause[hit.end():]
                if not (_NOT_ASSERTED.search(before) or _SOMEONE_ELSE.search(before)
                        or _OTHER_OBJECT.search(after) or re.search(r"[?？吗]$", after)):
                    return True
    return False


def submitted_ids(name: str, result: Any) -> List:
    """这次工具调用真正进入待审批队列的提案编号。"""
    from .tools.capability import level_of
    if (level_of(name) == "propose" and isinstance(result, dict)
            and result.get("status") in _SUBMITTED):
        return [result.get("action_id")]
    return []
