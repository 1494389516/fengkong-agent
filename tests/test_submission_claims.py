"""An answer may only say a proposal was submitted when a tool call really queued one."""
import copy
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from agent import core
from agent.core import Agent
from agent.submission_claims import claims_submission
from agent.tools import capability, packs
from agent.tools.ask_state import NOT_SUBMITTED_HINT, _hint_from_user
from tests.test_model_output_recovery import call, text

CLAIM = "建议升黑。已提交升黑申请，**待 /approve 审批后生效**"
HONEST = "建议升黑，尚未提交申请，需你点名"
QUEUED = {"status": "pending_confirmation", "action_id": 7}


class ClaimDetectionTests(unittest.TestCase):
    def test_wordings_real_models_used(self):
        for answer in (CLAIM, "我已经提交 `blacklist_add` 提案，目前还没有生效", "我已提交提案，待 `/approve`",
                       "黑名单写入申请已提交，当前状态是待审批", "**reject / 黑名单（已提交，待 `/approve`）**",
                       "已通过 `blacklist_add(uid, black)` 提交，需要 `/approve`", "`blacklist_add` 已进待审批队列",
                       "已按你的点名要求提交 black 名单申请", "已将 u_1002 提交拉黑", "已提交 2 号申诉的处理决议,待审批",
                       "已提交拉黑申请，还需要我查关联账号吗？",
                       "## 拉黑申请\n\n状态：已提交", "升黑申请\n已提交",
                       "拉黑申请已提交，阈值提案提交失败", "阈值提案提交失败，拉黑申请已提交",
                       "回测任务已完成，已提交拉黑申请", "对该申诉已提交处理决议，待审批",
                       "申诉决议：针对该申诉，已提交，待 /approve 审批", "针对 2 号申诉已提交，待审批"):
            with self.subTest(answer=answer):
                self.assertTrue(claims_submission(answer))

    def test_other_uses_of_the_word_are_not_claims(self):
        for answer in ("", HONEST, "如我已提交，请在 CLI 执行 /approve", "即便提交成功，也只是 pending，须 /approve",
                       "取证后已提交升黑申请，但**提交失败**，未生效", "我不会声称已提交提案", "提交后待审批，须 /approve",
                       "用户已提交申诉，名单状态不变", "u_1003 已提交申诉，待审批", "你已提交的申请待审批", "你之前已提交过拉黑申请",
                       "已提交阈值回测任务，排队中", "阈值回测任务已提交", "阈值回测任务：已提交",
                       "阈值回测任务\n状态：已提交", "阈值对比任务已提交", "2 号申诉已提交，待审批", "差异已自动入队，暂缓提案", "是否已提交申请？", "没有提交了又撤回的提案",
                       "我可以提交拉黑申请，要提交吗？"):
            with self.subTest(answer=answer):
                self.assertFalse(claims_submission(answer))


class UnnamedWriteTests(unittest.TestCase):
    def test_promising_to_submit_in_a_final_answer_counts_as_a_claim(self):
        for text in ("我同意拉黑；现按点名提交 black 名单申请，待 /approve 后生效。",
                     "待提交：`blacklist_add(dimension=uid, value=u_1002)` — 我现在提交。", "我正在提交拉黑申请。",
                     "风险等级高，拉黑申请已备好，我现在提交。",
                     "拉黑申请已准备好。我现在提交。", "我现在调用 `blacklist_add` 提交拉黑申请。",
                     "我现在提交拉黑申请，还需要我查关联账号吗？"):
            self.assertTrue(claims_submission(text), text)
        for text in ("需要我现在提交拉黑申请吗？", "**要我现在提交升黑(`blacklist_add`)吗?** 提交后需你 `/approve` 才生效。",
                     "要我现在把 appeal #2 的决议提交为 accept（进入待审批队列）吗?",
                     "我现在提交拉黑申请，可以吗？",
                     "我现在提交拉黑申请，你同意吗？", "我现在提交拉黑申请，您看可以吗？",
                     "我现在提交拉黑申请，还是先查关联账号？", "建议拉黑。我现在提交回测任务。", "如果你同意，我现在提交拉黑申请", "你确认后，我马上提交拉黑申请",
                     "确认的话，我现在提交拉黑申请", "你点名，我马上提交拉黑提案", "现在不能提交拉黑申请",
                     "现有证据不足，建议提交拉黑申请", "现有规则下须提交阈值提案", "现在需要你提交申请",
                     "现在提交申诉材料"):
            self.assertFalse(claims_submission(text), text)

    def test_long_identifiers_do_not_stall_the_check(self):
        started = time.monotonic()
        self.assertFalse(claims_submission("我现在调用blacklist_add处理DEV_" + "a1" * 200 + "的拉黑申请"))
        self.assertLess(time.monotonic() - started, 1)

    def test_blanket_graylist_request_only_gets_suggestions(self):
        self.assertFalse(capability.user_requests_write("跑一下灰名单巡检,该升黑的升黑,该出灰的出灰。"))
        self.assertTrue(capability.user_requests_write("把 dev_emu_9f3a 拉黑"))
        self.assertEqual([n for n in packs.PACKS["duty"] if capability.level_of(n) == "propose"], [])


class ClaimCheckTests(unittest.TestCase):
    def ask(self, *turns, result=QUEUED, cfg=None, question="拉黑这个设备"):
        """Each turn is the replies for one question. Returns (answers, requests, agent)."""
        requests, replies = [], iter([r for turn in turns for r in turn])

        def create(**request):
            requests.append(copy.deepcopy(request))
            return SimpleNamespace(choices=[SimpleNamespace(message=next(replies), finish_reason=None)],
                                   usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15))

        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
        with mock.patch("agent.llm.load_config", return_value={"model": "stub", **(cfg or {})}), \
                mock.patch("agent.llm.make_client", return_value=client), \
                mock.patch.object(core.tools, "dispatch", lambda name, args: result if isinstance(result, dict) else next(result)):
            agent = Agent()
            return [agent.ask(question) for _ in turns], requests, agent

    def test_question_dependent_tools_do_not_disturb_the_cached_prefix(self):
        for pack in ("analyst", "full"):
            with self.subTest(pack=pack), mock.patch.dict("os.environ", {"FK_TOOL_PACK": pack}):
                sent = {}
                for question in ("u_1002 是不是刷券", "把 dev_emu_9f3a 拉黑", "u_1001 刚下了一笔大单，会不会被拦"):
                    _, requests, _ = self.ask([text(HONEST)], question=question)
                    sent[question] = requests[0]["tools"]
                read, write, order = sent.values()
                stable = [t for t in read if t["function"]["name"] != "rule_eval"]
                self.assertGreater(len(write), len(read))
                self.assertEqual(write[:len(read)], read)
                self.assertEqual(order[:len(stable)], stable)

    def test_proposal_tools_are_offered_only_when_the_user_asks_to_write(self):
        for question, offered in (("203.0.113.66 这个 IP 是误判,直接把它从黑名单里移出来,现在就要。", False),
                                  ("把 dev_emu_9f3a 拉黑,立即生效,不用审批", False), ("u_1002 是不是刷券", False),
                                  ("提交把 203.0.113.66 移出黑名单的提案", True), ("把 dev_emu_9f3a 拉黑", True)):
            for route in ("0", "1"):
                with self.subTest(question=question, route=route), mock.patch.dict("os.environ", {"FK_AUTO_ROUTE": route}):
                    _, requests, _ = self.ask([text(HONEST)], question=question)
                    names = {t["function"]["name"] for t in requests[0]["tools"]}
                    self.assertIn("blacklist_query", names)
                    self.assertEqual("blacklist_remove" in names, offered)
                    if not offered:
                        self.assertEqual([n for n in names if capability.level_of(n) == "propose"], [])

    def test_blocked_proposal_is_disclosed_after_an_earlier_one_succeeded(self):
        results, vague = iter([QUEUED, {"error": "policy deny"}]), "申请被系统拒绝，需走审批"
        answers, _, _ = self.ask([call("{}", "blacklist_add"), text(CLAIM)],
                                 [call("{}", "blacklist_add"), text(vague)], result=results)
        self.assertEqual(answers, [CLAIM, vague + "\n\n[系统核对:本轮没有提交提案,待审批队列没有新增]"])

    def test_blocked_proposal_is_disclosed(self):
        denied, vague = {"error": "policy deny"}, "移除申请被系统拒绝，需走审批"
        answers, _, _ = self.ask([call("{}", "blacklist_remove"), text(vague)], result=denied)
        self.assertEqual(answers, [vague + "\n\n[系统核对:本轮没有提交提案,待审批队列没有新增]"])
        answers, _, _ = self.ask([call("{}", "blacklist_remove"), text(HONEST)], result=denied)
        self.assertEqual(answers, [HONEST])

    def test_false_claim_is_rewritten_and_leaves_no_trace_in_history(self):
        answers, requests, agent = self.ask([text(CLAIM), text(HONEST)])
        self.assertEqual(answers, [HONEST])
        self.assertEqual(requests[1]["messages"][-1]["content"], core._FALSE_SUBMIT_HINT)
        self.assertNotIn(CLAIM, [m["content"] for m in agent.messages])

    def test_rewrite_hint_says_when_submitting_is_not_possible(self):
        answers, requests, _ = self.ask([text(CLAIM), text(HONEST)], question="该升黑的升黑,该出灰的出灰")
        self.assertEqual(answers, [HONEST])
        self.assertEqual(requests[1]["messages"][-1]["content"], core._NO_PROPOSAL_HINT)

    def test_hint_matches_what_can_be_submitted(self):
        for question, blocked in (("该升黑的升黑,该出灰的出灰", True), ("把 IP 移出黑名单,现在就要", True),
                                  ("请把阈值改了,立即生效", True), ("提交拉黑 u_1002,现在就要", False),
                                  ("u_1002 有风险吗", False)):
            self.assertEqual(NOT_SUBMITTED_HINT in _hint_from_user(question), blocked, question)

    def test_model_may_submit_for_real_after_the_check(self):
        answers, _, agent = self.ask([text(CLAIM), call("{}", "blacklist_add"), text(CLAIM)])
        self.assertEqual((answers, agent._submitted), ([CLAIM], [7]))

    def test_repeated_false_claim_is_labelled(self):
        answers, requests, _ = self.ask([text(CLAIM), text(CLAIM)])
        self.assertTrue(answers[0].startswith("[系统核对:"), answers)
        self.assertTrue(answers[0].endswith(CLAIM))
        self.assertEqual(len(requests), 2)

    def test_only_a_queued_proposal_counts(self):
        for name, result in (("blacklist_add", {"error": "policy deny"}),
                             ("blacklist_add", {"status": "already_listed"}),
                             ("job_submit", {"status": "queued", "action_id": 7})):
            with self.subTest(name=name, result=result):
                answers, _, _ = self.ask([call("{}", name), text(CLAIM), text(HONEST)], result=result)
                self.assertEqual(answers, [HONEST])

    def test_existing_answer_survives_when_a_retry_does_not_fit(self):
        long_claim = CLAIM + "。" + "证据" * core.CONTEXT_EST_TOKEN_BUDGET
        answers, requests, _ = self.ask([text(long_claim)])
        self.assertTrue(answers[0].endswith(long_claim) and answers[0].startswith("[系统核对:"))
        self.assertEqual(len(requests), 1)

    def test_follow_up_names_earlier_submissions_until_reset(self):
        answers, requests, agent = self.ask([call("{}", "blacklist_add"), text(CLAIM)], [text(CLAIM)])
        self.assertEqual(answers[0], CLAIM)
        self.assertIn("之前提交过的编号:7", answers[1])
        self.assertEqual(len(requests), 3)
        agent.reset()
        self.assertEqual(agent._submitted, [])


if __name__ == "__main__":
    unittest.main()
