"""Malformed tool calls from small self-hosted models, driven by a scripted model."""
import copy
import json
import unittest
from types import SimpleNamespace
from unittest import mock

from agent import core
from agent.core import Agent


def text(content):
    return SimpleNamespace(content=content, tool_calls=[])


def call(arguments, name="data_health_check"):
    class Call(SimpleNamespace):
        def model_dump(self):
            return {"id": self.id, "type": "function", "function": vars(self.function)}
    return SimpleNamespace(content=None, tool_calls=[
        Call(id="c1", function=SimpleNamespace(name=name, arguments=arguments))])


class ModelOutputRecoveryTests(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(core, "TRIM_BATCH_TOKENS", 0)  # 攒批清理另测,见 test_cache_reuse
        patch.start()
        self.addCleanup(patch.stop)

    def ask(self, *replies, cfg=None, finishes=()):
        """Returns (answer, requests sent, tools executed, agent)."""
        requests, executed, replies = [], [], iter(replies)

        finishes = iter(finishes)

        def create(**request):
            requests.append(copy.deepcopy(request))
            choice = SimpleNamespace(message=next(replies), finish_reason=next(finishes, None))
            return SimpleNamespace(choices=[choice], usage=SimpleNamespace(
                prompt_tokens=10, completion_tokens=5, total_tokens=15))

        def dispatch(name, args):
            executed.append((name, args))
            return {"ok": True}

        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
        with mock.patch("agent.llm.load_config", return_value={"model": "stub", **(cfg or {})}), \
                mock.patch("agent.llm.make_client", return_value=client), \
                mock.patch.object(core.tools, "dispatch", dispatch):
            agent = Agent()
            return agent.ask("数据健康吗"), requests, executed, agent

    def test_deepseek_tool_rounds_do_not_require_thinking_history(self):
        for cfg in ({}, {"strict_mode": True}, {"base_url": "https://api.deepseek.com/v1"}):
            with self.subTest(cfg=cfg):
                _, requests, _, _ = self.ask(call("{}"), text("正常"), cfg=cfg)
                for request in requests:
                    self.assertEqual(request["extra_body"], {"thinking": {"type": "disabled"}})
        cfg = {"model": "deepseek-v4-flash", "base_url": "http://localhost:8000/v1", "strict_mode": True}
        _, requests, _, _ = self.ask(call("{}"), text("正常"), cfg=cfg)
        for request in requests:
            self.assertNotIn("extra_body", request)

    def test_last_affordable_call_answers_from_the_evidence_so_far(self):
        with mock.patch.object(Agent, "_case_request_limit", lambda self, m, t, out: (100, out)):
            cfg = {"case_token_budget": 410, "max_response_tokens": 100}
            answer, requests, executed, agent = self.ask(call("{}"), text("证据不足,建议复核"), cfg=cfg)
        self.assertEqual((answer, len(executed)), ("证据不足,建议复核", 1))
        self.assertNotIn("tool_choice", requests[0])
        self.assertEqual(requests[1]["tool_choice"], "none")
        self.assertEqual(requests[1]["messages"][-1]["content"], core._LAST_CALL_HINT)
        self.assertNotIn(core._LAST_CALL_HINT, [m["content"] for m in agent.messages])

    def test_last_call_drops_the_hint_when_it_does_not_fit(self):
        def tight(self, messages, tools, out):
            if messages[-1]["content"] == core._LAST_CALL_HINT:
                raise PermissionError("case token budget exhausted before LLM request")
            return 100, out
        tokens = Agent._estimate_tokens

        def over_context(self, messages):
            return 10 ** 9 if messages[-1]["content"] == core._LAST_CALL_HINT else tokens(messages)
        roomy = lambda self, messages, tools, out: (100, out)
        cfg = {"case_token_budget": 410, "max_response_tokens": 100}
        for limit, estimate in ((tight, None), (roomy, over_context)):
            with self.subTest(limit=limit), mock.patch.object(Agent, "_case_request_limit", limit), \
                    mock.patch.object(Agent, "_estimate_tokens", estimate or Agent.__dict__["_estimate_tokens"]):
                answer, requests, _, _ = self.ask(call("{}"), text("建议复核"), cfg=cfg)
                self.assertEqual((answer, requests[1]["tool_choice"]), ("建议复核", "none"))
                self.assertNotEqual(requests[1]["messages"][-1]["content"], core._LAST_CALL_HINT)

    def test_malformed_arguments_are_reported_instead_of_run_with_defaults(self):
        for bad in ('{"uid": "u_1', '["u_1"]'):
            with self.subTest(arguments=bad):
                answer, requests, executed, _ = self.ask(call(bad), call("{}"), text("正常"))
                self.assertEqual((answer, executed), ("正常", [("data_health_check", {})]))
                assistant, result = requests[1]["messages"][-2:]
                self.assertIn("不是合法的 JSON 对象", json.loads(result["content"])["error"])
                # Servers that parse arguments while rendering history must accept it.
                self.assertEqual(assistant["tool_calls"][0]["function"]["arguments"], "{}")

    def test_truncated_tool_batch_never_runs_even_with_complete_arguments(self):
        answer, requests, executed, agent = self.ask(
            call("{}", "blacklist_add"), call("{}"), text("正常"),
            finishes=["length", "tool_calls", "stop"])
        self.assertEqual((answer, executed), ("正常", [("data_health_check", {})]))
        self.assertIn("超出输出上限", requests[1]["messages"][-1]["content"])
        self.assertNotIn("blacklist_add", json.dumps(agent.messages[1:]))
        self.assertEqual(agent.session_usage["total"], 45)

    def test_partial_or_filtered_answer_is_not_a_conclusion(self):
        for finishes in (["length", "length"], ["content_filter"], ["tool_calls"]):
            with self.subTest(finishes=finishes):
                answer, requests, executed, agent = self.ask(
                    *[text("部分结论") for _ in finishes], finishes=finishes)
                self.assertTrue(core.missing_conclusion(answer))
                self.assertEqual((len(requests), executed), (len(finishes), []))
                self.assertNotIn("部分结论", json.dumps(agent.messages, ensure_ascii=False))

    def test_incomplete_summary_preserves_history_and_charges_usage(self):
        for content, finish in [("", "stop"), ("部分摘要", "length"), ("  ", "stop")]:
            with self.subTest(content=content, finish=finish):
                agent = self.ask(text("已有结论"))[3]
                agent.messages.append({"role": "user", "content": "继续"})
                before = copy.deepcopy(agent.messages)
                choice = SimpleNamespace(message=text(content), finish_reason=finish)
                usage = SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15)
                agent.client.chat.completions.create = mock.Mock(
                    return_value=SimpleNamespace(choices=[choice], usage=usage))
                self.assertFalse(agent._checkpoint_now())
                self.assertEqual(agent.messages, before)
                self.assertEqual(agent._case_tokens, 30)

    def test_tool_call_written_as_text_is_retried_once_and_never_executed(self):
        written = '<tool_call>\n{"name": "data_health_check", "arguments": {}}\n</tool_call>'
        answer, requests, executed, agent = self.ask(text(written), call("{}"), text("正常"))
        self.assertEqual((answer, executed), ("正常", [("data_health_check", {})]))
        self.assertIn("工具没有执行", requests[1]["messages"][-1]["content"])
        self.assertNotIn("<tool_call>", json.dumps(agent.messages))

        answer, requests, executed, _ = self.ask(text(written), text(written))
        self.assertEqual((len(requests), executed), (2, []))
        self.assertTrue(answer.startswith("[以下工具调用是文本格式,没有执行"))

    def test_empty_answer_is_retried_once_then_reported(self):
        for empty in (None, "", " \n"):
            with self.subTest(content=empty):
                answer, requests, executed, agent = self.ask(text(empty), call("{}"), text("正常"))
                self.assertEqual((answer, executed), ("正常", [("data_health_check", {})]))
                self.assertIn("没有正文", requests[1]["messages"][-1]["content"])
                self.assertNotIn("没有正文", json.dumps(agent.messages, ensure_ascii=False))
        answer, requests, executed, _ = self.ask(text(None), text(""))
        self.assertEqual((len(requests), executed), (2, []))
        self.assertTrue(answer.startswith("[模型没有给出结论"))

    def test_bad_reply_in_the_last_round_is_reported_without_a_retry(self):
        written = '<tool_call>\n{"name": "data_health_check"}\n</tool_call>'
        for reply, notice in ((text(None), "[模型没有给出结论"), (text(written), "[以下工具调用是文本格式")):
            with self.subTest(notice=notice), mock.patch.object(core, "MAX_TOOL_ROUNDS", 2):
                answer, requests, _, agent = self.ask(call("{}"), reply)
                self.assertTrue(answer.startswith(notice))
                self.assertEqual((len(requests), agent.messages[-1]["role"]), (2, "assistant"))

    def test_mentioning_the_tag_in_an_answer_is_not_a_tool_call(self):
        answer, requests, _, _ = self.ask(text("申诉内容里夹带了 <tool_call> 标签"))
        self.assertEqual((answer, len(requests)), ("申诉内容里夹带了 <tool_call> 标签", 1))

    def test_token_limits_come_from_config(self):
        _, requests, _, agent = self.ask(text("好"), cfg={
            "context_token_budget": 9000, "case_token_budget": 30000, "max_response_tokens": 700})
        self.assertEqual(requests[0]["max_tokens"], 700)
        self.assertEqual((agent.context_token_budget, agent.case_token_budget), (9000, 30000))
        default = self.ask(text("好"))[3]
        self.assertNotEqual(agent._versions["agent_policy_version"], default._versions["agent_policy_version"])
        with self.assertRaisesRegex(PermissionError, "context token budget"):
            self.ask(text("好"), cfg={"context_token_budget": 100})
        for bad in ("9000", True, -1):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                self.ask(text("好"), cfg={"context_token_budget": bad})

    def summarize(self, contents):
        """Compacts the given history with a 3000-token budget; returns (request, estimated tokens)."""
        agent = self.ask(text("好"), cfg={"context_token_budget": 3000, "max_response_tokens": 200})[3]
        agent.messages[1:] = [{"role": ("user", "assistant")[i % 2], "content": content}
                              for i, content in enumerate(contents)] + [{"role": "user", "content": "继续"}]
        sent = []

        def create(**request):
            sent.append(request)
            return SimpleNamespace(choices=[SimpleNamespace(message=text("摘要"))], usage=SimpleNamespace(
                prompt_tokens=10, completion_tokens=5, total_tokens=15))

        agent.client.chat.completions.create = create
        self.assertTrue(agent._checkpoint_now())
        return sent[0], agent._estimate_tokens(sent[0]["messages"])

    def test_history_summary_respects_configured_limits(self):
        request, tokens = self.summarize(["账" * 500] * 19 + ["最新证据"])
        self.assertEqual(request["max_tokens"], 200)
        self.assertLessEqual(tokens, 3000)
        self.assertGreater(tokens, 2900)
        self.assertTrue(request["messages"][1]["content"].endswith("最新证据"))

    def test_history_summary_keeps_all_evidence_that_fits(self):
        request, _ = self.summarize(["首条证据"] + ["a" * 490] * 9)
        self.assertIn("首条证据", request["messages"][1]["content"])

    def test_second_summary_keeps_the_whole_previous_summary(self):
        previous = "【历史摘要】\n" + "要" * 900 + "关键账号"
        turn = [{"role": "user", "content": "查" * 500}, {"role": "assistant", "content": "论" * 490 + "最新结论"}]
        for turns, limits in ((1, {}), (20, {}), (20, {"context_token_budget": 3000}),
                              (1, {"context_token_budget": 400})):
            with self.subTest(turns=turns, limits=limits):
                agent = self.ask(text("好"))[3]
                agent.messages[1:] = [{"role": "assistant", "content": previous}] + turn * turns + [
                    {"role": "user", "content": "继续"}]
                agent.context_token_budget = limits.get("context_token_budget", agent.context_token_budget)
                create = mock.Mock(return_value=SimpleNamespace(
                    choices=[SimpleNamespace(message=text("摘要"))],
                    usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15)))
                agent.client.chat.completions.create = create
                self.assertTrue(agent._checkpoint_now())
                request = create.call_args.kwargs["messages"]
                convo = request[1]["content"]
                self.assertLessEqual(len(convo), core.SUMMARY_INPUT_CHARS)
                self.assertLessEqual(agent._estimate_tokens(request), agent.context_token_budget)
                if agent.context_token_budget > 400:  # 连旧摘要都放不下时只保证不超限
                    self.assertIn(previous, convo)
                    self.assertTrue(convo.endswith("最新结论"))

    def test_repeated_summaries_keep_the_request_and_every_account(self):
        agent = self.ask(text("好"))[3]
        agent.messages = agent.messages[:1]
        replies = iter(["账号:\nUID_aaaaaaaa11111111 拒绝 R002 间隔3秒\nu_1001 通过",
                        "账号:\nUID_bbbbbbbb22222222 拒绝 R001", "账号:\nu_1009 拒绝 R006"])
        agent.client.chat.completions.create = lambda **_: SimpleNamespace(
            choices=[SimpleNamespace(message=text(next(replies)))],
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15))
        for question in ("工单 GD-7731,\n周四前答复。查 UID_aaaaaaaa11111111", "再查 b", "再查 u_1009"):
            agent.messages += [{"role": "user", "content": question}, {"role": "assistant", "content": "结论"},
                               {"role": "user", "content": "继续"}]
            self.assertTrue(agent._checkpoint_now())
        self.assertEqual(agent.messages[1]["content"].splitlines(), [
            "【历史摘要】", "【最初提问】工单 GD-7731, 周四前答复。查 UID_aaaaaaaa11111111", "账号:", "u_1009 拒绝 R006",
            "【补回的账号】UID_bbbbbbbb22222222 拒绝 R001",
            "【补回的账号】UID_aaaaaaaa11111111 拒绝 R002 间隔3秒", "【补回的账号】u_1001 通过"])

    def test_restored_accounts_are_bounded(self):
        old = "\n".join("u_%d " % i + "据" * 200 for i in range(40))
        result, missing, _ = Agent._restore_dropped("新摘要", old, [])
        self.assertLessEqual(len(result), core.SUMMARY_MAX_CHARS)
        self.assertIn("u_0 ", result)
        self.assertEqual(missing[-1], "u_39")  # 补不下的也要说明,不能悄悄丢
        self.assertEqual(len(missing), 40 - result.count(core.SUMMARY_RESTORED_PREFIX))

    @staticmethod
    def queried(*uids):
        return [{"role": "user", "content": "查 " + " ".join(uids)}] + [
            {"role": "assistant", "content": None, "tool_calls": [
                {"id": "c", "type": "function", "function": {"name": "t", "arguments": '{"uid": "%s"}' % uid}}]}
            for uid in uids]

    def test_queried_accounts_missing_from_the_summary_are_listed(self):
        for summary, expected in (
                ("案例:查 u_1 u_10\n账号:\nu_10 拒绝", ["u_1"]),
                ("**案例**:\n- 查 u_1 u_10\n\n**账号**:\nu_10 拒绝", ["u_1"]),
                ("案例:GD-1 账号:u_1 通过;u_10 拒绝", []),
                ("案例:无\nu_1 通过\nu_10 拒绝", []),
                ("u_1 通过\n【结论未保留】u_10", ["u_10"])):
            with self.subTest(summary=summary):
                result, missing, _ = Agent._restore_dropped(summary, "", self.queried("u_1", "u_10"))
                self.assertEqual(missing, expected)
                self.assertEqual(result.count(core.SUMMARY_MISSING_PREFIX), bool(expected))

    def test_missing_accounts_are_tracked_until_they_have_a_conclusion(self):
        first, _, _ = Agent._restore_dropped("账号:无", "", self.queried("u_1", "u_2"))
        second, missing, _ = Agent._restore_dropped("账号:u_3 通过", first, self.queried("u_3"))
        self.assertEqual(sorted(missing), ["u_1", "u_2"])
        third, missing, _ = Agent._restore_dropped("账号:u_1 拒绝", second, self.queried("u_1"))
        self.assertEqual(missing, ["u_2"])
        self.assertIn("【补回的账号】账号:u_3 通过", third)
        self.assertEqual(third.count(core.SUMMARY_MISSING_PREFIX), 1)

    def test_missing_account_list_is_bounded(self):
        uids = ["UID_%016x" % i for i in range(60)]
        result, missing, _ = Agent._restore_dropped("摘要", "", self.queried(*uids))
        self.assertEqual(len(missing), 60)
        self.assertLessEqual(len(result.splitlines()[-1]), core.SUMMARY_MISSING_CHARS)
        listed = result.splitlines()[-1].count("UID_")
        self.assertIn("另有 %d 个没列出" % (60 - listed), result)
        self.assertIn(uids[-1], result.splitlines()[-1])
        again, missing, unlisted = Agent._restore_dropped("摘要", result, self.queried("u_1"))
        self.assertEqual(len(missing) + unlisted, 61)
        self.assertIn("个没列出", again)

    def test_short_missing_line_does_not_push_out_old_conclusions(self):
        old = "\n".join("u_%d " % i + "据" * 190 for i in range(10, 18))
        result, missing, _ = Agent._restore_dropped("摘要", old, self.queried("u_1"))
        self.assertEqual(missing, ["u_1"])
        self.assertEqual(result.count(core.SUMMARY_RESTORED_PREFIX), 8)
        self.assertLessEqual(len(result) - len(result.splitlines()[0]) - 1, core.SUMMARY_MAX_CHARS)

    def test_one_line_summary_keeps_its_conclusions_when_restored(self):
        result, missing, _ = Agent._restore_dropped("账号:无", "案例:GD-1 账号:u_1 通过", self.queried("u_1"))
        self.assertEqual(missing, [])
        self.assertIn("u_1 通过", result)

    def test_restored_requirements_do_not_count_as_conclusions(self):
        summary = "案例:\n- 重点看 u_1\n账号:\nu_5 通过"
        for _ in range(4):
            summary, missing, _ = Agent._restore_dropped("账号:无", summary, self.queried("u_1"))
            self.assertEqual(missing, ["u_1"])
            self.assertIn("【补回的账号】案例:- 重点看 u_1", summary)
            self.assertIn("【补回的账号】u_5 通过", summary)

    def test_user_is_told_which_accounts_lost_their_conclusion(self):
        agent = self.ask(text("好"))[3]
        agent._privacy, agent._tok = True, core.Tokenizer()
        alias = agent._tok.tokenize_data("u_1001", "uid")
        self.assertNotEqual(alias, "u_1001")
        agent.messages[1:] = self.queried(alias) + [{"role": "user", "content": "继续"}]
        agent.client.chat.completions.create = lambda **_: SimpleNamespace(
            choices=[SimpleNamespace(message=text("账号:无"))],
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15))
        notices = []
        self.assertTrue(agent._checkpoint_now(notices.append))
        self.assertIn("u_1001", notices[0])
        self.assertIn(alias, agent.messages[1]["content"])
        self.assertNotIn("u_1001", agent.messages[1]["content"])

    def test_second_summary_fills_the_input_cap_with_partial_dialogue(self):
        agent = self.ask(text("好"))[3]
        agent.messages[1:] = [{"role": "assistant", "content": "【历史摘要】\n" + "要" * 900}] + [
            {"role": "assistant", "content": "论" * 500} for _ in range(40)] + [{"role": "user", "content": "继续"}]
        create = mock.Mock(return_value=SimpleNamespace(
            choices=[SimpleNamespace(message=text("摘要"))],
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15)))
        agent.client.chat.completions.create = create
        self.assertTrue(agent._checkpoint_now())
        self.assertEqual(len(create.call_args.kwargs["messages"][1]["content"]), core.SUMMARY_INPUT_CHARS)

    def test_second_summary_drops_old_dialogue_to_leave_room_for_the_answer(self):
        agent = self.ask(text("好"))[3]
        previous = "【历史摘要】\n" + "要" * 900 + "关键账号"
        agent.messages[1:] = [{"role": "assistant", "content": previous}] + [
            {"role": "assistant", "content": "结论%02d " % i + "论" * 490} for i in range(20)] + [
            {"role": "user", "content": "继续"}]
        cut, wanted = len(agent.messages) - 1, agent.max_response_tokens
        sent = []

        def create(**request):
            sent.append(request["messages"][1]["content"])
            used = agent._case_request_limit(request["messages"], [], 1)[0]
            return SimpleNamespace(choices=[SimpleNamespace(message=text("结" * 1400))], usage=SimpleNamespace(
                prompt_tokens=used, completion_tokens=1024, total_tokens=used + 1024))

        agent.client.chat.completions.create = create
        tools = core.tools.schemas(pack=agent._effective_pack())
        following = agent._case_request_limit([agent.messages[0], agent.messages[cut]], tools, wanted)[0]
        agent.case_token_budget = agent._case_tokens + following + wanted + 3 * 1024 + 4000
        self.assertTrue(agent._checkpoint_now())
        self.assertIn(previous, sent[0])
        self.assertIn("结论19", sent[0])
        self.assertNotIn("结论00", sent[0])
        after = agent.messages + [{"role": "user", "content": core._LAST_CALL_HINT}]
        self.assertEqual(agent._case_request_limit(after, tools, wanted)[1], wanted)

    def summary_input(self, answers=("结论",) * 4, **limits):
        """四轮各查一次工具,前两轮的结果先被裁掉,再压缩历史;返回摘要输入。"""
        agent = self.ask(text("好"))[3]
        agent.messages = agent.messages[:1]
        for i, answer in enumerate(answers):
            agent.messages += [
                {"role": "user", "content": "查一下"},
                {"role": "assistant", "content": None, "tool_calls": []},
                {"role": "tool", "tool_call_id": "c", "content": "证据%d " % i + "x" * 600},
                {"role": "assistant", "content": answer}]
            agent._trim_tool_messages()
        agent.messages.append({"role": "user", "content": "继续"})
        agent._trim_tool_messages()
        for name, value in limits.items():
            setattr(agent, name, value(agent) if callable(value) else value)
        sent = []

        def create(**request):
            sent.append(request["messages"][1]["content"])
            return SimpleNamespace(choices=[SimpleNamespace(message=text("摘要"))], usage=SimpleNamespace(
                prompt_tokens=10, completion_tokens=5, total_tokens=15))

        agent.client.chat.completions.create = create
        self.assertTrue(agent._checkpoint_now())
        self.assertEqual([m["content"] for m in agent.messages[1:]], ["【历史摘要】\n【最初提问】查一下\n摘要", "继续"])
        return sent[0]

    def test_history_summary_sees_results_trimmed_in_earlier_turns(self):
        convo = self.summary_input()
        self.assertEqual([convo.count("证据%d " % i) for i in range(4)], [1, 1, 1, 1])
        self.assertLess(convo.index("证据0"), convo.index("证据1"))
        self.assertNotIn(core.TRIM_PLACEHOLDER, convo)

    def test_trimmed_results_never_push_conclusions_out_of_the_summary(self):
        answers = ["首个结论", "结论", "结论", "结论"]
        with mock.patch.object(core, "SUMMARY_INPUT_CHARS", 1700):
            convo = self.summary_input(answers)
        self.assertIn("首个结论", convo)
        self.assertIn("证据2 ", convo)
        self.assertNotIn("证据0 ", convo)
        # 案例预算不够再作答一次时,摘要照常进行,但不补摘录。
        convo = self.summary_input(answers, case_token_budget=lambda a: a._case_tokens + 3000)
        self.assertIn("首个结论", convo)
        self.assertNotIn("证据0 ", convo)
        self.assertNotIn("证据1 ", convo)

    def test_trimmed_results_leave_room_for_the_full_final_answer(self):
        agent = self.ask(text("好"))[3]
        agent.messages.append({"role": "user", "content": "继续"})
        cut, convo, wanted = len(agent.messages) - 1, "证据" * 500, agent.max_response_tokens
        low, high = 1, core.CASE_TOKEN_BUDGET
        while low < high:  # 刚好允许补摘录的最小预算
            agent.case_token_budget = (low + high) // 2
            if agent._summary_affordable(convo, cut, 1024):
                high = agent.case_token_budget
            else:
                low = agent.case_token_budget + 1
        agent.case_token_budget = low
        agent._case_tokens += agent._case_request_limit(agent._summary_messages(convo), [], 1)[0] + 1024
        # 1024 token 的中文摘要约 1700 字。
        after = [agent.messages[0], {"role": "assistant", "content": "【历史摘要】\n" + "结" * 1700},
                 agent.messages[cut], {"role": "user", "content": core._LAST_CALL_HINT}]
        tools = core.tools.schemas(pack=agent._effective_pack())
        self.assertEqual(agent._case_request_limit(after, tools, wanted)[1], wanted)

    def test_trimmed_results_follow_the_message_after_compaction_and_reset(self):
        agent = self.ask(text("好"))[3]
        agent.messages += [{"role": "user", "content": "继续"},
                           {"role": "tool", "tool_call_id": "c", "content": "当前证据"}]
        agent._trim_message(len(agent.messages) - 1)
        agent.client.chat.completions.create = lambda **_: SimpleNamespace(
            choices=[SimpleNamespace(message=text("摘要"))],
            usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15))
        self.assertTrue(agent._checkpoint_now())
        self.assertEqual(agent._trimmed, {len(agent.messages) - 1: "当前证据"})
        agent.reset()
        self.assertEqual(agent._trimmed, {})

    def compact(self, rounds, fits):
        """每轮是一批并行工具结果;上限刚好放得下 fits 时,返回压缩后的工具结果。"""
        agent = self.ask(text("好"))[3]

        def history(batches):
            messages = [agent.messages[0], {"role": "user", "content": "查一下"}]
            for batch in batches:
                messages.append({"role": "assistant", "content": None, "tool_calls": []})
                messages += [{"role": "tool", "tool_call_id": "c", "content": c} for c in batch]
            return messages

        agent.context_token_budget = agent._estimate_tokens(history(fits))
        agent.messages = history(rounds)
        self.assertTrue(agent._enforce_context_budget(allow_checkpoint=False))
        self.assertLessEqual(agent._estimate_context_tokens(), agent.context_token_budget)
        agent._trim_tool_messages()
        return agent, [m["content"] for m in agent.messages if m["role"] == "tool"]

    def test_compaction_drops_read_results_before_unread_ones(self):
        batch = ["b" * 4000, "c" * 4000]
        _, kept = self.compact([["a" * 4000], batch], [[core.TRIM_PLACEHOLDER], batch])
        self.assertEqual(kept, [core.TRIM_PLACEHOLDER, *batch])

    def test_unread_results_that_do_not_fit_are_marked_unread(self):
        small = ["b" * 400, "c" * 400]
        after = [small[0], core.UNREAD_PLACEHOLDER, small[1]]
        agent, kept = self.compact([[small[0], "a" * 8000, small[1]]], [after])
        self.assertEqual(kept, after)
        # 之后按轮次裁剪时,也不能改称“结论已并入”。
        for _ in range(core.TOOL_KEEP_TURNS):
            agent.messages += [{"role": "assistant", "content": "好"}, {"role": "user", "content": "继续"}]
        agent._trim_tool_messages()
        self.assertEqual([m["content"] for m in agent.messages if m["role"] == "tool"],
                         [core.TRIM_PLACEHOLDER, core.UNREAD_PLACEHOLDER, core.TRIM_PLACEHOLDER])

    def test_unread_results_are_dropped_until_the_case_or_task_can_pay(self):
        def over_context():
            agent = self.ask(text("好"))[3]
            agent.messages += [{"role": "assistant", "content": None, "tool_calls": []}]
            agent.messages += [{"role": "tool", "tool_call_id": "c", "content": c * n}
                               for c, n in (("a", 8000), ("b", 7000), ("c", 6000))]
            agent.context_token_budget = agent._estimate_context_tokens() - 500
            return agent

        def kept(agent):
            agent._enforce_context_budget(allow_checkpoint=False)
            return [m["content"][0] for m in agent.messages if m["role"] == "tool"]

        self.assertEqual(kept(over_context()), ["[", "b", "c"])
        agent = over_context()
        tools = core.tools.schemas(pack=agent._effective_pack())
        one_left = agent.messages[:-3] + [
            {"role": "tool", "tool_call_id": "c", "content": c}
            for c in (core.UNREAD_PLACEHOLDER, core.UNREAD_PLACEHOLDER, "c" * 6000)]
        room = agent.max_response_tokens
        agent.case_token_budget = agent._case_tokens + agent._case_request_limit(one_left, tools, 1)[0] + room
        self.assertEqual(kept(agent), ["[", "[", "c"])
        task = {"tokens": 0, "snapshot": {"budget": {"max_tokens": agent._prompt_bound(one_left, tools) + room}}}
        with mock.patch("agent.tools.capability.investigation_state", return_value=task):
            self.assertEqual(kept(over_context()), ["[", "[", "c"])

    def test_compaction_leaves_room_for_the_last_call_hint(self):
        hint = [{"role": "user", "content": core._LAST_CALL_HINT}]
        for limit in ("case", "task"):
            for reserved, expected in (([], ["[", "[", "c"]), (hint, ["[", "b", "c"])):
                with self.subTest(limit=limit, hint_fits=bool(reserved)):
                    agent = self.ask(text("好"))[3]
                    head = agent.messages + [{"role": "assistant", "content": None, "tool_calls": []}]
                    results = [{"role": "tool", "tool_call_id": "c", "content": c}
                               for c in ("a" * 8000, "b" * 7000, "c" * 6000)]
                    agent.messages = head + results
                    agent.context_token_budget = agent._estimate_context_tokens() - 500
                    fits = head + [{**results[0], "content": core.UNREAD_PLACEHOLDER}] + results[1:] + reserved
                    tools = core.tools.schemas(pack=agent._effective_pack())
                    room = agent.max_response_tokens
                    task = None
                    if limit == "case":
                        agent.case_token_budget = (agent._case_tokens + room
                                                   + agent._case_request_limit(fits, tools, 1)[0])
                    else:
                        task = {"tokens": 0, "snapshot": {"budget": {
                            "max_tokens": agent._prompt_bound(fits, tools) + room}}}
                    with mock.patch("agent.tools.capability.investigation_state", return_value=task), \
                            mock.patch.object(Agent, "_is_last_affordable_call", return_value=True):
                        agent._enforce_context_budget(allow_checkpoint=False)
                    self.assertEqual([m["content"][0] for m in agent.messages if m["role"] == "tool"], expected)

    def test_unread_marker_never_replaces_a_shorter_result(self):
        agent = self.ask(text("好"))[3]
        agent.messages += [{"role": "assistant", "content": None, "tool_calls": []}]
        agent.messages += [{"role": "tool", "tool_call_id": "c", "content": c} for c in ('{"n":1}', '{"n":2}')]
        agent.context_token_budget = agent._estimate_context_tokens() - 1
        with self.assertRaisesRegex(PermissionError, "context token budget"):
            agent._enforce_context_budget(allow_checkpoint=False)
        self.assertEqual([m["content"] for m in agent.messages[-2:]], ['{"n":1}', '{"n":2}'])

    def test_compaction_keeps_the_latest_result_when_all_are_read(self):
        agent = self.ask(text("好"))[3]
        agent.messages += [{"role": "tool", "tool_call_id": "c", "content": c * 4000} for c in "ab"]
        agent.messages += [{"role": "assistant", "content": "结论"}, {"role": "user", "content": "继续"}]
        agent.context_token_budget = agent._estimate_context_tokens() - 500
        self.assertTrue(agent._enforce_context_budget(allow_checkpoint=False))
        self.assertEqual([m["content"] for m in agent.messages if m["role"] == "tool"],
                         [core.TRIM_PLACEHOLDER, "b" * 4000])

    def test_retry_messages_count_toward_the_context_limit(self):
        base = self.ask(text("好"))[3]
        limit = base._estimate_context_tokens() + 100
        written = '<tool_call>\n{"name": "data_health_check"}\n' + "账" * 500
        with self.assertRaisesRegex(PermissionError, "context token budget"):
            self.ask(text(written), text("好"), cfg={"context_token_budget": limit})
