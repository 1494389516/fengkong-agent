"""Each request that cannot reuse the previous cached prefix says why."""
import copy
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from agent import core
from agent.core import Agent
from main import _fmt_round_usage
from tests.test_model_output_recovery import call, text


class CacheReasonTests(unittest.TestCase):
    def setUp(self):
        self.replies, self.usages, self.hits = [], [], None
        self.requests = []

        def create(**request):
            self.requests.append(copy.deepcopy(request))
            hit = self.hits.pop(0) if self.hits else 100
            return SimpleNamespace(
                choices=[SimpleNamespace(message=self.replies.pop(0), finish_reason=None)],
                usage=SimpleNamespace(prompt_tokens=100, completion_tokens=5, total_tokens=105,
                                      prompt_cache_hit_tokens=hit, prompt_cache_miss_tokens=100 - hit))

        client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
        for patch in (mock.patch.dict("os.environ", {"FK_TOOL_PACK": "analyst"}),
                      mock.patch("agent.llm.load_config", return_value={"model": "stub"}),
                      mock.patch("agent.llm.make_client", return_value=client),
                      mock.patch.object(core, "TRIM_BATCH_TOKENS", -100),  # 占位符比这里的假结果长
                      mock.patch.object(core.tools, "dispatch", lambda name, args: {"ok": True})):
            patch.start()
            self.addCleanup(patch.stop)
        self.agent = Agent()

    def ask(self, question, *replies, hits=None):
        self.replies, self.hits, self.usages = list(replies or [text("正常")]), hits, []
        self.agent.ask(question, on_usage=self.usages.append)
        return [u["cache_reason"] for u in self.usages]

    def test_appending_to_the_conversation_needs_no_reason(self):
        self.assertEqual(self.ask("数据健康吗", call("{}"), text("正常")), ["启动后第一次请求", None])
        self.assertEqual(self.ask("再看一遍"), [None])

    def test_changed_tools_are_named(self):
        self.ask("u_1002 是不是刷券")
        reason, = self.ask("把 dev_emu_9f3a 拉黑")
        self.assertRegex(reason, r"^工具变了\(新增 .*blacklist_add")
        reason, = self.ask("u_1002 是不是刷券")
        self.assertRegex(reason, r"^工具变了\(去掉 ")

    def test_cleared_tool_results_and_compaction(self):
        self.ask("数据健康吗", call("{}"), text("正常"))
        self.assertEqual(self.ask("第二问"), [None])
        self.assertEqual(self.ask("第三问"), ["较早的工具结果被清理"])
        self.replies = [text("摘要")]
        self.assertTrue(self.agent._checkpoint_now())
        self.assertEqual(self.ask("第四问"), ["历史被压缩成摘要"])

    def test_new_case(self):
        self.ask("数据健康吗")
        self.agent.reset()
        self.assertEqual(self.ask("数据健康吗"), ["换了案例或恢复了旧对话"])

    def test_one_off_hint_is_not_blamed_on_the_history(self):
        reasons = self.ask("数据健康吗", text(""), text("正常"))
        self.assertEqual(reasons, ["启动后第一次请求", None])
        self.assertEqual(self.ask("再看一遍"), ["上次附加的临时提示已移除"])

    def test_unchanged_prefix_with_a_low_hit_points_at_the_provider(self):
        self.assertIn("接口不返回缓存数据", self.ask("一", call("{}"), text("正常"), hits=[0, 0])[1])
        self.ask("二", hits=[90])
        self.assertEqual(self.ask("三", text("正常"), hits=[79])[0], "较早的工具结果被清理")
        self.assertIn("服务端缓存过期", self.ask("四", hits=[79])[0])
        self.assertEqual(self.ask("五", hits=[80]), [None])

    def test_reason_is_shown_and_logged_without_conversation_text(self):
        with tempfile.TemporaryDirectory() as root, \
                mock.patch("agent.tools.datasource.output_dir", return_value=Path(root)):
            self.agent._run_log_enabled = True
            self.agent._run_log_path = Path(root) / "agent_runs.jsonl"
            self.ask("数据健康吗", call("{}"), text("正常"), hits=[40, 100])
            record = json.loads((Path(root) / "agent_runs.jsonl").read_text(encoding="utf-8"))
        self.assertEqual(record["cache_breaks"], [
            {"call": 1, "reason": "启动后第一次请求", "cache_hit": 40, "cache_miss": 60}])
        self.assertIn("未沿用上次缓存:启动后第一次请求", _fmt_round_usage(self.usages[0]))
        self.assertNotIn("[缓存]", _fmt_round_usage(self.usages[1]))
        self.assertNotIn("数据健康吗", repr(vars(self.agent._cache_diag)))


if __name__ == "__main__":
    unittest.main()
