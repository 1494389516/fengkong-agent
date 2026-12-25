"""Regression tests for advisory query routing, tool pack locking, and dispatch guards."""
import threading
import time
from dataclasses import replace
import unittest
from types import SimpleNamespace
from unittest import mock

from agent import tools
from agent.core import Agent
from agent.rag.router import route_query, suggest_pack
from agent.tools import packs
from agent.tools.capability import RequestScope


class RouterAndPacksTests(unittest.TestCase):
    def test_route_query_deterministic_and_read_only(self):
        with self.assertRaises(ValueError):
            route_query("")
        with self.assertRaises(ValueError):
            route_query("x" * 2001)

        default = route_query("hello world")
        self.assertEqual(default["primary"], "event_store")
        self.assertFalse(default["execute_allowed"])

        graph = route_query("排查这个设备的关联团伙和共享ip关系")
        self.assertEqual(graph["primary"], "risk_graph")
        self.assertFalse(graph["execute_allowed"])

        rule = route_query("这条封禁规则的命中阈值和策略是什么")
        self.assertEqual(rule["primary"], "rule_engine")
        self.assertFalse(rule["execute_allowed"])

    def test_suggest_pack_maps_planes_to_packs(self):
        self.assertEqual(suggest_pack("排查共享设备团伙关联")["pack"], "graph")
        self.assertEqual(suggest_pack("调整规则阈值和策略")["pack"], "strategy")
        self.assertEqual(suggest_pack("查看最近登录事件")["pack"], "investigate")
        self.assertEqual(suggest_pack("为什么会误报")["pack"], "investigate")

    def _make_stub_agent(self, *, auto_route=True, tool_pack="analyst"):
        ag = Agent.__new__(Agent)
        ag._ask_lock = threading.Lock()
        ag._system = "system"
        ag.messages = [{"role": "system", "content": "system"}]
        ag.session_usage = {"prompt": 0, "completion": 0, "total": 0, "cache_hit": 0, "cache_miss": 0, "api_calls": 0}
        ag.case_token_budget = 60000
        ag._case_tokens = 0
        ag._case_id = "case-1"
        ag._trajectory = {"run_id": "case-1", "trust": [], "tools": []}
        ag._asks_since_ckpt = 0
        ag._privacy = False
        ag._tok = None
        ag._run_log_enabled = False
        ag._run_log_path = None
        ag.model = "stub-model"
        ag.strict_mode = False
        ag.tool_pack = tool_pack
        ag._auto_route = auto_route
        ag._case_routed_pack = None
        ag._last_route = None
        ag._versions = {}
        ag._scope_identity = None

        seen_tool_sets = []

        def fake_create(**kwargs):
            seen_tool_sets.append(sorted(t["function"]["name"] for t in kwargs.get("tools", [])))
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="ok", tool_calls=[]))],
                usage=SimpleNamespace(
                    prompt_tokens=10,
                    completion_tokens=5,
                    total_tokens=15,
                    prompt_cache_hit_tokens=8,
                    prompt_cache_miss_tokens=2,
                ),
            )

        ag.client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=fake_create)))
        return ag, seen_tool_sets

    def test_agent_auto_route_locks_pack_within_case_and_resets_on_new_case(self):
        ag, seen_tool_sets = self._make_stub_agent(auto_route=True, tool_pack="analyst")
        notices = []
        ag.ask("排查共享设备团伙关联关系", on_notice=notices.append)
        self.assertEqual(ag._case_routed_pack, "graph")
        self.assertTrue(any("pack=graph" in n for n in notices))

        # A same-topic follow-up keeps the locked pack (cache prefix stability)
        ag.ask("继续")
        self.assertEqual(ag._case_routed_pack, "graph")
        self.assertEqual(seen_tool_sets[0], seen_tool_sets[1])

        # Reset starts a new case and re-routes cleanly
        ag.reset()
        self.assertIsNone(ag._case_routed_pack)
        ag.ask("调整封禁规则阈值和策略")
        self.assertEqual(ag._case_routed_pack, "strategy")
        self.assertNotEqual(seen_tool_sets[0], seen_tool_sets[2])

    def test_follow_up_on_another_topic_widens_once_to_the_base_pack(self):
        ag, seen = self._make_stub_agent()
        ag.ask("排查共享设备团伙关联关系")
        ag.ask("调整封禁规则阈值和策略")
        self.assertEqual(ag._effective_pack(), "analyst")
        self.assertIn("shadow_backtest", seen[1])
        ag.ask("查看最近登录事件")
        self.assertEqual(seen[1], seen[2])

    def test_follow_up_without_known_cues_widens(self):
        ag, seen = self._make_stub_agent()
        ag.ask("排查共享设备团伙关联关系")
        ag.ask("看看申诉队列")
        self.assertIn("appeal_review", seen[1])

    def test_unclear_question_keeps_the_base_pack(self):
        for question in ("你好", "对手有没有在试探规则阈值?团伙有没有在扩张?"):
            with self.subTest(question=question):
                self.assertIsNone(suggest_pack(question)["pack"])
                ag, _ = self._make_stub_agent()
                ag.ask(question)
                self.assertEqual(ag._effective_pack(), "analyst")

    def test_write_request_without_entity_keeps_proposal_tools(self):
        self.assertIsNone(suggest_pack("巡检灰名单,该升黑的提交加黑提案")["pack"])
        self.assertEqual(suggest_pack("把 u_1002 拉黑")["pack"], "investigate")

    def test_entity_question_with_backtest_keeps_the_base_pack(self):
        self.assertIsNone(suggest_pack("u_1002 命中了哪些规则?顺便跑一下回测")["pack"])

    def test_question_mixed_with_reconciliation_keeps_consistency_check(self):
        for question in ("查一下 u_1002,再对账确认本地模拟和生产决策是否一致", "查看最近登录事件,再对账",
                         "看今天的日报,顺便对账", "排查共享设备团伙关联,再对账"):
            with self.subTest(question=question):
                pack = suggest_pack(question)["pack"] or packs.DEFAULT_PACK
                self.assertEqual(pack, "analyst")
                self.assertIn("consistency_check", packs.tool_names(pack))
        self.assertEqual(suggest_pack("对账结果可信吗")["pack"], "strategy")

    def test_entity_questions_can_explain_rules_and_relations(self):
        for question in ("u_1002 命中了哪条规则", "u_1003 是不是团伙", "dev_a1 关联了哪些账号"):
            with self.subTest(question=question):
                self.assertEqual(suggest_pack(question)["pack"], "investigate")
        self.assertLessEqual({"rule_eval", "graph_relations"}, packs.tool_names("investigate"))

    @mock.patch("agent.tools.datasource.data_dir", return_value="/test")
    def test_scope_changes_reset_history_route_and_trajectory(self, _data_dir):
        base = RequestScope("alice", "tenant", "dataset", ("account_profile",), time.time() + 600)
        for field, value in [("principal", "bob"), ("tenant", "other"), ("dataset", "new"),
                             ("capabilities", ()), ("expires_at", base.expires_at + 60)]:
            with self.subTest(field=field):
                ag, _ = self._make_stub_agent()
                ag.ask("排查共享设备团伙关联关系", scope=base)
                old_id = ag._case_id
                ag.ask("继续", scope=base)
                self.assertEqual(ag._case_id, old_id)
                self.assertEqual(ag._case_routed_pack, "graph")
                ag.ask("调整封禁规则阈值和策略", scope=replace(base, **{field: value}))
                self.assertNotEqual(ag._case_id, old_id)
                self.assertEqual(ag._trajectory["run_id"], ag._case_id)
                self.assertEqual(ag._case_routed_pack, "strategy")
                self.assertEqual([m["role"] for m in ag.messages], ["system", "user", "assistant"])

    def test_expired_scope_clears_case_before_model_call(self):
        ag, calls = self._make_stub_agent()
        ag.ask("排查共享设备团伙关联关系")
        with self.assertRaises(PermissionError):
            ag.ask("继续", scope=RequestScope("alice", "tenant", "dataset", (), time.time() - 1))
        self.assertEqual(len(calls), 1)
        self.assertEqual(len(ag.messages), 1)
        self.assertIsNone(ag._case_routed_pack)

    def test_agent_set_pack_overrides_auto_route(self):
        ag, _ = self._make_stub_agent(auto_route=True, tool_pack="analyst")
        with mock.patch("agent.versioning.snapshot", return_value={}):
            ag.set_pack("duty")
        self.assertFalse(ag._auto_route)
        ag.ask("排查共享设备团伙关联关系")
        self.assertIsNone(ag._case_routed_pack)
        self.assertEqual(ag._effective_pack(), "duty")

    def test_dispatch_rejects_tool_outside_active_pack(self):
        with mock.patch("agent.governance.authorize", return_value=None), mock.patch(
            "agent.governance.record_failure"
        ):
            with packs.request_pack("graph"):
                res = tools.dispatch("rule_backtest", {})
        self.assertIn("error", res)
        self.assertIn("tool pack denied", res["error"])


if __name__ == "__main__":
    unittest.main()
