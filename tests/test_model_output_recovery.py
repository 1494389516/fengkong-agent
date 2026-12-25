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
    def ask(self, *replies, cfg=None):
        """Returns (answer, requests sent, tools executed, agent)."""
        requests, executed, replies = [], [], iter(replies)

        def create(**request):
            requests.append(copy.deepcopy(request))
            return SimpleNamespace(choices=[SimpleNamespace(message=next(replies))], usage=SimpleNamespace(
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

    def test_malformed_arguments_are_reported_instead_of_run_with_defaults(self):
        for bad in ('{"uid": "u_1', '["u_1"]'):
            with self.subTest(arguments=bad):
                answer, requests, executed, _ = self.ask(call(bad), call("{}"), text("正常"))
                self.assertEqual((answer, executed), ("正常", [("data_health_check", {})]))
                assistant, result = requests[1]["messages"][-2:]
                self.assertIn("不是合法的 JSON 对象", json.loads(result["content"])["error"])
                # Servers that parse arguments while rendering history must accept it.
                self.assertEqual(assistant["tool_calls"][0]["function"]["arguments"], "{}")
