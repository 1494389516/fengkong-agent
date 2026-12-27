#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CLI 冒烟测试:用脚本化模型跑真实的 main.main(),检查能启动、能查数据、按权限等级拦截。"""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import main as cli_main


def run(capabilities, tool, arguments, question):
    """Run one question; return the tool result the model saw and the queued proposals."""
    requests = []

    def create(**request):
        requests.append(request)
        call = SimpleNamespace(id="c1", function=SimpleNamespace(name=tool, arguments=json.dumps(arguments)))
        call.model_dump = lambda: {"id": "c1", "type": "function",
                                   "function": {"name": tool, "arguments": json.dumps(arguments)}}
        first = len(requests) == 1
        message = SimpleNamespace(content=None if first else "done", tool_calls=[call] if first else None)
        return SimpleNamespace(choices=[SimpleNamespace(message=message)],
                               usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2))

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "data"
        shutil.copytree(ROOT / "data", data)
        (data / "pending_actions.json").write_text("[]", encoding="utf-8")
        env = {"DEEPSEEK_API_KEY": "test", "FK_AUTO_ROUTE": "0", "FK_ENV": "", "FK_PRIVACY": "1"}
        output = io.StringIO()
        with mock.patch.dict(os.environ, env), mock.patch("agent.llm.make_client", return_value=client), \
                mock.patch("builtins.input", side_effect=[question, "exit"]), contextlib.redirect_stdout(output):
            cli_main.main(["--dataset", str(data), "--capabilities", capabilities])
        assert len(requests) == 2, "session did not complete:\n" + output.getvalue()
        result = next(m["content"] for m in requests[1]["messages"] if m["role"] == "tool")
        offered = {t["function"]["name"] for t in requests[0]["tools"]}
        return offered, result, json.loads((data / "pending_actions.json").read_text(encoding="utf-8"))


def main() -> int:
    offered, result, _ = run("read,simulate", "account_profile", {"uid": "u_1002"}, "查一下 u_1002")
    assert "account_profile" in offered and "blacklist_add" not in offered, sorted(offered)
    assert '"error"' not in result, result

    proposal = {"dimension": "ip", "value": "198.51.100.77", "list": "black", "reason": "test"}
    question = "请把 IP 198.51.100.77 加入黑名单,提交申请"
    _, result, pending = run("read,simulate", "blacklist_add", proposal, question)
    assert '"error"' in result and not pending, (result, pending)
    _, result, pending = run("read,simulate,propose", "blacklist_add", proposal, question)
    assert [p["value"] for p in pending] == [proposal["value"]], (result, pending)
    with mock.patch.dict(os.environ, {"FK_DATASET": "gen", "FK_ENV": ""}), \
            mock.patch.object(cli_main, "_session", side_effect=lambda scope: scope.dataset):
        os.environ.pop("FK_DATA_DIR", None)
        assert cli_main.main([]) == str(ROOT / "data" / "gen"), "FK_DATASET=gen was ignored"
    print("[PASS] cli_smoke: the CLI starts, reads data and enforces its capability levels")
    return 0


if __name__ == "__main__":
    sys.exit(main())
