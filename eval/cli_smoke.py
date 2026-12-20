#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CLI 启动与权限模型冒烟测试:验证 cli_scope 暴露工具且遵守权限等级边界。"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import main as cli_main
from agent.tools import dispatch, schemas


def main() -> int:
    with cli_main.cli_scope("local", str(ROOT / "data"), ["read", "simulate"]):
        avail = schemas(pack="investigate")
        assert len(avail) > 0, "expected >0 tools in investigate pack, got 0"
        names = {s["function"]["name"] for s in avail}
        assert "account_profile" in names, "expected read tool account_profile"
        assert "blacklist_add" not in names, "propose tool must not be exposed under read,simulate"

        res = dispatch("blacklist_query", {"dimension": "uid", "value": "u_1001"})
        assert isinstance(res, dict) and "error" not in res, f"read tool dispatch failed: {res}"

        denied = dispatch("blacklist_add", {"dimension": "uid", "value": "u_smoke", "list": "black", "reason": "test"})
        assert isinstance(denied, dict) and "blocked" in str(denied.get("error", "")), (
            f"propose tool should be blocked under read,simulate: {denied}"
        )
    print("[PASS] cli_smoke: cli_scope exposes read/simulate tools and blocks propose")
    return 0


if __name__ == "__main__":
    sys.exit(main())
