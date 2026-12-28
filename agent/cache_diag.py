# -*- coding: utf-8 -*-
"""解释模型输入缓存为什么没命中:逐次对比发给模型的请求,找出开头从哪里开始变。

供应商只缓存与之前请求开头相同的部分。这里只存摘要值,不留对话原文;只用于展示和运行日志。
"""
import hashlib
import json
from typing import Any, Dict, List, Optional, Sequence

LOW_HIT_RATIO = 0.8  # 开头没变时,命中量低于上次输入的这个比例才算异常


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def _names(names: Sequence[str]) -> str:
    return "、".join(names[:3]) + (" 等 %d 个" % len(names) if len(names) > 3 else "")


def _tool_change(old: Dict[str, str], new: Dict[str, str]) -> Optional[str]:
    parts = [label + _names(names) for label, names in (
        ("新增 ", [n for n in new if n not in old]),
        ("去掉 ", [n for n in old if n not in new]),
        ("定义改动 ", [n for n in new if n in old and new[n] != old[n]])) if names]
    if not parts and list(old) != list(new):
        parts = ["顺序调整"]
    return "工具变了(%s)" % ";".join(parts) if parts else None


class CacheDiagnostics:
    def __init__(self, summary_prefix: str, placeholders: Sequence[str]):
        self._summary_prefix = summary_prefix
        self._placeholders = placeholders
        self._previous: Optional[Dict[str, Any]] = None
        self._seen_hit = False

    def explain(self, case_id: Any, request: Dict[str, Any], history_length: int,
                usage: Dict[str, int]) -> Optional[str]:
        """返回这次请求没能沿用上次缓存的原因;正常沿用时返回 None。

        history_length 之后的消息是只随这次请求发送的临时提示。
        """
        messages: List[Dict] = request["messages"]
        current = {
            "case_id": case_id,
            "tools": {t["function"]["name"]: _digest(t) for t in request.get("tools") or []},
            "messages": [_digest(m) for m in messages],
            "history_length": history_length,
            "tool_choice": request.get("tool_choice"),
            "prompt": usage["prompt"],
        }
        previous, self._previous = self._previous, current
        self._seen_hit = self._seen_hit or usage["cache_hit"] > 0
        if previous is None:
            return "启动后第一次请求"
        reasons = [_tool_change(previous["tools"], current["tools"]),
                   self._history_change(previous, current, messages)]
        reasons = [r for r in reasons if r]
        if reasons:
            return ";".join(reasons)
        if usage["cache_hit"] >= LOW_HIT_RATIO * previous["prompt"]:
            return None
        if not self._seen_hit:
            return "请求开头没变,服务端没有命中,或接口不返回缓存数据"
        if previous["tool_choice"] != current["tool_choice"]:
            return "请求开头没变,可能是切换了是否允许调用工具"
        return "请求开头没变,可能是服务端缓存过期或还没建好"

    def _history_change(self, previous: Dict[str, Any], current: Dict[str, Any],
                        messages: List[Dict]) -> Optional[str]:
        if previous["case_id"] != current["case_id"]:
            return "换了案例或恢复了旧对话"
        old, new = previous["messages"], current["messages"]
        index = next((i for i, (a, b) in enumerate(zip(old, new)) if a != b), min(len(old), len(new)))
        if index == len(old):
            return None
        if index >= previous["history_length"]:
            return "上次附加的临时提示已移除"
        if index < len(new):
            message = messages[index]
            content = message.get("content") or ""
            if message["role"] == "assistant" and content.startswith(self._summary_prefix):
                return "历史被压缩成摘要"
            if message["role"] == "tool" and content in self._placeholders:
                return "较早的工具结果被清理"
        return "对话历史有改动"
