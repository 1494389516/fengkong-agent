# -*- coding: utf-8 -*-
"""命令行对话的保存与恢复。

只保存脱敏后的对话和生成 token 的盐,不保存真实标识符、系统提示和工具证据摘要。
恢复时用盐对本地数据集里的账号、设备和 IP 重新计算 token,匹配上的才能还原;其余
保持 token 形态,用户再次提到时会得到同一个 token。拿到盐的人能逐个试出格式简单的
账号,所以文件仍仅本人可读,到期自动删除。
"""
import json
import os
import re
import time
import uuid

from .core import scope_identity
from .privacy import _TOKEN_RE, Tokenizer
from .tenancy import current_context
from .tools import packs
from .tools.datasource import agent_state_dir, atomic_write_json, file_lock, file_sig, load_accounts, load_events
from .versioning import snapshot as version_snapshot

VERSION = 1
DEFAULT_TTL_DAYS = 7
_ID = re.compile(r"[0-9a-f]{12}")
_STATE = ("_case_id", "_case_tokens", "_asks_since_ckpt", "_submitted", "_case_routed_pack",
          "tool_pack", "_auto_route")


def ttl_days():
    raw = os.environ.get("FK_SESSION_TTL_DAYS", str(DEFAULT_TTL_DAYS))
    if not raw.isdigit() or not 1 <= int(raw) <= 90:
        raise ValueError("FK_SESSION_TTL_DAYS 须为 1 到 90 的整数")
    return int(raw)


def _directory():
    return agent_state_dir() / "agent_sessions"


def _lock():
    """检查版本与写入、删除必须在同一把锁内,否则两个终端会互相覆盖。"""
    _directory().mkdir(mode=0o700, parents=True, exist_ok=True)
    return file_lock(_directory() / ".sessions")


def _path(session_id):
    if not _ID.fullmatch(session_id):
        raise ValueError("会话编号无效,/resume 查看可恢复的会话")
    return _directory() / (session_id + ".json")


def purge():
    """删除过期会话。按最后保存时间计算。"""
    limit = time.time() - ttl_days() * 86400
    if not _directory().is_dir():
        return 0
    removed = 0
    with _lock():
        for path in _directory().iterdir():
            if path.suffix != ".lock" and path.stat().st_mtime < limit:
                path.unlink()
                removed += 1
    return removed


def _owner(scope):
    return [scope.principal, scope.tenant, scope.dataset]


def _permissions():
    context = current_context()
    return sorted(context.permissions) if context else []


def _read(session_id, scope):
    path = _path(session_id)
    try:
        signature = file_sig(path)
        body = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        body = None
    if body is None or body.get("owner") != _owner(scope):
        raise ValueError("没有这个会话,/resume 查看可恢复的会话")
    if body.get("version") != VERSION:
        raise ValueError("会话由其他版本保存,无法恢复")
    return body, signature


class SavedSession:
    """一个案例对应的存档。换案例后不再写入;文件被别处改动或删除时拒绝覆盖。"""

    def __init__(self, session_id, case_id, signature=None):
        self.id = session_id
        self.case_id = case_id
        self._signature = signature

    @classmethod
    def new(cls, agent):
        return cls(uuid.uuid4().hex[:12], agent._case_id)

    def save(self, agent, scope):
        if not agent._privacy:
            raise ValueError("脱敏已关闭,不保存对话")
        if agent._case_id != self.case_id or len(agent.messages) < 2:
            raise ValueError("当前案例没有可保存的对话")
        purge()
        body = {
            "version": VERSION, "owner": _owner(scope),
            "capabilities": sorted(scope.capabilities), "levels": sorted(scope.levels),
            "permissions": _permissions(),
            "saved_at": time.time(), "messages": agent.messages[1:],
            "trimmed": sorted(agent._trimmed.items()),
            "state": {key: getattr(agent, key) for key in _STATE},
            # 证据摘要不落盘:依赖它授权的操作,恢复后须重新取证。信任标记必须保留。
            "trajectory": {key: agent._trajectory[key] for key in ("run_id", "trust", "tools")},
        }
        body["salt"] = agent._tok._salt
        path = _path(self.id)
        with _lock():
            if self._signature is not None and (not path.exists() or file_sig(path) != self._signature):
                raise ValueError("会话已在别处更新或删除,没有覆盖;/save 可另存一份")
            atomic_write_json(path, body)
            self._signature = file_sig(path)


def available(scope):
    """本人在当前数据集里可恢复的会话,最近的在前。"""
    purge()
    found, identifiers = [], None
    for path in _directory().glob("*.json"):
        try:
            body, _ = _read(path.stem, scope)
        except ValueError:
            continue
        question = next((m["content"] for m in body["messages"] if m["role"] == "user"), "")
        identifiers = _local_identifiers() if identifiers is None else identifiers
        text = _tokenizer(body, identifiers).detokenize(question)
        found.append({"id": path.stem, "saved_at": body["saved_at"],
                      "question": text if len(text) <= 40 else text[:40] + "…"})
    return sorted(found, key=lambda item: item["saved_at"], reverse=True)


def _local_identifiers():
    accounts = load_accounts()
    try:
        events = load_events()
    except FileNotFoundError:
        events = []  # 没有事件数据也能恢复,只是少还原一些标识符
    found = {("UID", uid) for uid in accounts}
    for row in (*accounts.values(), *events):
        for prefix, keys in (("UID", ("uid",)), ("DEV", ("device_id", "register_device")),
                             ("IP", ("ip", "register_ip"))):
            found.update((prefix, str(row[key])) for key in keys if row.get(key))
    return found


def _tokenizer(body, identifiers):
    used = set(_TOKEN_RE.findall(json.dumps([body["messages"], body["trimmed"]], ensure_ascii=False)))
    # 同一个值从工具字段和用户原话进来时前缀可能不同(UUID 形态的账号),两种都要算。
    by_field, by_text = Tokenizer(salt=body["salt"]), Tokenizer(salt=body["salt"])
    for prefix, value in sorted(identifiers):
        by_field._token(prefix, value)
        by_text.tokenize(value)
    tokenizer = Tokenizer(salt=body["salt"])
    tokenizer._rev = {token: value for token, value in {**by_text._rev, **by_field._rev}.items() if token in used}
    tokenizer._fwd = {value: token for token, value in tokenizer._rev.items()}
    return tokenizer


def resume(agent, scope, session_id):
    """把存档载入 agent,返回可继续保存的 SavedSession。"""
    purge()
    body, signature = _read(session_id, scope)
    if not agent._privacy:
        raise ValueError("脱敏已关闭,不能恢复脱敏对话")
    if not (set(body["permissions"]) <= set(_permissions())
            and set(body["levels"]) <= set(scope.levels)
            and set(body["capabilities"]) <= set(scope.capabilities)):
        raise PermissionError("当前权限小于保存时的权限,不能恢复")
    tokenizer = _tokenizer(body, _local_identifiers())
    pack = packs.normalize(body["state"]["tool_pack"])
    agent.reset()
    agent.messages += body["messages"]
    agent._trimmed = {index: text for index, text in body["trimmed"]}
    for key in _STATE:
        setattr(agent, key, body["state"][key])
    agent.tool_pack = pack
    agent._versions = version_snapshot(agent._limits())
    agent._trajectory = body["trajectory"]
    agent._tok = tokenizer
    agent._scope_identity = scope_identity(scope)
    return SavedSession(session_id, agent._case_id, signature)


def forget(scope, session_id):
    with _lock():
        _read(session_id, scope)
        _path(session_id).unlink()
