# -*- coding: utf-8 -*-
"""引擎适配器:agent 规则判定的唯一入口(唯一事实源纪律的代码化)。

架构军规:风控系统(规则引擎)是唯一事实源,agent 是镜像,镜像必须对账。
因此 agent 的规则判定必须优先走生产引擎的 dry-run 试算接口;本地
R001-R006 实现只是"接真实引擎之前"的骨架替身与"引擎不可用"时的降级
备份 —— 绝不并行维护两套规则口径(两套引擎 = 口径漂移 + 双份维护,
风控经典事故)。

判定路径(每次调用时解析):
  1. policy what-if 覆盖生效 -> 永远本地:覆盖参数是本地模拟概念,
     生产 dry-run 不接收;假想阈值也不该拿去对账。
  2. FK_ENGINE_DRYRUN_URL 配置了远程试算端点 -> 远程 dry-run 优先;
     调用失败 -> 本地降级,并显式打 degraded 标记。不能静默:静默降级
     会让镜像对账变成"本地 vs 本地",口径漂移再次隐身。
  3. 否则 -> 本地规则实现(骨架默认)。

远程契约:POST {"event": {...}, "use_current_policy": bool},期望返回
{"action": "pass|review|reject", "hits": [...], "policy_version": ...,
 "rule_count_evaluated": ...};返回结构与本项目 rule_eval 兼容,并附
source 字段供结论溯源。鉴权:FK_ENGINE_DRYRUN_TOKEN 配置时注入
Authorization: Bearer 头。

批量契约(evaluate_batch,全量工具专用):POST {"events": [...],
"use_current_policy": bool} -> {"decisions": [每事件一个结果]},顺序与
请求对齐。backtest/scan 的 account_verdicts 在远程模式下走这条批量
路径 —— 全量工具绝不逐事件打在线网关(250 账号 = 1 次 POST 而非
N×M 次 HTTP)。

Decision Plane 接入(P0-2/P0-3,骨架的"治理 -> 判定"打通):
  - active strategy:strategy registry 里 status=active 的策略,其阈值覆盖
    真正进入本地判定(函数级参数,线程安全);远程模式下版本号随请求带出,
    判定由生产引擎负责(本地 registry 是治理镜像);
  - champion 模型:R007 模型信号 —— champion 风险分过 model_score_*_threshold
    (policy 版本表,默认 0.9/0.98 = 关闭)即命中;分数来源 FK_ENGINE_MODEL_URL
    或本地 data/model_scores.json(骨架模拟模型服务)。无 champion/无分数
    = 无信号,判定不变。
"""
import contextlib
import json
import math
import copy
import hashlib
import os
import threading
import time
import urllib.request
from typing import Any, Dict, List

DRYRUN_URL_ENV = "FK_ENGINE_DRYRUN_URL"
DRYRUN_TIMEOUT_ENV = "FK_ENGINE_DRYRUN_TIMEOUT"
DRYRUN_TOKEN_ENV = "FK_ENGINE_DRYRUN_TOKEN"
# P0-2 模型服务端点(可选):POST {"uid","event"} -> {"score": 0~1}。
# 未配置时走本地 data/model_scores.json(骨架模拟模型服务)。
MODEL_URL_ENV = "FK_ENGINE_MODEL_URL"
# 粘滞熔断(Ojuri 热路径纪律):远程连续失败 N 次后冷却期内不再打引擎,
# 本地降级并打 circuit_open —— 避免引擎挂了还按事件打满超时。
CIRCUIT_FAILURES_ENV = "FK_ENGINE_CIRCUIT_FAILURES"
CIRCUIT_COOLDOWN_ENV = "FK_ENGINE_CIRCUIT_COOLDOWN"

_RULE_CODES = {
    "R001": "R001_LIST",
    "R002": "R002_VELOCITY",
    "R003": "R003_AMOUNT",
    "R004": "R004_AGE_MISMATCH",
    "R005": "R005_REG_SCORE",
    "R006": "R006_DEVICE",
    "R007": "R007_MODEL",
    "ENGINE": "ENGINE_REMOTE",
}

VALID_ACTIONS = ("pass", "review", "reject")

# closed → 连续失败达阈值 → open → 冷却结束 half_open 探活 → 成功回 closed
_circuit: Dict[str, Any] = {"failures": 0, "opened_at": 0.0, "state": "closed", "generation": object()}
_circuit_lock = threading.Lock()
_circuits: Dict[Any, Dict[str, Any]] = {}
_transport_slots: Dict[Any, Any] = {}
_transport_lock = threading.Lock()


def _circuit_state(key=None):
    # Caller owns _circuit_lock. Separate online and batch recovery budgets.
    if key is None:
        return _circuit
    return _circuits.setdefault(key, {"failures": 0, "opened_at": 0.0, "state": "closed", "generation": object()})


def reset_circuit() -> None:
    """测试/显式恢复:清掉熔断计数。生产靠冷却自动 half-open,不靠这个。"""
    with _circuit_lock:
        _circuit.update(failures=0, opened_at=0.0, state="closed", generation=object())
        _circuits.clear()


def _circuit_threshold() -> int:
    return max(1, int(os.environ.get(CIRCUIT_FAILURES_ENV, "3") or 3))


def _circuit_cooldown() -> float:
    return float(os.environ.get(CIRCUIT_COOLDOWN_ENV, "30") or 30)


def _circuit_acquire(key=None):
    """Return a generation-bound lease, or None. Old completions are inert."""
    with _circuit_lock:
        state = _circuit_state(key)
        if state["state"] == "closed":
            return state["generation"]
        if state["state"] == "open":
            if time.monotonic() - state["opened_at"] >= _circuit_cooldown():
                state.update(state="half_open", generation=object())
                return state["generation"]
        return None


def _circuit_allow_remote(key=None) -> bool:
    # Compatibility for diagnostic callers; evaluation always carries a lease.
    return _circuit_acquire(key) is not None


def _circuit_on_success(key=None, lease=None) -> None:
    with _circuit_lock:
        state = _circuit_state(key)
        if lease is not None and lease is not state["generation"]:
            return
        if state["state"] == "half_open":
            state["generation"] = object()
        state.update(failures=0, opened_at=0.0, state="closed")


def _circuit_on_failure(key=None, lease=None) -> None:
    with _circuit_lock:
        state = _circuit_state(key)
        if lease is not None and lease is not state["generation"]:
            return
        state["failures"] = int(state["failures"]) + 1
        if state["state"] == "half_open" or state["failures"] >= _circuit_threshold():
            state.update(state="open", opened_at=time.monotonic(), generation=object())


def annotate_decision(result: Dict[str, Any]) -> Dict[str, Any]:
    """判定出口统一打标(Flagr/Ojuri):结构化 reason_codes、escalate_to_human、
    agent_cannot_override。decision_combine / combine_score / combine_fallback
    由 combine_hits 写入,本函数原样露出,远程缺失时不伪造 worst。
    Agent 只能读这些字段,不能改 action —— 字段本身是契约,dispatch
    没有"改判定"工具。"""
    from .runtime_bundle import annotate_bundle
    annotate_bundle(result)
    codes: List[str] = list(result.get("reason_codes") or [])
    seen = set(codes)
    for h in result.get("hits") or []:
        rid = h.get("rule_id") or "UNKNOWN"
        code = _RULE_CODES.get(rid, rid)
        if code not in seen:
            seen.add(code)
            codes.append(code)
        if h.get("whitelisted") and h.get("original_action") == "reject":
            if "WHITELIST_DOWNGRADE" not in seen:
                seen.add("WHITELIST_DOWNGRADE")
                codes.append("WHITELIST_DOWNGRADE")
    if result.get("degraded"):
        if "DEGRADED_FALLBACK" not in seen:
            codes.append("DEGRADED_FALLBACK")
    if result.get("circuit_open"):
        if "CIRCUIT_OPEN" not in seen:
            codes.append("CIRCUIT_OPEN")
    if result.get("gray_escalation_hint") and "GRAY_ESCALATION" not in seen:
        codes.append("GRAY_ESCALATION")
    result["reason_codes"] = codes
    result["escalate_to_human"] = bool(
        result.get("escalate_to_human")
        or result.get("action") in ("review", "reject")
        or result.get("degraded")
        or "WHITELIST_DOWNGRADE" in codes)
    result["agent_cannot_override"] = True
    return result


def _overridden() -> bool:
    from .tools.policy import active_policy
    return bool(active_policy()["_overridden"])


def _post_json(url: str, payload: Dict[str, Any],
               headers: Dict[str, str] = None) -> Dict[str, Any]:
    """HTTP POST 传输(拆成独立函数,便于离线测试打桩,不依赖真实网络)。"""
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    token = os.environ.get(DRYRUN_TOKEN_ENV)
    if token:
        hdrs["Authorization"] = "Bearer " + token
    req = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers=hdrs,
        method="POST",
    )
    timeout = float(os.environ.get(DRYRUN_TIMEOUT_ENV, "10") or 10)
    from .compute_budget import current_budget
    budget = current_budget()
    if budget is not None:
        budget.check()
    lane = "batch" if "events" in payload else "online"
    with _transport_lock:
        slots = _transport_slots.setdefault((url, lane), threading.BoundedSemaphore(
            2 if lane == "batch" else 8))
    if not slots.acquire(blocking=False):
        raise RuntimeError("remote_bulkhead_full:" + lane)
    try:
        with (budget.external_call(timeout) if budget is not None
              else contextlib.nullcontext(timeout)) as call_timeout:
            with urllib.request.urlopen(req, timeout=call_timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
    finally:
        slots.release()


def _map_remote(raw: Dict[str, Any]) -> Dict[str, Any]:
    """把引擎 dry-run 的返回映射成本项目 rule_eval 的规范形状(工具层契约)。

    严格校验 action 枚举与 hits 结构:畸形响应必须抛错,由调用方熔断并
    显式降级,不能把 ALLOW/None/'oops' 送进判定面。
    引擎没回 hits 明细时,合成一条 ENGINE 命中保证证据链字段不缺失。
    """
    if not isinstance(raw, dict):
        raise ValueError("远程引擎返回非对象: %s" % type(raw).__name__)
    action = raw.get("action")
    if action not in VALID_ACTIONS:
        raise ValueError("远程引擎非法 action: %r(只接受 pass/review/reject)"
                         % action)
    hits = raw.get("hits")
    if hits is None:
        hits = [{"rule_id": "ENGINE", "reason": "生产引擎 dry-run 判定",
                 "action": action}]
    elif not isinstance(hits, list):
        raise ValueError("远程引擎 hits 必须是 list,收到 %s"
                         % type(hits).__name__)
    else:
        cleaned = []
        for i, h in enumerate(hits):
            if not isinstance(h, dict):
                raise ValueError("远程引擎 hits[%d] 非对象" % i)
            ha = h.get("action", action)
            if ha not in VALID_ACTIONS:
                raise ValueError("远程引擎 hits[%d] 非法 action: %r" % (i, ha))
            rec = dict(h)
            rec["action"] = ha
            rec.setdefault("rule_id", "ENGINE")
            rec.setdefault("reason", "生产引擎 dry-run 判定")
            cleaned.append(rec)
        hits = cleaned
    promoted = {
        "policy_version", "strategy_version", "model_version", "feature_version",
        "graph_version", "list_version", "effective_versions", "model_score",
        "degraded", "degraded_reason", "model_degraded", "components",
        "reason_codes", "escalate_to_human", "circuit_open", "engine_error",
        "decision_combine", "combine_score", "combine_fallback", "gray_escalation_hint",
    }
    for field in ("degraded", "model_degraded", "escalate_to_human", "circuit_open"):
        if field in raw and not isinstance(raw[field], bool):
            raise ValueError("invalid remote boolean: " + field)
    for field in ("policy_version", "strategy_version", "model_version", "feature_version",
                  "graph_version", "list_version", "degraded_reason"):
        if field in raw and raw[field] is not None and not isinstance(raw[field], str):
            raise ValueError("invalid remote metadata: " + field)
    if "model_score" in raw:
        _validate_score(raw["model_score"])
    codes = raw.get("reason_codes", [])
    if not isinstance(codes, list) or any(not isinstance(code, str) for code in codes):
        raise ValueError("invalid remote reason_codes")
    components = raw.get("components", {})
    if not isinstance(components, dict):
        raise ValueError("invalid remote components")
    for name, component in components.items():
        if (not isinstance(component, dict)
                or component.get("status") not in ("ok", "disabled", "invalid", "unavailable")
                or not isinstance(component.get("required"), bool)
                or (component.get("reason") is not None and not isinstance(component["reason"], str))):
            raise ValueError("invalid remote component: " + str(name))
    mapped = {key: copy.deepcopy(raw[key]) for key in promoted if key in raw}
    if raw.get("model_degraded") or any(c["status"] in ("invalid", "unavailable") for c in components.values()):
        mapped["degraded"] = True
        mapped.setdefault("degraded_reason", "remote_component_degraded")
    mapped["producer_metadata"] = copy.deepcopy(raw)
    mapped.update({
        "hits": hits,
        "action": action,
        "rule_count_evaluated": raw.get("rule_count_evaluated"),
        "policy_version": raw.get("policy_version"),
        "source": "remote_engine",
    })
    return mapped


_registry_snapshots: Dict[str, Any] = {}
_registry_lkg_digests: Dict[str, str] = {}
_registry_lock = threading.Lock()


def _read_registry(loader, path, kind):
    key = str(path.resolve())
    try:
        rows = loader()
        if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
            raise ValueError("registry must be a list of objects")
        name_key = "strategy_name" if kind == "strategy" else "name"
        for row in rows:
            for field in (name_key, "version", "status"):
                if not isinstance(row.get(field), str) or not row[field]:
                    raise ValueError("invalid registry field: " + field)
            if kind == "strategy" and not isinstance(row.get("thresholds", {}), dict):
                raise ValueError("invalid strategy thresholds")
        if kind == "model" and sum(r["status"] == "champion" for r in rows) > 1:
            raise ValueError("multiple champion models")
        encoded = json.dumps(rows, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(encoded.encode()).hexdigest()
        lkg_path = path.with_suffix(path.suffix + ".lkg")
        with _registry_lock:
            _registry_snapshots[key] = copy.deepcopy(rows)
            need_write = _registry_lkg_digests.get(key) != digest or not lkg_path.exists()
        if need_write:
            try:
                from .tools.datasource import atomic_write_json
                atomic_write_json(lkg_path, {"rows": rows, "sha256": digest})
                with _registry_lock:
                    _registry_lkg_digests[key] = digest
            except OSError:
                # 只读挂载下 LKG 缓存落盘失败不应导致合法注册表被误判降级
                pass
        return rows, None
    except Exception as exc:
        with _registry_lock:
            rows = copy.deepcopy(_registry_snapshots.get(key, []))
        if not rows:
            try:
                cached = json.loads(path.with_suffix(path.suffix + ".lkg").read_text())
                encoded = json.dumps(cached["rows"], sort_keys=True, separators=(",", ":"))
                if hashlib.sha256(encoded.encode()).hexdigest() != cached["sha256"]:
                    raise ValueError("invalid registry cache digest")
                rows = cached["rows"]
            except Exception:
                rows = []
        return rows, {"status": "invalid", "reason": "registry_invalid",
                      "required": True, "using_last_known_good": bool(rows),
                      "error_type": type(exc).__name__}


def _component(result, name, status, reason=None, required=False):
    state = {"status": status, "reason": reason, "required": required}
    result.setdefault("components", {})[name] = state
    if status in ("invalid", "unavailable"):
        result["degraded"] = True
        result.setdefault("degraded_reason", name + ":" + (reason or status))
    return state


def _active_strategy() -> Dict:
    """当前 active strategy 的阈值覆盖(治理元数据 -> 判定, P0-3)。

    strategy registry 是治理层:同名同时只有一个 active;其阈值覆盖在此
    真正进入判定路径(本地模式经函数级参数传给规则实现,线程安全)。
    无 active / 文件缺失 -> 空覆盖(行为与接入前完全一致)。
    远程引擎模式:阈值由生产配置中心下发,本地 registry 是治理镜像 ——
    判定以引擎为准,这里只把版本号带进血缘。
    """
    from .runtime_bundle import current_bundle
    bundle = current_bundle()
    if bundle is not None:
        return bundle["strategy"]
    from .tools.strategy_registry import _load as _sload, _path
    rows, error = _read_registry(_sload, _path(), "strategy")
    actives = [s for s in rows if s.get("status") == "active"]
    if not actives:
        return {"registry_error": error} if error else {}
    # 不同名策略各自允许一个 active;判定只能有一套生效阈值 —— 取部署时间
    # 最新的 active 并显式标注歧义,不静默选第一个(顺序取决于文件写入序,
    # 语义上是随机的)。生产应由配置中心路由到单一策略,这里兜底确定性。
    actives.sort(key=lambda s: (s.get("deployed_at") or "",
                                s["strategy_name"], s["version"]))
    s = actives[-1]
    out = {
        "strategy_version": "%s %s" % (s["strategy_name"], s["version"]),
        "strategy_thresholds": s.get("thresholds") or {},
        "strategy_rules": list(s.get("rules") or []),
        "compute_contract": s.get("compute_contract"),
    }
    if error:
        out["registry_error"] = error
    if len(actives) > 1:
        out["strategy_ambiguity"] = (
            "存在 %d 个 active 策略,取部署时间最新的 %s;其余 %s"
            % (len(actives), out["strategy_version"],
               ", ".join("%s %s" % (x["strategy_name"], x["version"])
                         for x in actives[:-1])))
    return out


def _champion() -> Dict:
    """当前 champion 模型(唯一)。无则返回 {}。"""
    from .runtime_bundle import current_bundle
    bundle = current_bundle()
    if bundle is not None:
        return bundle["model"]
    from .tools.model_registry import _load as _mload, _path
    rows, error = _read_registry(_mload, _path(), "model")
    ch = [m for m in rows if m.get("status") == "champion"]
    result = dict(ch[0]) if ch else {}
    if error:
        result["registry_error"] = error
    return result


def _champion_snapshot() -> Dict:
    from .runtime_bundle import current_bundle
    # 签名包本身不可变,模型分又可能很大,不逐单复制。
    return _champion() if current_bundle() is not None else copy.deepcopy(_champion())


def _validate_score(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("invalid_score: expected numeric score")
    if not 0 <= value <= 1 or not math.isfinite(value):
        raise ValueError("invalid_score: expected finite score in [0,1]")
    return float(value)


def _model_score_local(uid: str):
    """本地模型分数(骨架模拟模型服务):data/model_scores.json {uid: score}。
    这是离线实验/影子阶段的注入点,接真实系统后由 FK_ENGINE_MODEL_URL
    的模型服务取代。文件缺失或 uid 无分 -> None(无模型信号)。"""
    from .tools.datasource import data_dir, _load_json  # 惰性
    try:
        data = _load_json(data_dir() / "model_scores.json")
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    s = data.get(uid)
    return _validate_score(s) if uid in data else None


def _model_score_remote(uid: str, event: Dict[str, Any]):
    """远程模型服务(FK_ENGINE_MODEL_URL):POST {"uid","event"} ->
    {"score": 0~1}。传输或校验失败向调用方抛出,由组件状态公开降级。"""
    url = os.environ.get(MODEL_URL_ENV)
    if not url:
        return None
    raw = _post_json(url, {"uid": uid, "event": event})
    if not isinstance(raw, dict):
        raise ValueError("invalid_score: model response must be object")
    return _validate_score(raw.get("score"))


def _apply_model_signal(result: Dict[str, Any], event: Dict[str, Any],
                        use_current_policy: bool = False,
                        strategy_thresholds: Dict = None, champion_snapshot=None) -> Dict:
    """R007 模型信号(P0-2):champion 模型真正进入判定路径。

    - 无 champion -> 判定不变(只可能随 champion 上线才生效);
    - 有 champion 无分数 -> 附 model_version 血缘,不命中(诚实:模型在
      观察位,没有分数的模型不存在拦截);
    - 分数 >= model_score_reject_threshold -> R007 reject;
      >= model_score_review_threshold -> R007 review(阈值在 policy 版本表,
      与规则阈值同级治理:默认 0.9/0.98 是"关着"的,生效要审批调低)。
    阈值口径与规则一致:use_current_policy=True 用当前,否则按事件 ts 回放
    当时版本 —— 否则回放历史事件时规则用历史阈值、模型用当前阈值,口径劈叉。
    命中后整表按 decision_combine 重合成(不能再按最重抬 action,
    否则 vote/sequential/weight 一碰到 champion 就被盖回 worst)。
    rule_count_evaluated 相应 +1(R007 是引擎级规则,不属 R001-R006
    的静态规则集)。"""
    ch = _champion() if champion_snapshot is None else champion_snapshot
    if ch.get("registry_error"):
        _component(result, "model_registry", "invalid", "registry_invalid", True)
        result["components"]["model_registry"].update(ch["registry_error"])
    if not ch.get("name"):
        _component(result, "model", "disabled", "no_champion", False)
        return result
    expected = "%s %s" % (ch["name"], ch["version"])
    result["expected_model_version"] = expected
    uid = event.get("uid", "")
    try:
        score, provenance = _bound_model_score(uid, event)
        if score is None:
            _component(result, "model", "unavailable", "missing_score", True)
            result["model_degraded"] = True
            result["model_signal"] = "champion configured but score missing"
            return result
    except Exception as exc:
        reason = ("invalid_score" if isinstance(exc, ValueError) else
                  "timeout" if isinstance(exc, TimeoutError) else "model_unavailable")
        _component(result, "model", "invalid" if isinstance(exc, ValueError) else "unavailable",
                   reason, True)
        result["model_degraded"] = True
        result["model_signal"] = reason
        return result
    if provenance != expected:
        _component(result, "model", "invalid", "model_version_unbound" if not provenance else "model_version_mismatch", True)
        result["model_degraded"] = True
        return result
    result["model_version"] = provenance
    _component(result, "model", "ok", required=True)
    result["model_score"] = score
    from .tools.policy import active_policy
    from .tools.rules import apply_combine, _hit
    p = active_policy(None if use_current_policy else event.get("ts"))
    # 策略覆盖同样作用于模型阈值(与规则阈值一套口径,不回放时覆盖为空)
    if use_current_policy and strategy_thresholds and not p.get("_overridden"):
        p.update(strategy_thresholds)
    if score >= p["model_score_reject_threshold"]:
        hit_action = "reject"
    elif score >= p["model_score_review_threshold"]:
        hit_action = "review"
    else:
        result["model_signal"] = "champion 风险分 %.3f 低于模型阈值,未命中" % score
        return result
    hits = result.setdefault("hits", [])
    _hit(hits, "R007", "champion 模型 %s 风险分 %.3f 达到 %s 阈值 %.2f"
         % (result["model_version"], score, hit_action, p[
            "model_score_reject_threshold" if hit_action == "reject"
            else "model_score_review_threshold"]), hit_action)
    apply_combine(result, p)
    result["rule_count_evaluated"] = (result.get("rule_count_evaluated") or 0) + 1
    result["model_signal"] = "R007 命中(模型分 %.3f)" % score
    return result


def _local_eval_unbudgeted(event: Dict[str, Any], use_current_policy: bool,
                strategy: Dict, champion_snapshot=None) -> Dict:
    """本地判定 + active strategy 覆盖 + 模型信号,一次打包。

    口径纪律:active strategy 阈值覆盖只在当前口径(use_current_policy=True)
    生效 —— 回放(False)要还原"当时生效的策略"(policy 版本表 as-of),当前
    active strategy 是"现在"的治理声明,把它叠到回放上会污染 reconcile 对账
    (历史决策当时并没有这套覆盖)。回放时只带 strategy_version 与说明,不应用。"""
    from .tools.rules import _local_rule_eval  # 惰性:防导入环
    overrides = (strategy.get("strategy_thresholds")
                 if use_current_policy and strategy else None)
    rules = (strategy.get("strategy_rules")
             if use_current_policy and strategy else None)
    r = _local_rule_eval(event, use_current_policy=use_current_policy,
                         threshold_overrides=overrides,
                         enabled_rules=rules or None)
    if strategy.get("registry_error"):
        _component(r, "strategy_registry", "invalid", "registry_invalid", True)
        r["components"]["strategy_registry"].update(strategy["registry_error"])
    if strategy.get("strategy_version"):
        r["strategy_version"] = strategy["strategy_version"]
        if use_current_policy:
            r["strategy_thresholds"] = strategy["strategy_thresholds"]
            if rules:
                r["strategy_rules"] = rules
        else:
            r["strategy_note"] = ("回放口径:active strategy 阈值覆盖未应用,"
                                  "判定来自 policy 版本表(as-of)")
        if strategy.get("strategy_ambiguity"):
            r["strategy_ambiguity"] = strategy["strategy_ambiguity"]
    return _apply_model_signal(r, event, use_current_policy=use_current_policy,
                               strategy_thresholds=strategy.get("strategy_thresholds"),
                               champion_snapshot=champion_snapshot)


def _local_eval(event, use_current_policy, strategy, champion_snapshot=None):
    from .compute_budget import feature_budget, ComputeBudgetExceeded, fallback_result
    try:
        with feature_budget(strategy.get('compute_contract')):
            return _local_eval_unbudgeted(event, use_current_policy, strategy, champion_snapshot)
    except ComputeBudgetExceeded as exc:
        return fallback_result(event, exc)


def _expected_metadata(result, strategy, champion_snapshot=None):
    if strategy.get("strategy_version"):
        result["expected_strategy_version"] = strategy["strategy_version"]
    if strategy.get("registry_error"):
        _component(result, "strategy_registry", "invalid", "registry_invalid", False)
    ch = _champion() if champion_snapshot is None else champion_snapshot
    if ch.get("name"):
        result["expected_model_version"] = "%s %s" % (ch["name"], ch["version"])
    if ch.get("registry_error"):
        _component(result, "model_registry", "invalid", "registry_invalid", False)


def _evaluate_event(event: Dict[str, Any],
                   use_current_policy: bool = False) -> Dict[str, Any]:
    """判定的唯一入口。返回结构与本地 rule_eval 兼容,附 source 字段
    (local_rules / remote_engine / local_rules_fallback)供溯源;
    P0-2/P0-3 起,本地判定自动携带 active strategy 覆盖与 champion
    模型信号(R007,见 _apply_model_signal)。"""
    strategy = _active_strategy()
    champion_snapshot = _champion_snapshot()
    if _overridden():
        r = _local_eval(event, use_current_policy, strategy, champion_snapshot)
        r["source"] = "local_rules"
        r["source_note"] = ("what-if 覆盖生效,强制本地模拟"
                            "(覆盖参数是本地模拟概念,生产 dry-run 不接收)")
        return annotate_decision(r)
    url = os.environ.get(DRYRUN_URL_ENV)
    if not url:
        r = _local_eval(event, use_current_policy, strategy, champion_snapshot)
        r["source"] = "local_rules"
        return annotate_decision(r)
    circuit_key = (url, "online")
    lease = _circuit_acquire(circuit_key)
    if lease is None:
        r = _local_eval(event, use_current_policy, strategy, champion_snapshot)
        r["source"] = "local_rules_fallback"
        r["degraded"] = True
        r["circuit_open"] = True
        r["degraded_reason"] = "circuit_open"
        r["engine_error"] = "circuit_open: 远程连续失败,冷却期内不打引擎"
        return annotate_decision(r)
    try:
        payload = {
            "event": event,
            "use_current_policy": bool(use_current_policy),
        }
        if strategy.get("strategy_version"):
            payload["strategy_version"] = strategy["strategy_version"]
        r = _map_remote(_post_json(url, payload))
        _expected_metadata(r, strategy, champion_snapshot)
        _circuit_on_success(circuit_key, lease)
        return annotate_decision(r)
    except Exception as e:  # noqa: BLE001
        # 显式降级:结果必须带 degraded/engine_error,让结论可被审计到
        _circuit_on_failure(circuit_key, lease)
        r = _local_eval(event, use_current_policy, strategy, champion_snapshot)
        r["source"] = "local_rules_fallback"
        r["degraded"] = True
        r["engine_error"] = "%s: %s" % (type(e).__name__, e)
        with _circuit_lock:
            opened = _circuit_state(circuit_key)["state"] == "open"
        if opened:
            r["circuit_open"] = True
            r["degraded_reason"] = "circuit_open"
        return annotate_decision(r)


def _local_batch(events, use_current_policy, strategy, champion_snapshot):
    """逐条本地判定。历史只读取和索引一次,全部事件看同一份快照。"""
    import uuid
    from .compute_budget import ComputeBudgetExceeded, fallback_result, replay_input
    from .tools.datasource import event_snapshot, load_events, warm_rule_tables
    from .tools.featurelib import warm_event_index
    contract = strategy.get("compute_contract")
    warm_rule_tables()
    try:
        with replay_input(contract):
            rows = load_events()
    except ComputeBudgetExceeded as exc:
        return [fallback_result(ev, exc) for ev in events]
    with event_snapshot(rows, ("replay", uuid.uuid4().hex)):
        with replay_input(contract):
            warm_event_index()
        return [_local_eval(ev, use_current_policy, strategy, champion_snapshot) for ev in events]


def _evaluate_batch(events: List[Dict[str, Any]],
                   use_current_policy: bool = False) -> List[Dict[str, Any]]:
    """批量判定:全量工具(backtest/scan 的 account_verdicts)在远程模式下
    的唯一形态 —— 一次 POST 覆盖全部事件,顺序与请求对齐。覆盖生效/未配置
    引擎时逐条走本地;远程失败逐条显式降级(degraded,不静默)。
    本地逐条同样携带 active strategy 覆盖与 champion 模型信号。"""
    if not events:
        return []
    strategy = _active_strategy()
    champion_snapshot = _champion_snapshot()
    if _overridden() or not os.environ.get(DRYRUN_URL_ENV):
        out = []
        for r in _local_batch(events, use_current_policy, strategy, champion_snapshot):
            r["source"] = "local_rules"
            out.append(annotate_decision(r))
        return out
    circuit_key = (os.environ[DRYRUN_URL_ENV], "batch")
    lease = _circuit_acquire(circuit_key)
    if lease is None:
        out = []
        for r in _local_batch(events, use_current_policy, strategy, champion_snapshot):
            r.update({"source": "local_rules_fallback", "degraded": True,
                      "circuit_open": True, "degraded_reason": "circuit_open",
                      "engine_error": "circuit_open: 远程连续失败,冷却期内不打引擎"})
            out.append(annotate_decision(r))
        return out
    try:
        payload = {
            "events": events,
            "use_current_policy": bool(use_current_policy),
        }
        if strategy.get("strategy_version"):
            payload["strategy_version"] = strategy["strategy_version"]
        raw = _post_json(os.environ[DRYRUN_URL_ENV], payload)
        decisions = raw.get("decisions")
        if not isinstance(decisions, list) or len(decisions) != len(events):
            raise ValueError("批量 dry-run 返回与请求不齐(期望 %d 条,得 %r)"
                             % (len(events), type(decisions).__name__))
        out = [_map_remote(d) for d in decisions]
        for r in out:
            _expected_metadata(r, strategy, champion_snapshot)
            annotate_decision(r)
        _circuit_on_success(circuit_key, lease)
        return out
    except Exception as e:  # noqa: BLE001
        _circuit_on_failure(circuit_key, lease)
        out = []
        with _circuit_lock:
            opened = _circuit_state(circuit_key)["state"] == "open"
        for r in _local_batch(events, use_current_policy, strategy, champion_snapshot):
            r.update({"source": "local_rules_fallback", "degraded": True,
                      "engine_error": "%s: %s" % (type(e).__name__, e)})
            if opened:
                r["circuit_open"] = True
                r["degraded_reason"] = "circuit_open"
            out.append(annotate_decision(r))
        return out


def engine_status() -> Dict[str, Any]:
    """当前判定通道:远程 dry-run 还是本地实现。agent 下结论前应先知道
    自己的判定来自哪里(唯一引擎纪律,见 system.md)。"""
    url = os.environ.get(DRYRUN_URL_ENV)
    with _circuit_lock:
        state = dict(_circuit_state((url, "online") if url else None))
    circuit = {
        "state": state["state"],
        "failures": state["failures"],
        "threshold": _circuit_threshold(),
        "cooldown_s": _circuit_cooldown(),
    }
    if not url:
        return {
            "mode": "local_rules",
            "circuit": circuit,
            "note": ("未配置 FK_ENGINE_DRYRUN_URL:判定来自本地 R001-R006 实现"
                     "(骨架替身/降级备份)。接真实系统后配置生产引擎 dry-run "
                     "端点,本地实现自动降级为备份。"),
        }
    return {
        "mode": "remote_engine",
        "url": url.split("?")[0],  # 不把 query 里的凭据带进结论
        "circuit": circuit,
        "note": ("远程 dry-run 优先;调用失败自动降级本地并带 degraded/"
                 "engine_error 标记,连续失败触发粘滞熔断(冷却期内不打引擎)。"),
    }


def _bound_model_score(uid, event):
    if os.environ.get(MODEL_URL_ENV):
        raw = _post_json(os.environ[MODEL_URL_ENV], {"uid": uid, "event": event})
        if not isinstance(raw, dict):
            raise ValueError("invalid_score")
        return _validate_score(raw.get("score")), raw.get("model_version")
    from .runtime_bundle import current_bundle
    bundle = current_bundle()
    if bundle is not None:
        record = bundle["model"].get("scores", {}).get(uid)
    else:
        from .tools.datasource import data_dir, _load_json
        try:
            record = _load_json(data_dir() / "model_scores.json").get(uid)
        except (OSError, ValueError, AttributeError):
            record = None
    if isinstance(record, dict):
        return _validate_score(record.get("score")), record.get("model_version")
    if bundle is not None:
        return (_validate_score(record) if record is not None else None), None
    return _model_score_local(uid), None


def simulate_local(event, use_current_policy=False):
    """只跑本地模拟器。对账要拿它去比生产判定,不能再去问生产引擎。"""
    from .runtime_bundle import request_bundle
    with request_bundle():
        return annotate_decision(_local_eval(event, use_current_policy, _active_strategy(),
                                             _champion_snapshot()))


def evaluate_event(event, use_current_policy=False):
    from .runtime_bundle import request_bundle
    with request_bundle():
        return _evaluate_event(event, use_current_policy)


def evaluate_batch(events, use_current_policy=False):
    from .runtime_bundle import request_bundle
    with request_bundle():
        return _evaluate_batch(events, use_current_policy)
