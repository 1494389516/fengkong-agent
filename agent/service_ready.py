"""决策服务就绪检查:凭证、在线库和策略包是否都能支撑一次判定。"""
import logging
import threading
import time
from contextlib import nullcontext
from pathlib import Path

logger = logging.getLogger(__name__)

CACHE_SECONDS = 2.0  # 接口匿名,结果短暂共用,避免被用来反复打数据库
_lock = threading.Lock()
_cached = None  # (过期时刻, 结果)


def _contexts():
    """每个租户/应用取一个未过期身份;未启用租户凭证时为 None。"""
    from .tenancy import AuthContext, registry
    rows = registry()
    if not rows:
        return None
    now, found = time.time(), {}
    for row in rows.values():
        if row["expires_at"] > now:
            found.setdefault((row["tenant"], row["app"]), AuthContext(
                row["principal"], row["tenant"], row["app"], str(Path(row["data_dir"]).resolve()),
                row["source_kind"], tuple(row["permissions"]), row["expires_at"], dict(row)))
    return list(found.values())


def _database():
    from .tools.online_store import connect
    db = connect()
    try:
        db.execute("SELECT 1").fetchone()
    finally:
        db.close()
    return "ok"


def _runtime_bundle():
    from .runtime_bundle import _load
    return "last_known_good" if _load()[1] else "ok"


def _check():
    checks = {"credentials": "ok", "database": "ok", "runtime_bundle": "ok"}
    try:
        contexts = _contexts()
    except (ValueError, OSError):
        logger.exception("就绪检查失败: credentials")
        return {"credentials": "failed"}
    if contexts == []:
        return {"credentials": "expired"}
    from .tenancy import data_context
    for context in contexts or [None]:
        for name, probe in (("database", _database), ("runtime_bundle", _runtime_bundle)):
            if checks[name] == "failed":
                continue
            try:
                with data_context(context) if context else nullcontext():
                    state = probe()
            except Exception:  # noqa: BLE001 — 原因只进日志,不对匿名调用方暴露
                logger.exception("就绪检查失败: %s", name)
                state = "failed"
            if state != "ok":
                checks[name] = state
    return checks


def readiness():
    """返回 (是否就绪, 各项状态)。"""
    global _cached
    with _lock:
        if _cached is None or _cached[0] <= time.monotonic():
            checks = _check()
            _cached = (time.monotonic() + CACHE_SECONDS, checks)
        checks = dict(_cached[1])
    return not {"failed", "expired"} & set(checks.values()), checks
