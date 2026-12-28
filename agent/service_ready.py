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
    """返回 (凭证状态, 每个租户/应用的一个未过期身份)。

    某项权限在所有租户都没有有效凭证时为 expired;只有部分租户缺时为 partly_expired,
    服务仍可用,不因一个租户把其他租户也判为未就绪。
    """
    from .tenancy import AuthContext, registry
    rows = registry()
    if not rows:
        return "ok", [None]
    now, found, wanted, valid = time.time(), {}, set(), set()
    for row in rows.values():
        grants = {(row["tenant"], row["app"], name) for name in row["permissions"]}
        wanted |= grants
        if row["expires_at"] > now:
            valid |= grants
            found.setdefault((row["tenant"], row["app"]), AuthContext(
                row["principal"], row["tenant"], row["app"], str(Path(row["data_dir"]).resolve()),
                row["source_kind"], tuple(row["permissions"]), row["expires_at"], dict(row)))
    if not found or {name for *_, name in wanted} - {name for *_, name in valid}:
        return "expired", []
    return "partly_expired" if wanted - valid else "ok", list(found.values())


def _database():
    from .storage import postgres
    from .tools.online_store import connect
    db = connect()
    try:
        if postgres(db):
            if db.execute("SELECT current_setting('transaction_read_only')").fetchone()[0] == "on":
                raise RuntimeError("PostgreSQL 处于只读状态,无法写入判定")
        else:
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
        checks["credentials"], contexts = _contexts()
    except (ValueError, OSError):
        logger.exception("就绪检查失败: credentials")
        return {"credentials": "failed"}
    if checks["credentials"] == "expired":
        return {"credentials": "expired"}
    from .tenancy import data_context
    for context in contexts:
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
