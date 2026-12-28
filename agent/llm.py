# -*- coding: utf-8 -*-
"""DeepSeek API 客户端封装(OpenAI 兼容协议)。

api_key 读取优先级:环境变量 DEEPSEEK_API_KEY > config.yaml 里的 api_key。
建议只用环境变量,避免 key 落盘进 git。
"""
import contextvars
import ipaddress
import json
import os
import random
import threading
import time
from datetime import timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import urlparse

import yaml
from openai import APIConnectionError, APIStatusError, APITimeoutError, OpenAI
from openai.types.chat import ChatCompletion

ROOT = Path(__file__).resolve().parent.parent


def _resolved_base_url(cfg):
    base_url = cfg.get("base_url", "https://api.deepseek.com").rstrip("/")
    # strict beta 只是 DeepSeek 公网端点的约定;不能因 strict_mode
    # 把用户配置的私有 OpenAI-compatible 端点悄悄改成公网。
    if cfg.get("strict_mode") and urlparse(base_url).hostname == "api.deepseek.com":
        return "https://api.deepseek.com/beta"
    return base_url


def agent_completion_options(cfg):
    # DeepSeek 默认开启思考，带工具的多轮请求要求回传思考内容。
    # Agent 历史和可重放账本都不保留这部分内容。
    if urlparse(_resolved_base_url(cfg)).hostname == "api.deepseek.com":
        return {"extra_body": {"thinking": {"type": "disabled"}}}
    return {}


def _private_endpoint(url):
    host = (urlparse(url).hostname or "").lower()
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def load_config():
    with open(ROOT / "config.yaml", "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    cfg["api_key"] = os.environ.get("DEEPSEEK_API_KEY", cfg.get("api_key", ""))
    if not cfg["api_key"]:
        raise RuntimeError("未配置 API key:请 export DEEPSEEK_API_KEY=sk-... 或写入 config.yaml")
    from .privacy import privacy_enabled
    endpoint = _resolved_base_url(cfg)
    if (not privacy_enabled() and not _private_endpoint(endpoint)
            and os.environ.get("FK_ALLOW_INSECURE_LLM") != "1"):
        raise RuntimeError(
            "拒绝启动:公网 LLM 端点必须开启脱敏;"
            "请移除 FK_PRIVACY=0,或仅在受控测试中同时设置 "
            "FK_ALLOW_INSECURE_LLM=1")
    return cfg


def make_client(cfg):
    base_url = _resolved_base_url(cfg)
    # 生产加固:裸调 OpenAI SDK 一次超时/网络抖动就会挂掉整个值班流程,
    # 超时与重试次数从 config 读、带兜底,不做硬编码。
    timeout = float(cfg.get("timeout", 60))
    if timeout <= 0:
        timeout = 60.0
    max_retries = int(cfg.get("max_retries", 3))
    if max_retries < 0:
        max_retries = 3
    return OpenAI(
        api_key=cfg["api_key"],
        base_url=base_url,
        timeout=timeout,
        max_retries=max_retries,
    )


class ModelWaitExceeded(TimeoutError):
    """包含重试在内的总等待时间用完。"""


def max_total_wait(cfg):
    """一次模型调用(含重试)的总等待上限;至少容得下一次完整请求。"""
    wait = float(cfg.get("max_total_wait", 120))
    return max(wait if wait > 0 else 120.0, float(cfg.get("timeout", 60)))


def _run_with_deadline(call, seconds):
    # SDK 的超时只限制两次收到数据的间隔,服务端持续发保活空行时不会触发,所以在外层计时。
    outcome = {}
    abandoned = threading.Event()

    def run():
        try:
            outcome["value"] = call(abandoned)
        except BaseException as exc:  # noqa: BLE001 交回调用线程抛出
            outcome["error"] = exc

    worker = threading.Thread(target=contextvars.copy_context().run, args=(run,),
                              name="model-call", daemon=True)
    worker.start()
    worker.join(seconds)
    if "error" in outcome:
        raise outcome["error"]
    if "value" not in outcome:
        abandoned.set()
        raise ModelWaitExceeded("模型在 %d 秒内没有返回" % round(seconds))
    return outcome["value"]


def _request_once(client, request, abandoned):
    """边收边查 abandoned:没人等了就关掉连接,不让线程和连接一直占着。"""
    body = bytearray()
    try:
        with client.chat.completions.with_streaming_response.create(**request) as response:
            for chunk in response.iter_bytes():
                if abandoned.is_set():
                    raise ModelWaitExceeded("已放弃等待")
                body += chunk
    except Exception as exc:
        # 收正文(含错误响应的正文)时 SDK 不转换底层 HTTP 库的异常;该库因 SDK 版本而异,按类名认。
        names = {cls.__name__ for cls in type(exc).__mro__}
        if "RequestError" not in names:
            raise
        if "TimeoutException" in names:
            raise APITimeoutError(request=exc.request) from exc
        raise APIConnectionError(request=exc.request) from exc
    return ChatCompletion.construct(**json.loads(body))


def _retry_after(exc):
    """服务端要求的等待秒数;Retry-After 可以是秒数,也可以是 HTTP 日期。"""
    response = getattr(exc, "response", None)
    value = response.headers.get("retry-after") if response is not None else None
    if not value:
        return 0.0
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:  # asctime 写法不带时区,HTTP 规定按 UTC
            date = date.replace(tzinfo=timezone.utc)
        return max(0.0, date.timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _transient(exc):
    if isinstance(exc, APIStatusError):
        return exc.status_code in (408, 409, 429) or exc.status_code >= 500
    return isinstance(exc, APIConnectionError)


def call_model(client, request, *, max_wait=120.0, on_notice=None):
    """发送一次对话请求。临时故障按 client.max_retries 重试并提示,总等待不超过 max_wait 秒。"""
    if not isinstance(client, OpenAI):
        return client.chat.completions.create(**request)
    retries = client.max_retries
    single = client.with_options(max_retries=0)
    deadline = time.monotonic() + max_wait
    for attempt in range(retries + 1):
        try:
            return _run_with_deadline(
                lambda abandoned: _request_once(single, request, abandoned), max(0.0, deadline - time.monotonic()))
        except (APIStatusError, APIConnectionError) as exc:
            delay = max(_retry_after(exc), min(0.5 * 2 ** attempt, 8.0) * random.uniform(0.75, 1))
            if attempt >= retries or not _transient(exc) or time.monotonic() + delay >= deadline:
                raise
            if on_notice:
                on_notice("%s,%.1f 秒后重试(第 %d/%d 次)" % (
                    _model_error_reason(exc)[0], delay, attempt + 1, retries))
        time.sleep(delay)


def _model_error_reason(exc):
    """返回 (原因, 怎么办)。"""
    if isinstance(exc, (ModelWaitExceeded, APITimeoutError)):
        return "模型响应超时", "请稍后再问;经常超时可调大 config.yaml 的 timeout 和 max_total_wait"
    if isinstance(exc, APIConnectionError):
        return "连不上模型服务", "请检查网络和 config.yaml 的 base_url"
    if not isinstance(exc, APIStatusError):
        return None
    code = exc.status_code
    known = {
        401: ("API key 无效", "请检查环境变量 DEEPSEEK_API_KEY"),
        402: ("模型账户余额不足", "请充值后再问"),
        403: ("当前 API key 没有权限", "请检查账户权限"),
        404: ("模型或接口地址不存在", "请检查 config.yaml 的 model 和 base_url"),
        429: ("请求太频繁,被模型服务限流", "请等一会儿再问"),
    }
    if code in known:
        return known[code]
    if code >= 500:
        return "模型服务出错(HTTP %d)" % code, "请稍后再问"
    return "模型服务拒绝了请求(HTTP %d)" % code, "详情:%s" % exc


def explain_model_error(exc):
    """把模型接口异常说成人能照着做的中文;不是模型接口异常时返回 None。"""
    reason = _model_error_reason(exc)
    return "%s。%s。" % reason if reason else None
