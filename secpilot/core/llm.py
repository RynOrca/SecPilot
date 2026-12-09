"""统一 LLM / 联网检索工具入口。

替代原 llm_models/all_llm.py：base_url、model、key 全部来自配置，不再写死中转站。
实例延迟构建并缓存，import 本模块不会触发网络或密钥校验。
"""

from __future__ import annotations

import uuid
from functools import lru_cache
from typing import Any

from core.config import get_settings
from utils.log_utils import log

# OpenCode Go 要求每个会话携带稳定的 x-opencode-session 头用于路由/缓存优化，
# 并要求自定义 User-Agent（不能是通用 SDK 名）。
# 会话 id 落盘复用：进程内只生成一次，且跨重启保持不变，让中转侧按会话暖化的
# KVCache 不因每次重启评测而整体失效（旧版每次 import 都 uuid4 → 每次冷启动）。
_OPENCODE_SESSION_ID: str | None = None


def _opencode_session_id() -> str:
    """稳定会话 id：优先读盘复用，缺失才生成并写回；任何异常退回进程内随机。"""
    global _OPENCODE_SESSION_ID
    if _OPENCODE_SESSION_ID:
        return _OPENCODE_SESSION_ID
    try:
        path = get_settings().data_dir / "opencode_session.id"
        if path.exists():
            cached = path.read_text(encoding="utf-8").strip()
            if cached:
                _OPENCODE_SESSION_ID = cached
                return cached
        fresh = uuid.uuid4().hex
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(fresh, encoding="utf-8")
        _OPENCODE_SESSION_ID = fresh
        return fresh
    except Exception:  # noqa: BLE001 - 会话头只是优化项，落盘失败不能阻断 LLM
        _OPENCODE_SESSION_ID = uuid.uuid4().hex
        return _OPENCODE_SESSION_ID


@lru_cache(maxsize=1)
def get_llm() -> Any:
    from langchain_openai import ChatOpenAI

    settings = get_settings()
    if not settings.llm_api_key_value:
        raise RuntimeError("未配置 LLM_API_KEY，请在 .env 中填写（参考 .env.example）")

    kwargs: dict[str, Any] = {
        "model": settings.llm_model,
        "temperature": settings.llm_temperature,
        "api_key": settings.llm_api_key_value,
        "timeout": settings.llm_timeout,
        "max_retries": settings.llm_max_retries,
        # 流式生成也要拿到 usage（含缓存命中），否则 KVCache 日志在 stream 模式下为空。
        "stream_usage": True,
    }
    if settings.llm_base_url:
        kwargs["base_url"] = settings.llm_base_url

    # OpenCode Go 端点要求会话头与自定义 UA，否则 400 MissingSessionID。
    if "opencode" in (settings.llm_base_url or ""):
        kwargs["default_headers"] = {
            "x-opencode-session": _opencode_session_id(),
            "User-Agent": "secpilot-rag/1.0",
        }
        # 推理模型默认走长思考链，延迟高且费额度；事实抽取用 low 即可。
        if settings.llm_reasoning_effort:
            kwargs["reasoning_effort"] = settings.llm_reasoning_effort

    log.info(
        "LLM: model={} base_url={} temperature={}",
        settings.llm_model,
        settings.llm_base_url or "官方默认",
        settings.llm_temperature,
    )
    return ChatOpenAI(**kwargs)


@lru_cache(maxsize=1)
def get_web_search_tool() -> Any:
    from langchain_community.tools import TavilySearchResults
    from langchain_community.utilities.tavily_search import TavilySearchAPIWrapper

    settings = get_settings()
    if not settings.tavily_api_key_value:
        raise RuntimeError("WEB_SEARCH_ENABLED=true 时必须配置 TAVILY_API_KEY，或显式关闭 WEB_SEARCH_ENABLED")

    wrapper = TavilySearchAPIWrapper(tavily_api_key=settings.tavily_api_key)
    log.info("WebSearch: tavily max_results={}", settings.web_search_max_results)
    return TavilySearchResults(api_wrapper=wrapper, max_results=settings.web_search_max_results)


def log_llm_cache_usage(message: Any, node: str = "llm") -> None:
    """打印本次调用的 KVCache 命中情况（只读 usage，绝不影响生成结果）。

    兼容三类返回口径：
    - LangChain 标准 ``usage_metadata.input_token_details.cache_read``；
    - DeepSeek 原生 ``prompt_cache_hit_tokens`` / ``prompt_cache_miss_tokens``；
    - OpenAI 兼容 ``prompt_tokens_details.cached_tokens``。
    命中率 = 命中输入 token / 总输入 token，用于验证前缀稳定化改造的效果。
    """
    try:
        usage = getattr(message, "usage_metadata", None) or {}
        details = usage.get("input_token_details") or {}
        cache_read = int(details.get("cache_read") or 0)
        input_tokens = int(usage.get("input_tokens") or 0)

        meta = getattr(message, "response_metadata", None) or {}
        raw = meta.get("usage") or meta.get("token_usage") or {}
        if isinstance(raw, dict):
            hit = raw.get("prompt_cache_hit_tokens")
            miss = raw.get("prompt_cache_miss_tokens")
            if hit is not None:
                cache_read = int(hit or 0)
                input_tokens = cache_read + int(miss or 0)
            else:
                ptd = raw.get("prompt_tokens_details") or {}
                if isinstance(ptd, dict) and ptd.get("cached_tokens") is not None:
                    cache_read = int(ptd.get("cached_tokens") or 0)
                    input_tokens = int(raw.get("prompt_tokens") or input_tokens)

        rate = (cache_read / input_tokens * 100.0) if input_tokens else 0.0
        log.info(
            "KVCache[{}] 命中 {}/{} 输入 token（{:.1f}%）",
            node, cache_read, input_tokens, rate,
        )
    except Exception:  # noqa: BLE001 - 观测日志失败不能影响主流程
        pass


