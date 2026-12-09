"""rag-core MCP 客户端：主项目与检索层之间唯一的通道。

只调用 ``get_cve`` / ``search_vulns`` / ``correlate_chain`` / ``prioritize``
四个工具，不 import ``core.vectorstore``，不直连 Milvus。

每次调用建立一个 Streamable HTTP 会话。当前一次问答只调一次工具，
握手成本（~50ms）可以接受；后续要压延迟再把 client 做成单例/连接池。
"""

from __future__ import annotations

import asyncio
import json
from contextlib import AsyncExitStack
from typing import Any

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from core.config import get_settings
from utils.log_utils import log


class RagMcpError(RuntimeError):
    """MCP 传输层失败（连接、超时、返回非 JSON）。业务错误不走这个异常。"""


class RagMcpClient:
    def __init__(self, url: str | None = None, timeout: float | None = None) -> None:
        settings = get_settings()
        self.url = url or settings.mcp_url
        self.timeout = timeout or settings.mcp_timeout

    async def call(self, name: str, arguments: dict[str, Any]) -> Any:
        """调用一个 MCP 工具并返回解析后的 JSON。

        业务错误（返回体里带 ``error.code``）原样返回给调用方，
        由检索节点转成 Document；只有传输/解析失败才抛 :class:`RagMcpError`。
        """
        log.info("MCP call: {} {} -> {}", name, arguments, self.url)
        try:
            async with AsyncExitStack() as stack:
                streams = await stack.enter_async_context(
                    streamable_http_client(self.url)
                )
                read, write = streams[0], streams[1]
                session = await stack.enter_async_context(ClientSession(read, write))
                await asyncio.wait_for(session.initialize(), timeout=self.timeout)
                result = await asyncio.wait_for(
                    session.call_tool(name, arguments),
                    timeout=self.timeout,
                )
        except asyncio.TimeoutError as exc:
            raise RagMcpError(f"{name} 超时（>{self.timeout}s）") from exc
        except RagMcpError:
            raise
        except Exception as exc:  # noqa: BLE001 - 统一转成可读的传输错误
            raise RagMcpError(f"{name} 传输失败: {type(exc).__name__}: {exc}") from exc

        is_error = bool(getattr(result, "is_error", getattr(result, "isError", False)))
        text = "\n".join(
            str(getattr(block, "text", "") or "")
            for block in (result.content or [])
            if getattr(block, "text", "")
        ).strip()
        if not text:
            raise RagMcpError(f"{name} 返回空内容（is_error={is_error}）")

        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise RagMcpError(f"{name} 返回非 JSON: {text[:200]}") from exc

        if is_error and not (isinstance(payload, dict) and "error" in payload):
            raise RagMcpError(f"{name} 工具异常: {json.dumps(payload, ensure_ascii=False)[:200]}")
        return payload
