"""图编译 + checkpointer。

拓扑（P0 修复后）：

    START -> route_question -> (retrieve | agentic_retrieve | web_search)
    retrieve -> grade_documents -> (generate | transform_query | web_search)
    agentic_retrieve -> generate
    web_search -> generate
    generate -> validate_citations -> (END | generate | degrade)
    transform_query -> retrieve
    degrade -> END

- ``generate`` 只有在引用/编号校验通过、或刚完成一次重试后才回到自己；
  重试预算由 ``MAX_HALLUCINATION_RETRIES`` 控制，耗尽后走 ``degrade``，不会死循环。
- ``recursion_limit=25`` 作为最后防线。
- 默认 SqliteSaver（``data/checkpointer.db``），chat_id 作为 thread_id。
"""

from __future__ import annotations

import sqlite3
import time
from datetime import datetime
from functools import lru_cache
from typing import Any, Callable

from langgraph.checkpoint.memory import MemorySaver
from langgraph.constants import END, START
from langgraph.graph import StateGraph

from core.config import get_settings
from graph.nodes.agentic import agentic_retrieve
from graph.nodes.degrade import degrade
from graph.nodes.generate import generate
from graph.nodes.grade_documents import decide_to_generate, grade_documents
from graph.nodes.retrieve import retrieve
from graph.nodes.route import route_next, route_question
from graph.nodes.transform_query import transform_query
from graph.nodes.validate_citations import citation_gate, validate_citations
from graph.nodes.web_search import web_search
from graph.state import GraphState
from utils.log_utils import log

NODE_NAMES: frozenset[str] = frozenset(
    {
        # 注意：节点名不能与 GraphState 的字段同名。langgraph>=0.3 会在
        # add_node 时直接抛 "'route' is already being used as a state key"，
        # 所以路由节点叫 route_question，state 字段仍叫 route。
        "route_question",
        "retrieve",
        "agentic_retrieve",
        "web_search",
        "grade_documents",
        "generate",
        "transform_query",
        "validate_citations",
        "degrade",
    }
)

_sqlite_connection: sqlite3.Connection | None = None


def _timed_node(name: str, fn: Callable[[GraphState], dict[str, Any]]) -> Callable[[GraphState], dict[str, Any]]:
    """给每个节点输出追加 started_at / elapsed_ms，并写入可追加的 state。"""
    def wrapped(state: GraphState) -> dict[str, Any]:
        started_at = datetime.now().astimezone().isoformat(timespec="milliseconds")
        started = time.perf_counter()
        result = fn(state)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        return {
            **result,
            "node_timings": [
                {
                    "node": name,
                    "started_at": started_at,
                    "ended_at": datetime.now().astimezone().isoformat(timespec="milliseconds"),
                    "elapsed_ms": elapsed_ms,
                }
            ],
        }

    return wrapped


def build_checkpointer() -> Any:
    """按配置构建 checkpointer；默认 sqlite 落盘，支持多轮追问跨进程恢复。"""
    global _sqlite_connection

    settings = get_settings()
    if settings.checkpointer_backend == "memory":
        log.info("Checkpointer: MemorySaver")
        return MemorySaver()

    try:
        from langgraph.checkpoint.sqlite import SqliteSaver
    except ImportError as exc:
        raise RuntimeError(
            "CHECKPOINTER_BACKEND=sqlite 需要安装 langgraph-checkpoint-sqlite："
            "pip install langgraph-checkpoint-sqlite"
        ) from exc

    settings.ensure_dirs()
    _sqlite_connection = sqlite3.connect(
        str(settings.checkpoint_db_path),
        check_same_thread=False,
    )
    log.info("Checkpointer: SqliteSaver -> {}", settings.checkpoint_db_path)
    return SqliteSaver(_sqlite_connection)


def build_graph(checkpointer: Any | None = None):
    workflow = StateGraph(GraphState)

    workflow.add_node("route_question", _timed_node("route_question", route_question))
    workflow.add_node("retrieve", _timed_node("retrieve", retrieve))
    workflow.add_node("agentic_retrieve", _timed_node("agentic_retrieve", agentic_retrieve))
    workflow.add_node("web_search", _timed_node("web_search", web_search))
    workflow.add_node("grade_documents", _timed_node("grade_documents", grade_documents))
    workflow.add_node("generate", _timed_node("generate", generate))
    workflow.add_node("validate_citations", _timed_node("validate_citations", validate_citations))
    workflow.add_node("degrade", _timed_node("degrade", degrade))
    workflow.add_node("transform_query", _timed_node("transform_query", transform_query))

    workflow.add_edge(START, "route_question")
    workflow.add_conditional_edges(
        "route_question",
        route_next,
        {
            "retrieve": "retrieve",
            "agentic_retrieve": "agentic_retrieve",
            "web_search": "web_search",
        },
    )

    workflow.add_edge("retrieve", "grade_documents")
    workflow.add_conditional_edges(
        "grade_documents",
        decide_to_generate,
        {
            "transform_query": "transform_query",
            "web_search": "web_search",
            "generate": "generate",
        },
    )
    workflow.add_edge("agentic_retrieve", "generate")
    workflow.add_edge("web_search", "generate")

    workflow.add_edge("generate", "validate_citations")
    workflow.add_conditional_edges(
        "validate_citations",
        citation_gate,
        {
            "valid": END,
            "retry": "generate",
            "degrade": "degrade",
        },
    )
    workflow.add_edge("transform_query", "retrieve")
    workflow.add_edge("degrade", END)

    compiled = workflow.compile(checkpointer=checkpointer or build_checkpointer())
    log.info("LangGraph 编译完成，节点: {}", sorted(NODE_NAMES))
    return compiled


@lru_cache(maxsize=1)
def get_graph():
    return build_graph()




def invocation_config(chat_id: str) -> dict[str, Any]:
    """统一执行配置：thread_id 做会话隔离，recursion_limit 兜底防跑飞。"""
    settings = get_settings()
    if not chat_id:
        raise ValueError("chat_id 不能为空")
    return {
        "configurable": {"thread_id": chat_id},
        "recursion_limit": settings.recursion_limit,
    }
