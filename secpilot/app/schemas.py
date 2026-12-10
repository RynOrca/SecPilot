"""API 请求 / 响应模型（同时也是 SSE 事件的 payload 契约）。"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

EventType = Literal[
    "node_start", "node_end", "tool_call", "token", "citation", "done", "error",
    "heartbeat", "generation_attempt",
]


class ChatRequest(BaseModel):
    """POST /chat/stream 请求体。"""

    model_config = ConfigDict(str_strip_whitespace=True)

    chat_id: str = Field(
        min_length=1,
        max_length=128,
        description="会话 ID，用作 LangGraph thread_id，同一 ID 共享多轮上下文",
    )
    query: str = Field(min_length=1, max_length=2000, description="用户问题")


class NodeStartPayload(BaseModel):
    node: str
    seq: int
    started_at: str = ""


class NodeEndPayload(BaseModel):
    node: str
    elapsed_ms: int
    started_at: str = ""
    ended_at: str = ""
    output_keys: list[str] = Field(default_factory=list)


class TokenPayload(BaseModel):
    delta: str
    #: True 表示前端应清空已渲染内容，再用 delta 覆盖。
    #: 整图结束后只发一次（首个切片），重试期间不再发 reset。
    reset: bool = False


class GenerationAttemptPayload(BaseModel):
    """一次 generate 节点的开始（首轮=1，引用校验失败重试时递增）。"""

    attempt: int
    node: str = "generate"


class HeartbeatPayload(BaseModel):
    """生成等待期间的心跳：前端据此知道请求仍存活（冷缓存 prefill 可能数十秒无 token）。"""

    elapsed_ms: int = 0
    note: str = "alive"


class ToolCallPayload(BaseModel):
    """一次 MCP 工具调用（Pipeline 或 Agentic）。"""

    node: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    elapsed_ms: int = 0
    ok: bool = True
    error_code: str | None = None
    hits: int = 0


class SourceItem(BaseModel):
    """答案来源（P0-3）。identifier 与答案中的 [来源: ...] 对齐。"""

    source_type: str = ""
    identifier: str = ""
    snippet: str = ""
    score: float | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class CitationPayload(BaseModel):
    sources: list[SourceItem] = Field(default_factory=list)
    valid: bool = False
    checked: bool = False
    id_validation: str = ""
    hallucinated_ids: list[str] = Field(default_factory=list)
    raw_hallucinated_ids: list[str] = Field(default_factory=list)
    raw_invalid_markers: list[str] = Field(default_factory=list)
    field_conflict: list[dict[str, Any]] = Field(default_factory=list)
    citation_coverage: float = 0.0
    citation_coverage_counts: dict[str, int] = Field(default_factory=dict)
    degraded: bool = False


class DonePayload(BaseModel):
    chat_id: str
    answer: str
    elapsed_ms: int
    route: str = ""
    complexity: str = ""
    citation_valid: bool = False
    citation_checked: bool = False
    id_validation: str = ""
    raw_hallucinated_ids: list[str] = Field(default_factory=list)
    raw_invalid_markers: list[str] = Field(default_factory=list)
    field_conflict: list[dict[str, Any]] = Field(default_factory=list)
    citation_coverage: float = 0.0
    citation_coverage_counts: dict[str, int] = Field(default_factory=dict)
    node_timings: list[dict[str, Any]] = Field(default_factory=list)
    degraded: bool = False
    sources: list[SourceItem] = Field(default_factory=list)


class ErrorPayload(BaseModel):
    type: str
    message: str


class CollectionStats(BaseModel):
    collection: str
    exists: bool
    row_count: int
    dense_dim: int
    milvus_uri: str


class HealthResponse(BaseModel):
    status: str
    app: str
    version: str
    env: str
    llm_model: str
    embedding_model: str
    collection: str
    milvus_uri: str
