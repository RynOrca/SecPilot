"""LangGraph 状态定义。

在原有 Adaptive RAG 字段上增加：路由/复杂度、幻觉重试计数与反馈、答案溯源、
编号校验结果、工具调用轨迹、评分方式统计。
"""

from __future__ import annotations

import operator
from typing import Annotated, Any, TypedDict

from langchain_core.documents import Document


class GraphState(TypedDict, total=False):
    # ---- 原有字段 ----
    question: str
    transform_count: int
    generation: str
    generation_truncated: bool
    documents: list[Document] | Document

    # ---- 多轮追问历史（08 任务书）----
    # 必须用 operator.add reducer：默认覆盖语义会把 checkpointer 里已有历史整个换掉。
    # 每项 {role, content, sources?, route?, created_at}；只追加、绝不覆盖。
    # created_at 只存库供前端排序，拼 prompt 时不读（KVCache 硬约束：动态内容不进 prompt）。
    history: Annotated[list[dict[str, Any]], operator.add]
    # 追问指代消解后的独立问题：仅服务检索/路由，generate 仍用 question 原话。
    rewritten_question: str

    # ---- 路由（四分类 + 复杂度）----
    route: str  # vuln_lookup / technique_reasoning / incident_response / web_search
    complexity: str  # simple / complex

    # ---- P0-1 幻觉重试 ----
    hallucination_retry_count: int
    retry_feedback: str

    # ---- P0-3 答案溯源 ----
    sources: list[dict[str, Any]]
    citation_valid: bool
    citation_checked: bool
    hallucinated_ids: list[str]
    raw_hallucinated_ids: list[str]
    raw_invalid_markers: list[str]
    field_conflict: list[dict[str, Any]]
    field_warning: list[dict[str, Any]]
    citation_coverage: float
    citation_coverage_counts: dict[str, int]
    degraded: bool

    # ---- P0-4 编号校验 ----
    id_validation: str  # checked / skipped / unavailable / skipped_web

    # ---- 可观测性 ----
    node_timings: Annotated[list[dict[str, Any]], operator.add]
    tool_calls: list[dict[str, Any]]
    grade_mode: str  # rerank / llm_concurrent
    llm_calls: int
    grade_elapsed_ms: int

    # ---- 安全护栏（graph/nodes/_guards.py）----
    guard_triggered: str  # injection / output / ""
    evidence_injection: list[dict[str, str]]
