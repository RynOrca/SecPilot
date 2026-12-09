"""引用校验节点（P0-3 + P0-4）。

两件事：
1. 角标校验：答案里的 ``[来源: X]`` 必须是本次检索结果里出现过的标识；
2. 编号回查：答案里的 CVE/CWE/CAPEC/T 编号必须在语料 ID 索引中真实存在。

任一项不通过 → ``citation_valid=False`` 并生成纠错反馈，由条件边决定重试或降级。
ID 索引来自语料导出（``SECPILOT_EXPORT_DIR``）；索引不可用时跳过编号校验，
只做角标校验（state 里记录 ``id_validation=unavailable``）。
"""

from __future__ import annotations

import re
from typing import Any

from core.config import get_settings
from core.id_registry import extract_identifiers, get_registry
from graph.nodes._utils import as_document_list, document_identifier
from graph.state import GraphState
from utils.log_utils import log

MARKER_RE = re.compile(r"\[来源[:：]\s*([^\]\n]+)\]")


def _allowed_identifiers(
    sources: list[dict[str, Any]], documents: Any = None
) -> set[str]:
    """校验白名单 = 上下文里真实出现过的全部来源标识。

    ``sources`` 只是给 SSE 展示用的截断列表（``max_citations``），而生成节点的
    ``format_context`` 会把**全部**文档带 ``[来源: ...]`` 标签渲染进 prompt。若只用
    ``sources`` 做白名单，LLM 引用第 ``max_citations+1`` 篇文档时会被误判为编造，
    agentic 路径（十几篇文档）会必然走到降级。所以白名单必须与 prompt 呈现一致。
    """
    allowed: set[str] = set()
    for source in sources:
        identifier = str(source.get("identifier") or "").strip()
        if identifier:
            allowed.add(identifier)
    for document in as_document_list(documents):
        identifier = document_identifier(document.metadata or {}).strip()
        if identifier:
            allowed.add(identifier)
    return allowed


def _marker_is_valid(marker: str, allowed: set[str]) -> bool:
    text = marker.strip()
    if not text:
        return False
    if text in allowed:
        return True
    # 允许「CVE-2024-3094（NVD）」这类在标识后补充说明的写法
    return any(identifier and identifier in text for identifier in allowed)


def _build_feedback(invalid_markers: list[str], hallucinated_ids: list[str]) -> str:
    parts: list[str] = []
    if invalid_markers:
        parts.append(
            "引用的来源不存在："
            + "、".join(sorted(set(invalid_markers)))
            + "。只能使用上下文里出现的 [来源: ...] 标识。"
        )
    if hallucinated_ids:
        parts.append(
            "以下编号不在知识库中："
            + "、".join(sorted(set(hallucinated_ids)))
            + "。请删除这些编号，或改用上下文中真实存在的编号。"
        )
    return "\n".join(parts)


def _scrub_identifiers(answer: str, identifiers: list[str]) -> str:
    """把编造编号就地替换成占位词（PERF-4）。

    只有「角标全合法、仅编号编造」时才走这条路：这种情况下整篇重生成要再花
    40~55s，而编造编号本身没有任何保留价值——删掉是严格更好的结果，也顺带让
    编造编号率归零。角标不合法时仍走重试，因为那是引用错了来源，需要重写。
    """
    text = answer
    for identifier in sorted(set(identifiers), key=len, reverse=True):
        text = re.sub(
            rf"(?<![A-Za-z0-9-]){re.escape(identifier)}(?![A-Za-z0-9-])",
            "（编号待核实）",
            text,
        )
    return text


def validate_citations(state: GraphState) -> dict:
    settings = get_settings()
    answer = state.get("generation") or ""
    sources = state.get("sources") or []
    allowed = _allowed_identifiers(sources, state.get("documents"))

    markers = [match.strip() for match in MARKER_RE.findall(answer)]
    invalid_markers = [marker for marker in markers if not _marker_is_valid(marker, allowed)]

    identifiers = extract_identifiers(answer)
    hallucinated: list[str] = []
    if state.get("route") == "web_search":
        id_validation = "skipped_web"
    elif not settings.citation_strict:
        id_validation = "skipped"
    else:
        registry = get_registry()
        if registry.available:
            id_validation = "checked"
            hallucinated = [
                identifier
                for identifier in identifiers
                # 上下文里出现过的标识就是语料来源，索引查不到也不该判成编造
                if not registry.exists(identifier)
                and not _marker_is_valid(identifier, allowed)
            ]
        else:
            id_validation = "unavailable"

    citation_valid = not invalid_markers and not hallucinated
    hallucinated_found = list(hallucinated)
    log.info(
        "---CITATION CHECK--- valid={} markers={} invalid={} ids={} hallucinated={} id_validation={}",
        citation_valid,
        len(markers),
        len(invalid_markers),
        len(identifiers),
        len(hallucinated_found),
        id_validation,
    )

    scrubbed = ""
    if not citation_valid and not invalid_markers and hallucinated_found:
        # 只清洗「既不在索引里、也不是本次上下文来源」的编号：上下文里合法出现
        # 的标识哪怕索引缺失也不能删，否则会把合法角标一起改坏。
        to_scrub = [
            identifier
            for identifier in hallucinated_found
            if not _marker_is_valid(identifier, allowed)
        ]
        if to_scrub:
            scrubbed = _scrub_identifiers(answer, to_scrub)
            hallucinated = [
                identifier
                for identifier in hallucinated_found
                if _marker_is_valid(identifier, allowed)
            ]
            id_validation = "scrubbed"
        citation_valid = not invalid_markers and not hallucinated
    feedback = "" if citation_valid else _build_feedback(invalid_markers, hallucinated)

    result = {
        "citation_valid": citation_valid,
        "hallucinated_ids": hallucinated,
        "retry_feedback": feedback,
        "id_validation": id_validation,
        "sources": sources,
    }
    if scrubbed:
        result["generation"] = scrubbed
        log.warning("编造编号已就地清洗，跳过整篇重生成（省一次 40s+ 调用）")
    return result


def citation_gate(state: GraphState) -> str:
    """valid -> 结束；还有重试预算 -> 重试；否则降级。"""
    if state.get("citation_valid"):
        return "valid"
    settings = get_settings()
    retries_done = int(state.get("hallucination_retry_count", 0) or 0)
    if retries_done >= settings.max_hallucination_retries:
        return "degrade"
    return "retry"
