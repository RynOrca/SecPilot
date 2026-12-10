"""引用校验节点（P0-3 + P0-4）。

校验四类问题：
1. 角标必须是本次上下文出现过的来源标识，允许 ``ID（说明）``，不允许前缀碰撞；
2. CVE/CWE/CAPEC/T 编号必须在语料 ID 索引中真实存在；
3. 答案中的结构化字段值必须与上下文一致（CVSS / EPSS / 发布日期 / 影响版本）；
4. 统计事实句的引用覆盖率（只观测，不阻断）。

编号校验有四种显式状态：``checked`` / ``skipped`` / ``unavailable`` /
``skipped_web``。只有 ``checked`` 才能把 ``citation_valid`` 记为 True；未执行
编号校验时由 ``citation_gate`` 放行，但结果与评测仍保留真实状态。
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
_SENTENCE_RE = re.compile(r"(?<=[。！？!?；;\n])")
_VERSION_RE = re.compile(r"(?<![\w.])v?(\d+(?:\.\d+){1,3})(?![\w.])", re.IGNORECASE)
_FIELD_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "cvss_score": (
        re.compile(r"CVSS(?:[^0-9\n。；]{0,16})?(\d+(?:\.\d+)?)", re.IGNORECASE),
    ),
    "epss_score": (
        re.compile(r"EPSS(?:[^0-9\n。；]{0,16})?(\d+(?:\.\d+)?)", re.IGNORECASE),
    ),
    "published_date": (
        re.compile(r"(?:发布日期|发布时间|published)\s*(?:为|是|[:：=])?\s*(\d{4}-\d{2}-\d{2})", re.IGNORECASE),
    ),
    "affected_versions": (
        re.compile(r"(?:影响版本|受影响版本|版本范围|影响范围)[^。；\n]{0,80}"),
    ),
}
_FACT_HINT_RE = re.compile(
    r"CVE-|CWE-|CAPEC-|T\d{4}|CVSS|EPSS|发布日期|发布时间|影响版本|受影响版本|\d",
    re.IGNORECASE,
)


def _allowed_identifiers(
    sources: list[dict[str, Any]], documents: Any = None
) -> set[str]:
    """校验白名单 = 上下文里真实出现过的全部来源标识。"""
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
    # 只允许「ID」或「ID（说明）」，不能用子串匹配：否则
    # CVE-2024-30940 会靠 CVE-2024-3094 通过。
    for identifier in sorted(allowed, key=len, reverse=True):
        if re.fullmatch(
            rf"{re.escape(identifier)}\s*(?:[（(][^）)\n]*[）)])?", text
        ):
            return True
    return False


def _base_identifier(identifier: str) -> str:
    return identifier.rsplit(":", 1)[-1]


def _versions(value: Any) -> set[str]:
    text = str(value or "")
    return {match.group(1) for match in _VERSION_RE.finditer(text)}


def _context_field_values(
    sources: list[dict[str, Any]], documents: Any
) -> dict[str, dict[str, set[str]]]:
    """建立 ``实体 -> 字段 -> 上下文值集合``，仅使用可信上下文字段。"""
    values: dict[str, dict[str, set[str]]] = {}

    def add(identifier: str, field: str, value: Any) -> None:
        if value is None or value == "":
            return
        values.setdefault(identifier, {}).setdefault(field, set()).add(str(value).strip())

    for source in sources:
        identifier = str(source.get("identifier") or "").strip()
        if not identifier:
            continue
        add(identifier, "cvss_score", source.get("cvss_score"))
        add(identifier, "epss_score", source.get("epss_score"))
        add(identifier, "published_date", source.get("published_date"))
        for version in _versions(source.get("affected_versions") or source.get("snippet")):
            add(identifier, "affected_versions", version)

    for document in as_document_list(documents):
        metadata = document.metadata or {}
        identifier = document_identifier(metadata).strip()
        if not identifier:
            continue
        add(identifier, "cvss_score", metadata.get("cvss_score"))
        add(identifier, "epss_score", metadata.get("epss_score"))
        add(identifier, "published_date", metadata.get("published_date"))
        affected = metadata.get("affected_versions") or metadata.get("affected_products") or []
        if isinstance(affected, str):
            affected = [affected]
        for item in affected:
            for version in _versions(item):
                add(identifier, "affected_versions", version)
    return values


def _field_conflicts(
    answer: str, context_values: dict[str, dict[str, set[str]]]
) -> list[dict[str, Any]]:
    """检查同一句中的实体 + 字段 + 数值是否与上下文冲突。"""
    conflicts: list[dict[str, Any]] = []
    for sentence in _SENTENCE_RE.split(answer):
        identifiers = {_base_identifier(item) for item in extract_identifiers(sentence)}
        if not identifiers:
            continue
        for identifier in identifiers:
            fields = context_values.get(identifier)
            if not fields:
                continue
            for field, patterns in _FIELD_PATTERNS.items():
                expected = fields.get(field) or set()
                if not expected:
                    continue
                claimed: set[str] = set()
                for pattern in patterns:
                    for match in pattern.finditer(sentence):
                        if field == "affected_versions":
                            claimed.update(_versions(match.group(0)))
                        else:
                            claimed.add(match.group(1))
                for value in sorted(claimed - expected):
                    conflicts.append(
                        {
                            "identifier": identifier,
                            "field": field,
                            "claimed": value,
                            "expected": sorted(expected),
                        }
                    )
    return conflicts


def _citation_coverage(answer: str) -> tuple[float, dict[str, int]]:
    """事实句引用覆盖率；没有事实句时记为 1.0，避免除零。"""
    sentences = [item.strip() for item in _SENTENCE_RE.split(answer) if item.strip()]
    facts = [item for item in sentences if _FACT_HINT_RE.search(item)]
    covered = sum(1 for item in facts if MARKER_RE.search(item))
    counts = {"fact_sentences": len(facts), "cited_fact_sentences": covered}
    return (covered / len(facts) if facts else 1.0), counts


def _build_feedback(
    invalid_markers: list[str],
    hallucinated_ids: list[str],
    field_conflicts: list[dict[str, Any]],
) -> str:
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
    if field_conflicts:
        details = "；".join(
            f"{item['identifier']} 的 {item['field']} 写成了 {item['claimed']}，"
            f"上下文值为 {' / '.join(item['expected'])}"
            for item in field_conflicts
        )
        parts.append("答案字段与上下文冲突：" + details + "。请按上下文更正。")
    return "\n".join(parts)


def _scrub_identifiers(answer: str, identifiers: list[str]) -> str:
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
    raw_invalid_markers = [
        marker for marker in markers if not _marker_is_valid(marker, allowed)
    ]
    identifiers = extract_identifiers(answer)
    raw_hallucinated_ids: list[str] = []
    hallucinated: list[str] = []

    if state.get("route") == "web_search":
        id_validation = "skipped_web"
    elif not settings.citation_strict:
        id_validation = "skipped"
    else:
        registry = get_registry()
        if registry.available:
            id_validation = "checked"
            raw_hallucinated_ids = [
                identifier
                for identifier in identifiers
                if not registry.exists(identifier)
                and not _marker_is_valid(identifier, allowed)
            ]
            hallucinated = list(raw_hallucinated_ids)
        else:
            id_validation = "unavailable"

    field_conflicts = _field_conflicts(
        answer, _context_field_values(sources, state.get("documents"))
    )
    coverage, coverage_counts = _citation_coverage(answer)
    scrubbed_ids: list[str] = []

    if (
        id_validation == "checked"
        and not raw_invalid_markers
        and not field_conflicts
        and raw_hallucinated_ids
    ):
        # 只清洗「既不在索引里、也不是本次上下文来源」的编号。原始编造值
        # 仍保存在 raw_hallucinated_ids，评测和日志不会丢失审计痕迹。
        scrubbed_ids = list(raw_hallucinated_ids)
        hallucinated = []
        answer = _scrub_identifiers(answer, scrubbed_ids)

    citation_valid = bool(
        id_validation == "checked"
        and not raw_invalid_markers
        and not hallucinated
        and not field_conflicts
    )
    feedback = "" if citation_valid or id_validation != "checked" else _build_feedback(
        raw_invalid_markers, hallucinated, field_conflicts
    )
    log.info(
        "---CITATION CHECK--- valid={} id_validation={} markers={} invalid={} ids={} "
        "hallucinated={} raw_hallucinated={} raw_invalid_markers={} field_conflicts={} coverage={:.3f}",
        citation_valid,
        id_validation,
        len(markers),
        len(raw_invalid_markers),
        len(identifiers),
        len(hallucinated),
        raw_hallucinated_ids,
        raw_invalid_markers,
        len(field_conflicts),
        coverage,
    )

    result = {
        "citation_valid": citation_valid,
        "citation_checked": id_validation == "checked",
        "hallucinated_ids": hallucinated,
        "raw_hallucinated_ids": raw_hallucinated_ids,
        "raw_invalid_markers": raw_invalid_markers,
        "field_conflict": field_conflicts,
        "citation_coverage": coverage,
        "citation_coverage_counts": coverage_counts,
        "retry_feedback": feedback,
        "id_validation": id_validation,
        "sources": sources,
    }
    if scrubbed_ids:
        result["generation"] = answer
        log.warning("编造编号已就地清洗，跳过整篇重生成（原始值已留痕）")
    return result


def citation_gate(state: GraphState) -> str:
    """未执行编号校验且角标配对通过时放行；真正失败才重试或降级。"""
    if state.get("citation_valid"):
        return "valid"
    if (
        state.get("id_validation") in {"skipped", "unavailable", "skipped_web"}
        and not state.get("raw_invalid_markers")
        and not state.get("field_conflict")
    ):
        return "valid"
    settings = get_settings()
    retries_done = int(state.get("hallucination_retry_count", 0) or 0)
    if retries_done >= settings.max_hallucination_retries:
        return "degrade"
    return "retry"
