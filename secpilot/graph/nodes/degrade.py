"""降级节点：重试预算耗尽后，用「原文摘录 + 剔除幻觉编号」收尾，保证请求一定返回。"""

from __future__ import annotations

from graph.nodes._utils import as_document_list, build_sources
from graph.state import GraphState
from utils.log_utils import log


def degrade(state: GraphState) -> dict:
    generation = state.get("generation") or ""
    bad_ids = [str(item) for item in (state.get("hallucinated_ids") or []) if item]

    cleaned = generation
    for identifier in bad_ids:
        cleaned = cleaned.replace(identifier, "")

    if not state.get("sources"):
        state = {**state, "sources": build_sources(as_document_list(state.get("documents")))}
    sources = state.get("sources") or []

    remaining = cleaned.strip()
    if remaining:
        # 已有答案时先交付答案，再说明校验状态；不能再以“无法回答”开头，
        # 也不能在根本没有坏编号时声称“已剔除编号”。
        lines = [remaining, "\n引用校验未完全通过，以下原文供核对。"]
    else:
        lines = ["根据现有资料无法确切回答，以下是相关原文："]
    for source in sources[:3]:
        lines.append(f"- [来源: {source.get('identifier')}] {source.get('snippet', '')}")

    if bad_ids:
        # 只报数量，不回显编号本身：回显等于把幻觉编号又写回最终答案。
        unique_bad = sorted(set(bad_ids))
        lines.append(
            f"\n注：回答中有 {len(unique_bad)} 个编号未在知识库中检索到，已从回答中移除。"
        )

    log.warning("引用校验重试耗尽，降级返回；移除编号 {}", bad_ids)
    return {
        "generation": "\n".join(lines),
        "degraded": True,
        "citation_valid": False,
        "sources": sources,
    }
