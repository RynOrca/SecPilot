"""精排复用层必须保住题面点名的弱点实体（P1-8）。

回归背景：rag-core 已按 weakness_cwe 把对比题两侧的实体提进前列，但
_reuse_rerank 按 rerank_score 重排会原样撤销——中文题面对英文 NVD 段落打分
天然低（实测 Sandboxie 的 CVE-2026-129956 只有 0.0137），两条 KEV 加一条重复
行就占满 rerank_top_k=4，q053 的整侧数据消失。
"""

from __future__ import annotations

from langchain_core.documents import Document

from graph.nodes.grade_documents import _keep_weakness_anchors


def _doc(cve: str, score: float, cwe: str | None = None) -> Document:
    metadata = {"tool": "search_vulns", "rerank_score": score, "cve_id": cve}
    if cwe:
        metadata["weakness_anchor"] = True
        metadata["weakness_cwe"] = cwe
    return Document(page_content=cve, metadata=metadata)


def _ordered(*docs: Document) -> list[Document]:
    return sorted(docs, key=lambda d: d.metadata["rerank_score"], reverse=True)


def test_both_entities_survive_top_k() -> None:
    head = _doc("CVE-2025-53521", 0.9746)
    dup = _doc("CVE-2025-53521", 0.5830, "CWE-121")
    bigip = _doc("CVE-2026-123637", 0.7528, "CWE-121")
    sandboxie = _doc("CVE-2026-129956", 0.0137, "CWE-269")
    other = _doc("CVE-2026-94127", 0.9644)
    ordered = _ordered(head, dup, bigip, sandboxie, other)
    kept = ordered[:4]
    assert "CVE-2026-129956" not in [d.metadata["cve_id"] for d in kept]

    out = _keep_weakness_anchors(kept, ordered, 4)
    ids = [d.metadata["cve_id"] for d in out]
    assert "CVE-2026-129956" in ids
    assert "CVE-2026-123637" in ids
    assert len(out) == 4


def test_head_is_never_displaced() -> None:
    head = _doc("CVE-2025-53521", 0.9746)
    ordered = _ordered(head, _doc("CVE-2026-123637", 0.75, "CWE-121"))
    out = _keep_weakness_anchors(ordered[:1], ordered, 4)
    assert out[0] is head


def test_one_row_per_cwe_only() -> None:
    a = _doc("CVE-A", 0.9, "CWE-121")
    b = _doc("CVE-B", 0.8, "CWE-121")
    ordered = [a, b]
    out = _keep_weakness_anchors([a], ordered, 4)
    assert [d.metadata["cve_id"] for d in out] == ["CVE-A"]


def test_noop_without_anchors() -> None:
    ordered = [_doc("CVE-A", 0.9), _doc("CVE-B", 0.8)]
    assert _keep_weakness_anchors(ordered, ordered, 4) == ordered


def test_anchor_below_threshold_is_still_kept() -> None:
    """锚点分数低于 rerank_threshold 时也要保住——它是题面点名的实体。"""
    head = _doc("CVE-HEAD", 0.99)
    anchor = _doc("CVE-ANCHOR", 0.0001, "CWE-269")
    ordered = [head, anchor]
    out = _keep_weakness_anchors([head], ordered, 4)
    assert anchor in out