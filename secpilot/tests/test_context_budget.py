"""上下文预算改造的回归单测（护栏语义 + 触顶保底 + 确定性）。

实测背景（eval/probes/probe_cer_full.py）：56 题 104 个判分点里，
L0 检索/L1 转换/L2 单篇截断几乎无损，**8 个失分全部死于 L3 总预算 6000**
（整篇 continue 跳过）。单篇 1600 在全部 56 题里零丢失，故保持不变。
"""

from __future__ import annotations

import importlib

from langchain_core.documents import Document

utils = importlib.import_module("graph.nodes._utils")


def _doc(key: str, body: str, **meta) -> Document:
    return Document(page_content=body, metadata={"doc_key": key, **meta})


def _long(n: int = 1500) -> str:
    return "Adversaries may abuse this technique. " * (n // 38 + 1)


# ------------------------------------------------ 护栏语义：不触顶就零变化


def test_normal_case_keeps_all_docs_in_original_order():
    """常态下预算是护栏，不该改变顺序或内容。"""
    docs = [_doc(f"d{i}", f"body {i} " * 40, cve_id=f"CVE-2024-000{i}") for i in range(7)]
    rep: dict = {}
    out = utils.format_context(docs, max_chars=16000, max_doc_chars=1600, report=rep)
    assert rep["bound"] is False
    assert rep["dropped"] == [] and rep["compressed"] == []
    for i in range(7):
        assert f"CVE-2024-000{i}" in out
    # 原始调用顺序必须保持
    positions = [out.index(f"CVE-2024-000{i}") for i in range(7)]
    assert positions == sorted(positions)


def _legacy_format(docs, max_chars: int, max_doc_chars: int) -> str:
    """改造前的实现：按调用顺序先到先得，塞不下就整篇 continue 跳过。

    只用于对照，证明新实现修好了什么。生产代码里已不存在这条路径。
    """
    blocks: list[str] = []
    total = 0
    for index, document in enumerate(docs, start=1):
        meta = document.metadata or {}
        ident = utils.document_identifier(meta) or f"doc-{index}"
        content = utils._truncate_keeping_fields(
            document.page_content.strip(), max_doc_chars
        )
        block = f"[{index}] [来源: {ident}]\n{content}"
        if total + len(block) > max_chars:
            continue
        blocks.append(block)
        total += len(block)
    return "\n\n".join(blocks)


def test_chain_doc_no_longer_dropped_when_budget_is_guardrail():
    """复现真实故障：6 篇长文 + 末尾链文档，旧实现整篇丢弃链文档。"""
    docs = [_doc(f"s{i}", _long(1500), tool="search_vulns", rerank_score=0.5) for i in range(6)]
    # 真实链文档约 3595 字，截断后占满 1600；fixture 必须同样长，
    # 否则它太短反而能塞进旧预算的碎片里，复现不出故障。
    chain = _doc(
        "chain:CVE-2021-44228",
        "CVE-2021-44228 攻击链\n弱点 (CWE): CWE-20\n攻击模式 (CAPEC): CAPEC-13\n"
        "缓解措施:\n- Execution Prevention: 限制执行\n" + _long(2000),
        tool="correlate_chain",
        cve_id="CVE-2021-44228",
    )
    docs.append(chain)
    legacy = _legacy_format(docs, 6000, 1600)
    assert "CAPEC-13" not in legacy, "旧实现应当复现整篇丢弃"
    assert "Execution Prevention" not in legacy

    # 同样紧张的预算下，新实现靠确定性优先级 + 保底把关键证据保住
    tight = utils.format_context(docs, max_chars=6000, max_doc_chars=1600)
    assert "CAPEC-13" in tight and "Execution Prevention" in tight
    assert len(tight) <= 6000

    # 护栏放宽后更是全量装下
    loose = utils.format_context(docs, max_chars=16000, max_doc_chars=1600)
    assert "CAPEC-13" in loose and "Execution Prevention" in loose


# ------------------------------------------------ 触顶：保底，绝不整篇消失


def test_bound_never_drops_a_document_entirely():
    docs = [_doc(f"d{i}", _long(1500), cve_id=f"CVE-2025-{i:04d}") for i in range(12)]
    rep: dict = {}
    out = utils.format_context(
        docs, max_chars=6000, max_doc_chars=1600, doc_floor_chars=400, report=rep
    )
    assert rep["bound"] is True
    assert rep["dropped"] == [], "触顶时不允许整篇丢弃"
    for i in range(12):
        assert f"CVE-2025-{i:04d}" in out, f"第{i}篇来源标签丢失"


def test_bound_output_never_exceeds_budget():
    """含分隔符与「…（已截断）」标记在内，严格不越界。"""
    docs = [_doc(f"d{i}", "纯正文" * 500) for i in range(10)]
    for budget in (1200, 3000, 6000):
        out = utils.format_context(docs, max_chars=budget, max_doc_chars=1600)
        assert len(out) <= budget, f"budget={budget} 实际={len(out)}"


def test_separator_counted_in_accounting():
    """旧实现漏算 \\n\\n 分隔符，实际输出比 max_chars 多 2×(n-1)。"""
    docs = [_doc(f"d{i}", "x" * 300) for i in range(8)]
    out = utils.format_context(docs, max_chars=2600, max_doc_chars=1600)
    assert len(out) <= 2600


# ------------------------------------------------ 确定性优先级（无权重可调）


def test_question_named_entity_wins_when_bound():
    other = _doc("a", _long(1500), cve_id="CVE-2020-1111", tool="search_vulns", rerank_score=0.9)
    named = _doc("b", _long(1500), cve_id="CVE-2021-44228", tool="search_vulns", rerank_score=0.1)
    out = utils.format_context(
        [other, named], max_chars=2000, max_doc_chars=1600,
        question="CVE-2021-44228 的攻击链是什么？",
    )
    assert out.index("CVE-2021-44228") < out.index("CVE-2020-1111")


def test_exact_tool_outranks_semantic_search_when_bound():
    sem = _doc("a", _long(1500), tool="search_vulns", rerank_score=0.99, cve_id="CVE-2020-1")
    exact = _doc("b", _long(1500), tool="correlate_chain", cve_id="CVE-2020-2")
    out = utils.format_context([sem, exact], max_chars=2200, max_doc_chars=1600)
    assert out.index("CVE-2020-2") < out.index("CVE-2020-1")


def test_missing_rerank_score_is_not_treated_as_zero():
    """缺失分记 -inf：没打过分 != 相关性低。"""
    scored = _doc("a", "x" * 800, tool="search_vulns", rerank_score=-0.5, cve_id="CVE-2020-A")
    unscored = _doc("b", "x" * 800, tool="search_vulns", cve_id="CVE-2020-B")
    out = utils.format_context([unscored, scored], max_chars=1200, max_doc_chars=1600)
    assert out.index("CVE-2020-A") < out.index("CVE-2020-B")


def test_order_independent_when_bound():
    """输入顺序打乱不改变装包结果（稳定 tie-break）。"""
    docs = [
        _doc("k1", _long(1400), tool="search_vulns", rerank_score=0.4, cve_id="CVE-2020-1"),
        _doc("k2", _long(1400), tool="search_vulns", rerank_score=0.8, cve_id="CVE-2020-2"),
        _doc("k3", _long(1400), tool="correlate_chain", cve_id="CVE-2020-3"),
    ]
    a = utils.format_context(docs, max_chars=3000, max_doc_chars=1600)
    b = utils.format_context(list(reversed(docs)), max_chars=3000, max_doc_chars=1600)
    assert a == b


def test_deterministic_repeated_calls():
    docs = [_doc(f"d{i}", _long(1400), cve_id=f"CVE-2020-{i}") for i in range(6)]
    a = utils.format_context(docs, max_chars=4000, max_doc_chars=1600)
    b = utils.format_context(docs, max_chars=4000, max_doc_chars=1600)
    assert a == b


# ------------------------------------------------ 极端与退化


def test_empty_documents():
    assert utils.format_context([]) == ""
    assert utils.format_context(None) == ""


def test_pathological_budget_keeps_sources_not_garbage():
    """预算小到连正文都放不下时，仍保留来源标签，且记录丢弃。"""
    docs = [_doc(f"d{i}", _long(1500), cve_id=f"CVE-2020-{i}") for i in range(5)]
    rep: dict = {}
    out = utils.format_context(docs, max_chars=120, max_doc_chars=1600, report=rep)
    assert len(out) <= 120
    assert rep["bound"] is True
    assert "[来源:" in out


def test_single_huge_doc_still_bounded():
    doc = _doc("huge", "y" * 50000, cve_id="CVE-2020-9999")
    out = utils.format_context([doc], max_chars=5000, max_doc_chars=1600)
    assert len(out) <= 5000
    assert "CVE-2020-9999" in out