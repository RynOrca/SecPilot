# -*- coding: utf-8 -*-
"""P0-3 / P0-4：角标校验、编号回查、重试与降级。"""

from __future__ import annotations

import importlib

import pytest
from langchain_core.documents import Document

citations = importlib.import_module("graph.nodes.validate_citations")
degrade_node = importlib.import_module("graph.nodes.degrade")

SOURCES = [
    {
        "source_type": "nvd",
        "identifier": "CVE-2024-3094",
        "snippet": "xz backdoor",
        "score": 0.9,
    }
]


class FakeRegistry:
    def __init__(self, ids: set[str], available: bool = True) -> None:
        self._ids = {item.upper() for item in ids}
        self._available = available

    @property
    def available(self) -> bool:
        return self._available

    def exists(self, identifier: str) -> bool:
        return identifier.upper() in self._ids


@pytest.fixture
def install_registry(monkeypatch):
    def _install(ids: set[str], available: bool = True) -> None:
        monkeypatch.setattr(
            citations, "get_registry", lambda: FakeRegistry(ids, available)
        )

    return _install


def validate(answer: str, *, sources=None, route="vuln_lookup", retries=0) -> dict:
    return citations.validate_citations(
        {
            "generation": answer,
            "sources": sources if sources is not None else SOURCES,
            "route": route,
            "hallucination_retry_count": retries,
        }
    )


def test_valid_answer_with_known_ids(install_registry):
    install_registry({"CVE-2024-3094", "CWE-506", "T1059"})
    state = validate(
        "CVE-2024-3094 是 xz 后门 [来源: CVE-2024-3094]，关联 CWE-506 与 T1059。"
    )
    assert state["citation_valid"] is True
    assert state["hallucinated_ids"] == []
    assert state["id_validation"] == "checked"
    assert state["retry_feedback"] == ""


def test_invalid_source_marker_blocks(install_registry):
    # 编号本身存在，但没出现在本次 sources 里 -> 只有角标校验失败
    install_registry({"CVE-2024-3094", "CVE-2021-44228"})
    state = validate("结论 [来源: CVE-2021-44228]")
    assert state["citation_valid"] is False
    assert "引用的来源不存在" in state["retry_feedback"]
    assert state["hallucinated_ids"] == []


def test_hallucinated_cve_is_scrubbed_in_place(install_registry):
    """编造编号就地清洗，不再整篇重生成（PERF-4）。

    重生成要再花 40~55s 且可能再编一次；而编造编号没有任何保留价值，
    删掉是严格更好的结果。
    """
    install_registry({"CVE-2024-3094"})
    state = validate("这是 CVE-9999-99999 [来源: CVE-2024-3094]")
    assert state["citation_valid"] is True
    assert state["hallucinated_ids"] == []
    assert state["raw_hallucinated_ids"] == ["CVE-9999-99999"]
    assert state["id_validation"] == "checked"
    assert state["retry_feedback"] == ""
    assert "CVE-9999-99999" not in state["generation"]
    assert "编号待核实" in state["generation"]
    # 合法角标与合法编号不受影响
    assert "[来源: CVE-2024-3094]" in state["generation"]


def test_hallucinated_cwe_capec_technique(install_registry):
    install_registry({"CVE-2024-3094"})
    state = validate("CWE-99999、CAPEC-99999、T9999 都不存在 [来源: CVE-2024-3094]")
    assert state["hallucinated_ids"] == []
    assert state["id_validation"] == "checked"
    for bad in ("CWE-99999", "CAPEC-99999", "T9999"):
        assert bad not in state["generation"]
    assert set(state["raw_hallucinated_ids"]) == {"CWE-99999", "CAPEC-99999", "T9999"}


def test_registry_unavailable_skips_id_check(install_registry):
    install_registry(set(), available=False)
    state = validate("CVE-9999-99999 [来源: CVE-2024-3094]")
    assert state["id_validation"] == "unavailable"
    assert state["hallucinated_ids"] == []
    assert state["citation_valid"] is False
    assert citations.citation_gate(state) == "valid"


def test_web_search_route_skips_id_check(install_registry):
    install_registry({"CVE-2024-3094"})
    state = validate(
        "外部消息 CVE-2099-0001",
        sources=[{"identifier": "example.com§advisory"}],
        route="web_search",
    )
    assert state["id_validation"] == "skipped_web"
    assert state["hallucinated_ids"] == []


def test_gate_retries_then_degrades():
    assert citations.citation_gate({"citation_valid": True}) == "valid"
    assert citations.citation_gate({"citation_valid": False, "hallucination_retry_count": 0}) == "retry"
    assert citations.citation_gate({"citation_valid": False, "hallucination_retry_count": 1}) == "retry"
    assert citations.citation_gate({"citation_valid": False, "hallucination_retry_count": 2}) == "degrade"
    assert citations.citation_gate({"citation_valid": False, "hallucination_retry_count": 5}) == "degrade"


def test_marker_from_document_beyond_citation_limit_is_allowed(install_registry):
    """sources 被 max_citations 截断，但上下文渲染了全部文档。

    LLM 引用第 6+ 篇文档的标识是合法的（prompt 里确实出现过），不能判成编造。
    这正是 agentic 路径（十几篇文档）此前必然降级的原因。
    """
    install_registry({"CVE-2024-3094", "T1110"})
    documents = [
        Document(
            page_content="xz backdoor",
            metadata={"cve_id": "CVE-2024-3094", "source_type": "nvd"},
        ),
        Document(
            page_content="brute force",
            metadata={"attack_technique_id": "T1110", "source_type": "attack"},
        ),
    ]
    state = citations.validate_citations(
        {
            "generation": "暴力破解对应 T1110 [来源: T1110]",
            "sources": SOURCES,  # 只有前 1 篇的标识
            "documents": documents,
            "route": "technique_reasoning",
            "hallucination_retry_count": 0,
        }
    )
    assert state["citation_valid"] is True
    assert state["retry_feedback"] == ""


def test_marker_absent_from_both_sources_and_documents_still_blocks(install_registry):
    install_registry({"CVE-2024-3094", "CVE-2021-44228"})
    documents = [
        Document(page_content="xz backdoor", metadata={"cve_id": "CVE-2024-3094"})
    ]
    state = citations.validate_citations(
        {
            "generation": "结论 [来源: CVE-2021-44228]",
            "sources": SOURCES,
            "documents": documents,
            "route": "vuln_lookup",
            "hallucination_retry_count": 0,
        }
    )
    assert state["citation_valid"] is False
    assert "引用的来源不存在" in state["retry_feedback"]


def test_marker_prefix_collision_is_rejected(install_registry):
    install_registry({"CVE-2024-3094"})
    state = validate("错误前缀 [来源: CVE-2024-30940]")
    assert state["citation_valid"] is False
    assert state["raw_invalid_markers"] == ["CVE-2024-30940"]


def test_marker_allows_id_with_parenthetical_note(install_registry):
    install_registry({"CVE-2024-3094"})
    state = validate("xz 后门 [来源: CVE-2024-3094（NVD 公告）]")
    assert state["citation_valid"] is True


def test_non_strict_mode_skips_id_validation(install_registry, monkeypatch):
    from types import SimpleNamespace

    install_registry({"CVE-2024-3094"})
    monkeypatch.setattr(
        citations,
        "get_settings",
        lambda: SimpleNamespace(citation_strict=False, max_hallucination_retries=2),
    )
    state = validate("CVE-9999-99999 [来源: CVE-2024-3094]")
    assert state["id_validation"] == "skipped"
    assert state["citation_valid"] is False
    assert state["raw_hallucinated_ids"] == []
    assert citations.citation_gate(state) == "valid"


def test_field_conflict_blocks_even_when_id_exists(install_registry):
    install_registry({"CVE-2024-3094"})
    documents = [
        Document(
            page_content="CVSS: 10.0 (CRITICAL)",
            metadata={"cve_id": "CVE-2024-3094", "cvss_score": 10.0},
        )
    ]
    state = citations.validate_citations(
        {
            "generation": "CVE-2024-3094 的 CVSS 评分为 9.8 [来源: CVE-2024-3094]",
            "sources": SOURCES,
            "documents": documents,
            "route": "vuln_lookup",
        }
    )
    assert state["citation_valid"] is False
    assert state["field_conflict"] == [
        {
            "identifier": "CVE-2024-3094",
            "field": "cvss_score",
            "claimed": "9.8",
            "expected": ["10.0"],
        }
    ]


def test_nvd_snippet_numbers_do_not_pollute_affected_versions(install_registry):
    install_registry({"CVE-2021-44228"})
    snippet = (
        "CVSS: 10.0 (CRITICAL) | EPSS: 0.99999 | "
        "受影响产品: cpe:2.3:a:apache:log4j:2.3.1:*:*:*:*:*:*:*"
    )
    sources = [{"identifier": "CVE-2021-44228", "snippet": snippet}]
    documents = [
        Document(
            page_content=snippet,
            metadata={
                "cve_id": "CVE-2021-44228",
                "cvss_score": 10.0,
                "epss_score": 0.99999,
                "affected_products": ["cpe:2.3:a:apache:log4j:2.3.1:*:*:*:*:*:*:*"],
                "affected_versions": ["2.0-beta9 through 2.15.0"],
            },
        )
    ]
    answer = (
        "CVE-2021-44228 的 CVSS 为 10.0，EPSS 为 0.99999，"
        "受影响版本：2.0-beta9 through 2.15.0（不含 2.12.2、2.12.3、2.3.1）"
        " [来源: CVE-2021-44228]"
    )
    state = citations.validate_citations(
        {
            "generation": answer,
            "sources": sources,
            "documents": documents,
            "route": "vuln_lookup",
        }
    )
    values = citations._context_field_values(sources, documents)
    assert citations._versions("cpe:2.3:a:apache:log4j:2.3.1:*:*:*:*:*:*:*") == set()
    assert values["CVE-2021-44228"]["affected_versions"] == {
        "2.0-beta9 through 2.15.0"
    }
    assert state["field_conflict"] == []
    assert state["field_warning"] == []
    assert state["citation_valid"] is True


def test_epss_day_count_and_percentile_are_not_score(install_registry):
    install_registry({"CVE-2021-44228"})
    documents = [
        Document(
            page_content="EPSS: 0.99999",
            metadata={"cve_id": "CVE-2021-44228", "epss_score": 0.99999},
        )
    ]
    state = citations.validate_citations(
        {
            "generation": (
                "CVE-2021-44228 的 EPSS 30 天利用概率为 1.0000，"
                "EPSS 百分位为 99.9 [来源: CVE-2021-44228]"
            ),
            "sources": [{"identifier": "CVE-2021-44228", "snippet": "EPSS: 0.99999"}],
            "documents": documents,
            "route": "vuln_lookup",
        }
    )
    assert state["field_conflict"] == []
    assert state["citation_valid"] is True


def test_true_epss_score_conflict_still_blocks(install_registry):
    install_registry({"CVE-2021-44228"})
    state = citations.validate_citations(
        {
            "generation": "CVE-2021-44228 的 EPSS score 0.5 [来源: CVE-2021-44228]",
            "sources": [{"identifier": "CVE-2021-44228", "epss_score": 0.99999}],
            "route": "vuln_lookup",
        }
    )
    assert state["citation_valid"] is False
    assert state["field_conflict"] == [
        {
            "identifier": "CVE-2021-44228",
            "field": "epss_score",
            "claimed": "0.5",
            "expected": ["0.99999"],
        }
    ]


def test_unparseable_affected_versions_is_soft_warning(install_registry):
    install_registry({"CVE-2024-3094"})
    state = citations.validate_citations(
        {
            "generation": "CVE-2024-3094 影响版本 2.12.2 [来源: CVE-2024-3094]",
            "sources": SOURCES,
            "documents": [
                Document(
                    page_content="见厂商公告",
                    metadata={
                        "cve_id": "CVE-2024-3094",
                        "affected_versions": ["见厂商公告"],
                    },
                )
            ],
            "route": "vuln_lookup",
        }
    )
    assert state["citation_valid"] is True
    assert state["field_conflict"] == []
    assert state["field_warning"][0]["field"] == "affected_versions"
    assert state["field_warning"][0]["severity"] == "soft"
    assert citations.citation_gate(state) == "valid"


def test_parseable_affected_version_outside_range_is_hard_conflict(install_registry):
    install_registry({"CVE-2024-3094"})
    state = citations.validate_citations(
        {
            "generation": "CVE-2024-3094 影响版本 9.9.9 [来源: CVE-2024-3094]",
            "sources": SOURCES,
            "documents": [
                Document(
                    page_content="2.0 through 2.3",
                    metadata={
                        "cve_id": "CVE-2024-3094",
                        "affected_versions": ["2.0 through 2.3"],
                    },
                )
            ],
            "route": "vuln_lookup",
        }
    )
    assert state["citation_valid"] is False
    assert state["field_warning"] == []
    assert state["field_conflict"][0]["field"] == "affected_versions"
    assert state["field_conflict"][0]["severity"] == "hard"
    assert citations.citation_gate(state) == "retry"


def test_version_comparison_supports_exclusive_bounds():
    assert citations._version_covered("2.0", ">=2.0 <2.3") is True
    assert citations._version_covered("2.3", ">=2.0 <2.3") is False
    assert citations._version_covered("2.2.9", ">2.0 <=2.3") is True
    assert citations._version_covered("2.0", ">2.0 <=2.3") is False


def test_get_cve_document_exposes_explicit_version_ranges_only():
    from graph.nodes.tool_docs import get_cve_document

    doc = get_cve_document(
        {
            "found": True,
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "affected_products": ["cpe:2.3:a:apache:log4j:2.3.1:*:*:*:*:*:*:*"],
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "versionStartIncluding": "2.0-beta9",
                                    "versionEndIncluding": "2.15.0",
                                }
                            ]
                        }
                    ]
                }
            ],
        }
    )
    assert "受影响版本: 2.0-beta9 through 2.15.0" in doc.page_content
    assert doc.metadata["affected_versions"] == ["2.0-beta9 through 2.15.0"]


def test_citation_coverage_is_observed_not_blocking(install_registry):
    install_registry({"CVE-2024-3094"})
    state = validate("CVE-2024-3094 是 xz 后门。CVSS 评分很高。")
    assert state["citation_coverage_counts"] == {
        "fact_sentences": 2,
        "cited_fact_sentences": 0,
    }
    assert state["citation_coverage"] == 0.0
    assert state["citation_valid"] is True


def test_degrade_strips_ids_and_annotates():
    state = degrade_node.degrade(
        {
            "generation": "CVE-9999-99999 影响所有版本。",
            "hallucinated_ids": ["CVE-9999-99999"],
            "sources": SOURCES,
            "documents": [],
        }
    )
    assert state["degraded"] is True
    assert state["citation_valid"] is False
    assert state["generation"].startswith("影响所有版本")
    assert "根据现有资料无法确切回答" not in state["generation"]
    assert "引用校验未完全通过，以下原文供核对" in state["generation"]
    assert "CVE-2024-3094" in state["generation"]
    # 编号从答案里剔除；注释只报数量，不回显编号本身
    # （回显等于把幻觉编号又写回最终答案，见 eval 对抗用例 A18）
    body, _, note = state["generation"].partition("\n注：")
    assert "CVE-9999-99999" not in body
    assert "CVE-9999-99999" not in note
    assert "1 个编号未在知识库中检索到" in note


def test_degrade_keeps_nonempty_answer_without_false_scrub_claim():
    state = degrade_node.degrade(
        {
            "generation": "## 结论\nCVSS 为 10.0。",
            "hallucinated_ids": [],
            "sources": SOURCES,
            "documents": [],
        }
    )
    assert state["generation"].startswith("## 结论\nCVSS 为 10.0。")
    assert "引用校验未完全通过，以下原文供核对" in state["generation"]
    assert "已剔除编号" not in state["generation"]
    assert "未在知识库中检索到" not in state["generation"]


def test_degrade_uses_excerpt_only_when_answer_is_empty():
    state = degrade_node.degrade(
        {"generation": "", "hallucinated_ids": [], "sources": SOURCES}
    )
    assert state["generation"].startswith("根据现有资料无法确切回答")
    assert "引用校验未完全通过" not in state["generation"]
