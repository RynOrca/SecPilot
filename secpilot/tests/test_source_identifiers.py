"""来源标识与 get_cve 多来源展开的单测（SRC-1 / PERF-1）。

回归背景：
- 以前 get_cve 只返回一篇 NVD 文档，``in_kev=True`` 只是布尔，KEV 结论只能
  引 NVD 记录，"是否真的在 CISA KEV 里"无法溯源；
- 同一编号的 NVD / KEV / EPSS 文档主标识都是 ``CVE-xxx``，引用分不清来源；
- ``search_vulns`` 已在 rag-core 用同一模型打过 ``rerank_score``，主项目又整批
  重新精排一遍（实测 9.1s），纯浪费。
"""

from __future__ import annotations

import importlib

import pytest

tool_docs = importlib.import_module("graph.nodes.tool_docs")
utils = importlib.import_module("graph.nodes._utils")
grade = importlib.import_module("graph.nodes.grade_documents")

Document = utils.Document if hasattr(utils, "Document") else None
if Document is None:  # pragma: no cover - 兼容导入方式差异
    from langchain_core.documents import Document


def _cve_payload() -> dict:
    return {
        "found": True,
        "cve_id": "CVE-2021-44228",
        "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP",
        "cvss_score": 10.0,
        "severity": "HIGH",
        "published_date": "2021-12-10",
        "affected_products": ["cpe:2.3:a:siemens:log4j:*:*:*:*:*:*:*:*"],
        "cwe_ids": ["CWE-502"],
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
        "in_kev": True,
        "epss_score": 0.99999,
        "related_records": [
            {
                "source_type": "kev",
                "text": "CVE-2021-44228\n厂商: Apache\n处置要求: 按厂商说明应用更新\n修复截止日期: 2022-04-15",
                "metadata": {"cve_id": "CVE-2021-44228", "source_type": "kev"},
            },
            {
                "source_type": "epss",
                "text": "CVE-2021-44228 EPSS 0.99999",
                "metadata": {"cve_id": "CVE-2021-44228", "source_type": "epss"},
            },
        ],
    }


def test_get_cve_expands_every_source() -> None:
    documents = tool_docs.to_documents("get_cve", _cve_payload())

    assert [doc.metadata["source_type"] for doc in documents] == ["nvd", "kev", "epss"]
    assert len({doc.metadata["doc_key"] for doc in documents}) == 3
    assert "修复截止日期" in documents[1].page_content


def test_get_cve_without_related_records_stays_single_document() -> None:
    payload = _cve_payload()
    payload["related_records"] = []

    documents = tool_docs.to_documents("get_cve", payload)
    assert len(documents) == 1


def test_identifiers_distinguish_sources() -> None:
    documents = tool_docs.to_documents("get_cve", _cve_payload())
    identifiers = [utils.document_identifier(doc.metadata) for doc in documents]

    assert identifiers[0] == "CVE-2021-44228"
    assert identifiers[1] == "KEV:CVE-2021-44228"
    assert identifiers[2] == "EPSS:CVE-2021-44228"


def test_other_sources_keep_plain_identifiers() -> None:
    assert (
        utils.document_identifier({"source_type": "cwe", "cwe_id": "CWE-787"}) == "CWE-787"
    )
    assert (
        utils.document_identifier({"source_type": "attack", "attack_technique_id": "T1110"})
        == "T1110"
    )


def _search_document(index: int, score: float) -> "Document":
    return Document(
        page_content=f"chunk {index}",
        metadata={"tool": "search_vulns", "source_type": "nvd", "rerank_score": score},
    )


def test_reuse_rerank_keeps_service_side_order() -> None:
    documents = [
        _search_document(0, 0.2),
        _search_document(1, 0.9),
        _search_document(2, 0.5),
        _search_document(3, 0.1),
        _search_document(4, 0.7),
    ]
    state = grade.grade_documents({"question": "q", "documents": documents})

    assert state["grade_mode"] == "reuse_rerank"
    assert state["grade_elapsed_ms"] == 0
    assert [doc.page_content for doc in state["documents"]] == ["chunk 1", "chunk 4", "chunk 2", "chunk 0"]


def test_reuse_rerank_refuses_mixed_sources() -> None:
    documents = [_search_document(0, 0.9), _search_document(1, 0.8)]
    documents[1].metadata = {"tool": "correlate_chain", "source_type": "attack"}
    documents += [_search_document(i, 0.5) for i in range(2, 6)]

    # 混入未打分的文档时不能复用（服务端没给它分数），必须回落到真实精排/LLM。
    assert grade._reuse_rerank("q", documents) is None


def test_reuse_rerank_refuses_missing_score() -> None:
    documents = [_search_document(i, 0.5) for i in range(6)]
    documents[0].metadata = {"tool": "search_vulns", "source_type": "nvd"}

    assert grade._reuse_rerank("q", documents) is None


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(pytest.main([__file__, "-q"]))
