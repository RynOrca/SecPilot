# -*- coding: utf-8 -*-
"""检索节点单测：路由形态、MCP 返回体转换、业务错误与传输失败降级。"""

from __future__ import annotations

import asyncio
import importlib

import pytest
from langchain_core.documents import Document

from graph.nodes._utils import run_sync

# graph/nodes/__init__.py 把同名函数导出到包上，`import graph.nodes.retrieve as x`
# 会拿到函数而不是模块，这里显式取模块。
retrieve_node = importlib.import_module("graph.nodes.retrieve")


class FakeClient:
    payload: object = None
    error: Exception | None = None
    calls: list[tuple[str, dict]] = []

    def __init__(self, *_args, **_kwargs) -> None:
        pass

    async def call(self, name: str, arguments: dict):
        FakeClient.calls.append((name, arguments))
        if FakeClient.error is not None:
            raise FakeClient.error
        return FakeClient.payload


@pytest.fixture(autouse=True)
def _patch_client(monkeypatch):
    FakeClient.calls = []
    FakeClient.error = None
    FakeClient.payload = None
    monkeypatch.setattr(retrieve_node, "RagMcpClient", FakeClient)
    yield


def run(question: str, payload, error: Exception | None = None):
    FakeClient.payload = payload
    FakeClient.error = error
    return retrieve_node.retrieve({"question": question})


# ------------------------------------------------------------------ 路由
@pytest.mark.parametrize(
    ("question", "tool", "args"),
    [
        ("CVE-2024-3094 是什么？影响哪些版本？", "get_cve", {"cve_id": "CVE-2024-3094"}),
        ("cve-2024-3094 的攻击链是什么", "correlate_chain", {"cve_id": "CVE-2024-3094"}),
        ("CVE-2021-44228 怎么缓解", "correlate_chain", {"cve_id": "CVE-2021-44228"}),
        ("本周最该修哪些漏洞", "prioritize", {"period": "7d", "top_k": 10}),
        ("本月优先级排序", "prioritize", {"period": "30d", "top_k": 10}),
        ("Apache 反序列化漏洞怎么防", "search_vulns", {"query": "Apache 反序列化漏洞怎么防", "top_k": 10}),
        ("这段样本行为对应哪些 ATT&CK TTP", "search_vulns", {"query": "这段样本行为对应哪些 ATT&CK TTP", "top_k": 10}),
    ],
)
def test_choose_tool(question, tool, args):
    assert retrieve_node._choose(question) == (tool, args)


def test_cve_beats_priority_hint():
    # 带编号时不能被「紧急」误导去走 prioritize（prioritize 不接受 cve_id）
    tool, args = retrieve_node._choose("CVE-2024-3094 为什么这么紧急")
    assert tool == "get_cve" and args["cve_id"] == "CVE-2024-3094"


# ------------------------------------------------------ P0-4 标量字段强制 get_cve
@pytest.mark.parametrize(
    "question",
    [
        # q001 / q013 / q014：路由 LLM 实测判成 technique_reasoning
        "CVE-2026-123218 对应的 IBM Aspera Faspex 授权绕过漏洞，其 CVSS 基础评分是多少？",
        "CVE-2026-129448 是 Apache Roller 的不可信数据反序列化漏洞，它的 EPSS 30 天利用概率评分是多少？",
        "CVE-2026-133968 是 MONAI Label 的目录遍历导致远程代码执行漏洞，它的 EPSS 30 天利用概率评分是多少？",
        # q006
        "CVE-2026-123890 是 VMware vCenter 的身份验证绕过漏洞，它是否被列入 CISA KEV 在野利用清单？",
    ],
)
def test_scalar_field_question_forces_get_cve(question):
    # 即使路由被判成 technique_reasoning，也必须走 get_cve
    tool, args = retrieve_node._choose(question, route="technique_reasoning")
    assert tool == "get_cve"
    assert args["cve_id"] == retrieve_node.CVE_RE.search(question).group(0).upper()


@pytest.mark.parametrize(
    "question",
    [
        "CVE-2024-3094 的攻击链是什么？CVSS 是多少？",  # 链式意图优先
        "CVE-2021-44228 怎么缓解",
        "CVE-2024-3094 对应哪个 ATT&CK 战术",
    ],
)
def test_chain_intent_beats_scalar_hint(question):
    tool, _ = retrieve_node._choose(question, route="technique_reasoning")
    assert tool == "correlate_chain"


# ------------------------------------------------------------------ 转换
def test_search_vulns_to_documents():
    payload = [
        {
            "chunk_text": "Log4Shell 允许远程代码执行",
            "metadata": {"cve_id": "CVE-2021-44228", "source_type": "nvd", "published_ts": 1},
            "rerank_score": 0.87,
        }
    ]
    result = run("log4j 漏洞是什么", payload)
    docs = result["documents"]
    assert len(docs) == 1 and isinstance(docs[0], Document)
    assert docs[0].page_content.startswith("Log4Shell")
    assert docs[0].metadata["tool"] == "search_vulns"
    assert docs[0].metadata["rerank_score"] == 0.87
    assert FakeClient.calls[0][0] == "search_vulns"


def test_get_cve_document_contains_scores():
    payload = {
        "found": True,
        "cve_id": "CVE-2024-3094",
        "description": "xz backdoor",
        "cvss_score": 10.0,
        "severity": "CRITICAL",
        "published_date": "2024-03-29",
        "affected_products": ["cpe:2.3:a:tukaani:xz:5.6.0"],
        "cwe_ids": ["CWE-506"],
        "references": ["https://example.com"],
        "in_kev": True,
        "epss_score": 0.97,
    }
    result = run("CVE-2024-3094 是什么", payload)
    doc = result["documents"][0]
    assert "CVSS 10.0" in doc.page_content
    assert "KEV: True" in doc.page_content
    assert "EPSS: 0.97" in doc.page_content
    assert "CWE-506" in doc.page_content
    assert doc.metadata["tool"] == "get_cve"


def test_get_cve_not_found_document():
    payload = {"found": False, "cve_id": "CVE-9999-99999", "error": {"code": "CVE_NOT_FOUND", "message": "no"}}
    doc = run("CVE-9999-99999 是什么", payload)["documents"][0]
    assert doc.metadata["error"]["code"] == "CVE_NOT_FOUND"
    assert "CVE_NOT_FOUND" in doc.page_content


def test_prioritize_documents():
    payload = [
        {
            "cve_id": "CVE-2024-3094",
            "title": "xz",
            "score": 0.98,
            "score_breakdown": {"cvss": 0.3, "epss": 0.38, "kev": 0.3},
            "cvss_score": 10.0,
            "severity": "CRITICAL",
            "epss_score": 0.97,
            "in_kev": True,
            "published_date": "2024-03-29",
        }
    ]
    docs = run("本周最该修哪些漏洞", payload)["documents"]
    assert len(docs) == 1
    assert "score=0.98" in docs[0].page_content
    assert docs[0].metadata["tool"] == "prioritize"


def test_correlate_chain_document():
    payload = {
        "found": True,
        "cve_id": "CVE-2021-44228",
        "nodes": [{"id": "CWE-502", "type": "cwe", "label": "Deserialization", "found": True}],
        "edges": [{"source": "CVE-2021-44228", "target": "CWE-502", "relation": "has-weakness"}],
        "mitigations": [{"id": "course-of-action--1", "name": "Block JNDI", "description": "禁用远程类加载"}],
        "missing": [{"id": "CAPEC-1", "type": "capec"}],
    }
    doc = run("CVE-2021-44228 的攻击链", payload)["documents"][0]
    assert "缓解措施" in doc.page_content and "Block JNDI" in doc.page_content
    assert "缺失环节: capec:CAPEC-1" in doc.page_content
    assert doc.metadata["tool"] == "correlate_chain"


def test_business_error_list():
    payload = [{"error": {"code": "COLLECTION_UNAVAILABLE", "message": "集合不存在"}}]
    docs = run("log4j 漏洞", payload)["documents"]
    assert len(docs) == 1
    assert docs[0].metadata["error"]["code"] == "COLLECTION_UNAVAILABLE"
    assert "未连接" not in docs[0].page_content


def test_transport_failure_degrades():
    docs = run("log4j 漏洞", None, error=RuntimeError("connection refused"))["documents"]
    assert len(docs) == 1
    assert docs[0].metadata["error"]["code"] == "MCP_UNAVAILABLE"
    assert "connection refused" in docs[0].page_content


def test_empty_question_returns_no_documents():
    state = retrieve_node.retrieve({"question": "   "})
    assert state["documents"] == []
    assert state["tool_calls"] == []


def test_run_sync_inside_running_loop():
    async def scenario():
        return run_sync(lambda: asyncio.sleep(0, result="ok"))

    assert asyncio.run(scenario()) == "ok"



# ------------------------------------------------------ P1-3 source_type 配额


def _doc(source_type: str, key: str) -> Document:
    return Document(page_content=key, metadata={"source_type": source_type, "doc_key": key})


def test_quota_caps_single_source_type():
    # 复现 q059：10 条里 8 条 kev
    docs = [_doc("kev", f"k{i}") for i in range(8)] + [_doc("cwe", f"c{i}") for i in range(2)]
    out = retrieve_node.apply_source_quota(docs, limit=10, per_type=3)
    types = [d.metadata["source_type"] for d in out]
    assert types.count("kev") <= 3
    assert len(out) <= 10


def test_quota_requires_nvd_for_cve_questions():
    docs = [_doc("kev", f"k{i}") for i in range(6)] + [_doc("nvd", "n0")]
    out = retrieve_node.apply_source_quota(docs, limit=4, per_type=2, require_nvd=True)
    assert "nvd" in [d.metadata["source_type"] for d in out]


def test_quota_preserves_original_order():
    docs = [_doc("nvd", "a"), _doc("kev", "b"), _doc("cve", "c")]
    out = retrieve_node.apply_source_quota(docs, limit=10, per_type=5)
    assert [d.metadata["doc_key"] for d in out] == ["a", "b", "c"]
