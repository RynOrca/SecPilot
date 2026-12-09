# -*- coding: utf-8 -*-
"""保事实紧凑上下文（PERF-CACHE-B v2）契约：
默认关闭不改变行为；开启后只对 simple 题压缩，**散文事实保留**（版本区间等），
只去参考链接/URL 与重复行；sources 仍用原始文档。q005 回归须守住。"""
from __future__ import annotations

import importlib

from langchain_core.documents import Document
from langchain_core.messages import AIMessage

generate_node = importlib.import_module("graph.nodes.generate")
utils = importlib.import_module("graph.nodes._utils")
from core.config import get_settings  # noqa: E402

# 模拟 q005：CPE 通配，版本区间只写在散文里
DOC = Document(
    page_content=(
        "CVE-2026-17362 | CVSS 9.8 (CRITICAL) | 发布 2026-11-07\n"
        "KEV: False | EPSS: 0.005\n"
        "CWE: CWE-862\n"
        "受影响产品: cpe:2.3:a:ibm:api_connect:*:*:*:*:*:*:*:*\n"
        "描述: CVE-2026-17362\n"
        "IBM API Connect 12.1.0.0 through 12.1.1.2 could allow a remote attacker to "
        "create, modify, or delete tenants due to missing authorization.\n"
        "参考链接: https://www.ibm.com/support/pages/node/7295635\n"
        "参考: https://example.com/a"
    ),
    metadata={
        "cve_id": "CVE-2026-17362", "source_type": "nvd", "doc_key": "cve:CVE-2026-17362",
        "cvss_score": 9.8, "severity": "CRITICAL", "in_kev": False,
        "affected_products": ["cpe:2.3:a:ibm:api_connect:*:*:*:*:*:*:*:*"],
    },
)


def test_compact_keeps_prose_facts_drops_refs():
    out = utils._compact_content(DOC.page_content)
    # 散文事实保留 + 版本区间抽成结构化行
    assert "12.1.0.0 through 12.1.1.2" in out
    assert "受影响版本: 12.1.0.0 through 12.1.1.2" in out
    assert "missing authorization" in out
    # 参考链接 / URL 去掉
    assert "参考链接:" not in out and "参考:" not in out and "https://" not in out
    # 结构化字段保留
    assert "CVSS 9.8" in out and "CWE: CWE-862" in out


def test_compact_documents_preserves_metadata():
    compact = utils.compact_documents([DOC])
    assert compact[0].metadata == DOC.metadata


def test_compact_context_keeps_source_calibration_and_prose():
    ctx = utils.format_context(utils.compact_documents([DOC]))
    assert "[来源: CVE-2026-17362]" in ctx
    assert "【系统校准】" in ctx
    assert "12.1.0.0 through 12.1.1.2" in ctx
    assert "https://" not in ctx


def test_q005_regression_version_range_preserved():
    """q005 判分点 affected_versions 只在散文，压缩后必须仍在上下文里。"""
    ctx = utils.format_context(utils.compact_documents([DOC]))
    assert "12.1.0.0" in ctx and "12.1.1.2" in ctx


def _run_generate(monkeypatch, complexity, enabled):
    settings = get_settings()
    monkeypatch.setattr(settings, "context_compact_enabled", enabled, raising=False)
    captured = {}

    class FakeLLM:
        def invoke(self, messages, config=None):
            captured["messages"] = messages
            return AIMessage(content="## 结论\n测试答案 [来源: CVE-2026-17362]")

        def stream(self, messages, config=None):
            captured["messages"] = messages
            yield AIMessage(content="## 结论\n测试答案 [来源: CVE-2026-17362]")

    monkeypatch.setattr(generate_node, "get_llm", lambda: FakeLLM())
    state = {
        "question": "CVE-2026-17362 受影响的版本范围是什么？",
        "documents": [DOC],
        "complexity": complexity,
        "hallucination_retry_count": 0,
        "retry_feedback": "",
    }
    out = generate_node.generate(state)
    return captured["messages"], out


def test_disabled_keeps_full_context(monkeypatch):
    messages, _ = _run_generate(monkeypatch, "simple", False)
    assert messages[0].content == generate_node._SYSTEM_CONTENT
    assert "https://" in messages[1].content  # 全文含参考链接


def test_enabled_simple_compacts_and_adds_primer(monkeypatch):
    messages, out = _run_generate(monkeypatch, "simple", True)
    assert generate_node._COMPACT_PRIMER in messages[0].content
    assert "https://" not in messages[1].content          # 参考链接被去掉
    assert "12.1.0.0 through 12.1.1.2" in messages[1].content  # 散文事实保留
    assert "[来源: CVE-2026-17362]" in messages[1].content
    assert out["sources"][0]["identifier"] == "CVE-2026-17362"


def test_enabled_complex_keeps_full(monkeypatch):
    messages, _ = _run_generate(monkeypatch, "complex", True)
    assert messages[0].content == generate_node._SYSTEM_CONTENT
    assert "https://" in messages[1].content