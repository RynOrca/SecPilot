# -*- coding: utf-8 -*-
"""P0-1：连续 3 次幻觉必须走 degrade，而不是死循环。"""

from __future__ import annotations

import importlib

from langchain_core.documents import Document
from langgraph.checkpoint.memory import MemorySaver

import graph.workflow as workflow
from graph.nodes.generate import retry_count_for

citations_module = importlib.import_module("graph.nodes.validate_citations")


class AlwaysMissingRegistry:
    available = True

    def exists(self, identifier: str) -> bool:
        return False


def _build_graph(monkeypatch, answer_builder):
    document = Document(
        page_content="xz backdoor, CVE-2024-3094",
        metadata={
            "cve_id": "CVE-2024-3094",
            "source_type": "nvd",
            "doc_key": "nvd:CVE-2024-3094",
        },
    )
    calls = {"generate": 0, "validate": 0}

    monkeypatch.setattr(
        workflow,
        "route_question",
        lambda state: {
            "question": state["question"],
            "route": "vuln_lookup",
            "complexity": "simple",
            "hallucination_retry_count": 0,
            "transform_count": 0,
            "retry_feedback": "",
            "documents": [],
        },
    )
    monkeypatch.setattr(workflow, "route_next", lambda state: "retrieve")
    monkeypatch.setattr(
        workflow,
        "retrieve",
        lambda state: {
            "documents": [document],
            "tool_calls": [{"node": "retrieve", "tool": "get_cve", "ok": True}],
        },
    )
    monkeypatch.setattr(workflow, "grade_documents", lambda state: {"documents": state["documents"]})
    monkeypatch.setattr(workflow, "decide_to_generate", lambda state: "generate")

    def fake_generate(state):
        calls["generate"] += 1
        return {
            "documents": state.get("documents") or [],
            "generation": answer_builder(calls["generate"]),
            "sources": [
                {
                    "source_type": "nvd",
                    "identifier": "CVE-2024-3094",
                    "snippet": "xz backdoor",
                    "score": 0.9,
                }
            ],
            "hallucination_retry_count": retry_count_for(state),
        }

    monkeypatch.setattr(workflow, "generate", fake_generate)

    real_validate = citations_module.validate_citations

    def counting_validate(state):
        calls["validate"] += 1
        return real_validate(state)

    monkeypatch.setattr(workflow, "validate_citations", counting_validate)
    monkeypatch.setattr(citations_module, "get_registry", lambda: AlwaysMissingRegistry())
    return workflow.build_graph(checkpointer=MemorySaver()), calls


def test_hallucinated_ids_scrub_without_regenerating(monkeypatch):
    """只有编号编造时不再重生成：一次 generate 收尾（PERF-4）。"""
    graph, calls = _build_graph(
        monkeypatch, lambda n: f"第 {n} 次编造 CVE-9999-99999 [来源: CVE-2024-3094]"
    )
    config = workflow.invocation_config("scrub-test")
    final_state = graph.invoke({"question": "CVE-2024-3094 是什么"}, config=config)

    assert calls == {"generate": 1, "validate": 1}, calls
    assert final_state["citation_valid"] is True
    assert not final_state.get("degraded")
    assert "CVE-9999-99999" not in final_state["generation"]
    assert "编号待核实" in final_state["generation"]
    # 合法角标不能被清洗掉
    assert "[来源: CVE-2024-3094]" in final_state["generation"]


def test_three_invalid_markers_degrade_instead_of_loop(monkeypatch):
    """角标引用了不存在的来源时仍要重试，3 次后降级（不能无限循环）。"""
    graph, calls = _build_graph(
        monkeypatch, lambda n: f"第 {n} 次引用不存在来源 [来源: CVE-2000-0001]"
    )
    config = workflow.invocation_config("loop-test")
    final_state = graph.invoke({"question": "CVE-2024-3094 是什么"}, config=config)

    assert calls["generate"] == 3, calls
    assert calls["validate"] == 3, calls
    assert final_state["hallucination_retry_count"] == 2
    assert final_state["degraded"] is True
    assert final_state["citation_valid"] is False
    assert final_state["generation"].startswith("第 3 次引用不存在来源")
    assert "引用校验未完全通过，以下原文供核对" in final_state["generation"]
    assert "根据现有资料无法确切回答" not in final_state["generation"]


def test_retry_count_only_increments_with_feedback():
    assert retry_count_for({"hallucination_retry_count": 0, "retry_feedback": ""}) == 0
    assert retry_count_for({"hallucination_retry_count": 0, "retry_feedback": "bad"}) == 1
    assert retry_count_for({"hallucination_retry_count": 1, "retry_feedback": "bad"}) == 2
    assert retry_count_for({}) == 0


def test_graph_has_no_unbounded_generate_self_loop():
    graph = workflow.build_graph(checkpointer=MemorySaver())
    edges = {(edge.source, edge.target) for edge in graph.get_graph().edges}
    # generate 只能经 validate_citations 回到自己，不能再有 generate -> generate
    assert ("generate", "generate") not in edges
    assert ("validate_citations", "generate") in edges
    assert ("validate_citations", "degrade") in edges
