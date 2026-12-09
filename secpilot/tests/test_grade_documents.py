# -*- coding: utf-8 -*-
"""P0-2：精排主路径 0 次 LLM 调用；降级路径并发评分。"""

from __future__ import annotations

import asyncio
import importlib
import time
from types import SimpleNamespace

from langchain_core.documents import Document

grade = importlib.import_module("graph.nodes.grade_documents")


def make_documents(count: int = 4) -> list[Document]:
    return [
        Document(page_content=f"候选文档 {index}", metadata={"doc_key": f"k{index}"})
        for index in range(count)
    ]


class FakeReranker:
    def __init__(self, scores: list[float]) -> None:
        self.scores = scores
        self.calls = 0

    def score(self, query: str, passages: list[str]) -> list[float]:
        self.calls += 1
        return self.scores[: len(passages)]


class FakeChain:
    def __init__(self, delay: float = 0.05) -> None:
        self.delay = delay
        self.calls = 0

    async def ainvoke(self, payload: dict) -> SimpleNamespace:
        self.calls += 1
        await asyncio.sleep(self.delay)
        relevant = "候选文档 1" not in payload["document"]
        return SimpleNamespace(binary_score="yes" if relevant else "no")


def test_rerank_path_uses_zero_llm_calls(monkeypatch):
    # P1-2：候选数 <= rerank_top_k(4) 会跳过精排，这里必须给 5 条才走到精排
    reranker = FakeReranker([0.9, -1.0, 0.2, 0.5, -1.0])
    monkeypatch.setattr(grade, "get_reranker", lambda: reranker)

    def _fail_chain():  # 精排命中时不应构建 LLM 评分链
        raise AssertionError("精排路径不应调用 LLM 评分")

    monkeypatch.setattr(grade, "_grader_chain", _fail_chain)

    state = grade.grade_documents({"question": "q", "documents": make_documents(5)})

    assert state["grade_mode"] == "rerank"
    assert state["llm_calls"] == 0
    assert reranker.calls == 1
    assert [doc.metadata["doc_key"] for doc in state["documents"]] == ["k0", "k3", "k2"]
    assert all(doc.metadata["rerank_score"] is not None for doc in state["documents"])


def test_small_candidate_set_skips_rerank(monkeypatch):
    """P1-2：候选 1 条（get_cve 场景）时跳过精排，0 LLM、0 rerank、全保留。"""
    reranker = FakeReranker([0.9])

    def _no_rerank():
        raise AssertionError("候选数 <= rerank_top_k 时不应加载 reranker")

    monkeypatch.setattr(grade, "get_reranker", _no_rerank)

    state = grade.grade_documents({"question": "q", "documents": make_documents(1)})

    assert state["grade_mode"] == "skip_small"
    assert state["llm_calls"] == 0
    assert state["grade_elapsed_ms"] == 0
    assert [doc.metadata["doc_key"] for doc in state["documents"]] == ["k0"]


def test_concurrent_fallback_filters_and_counts(monkeypatch):
    monkeypatch.setattr(grade, "get_reranker", lambda: None)
    chain = FakeChain()
    monkeypatch.setattr(grade, "_grader_chain", lambda: chain)

    started = time.perf_counter()
    state = grade.grade_documents({"question": "q", "documents": make_documents(5)})
    elapsed = time.perf_counter() - started

    assert state["grade_mode"] == "llm_concurrent"
    assert state["llm_calls"] == 5
    assert chain.calls == 5
    assert [doc.metadata["doc_key"] for doc in state["documents"]] == ["k0", "k2", "k3", "k4"]
    # 5 次 50ms 串行至少 250ms；并发应在 150ms 内
    assert elapsed < 0.15, elapsed


def test_reranker_failure_falls_back(monkeypatch):
    class BrokenReranker:
        def score(self, query, passages):
            raise RuntimeError("model download failed")

    chain = FakeChain(delay=0.0)
    monkeypatch.setattr(grade, "get_reranker", lambda: BrokenReranker())
    monkeypatch.setattr(grade, "_grader_chain", lambda: chain)

    state = grade.grade_documents({"question": "q", "documents": make_documents(6)})
    assert state["grade_mode"] == "llm_concurrent"
    assert chain.calls == 6


def test_empty_documents_short_circuit(monkeypatch):
    monkeypatch.setattr(grade, "get_reranker", lambda: (_ for _ in ()).throw(AssertionError()))
    state = grade.grade_documents({"question": "q", "documents": []})
    assert state["grade_mode"] == "empty"
    assert state["llm_calls"] == 0
    assert state["documents"] == []


def test_decide_to_generate_keeps_two_rewrite_budget():
    assert grade.decide_to_generate({"documents": [], "transform_count": 0}) == "transform_query"
    assert grade.decide_to_generate({"documents": [], "transform_count": 2}) == "web_search"
    assert grade.decide_to_generate({"documents": [object()], "transform_count": 0}) == "generate"


# ----------------------------------------------------------------------
# P2：评分链失败不得杀掉答案
# ----------------------------------------------------------------------

class BrokenChain:
    def __init__(self) -> None:
        self.calls = 0

    async def ainvoke(self, payload: dict):
        self.calls += 1
        raise ValueError("Field required")


def test_single_grade_failure_keeps_document(monkeypatch):
    """单篇评分抛错（flash 回填 schema）时保守保留该文档。"""
    monkeypatch.setattr(grade, "get_reranker", lambda: None)
    chain = BrokenChain()
    monkeypatch.setattr(grade, "_grader_chain", lambda: chain)

    state = grade.grade_documents({"question": "q", "documents": make_documents(5)})

    assert state["grade_mode"] == "llm_concurrent"
    assert len(state["documents"]) == 5, "评分失败不能把候选文档清空"
    assert chain.calls == 5


def test_grade_all_tolerates_raised_exceptions():
    class Chain:
        async def ainvoke(self, payload):
            raise RuntimeError("boom")

    flags = asyncio.run(grade._grade_all(Chain(), "q", make_documents(2)))
    assert flags == [True, True]


def test_whole_fallback_failure_keeps_documents(monkeypatch):
    """run_sync 整体失败时不过滤，直接返回全部候选。"""
    monkeypatch.setattr(grade, "get_reranker", lambda: None)
    monkeypatch.setattr(grade, "_grader_chain", lambda: object())

    def _raise(_factory):
        raise RuntimeError("event loop closed")

    monkeypatch.setattr(grade, "run_sync", _raise)

    state = grade.grade_documents({"question": "q", "documents": make_documents(6)})

    assert state["grade_mode"] == "llm_failed"
    assert len(state["documents"]) == 6
