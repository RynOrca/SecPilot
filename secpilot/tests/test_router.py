# -*- coding: utf-8 -*-
"""四分类路由 + 复杂度 + 每轮状态重置。"""

from __future__ import annotations

import importlib
from types import SimpleNamespace

import pytest

route = importlib.import_module("graph.nodes.route")


class FakeChain:
    def __init__(self, decision: SimpleNamespace) -> None:
        self.decision = decision

    def invoke(self, payload: dict) -> SimpleNamespace:
        return self.decision


@pytest.fixture
def router(monkeypatch):
    def _install(route_name: str, complexity: str, web_enabled: bool = True) -> None:
        monkeypatch.setattr(
            route,
            "_router_chain",
            lambda: FakeChain(SimpleNamespace(route=route_name, complexity=complexity)),
        )
        monkeypatch.setattr(
            route, "get_settings", lambda: SimpleNamespace(web_search_enabled=web_enabled)
        )

    return _install


@pytest.mark.parametrize(
    ("route_name", "complexity", "expected_next"),
    [
        ("vuln_lookup", "simple", "retrieve"),
        ("incident_response", "simple", "retrieve"),
        ("technique_reasoning", "complex", "agentic_retrieve"),
        ("vuln_lookup", "complex", "agentic_retrieve"),
        ("web_search", "simple", "web_search"),
    ],
)
def test_route_sets_mode_and_next(router, route_name, complexity, expected_next):
    router(route_name, complexity)
    state = route.route_question(
        {
            "question": "问题",
            "transform_count": 2,
            "hallucination_retry_count": 2,
            "retry_feedback": "旧反馈",
            "documents": [object()],
        }
    )
    assert state["route"] == route_name
    assert state["complexity"] == complexity
    assert state["transform_count"] == 0
    assert state["hallucination_retry_count"] == 0
    assert state["retry_feedback"] == ""
    assert state["sources"] == []
    assert state["documents"] == []
    assert route.route_next(state) == expected_next


def test_web_search_falls_back_when_disabled(router):
    router("web_search", "simple", web_enabled=False)
    state = route.route_question({"question": "今天长沙天气"})
    assert state["route"] == "incident_response"
    assert state["complexity"] == "simple"
    assert route.route_next(state) == "retrieve"


def test_empty_question_rejected(router):
    router("vuln_lookup", "simple")
    with pytest.raises(ValueError):
        route.route_question({"question": "   "})


# ---------------------------------------------------------------- 规则兜底


class BrokenChain:
    def invoke(self, payload: dict):
        raise ValueError("Invalid JSON: model echoed the schema instead of an instance")


def test_route_falls_back_to_rules_when_llm_fails(monkeypatch):
    """实测 2026-12-07：结构化输出解析失败会让整条链路返回空答案（14/26）。"""
    monkeypatch.setattr(route, "_router_chain", lambda: BrokenChain())
    monkeypatch.setattr(
        route, "get_settings", lambda: SimpleNamespace(web_search_enabled=False)
    )

    state = route.route_question({"question": "CVE-2021-44228 的 CVSS 评分是多少？"})

    assert state["route"] == "vuln_lookup"
    assert state["complexity"] == "simple"
    assert route.route_next(state) == "retrieve"


@pytest.mark.parametrize(
    ("question", "expected_route", "expected_complexity"),
    [
        ("CVE-2021-44228 的 CVSS 评分是多少？", "vuln_lookup", "simple"),
        ("什么是越界写入（CWE-787）？它的抽象层级是什么？", "technique_reasoning", "simple"),
        (
            "CAPEC-112 映射到哪项 ATT&CK 技术？",
            "technique_reasoning",
            "simple",
        ),
        (
            "CVE-2026-90436 与 CVE-2026-115338 在 KEV 和 EPSS 上有何差异？",
            "vuln_lookup",
            "complex",
        ),
        ("值班时发现可疑进程注入，处置流程是什么？", "incident_response", "simple"),
    ],
)
def test_rule_route_shapes(question, expected_route, expected_complexity):
    decision = route.rule_route(question)
    assert decision.route == expected_route
    assert decision.complexity == expected_complexity


def test_rule_route_never_returns_web_search():
    """规则兜底不猜联网：关掉联网时 web_search 会被降级，兜底直接避开它。"""
    for question in ("今天长沙天气", "比特币价格", "帮我写首诗"):
        assert route.rule_route(question).route != "web_search"


# ---------------------------------------------------------------- P1-1 编号快路径


class ExplodingChain:
    def invoke(self, payload: dict):
        raise AssertionError("带编号的问题不应调用路由 LLM")


def test_identifier_question_skips_router_llm(monkeypatch):
    """P1-1：带 CVE/CWE/CAPEC/T 编号直接规则路由，实测省掉 7.6s。"""
    monkeypatch.setattr(route, "_router_chain", lambda: ExplodingChain())
    monkeypatch.setattr(
        route, "get_settings", lambda: SimpleNamespace(web_search_enabled=True)
    )

    state = route.route_question({"question": "CVE-2021-44228 的 CVSS 评分是多少？"})
    assert state["route"] == "vuln_lookup"
    assert state["complexity"] == "simple"

    state = route.route_question({"question": "CWE-787 的抽象层级是什么"})
    assert state["route"] == "technique_reasoning"


def test_plain_question_still_uses_router_llm(router):
    """既无编号也无安全关键词时才交给 LLM，避免规则把口语问题判死。"""
    router("incident_response", "simple")
    state = route.route_question({"question": "帮我总结一下这个情况"})
    assert state["route"] == "incident_response"
