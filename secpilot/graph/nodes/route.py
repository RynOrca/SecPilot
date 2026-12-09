"""路由节点：四分类 + 复杂度（simple→Pipeline / complex→Agentic）。

路由结果写入 state，后续由 ``route_next`` 决定走 Pipeline 还是 Agentic。
本节点同时负责「每轮重置」幻觉重试计数等字段，避免 sqlite 会话跨轮污染。
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Literal

from langchain_core.output_parsers import StrOutputParser
from langchain_core.prompts import ChatPromptTemplate
from pydantic import BaseModel, Field

from core.config import get_settings
from core.llm import get_llm
from graph.nodes._utils import LLMTimeout, invoke_with_deadline
from graph.state import GraphState
from utils.log_utils import log


class RouteDecision(BaseModel):
    """路由结果：数据源/模式 + 复杂度。"""

    route: Literal[
        "vuln_lookup",
        "technique_reasoning",
        "incident_response",
        "web_search",
    ] = Field(description="问题应走哪条检索路径")
    complexity: Literal["simple", "complex"] = Field(
        description="simple 走单轮 Pipeline；complex 走 Agentic 多跳工具调用"
    )


SYSTEM_PROMPT = (
    "你是 SecPilot 的检索路由器，只输出结构化结果。\n"
    "可选 route：\n"
    "1) vuln_lookup：用户给出明确 CVE 编号，或问某个漏洞的影响版本/CVSS/是否在野利用。\n"
    "2) technique_reasoning：问攻击链、利用方式、缓解措施、ATT&CK 战术/技术、"
    "「这段行为对应哪些 TTP」等需要多跳关联的问题。\n"
    "3) incident_response：问处置流程、应急预案、值班手册、内部规范。\n"
    "4) web_search：与安全知识库无关的实时信息（新闻、天气、股价），或知识库明显不可能覆盖的内容。\n\n"
    "complexity 判定：\n"
    "- simple：一次检索或一次精确查询即可回答（单 CVE 档案、单条预案、简单定义）。\n"
    "- complex：需要多个编号/多个数据源交叉（攻击链、影响面 + 优先级、"
    "「先修哪个」的多步推理）。\n\n"
    "注意：CVE/CWE/CAPEC/T 编号必须来自知识库，不要让模型猜。"
)


@lru_cache(maxsize=1)
def _router_chain():
    prompt = ChatPromptTemplate.from_messages(
        [("system", SYSTEM_PROMPT), ("human", "{question}")]
    )
    return prompt | get_llm().with_structured_output(RouteDecision)


#: 追问指代消解（08 任务书 3.4）。system 前缀逐字固定（KVCache 硬约束），
#: 只服务于检索/路由；generate 仍用用户原话。
REWRITE_SYSTEM = (
    "你是 SecPilot 的追问改写器。用户可能在追问，本轮问题含指代（它/这个/该漏洞等）"
    "或省略了主语。请结合上一轮问答，把本轮问题改写成不依赖上下文也能独立检索的完整问题。"
    "保留原意与所有编号，不要回答问题，不要添加解释，只输出改写后的问题本身。"
    "若本轮问题已经独立完整，原样输出。"
)

#: 改写硬超时：失败/超时就退回原话，绝不拖垮首字延迟。
REWRITE_DEADLINE_S = 4.0


@lru_cache(maxsize=1)
def _rewrite_chain():
    prompt = ChatPromptTemplate.from_messages(
        [("system", REWRITE_SYSTEM), ("human", "{payload}")]
    )
    return prompt | get_llm() | StrOutputParser()


def _prior_turn(history: Any) -> tuple[str, str]:
    """取上一轮的问题与答案（去掉入口刚追加的本轮 user）。"""
    turns = [t for t in (history or []) if isinstance(t, dict)]
    if turns and turns[-1].get("role") == "user":
        turns = turns[:-1]
    prev_q = prev_a = ""
    for turn in reversed(turns):
        role = turn.get("role")
        if role == "assistant" and not prev_a:
            prev_a = str(turn.get("content") or "")
        elif role == "user" and not prev_q:
            prev_q = str(turn.get("content") or "")
        if prev_q and prev_a:
            break
    return prev_q, prev_a


def _rewrite_followup(question: str, history: Any) -> str:
    """有上一轮答案时才改写；返回独立问题，失败退回空串（调用方用原话）。"""
    prev_q, prev_a = _prior_turn(history)
    if not prev_a:
        return ""
    payload = (
        f"上一轮问题：{prev_q}\n"
        f"上一轮答案（节选）：{prev_a[:200]}\n"
        f"本轮问题：{question}"
    )
    try:
        result = invoke_with_deadline(
            lambda: _rewrite_chain().invoke({"payload": payload}),
            REWRITE_DEADLINE_S,
        )
        return str(result or "").strip()
    except LLMTimeout:
        log.warning("追问改写超过 {}s，退回原话", REWRITE_DEADLINE_S)
        return ""
    except Exception as exc:  # noqa: BLE001 - 改写失败不能影响主链路
        log.warning("追问改写失败，退回原话: {}", exc)
        return ""


#: 兜底路由用的编号形状（与 rag-core ``extract_entity_ids`` 保持一致）
_CVE_RE = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,7}(?![0-9])", re.IGNORECASE)
_KNOWLEDGE_ID_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:CWE-\d{1,5}|CAPEC-\d{1,4}|T\d{4}(?:\.\d{3})?)(?![0-9])",
    re.IGNORECASE,
)
_TECHNIQUE_WORDS = (
    "攻击链", "缓解", "ATT&CK", "战术", "技术", "利用", "原理", "弱点",
    "攻击模式", "映射", "对应", "抽象层级", "平台", "排查",
)
_RESPONSE_WORDS = ("处置", "预案", "值班", "手册", "流程", "应急", "响应")
_COMPARE_WORDS = ("和", "与", "对比", "异同", "差异", "区别", "分别", "哪个更")
#: 明显的安全域动词：命中即可用规则路由，不必等 LLM（P1-1 目标 <1.5s）。
_ACTION_WORDS = ("怎么防", "如何防", "修复", "补丁", "升级", "检测", "排查", "优先级", "先修")
#: 只用于「是否该走规则」的判据，不改变 route 语义：这些词出现说明问题在
#: 安全域内，规则路由足够稳，没必要再等一次 7s 的 LLM 分类。
_LOOKUP_WORDS = ("漏洞", "高危", "风险", "暴露面", "攻击面")

#: 路由节点硬超时（P1-1）。实测一次路由 7.6s，占整条链路 59.9s 的 12.7%；
#: 路由只做分类，超时就用规则结果，不能拖慢首字延迟。
ROUTER_DEADLINE_S = 4.0

#: 带显式编号的问题不需要 LLM 分类：编号形态本身就是最强的路由信号。
#: 实测「CVE-2021-44228 的 CVSS 是多少」走规则命中率与 LLM 一致，但省 7.6s。
_FAST_ROUTE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:CVE-\d{4}-\d{4,7}|CWE-\d{1,5}|CAPEC-\d{1,4}|T\d{4}(?:\.\d{3})?)(?![0-9])",
    re.IGNORECASE,
)


def rule_route(question: str) -> RouteDecision:
    """Deterministic fallback when the router LLM fails to produce a decision.

    ``with_structured_output`` is a single point of failure: when the model
    echoes the JSON schema instead of an instance, ``RouteDecision`` validation
    raises and the whole request dies in the first node with an empty answer
    (measured 2026-12-07: 14/26 adversarial cases returned ``answer=""``).
    Routing is cheap to approximate with rules, so never let it take the
    request down.
    """
    text = str(question or "")
    has_cve = bool(_CVE_RE.search(text))
    knowledge_ids = {m.upper() for m in _KNOWLEDGE_ID_RE.findall(text)}
    cve_ids = {m.upper() for m in _CVE_RE.findall(text)}

    if knowledge_ids or any(word in text for word in _TECHNIQUE_WORDS):
        route = "technique_reasoning"
    elif any(word in text for word in _RESPONSE_WORDS):
        route = "incident_response"
    else:
        route = "vuln_lookup"

    entity_count = len(knowledge_ids) + len(cve_ids)
    complex_question = entity_count >= 2 or (
        entity_count >= 1 and any(word in text for word in _COMPARE_WORDS)
    )
    return RouteDecision(
        route=route, complexity="complex" if complex_question else "simple"
    )


def _rule_route_applicable(question: str) -> bool:
    """规则路由是否足够可信：有编号，或命中安全域关键词。"""
    if _FAST_ROUTE_RE.search(question):
        return True
    return any(
        word in question
        for word in _TECHNIQUE_WORDS
        + _RESPONSE_WORDS
        + _COMPARE_WORDS
        + _ACTION_WORDS
        + _LOOKUP_WORDS
    )


def route_question(state: GraphState) -> dict:
    settings = get_settings()
    question = (state.get("question") or "").strip()
    if not question:
        raise ValueError("route_question 收到空问题")

    # 追问指代消解：仅服务检索/路由，generate 仍用 question 原话。
    rewritten = _rewrite_followup(question, state.get("history"))
    effective = rewritten or question
    if rewritten and rewritten != question:
        log.info("---ROUTE--- 追问改写: {!r} -> {!r}", question, rewritten)

    if _rule_route_applicable(effective):
        # 编号/安全关键词直接规则路由，不调 LLM（P1-1：7.6s -> ~0ms）
        decision = rule_route(effective)
        log.info("---ROUTE--- 规则快路径 route={} complexity={}", decision.route, decision.complexity)
    else:
        try:
            decision = invoke_with_deadline(
                lambda: _router_chain().invoke({"question": effective}),
                ROUTER_DEADLINE_S,
            )
        except LLMTimeout:
            log.warning("路由 LLM 超过 {}s，回退规则路由", ROUTER_DEADLINE_S)
            decision = rule_route(effective)
        except Exception as exc:  # noqa: BLE001 - 路由不能让整条链路失败
            log.warning("路由 LLM 失败，回退规则路由: {}", exc)
            decision = rule_route(effective)
    route = decision.route
    complexity = decision.complexity

    if route == "web_search" and not settings.web_search_enabled:
        log.warning("联网搜索已关闭，web_search 降级为 incident_response")
        route, complexity = "incident_response", "simple"

    log.info("---ROUTE--- route={} complexity={}", route, complexity)
    return {
        "question": question,
        "rewritten_question": rewritten,
        "route": route,
        "complexity": complexity,
        # 每轮重置，避免 sqlite 会话复用上一轮状态
        "transform_count": 0,
        "hallucination_retry_count": 0,
        "retry_feedback": "",
        "generation": "",
        "documents": [],
        "sources": [],
        "citation_valid": False,
        "hallucinated_ids": [],
        "degraded": False,
        "tool_calls": [],
        "id_validation": "",
        "grade_mode": "",
        "llm_calls": 0,
        "grade_elapsed_ms": 0,
    }


def route_next(state: GraphState) -> Literal["retrieve", "agentic_retrieve", "web_search"]:
    route = state.get("route")
    if route == "web_search":
        return "web_search"
    if state.get("complexity") == "complex":
        return "agentic_retrieve"
    return "retrieve"
