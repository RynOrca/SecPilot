"""文档相关性过滤（P0-2）。

主路径：本地 Cross-Encoder（bge-reranker-v2-m3）一次批量打分，LLM 调用 0 次。
降级路径：reranker 不可用/加载失败时，用 asyncio.gather 并发调用 LLM 评分，
替代原来的「逐篇串行 invoke」。两条路径都把模式、LLM 调用次数、耗时写回 state。
"""

from __future__ import annotations

import asyncio
import time
from functools import lru_cache
from typing import Any, Literal

from langchain_core.prompts import ChatPromptTemplate
from pydantic import BaseModel, Field

from core.config import get_settings
from core.llm import get_llm
from core.reranker import get_reranker
from graph.nodes._utils import as_document_list, run_sync
from graph.state import GraphState
from utils.log_utils import log


class GradeDocuments(BaseModel):
    """对检索到的文档进行相关性评分的二元判断"""

    binary_score: str = Field(description="文档是否与问题相关，取值为'yes'或'no'")


@lru_cache(maxsize=1)
def _grader_chain():
    system = (
        "你是一个评估检索文档与用户问题相关性的评分器。\n"
        "如果文档包含与用户问题相关的关键词或语义含义，则评为相关。\n"
        "不需要非常严格的测试，目的是过滤掉错误的检索结果。\n"
        "给出'yes'或'no'的二元评分来表示文档是否与问题相关。"
    )
    prompt = ChatPromptTemplate.from_messages(
        [
            ("system", system),
            # 问题前置：同一问题的 N 篇候选共享 system+问题 前缀，第 2..N 篇
            # 命中 KVCache；旧版文档前置会让每篇都在 system 之后立刻断前缀。
            ("human", "User question: {question}\n\nRetrieved document: \n\n {document}"),
        ]
    )
    return prompt | get_llm().with_structured_output(GradeDocuments)


async def _grade_one(chain: Any, question: str, document: Any) -> bool:
    """Score one document; a failed call keeps the document (P2).

    ``with_structured_output`` is a single point of failure — the flash model
    sometimes echoes the JSON schema, ``GradeDocuments`` validation raises, and
    one bad call used to abort the whole ``asyncio.gather`` and kill the answer
    (measured: 14/26 adversarial cases returned ``answer=""``). This path is
    already the *fallback* (the reranker is the main path), so dropping a
    document here is worse than keeping an irrelevant one: an empty document
    list routes to query rewriting / web search and loses the answer entirely.
    """
    try:
        score = await chain.ainvoke({"question": question, "document": document.page_content})
        return score.binary_score == "yes"
    except Exception as exc:  # noqa: BLE001 - never let one document kill the run
        log.warning("文档评分失败，保守保留该文档: {}", exc)
        return True


async def _grade_all(chain: Any, question: str, documents: list[Any]) -> list[bool]:
    results = await asyncio.gather(
        *(_grade_one(chain, question, document) for document in documents),
        return_exceptions=True,
    )
    # ``_grade_one`` already swallows its own errors; this is the belt-and-
    # braces layer so a future edit cannot reintroduce a batch-wide abort.
    return [True if isinstance(result, BaseException) else result for result in results]


def _rerank_path(question: str, documents: list[Any]) -> dict[str, Any] | None:
    """返回 state 更新；reranker 不可用/失败时返回 None 交给降级路径。"""
    settings = get_settings()
    reranker = get_reranker()
    if reranker is None:
        return None

    started = time.perf_counter()
    try:
        scores = reranker.score(question, [document.page_content for document in documents])
    except Exception as exc:  # noqa: BLE001 - 模型下载/推理失败都要能降级
        log.warning("精排失败，降级为并发 LLM 评分: {}", exc)
        return None

    pairs = sorted(zip(scores, documents), key=lambda item: item[0], reverse=True)
    kept: list[Any] = []
    for score, document in pairs:
        metadata = dict(document.metadata or {})
        metadata["rerank_score"] = round(float(score), 6)
        document.metadata = metadata
        if float(score) >= settings.rerank_threshold:
            kept.append(document)
    kept = kept[: settings.rerank_top_k]

    elapsed_ms = int((time.perf_counter() - started) * 1000)
    log.info(
        "精排完成: {} -> {} 条，阈值 {}，用时 {}ms，LLM 调用 0 次（candidates={} reranked={}）",
        len(documents),
        len(kept),
        settings.rerank_threshold,
        elapsed_ms,
        len(documents),
        len(documents),
    )
    return {
        "documents": kept,
        "question": question,
        "grade_mode": "rerank",
        "llm_calls": 0,
        "grade_elapsed_ms": elapsed_ms,
    }


def _keep_weakness_anchors(
    kept: list[Any], ordered: list[Any], top_k: int
) -> list[Any]:
    """题面点名的每个弱点保一篇，别让纯分数重排把 rag-core 的锚点撤销。

    rag-core 已按 weakness_cwe 把题面点名的实体提进前列，但这里按 rerank_score
    重排会原样撤销：中文题面对英文 NVD 段落打分天然低（实测 Sandboxie 的
    CVE-2026-129956 只有 0.0137），两条 KEV 加一条重复行就占满 rerank_top_k=4，
    对比题的一侧整个消失。每个 CWE 只取分最高的那篇，头名不动。
    """
    chosen: list[Any] = []
    seen: set[str] = set()
    for document in ordered:
        metadata = document.metadata or {}
        if not metadata.get("weakness_anchor"):
            continue
        cwe = str(metadata.get("weakness_cwe") or "")
        if not cwe or cwe in seen:
            continue
        seen.add(cwe)
        chosen.append(document)
    if not chosen or top_k <= 0:
        return kept
    head = kept[:1]
    head_ids = {id(document) for document in head}
    insert = [d for d in chosen if id(d) not in head_ids]
    if not insert:
        return kept
    insert_ids = {id(document) for document in insert}
    rest = [d for d in kept if id(d) not in insert_ids and id(d) not in head_ids]
    return (head + insert + rest)[:top_k]


def _reuse_rerank(question: str, documents: list[Any]) -> dict[str, Any] | None:
    """复用 rag-core 已经打过的精排分（PERF-1）。

    ``search_vulns`` 在服务端已经用**同一个** ``bge-reranker-v2-m3`` 对同一批
    候选打过 ``rerank_score``；主项目此前的精排是对同一批文本再打一遍分，
    纯属重复计算——实测 6 条候选重复打分 9.1s，而 rag-core 侧那次只算 3.4s。
    分数来自同一模型、同一 query 文本，直接复用排序不会改变相关性判断。

    只在「全部候选都来自 search_vulns 且都带分数」时复用；混入 get_cve /
    correlate_chain 文档时无法比较（服务端没给它们打分），照常走精排。
    """
    settings = get_settings()
    scores: list[float] = []
    for document in documents:
        metadata = document.metadata or {}
        if str(metadata.get("tool") or "") != "search_vulns":
            return None
        value = metadata.get("rerank_score")
        if value is None:
            return None
        try:
            scores.append(float(value))
        except (TypeError, ValueError):
            return None

    pairs = sorted(zip(scores, documents), key=lambda item: item[0], reverse=True)
    ordered = [document for _, document in pairs]
    kept: list[Any] = []
    for score, document in pairs:
        if float(score) >= settings.rerank_threshold:
            kept.append(document)
    kept = kept[: settings.rerank_top_k]
    kept = _keep_weakness_anchors(kept, ordered, settings.rerank_top_k)
    log.info(
        "精排复用: {} -> {} 条（rag-core 已打分，跳过重复推理，用时 0ms）",
        len(documents),
        len(kept),
    )
    return {
        "documents": kept,
        "question": question,
        "grade_mode": "reuse_rerank",
        "llm_calls": 0,
        "grade_elapsed_ms": 0,
    }


def grade_documents(state: GraphState) -> dict:
    settings = get_settings()
    question = state.get("question") or ""
    documents = as_document_list(state.get("documents"))
    if not documents:
        log.info("---GRADE: 没有候选文档---")
        return {
            "documents": [],
            "question": question,
            "grade_mode": "empty",
            "llm_calls": 0,
            "grade_elapsed_ms": 0,
        }

    # P1-2：候选数不超过 rerank_top_k 时精排没有意义。
    # 实测 get_cve 只返回 1 条，却仍对全量候选跑了 31s 的 cross-encoder。
    if len(documents) <= settings.rerank_top_k:
        log.info(
            "---GRADE: 候选 {} 条 <= rerank_top_k {}，跳过精排（candidates={} reranked=0）---",
            len(documents),
            settings.rerank_top_k,
            len(documents),
        )
        return {
            "documents": documents,
            "question": question,
            "grade_mode": "skip_small",
            "llm_calls": 0,
            "grade_elapsed_ms": 0,
        }

    reranked = _reuse_rerank(question, documents)
    if reranked is not None:
        return reranked

    reranked = _rerank_path(question, documents)
    if reranked is not None:
        return reranked

    log.info("---GRADE: 并发 LLM 评分 {} 条---", len(documents))
    started = time.perf_counter()
    chain = _grader_chain()
    try:
        flags = run_sync(lambda: _grade_all(chain, question, documents))
    except Exception as exc:  # noqa: BLE001 - 降级路径整体失败时不过滤
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        log.warning("LLM 评分路径整体失败，保留全部候选文档: {}", exc)
        return {
            "documents": documents,
            "question": question,
            "grade_mode": "llm_failed",
            "llm_calls": 0,
            "grade_elapsed_ms": elapsed_ms,
        }
    kept = [document for document, ok in zip(documents, flags) if ok]
    elapsed_ms = int((time.perf_counter() - started) * 1000)

    log.info(
        "并发评分完成: {} -> {} 条，LLM 调用 {} 次，用时 {}ms",
        len(documents),
        len(kept),
        len(documents),
        elapsed_ms,
    )
    return {
        "documents": kept,
        "question": question,
        "grade_mode": "llm_concurrent",
        "llm_calls": len(documents),
        "grade_elapsed_ms": elapsed_ms,
    }


def decide_to_generate(state: GraphState) -> Literal["transform_query", "web_search", "generate"]:
    filtered_documents = state.get("documents") or []
    transform_count = int(state.get("transform_count", 0) or 0)

    if not filtered_documents:
        if transform_count >= 2:
            log.info("---决策：文档均不相关且已重写 2 次，转联网搜索---")
            return "web_search"
        log.info("---决策：文档均不相关，重写查询---")
        return "transform_query"

    log.info("---决策：生成最终回答---")
    return "generate"
