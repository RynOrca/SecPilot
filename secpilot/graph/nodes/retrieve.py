"""Pipeline 检索节点：按路由结果选择 1 个 MCP 工具，并记录 tool_call 轨迹。"""

from __future__ import annotations

import re
import time
from typing import Any

from langchain_core.documents import Document

from graph.mcp_client import RagMcpClient
from graph.nodes._utils import dedupe_documents, run_sync
from graph.nodes.tool_docs import to_documents
from graph.state import GraphState
from utils.log_utils import log

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
PRIORITY_HINTS = ("最该修", "优先", "排序", "值班", "紧急", "先修", "先补")
CHAIN_HINTS = ("攻击链", "怎么被利用", "利用方式", "缓解", "怎么防", "怎么修", "ATT&CK", "战术", "TTP")
#: 标量字段问法：这些字段只能由 get_cve 的精确查询给出，语义检索拿不到。
#: 实测 q001/q006/q013/q014 因题面含「绕过漏洞/反序列化」等原理词被 LLM 判成
#: technique_reasoning，走了 correlate_chain，CVSS/KEV/EPSS 判分点全丢。
SCALAR_HINTS = (
    "cvss",
    "epss",
    "kev",
    "评分",
    "基础分",
    "严重级别",
    "严重程度",
    "危害等级",
    "在野利用",
    "是否被列入",
    "被列入",
    "发布日期",
    "发布时间",
    "厂商",
    "影响版本",
    "受影响版本",
    "影响产品",
)


def _is_scalar_field_question(question: str) -> bool:
    """题面是否在问 CVE 标量字段（而非攻击链/缓解等语义问题）。

    含链式意图词时一律返回 False：``CVE-xxx 的攻击链`` 应该走
    ``correlate_chain``，不能被「CVSS」这类顺带提到的词劫持。
    """
    if any(hint in question for hint in CHAIN_HINTS):
        return False
    lowered = question.lower()
    return any(hint in lowered for hint in SCALAR_HINTS)


def _period(question: str) -> str:
    if "今天" in question or "今日" in question:
        return "1d"
    if "本周" in question or "这周" in question:
        return "7d"
    if "本月" in question or "这个月" in question:
        return "30d"
    if "本季" in question or "这个季度" in question:
        return "90d"
    if "今年" in question:
        return "365d"
    return "7d"


def _choose(question: str, route: str | None = None) -> tuple[str, dict[str, Any]]:
    """选工具：优先按路由结果，缺少路由时退回问题形态启发式。"""
    cve_match = CVE_RE.search(question)
    cve_id = cve_match.group(0).upper() if cve_match else ""

    # 确定性覆盖（P0-4）：编号 + 标量字段必须走 get_cve，不受路由误判影响。
    # 路由 LLM 会把「身份验证绕过漏洞的 CVSS 是多少」判成 technique_reasoning，
    # 于是 correlate_chain 拿回攻击链文本，CVSS/EPSS/KEV 判分点全部落空。
    if cve_id and _is_scalar_field_question(question):
        return "get_cve", {"cve_id": cve_id}

    if route == "vuln_lookup":
        if cve_id:
            return "get_cve", {"cve_id": cve_id}
        # top_k=10 给 source_type 配额留出轮转空间（P1-3）
        return "search_vulns", {"query": question, "top_k": 10}
    if route == "technique_reasoning":
        if cve_id:
            return "correlate_chain", {"cve_id": cve_id}
        return "search_vulns", {"query": question, "top_k": 10}
    if route == "incident_response":
        return "search_vulns", {"query": question, "top_k": 10}

    # 无路由（旧调用/测试）时的启发式
    if cve_id:
        if any(hint in question for hint in CHAIN_HINTS):
            return "correlate_chain", {"cve_id": cve_id}
        return "get_cve", {"cve_id": cve_id}
    if any(hint in question for hint in PRIORITY_HINTS):
        return "prioritize", {"period": _period(question), "top_k": 10}
    return "search_vulns", {"query": question, "top_k": 10}


#: P1-3：检索层 source_type 配额。实测 q059 top10 = 8 篇 kev + 2 篇 cwe + 0 篇 nvd，
#: KEV 的模板化文本把 NVD 原始档案挤光，CVE 类问题拿不到 CVSS/EPSS/描述。
#: 这里做「单类型封顶 + 轮转取片」，并强制 CVE 类问题至少 1 篇 NVD。
_QUOTA_LIMIT = 10
_QUOTA_PER_TYPE = 3


def _source_type(document: Document) -> str:
    metadata = document.metadata or {}
    return str(metadata.get("source_type") or metadata.get("tool") or "unknown")


def apply_source_quota(
    documents: list[Document],
    limit: int = _QUOTA_LIMIT,
    per_type: int = _QUOTA_PER_TYPE,
    require_nvd: bool = False,
) -> list[Document]:
    """按 source_type 限额重排候选，避免单一来源霸榜（P1-3）。

    保持原相对顺序（轮转只挑不排序，最后按原下标还原），因此对下游 rerank
    的输入集合无副作用，只去掉单一来源的冗余条目。
    """
    if not documents:
        return []

    groups: dict[str, list[tuple[int, Document]]] = {}
    for index, document in enumerate(documents):
        groups.setdefault(_source_type(document), []).append((index, document))

    picked: list[tuple[int, Document]] = []
    taken = {name: 0 for name in groups}
    if require_nvd and "nvd" in groups:
        picked.append(groups["nvd"][0])
        taken["nvd"] = 1

    progressed = True
    while len(picked) < limit and progressed:
        progressed = False
        for name, items in groups.items():
            if len(picked) >= limit:
                break
            if taken[name] >= per_type or taken[name] >= len(items):
                continue
            picked.append(items[taken[name]])
            taken[name] += 1
            progressed = True

    picked.sort(key=lambda pair: pair[0])
    return [document for _, document in picked]


def _distribution(documents: list[Document]) -> dict[str, int]:
    """日志用：统计各 source_type 条数。"""
    counts: dict[str, int] = {}
    for document in documents:
        name = _source_type(document)
        counts[name] = counts.get(name, 0) + 1
    return counts


def _error_code(payload: Any) -> str | None:
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        return str(payload["error"].get("code") or "") or None
    if (
        isinstance(payload, list)
        and payload
        and isinstance(payload[0], dict)
        and isinstance(payload[0].get("error"), dict)
    ):
        return str(payload[0]["error"].get("code") or "") or None
    return None


def retrieve(state: GraphState) -> dict:
    question = (state.get("question") or "").strip()
    if not question:
        return {"documents": [], "tool_calls": []}

    # 追问优先用指代消解后的独立问题检索；generate 仍用 question 原话。
    effective = (state.get("rewritten_question") or "").strip() or question
    tool, arguments = _choose(effective, state.get("route"))
    log.info("---MCP 检索--- tool={} args={}", tool, arguments)

    started = time.perf_counter()
    try:
        payload = run_sync(lambda: RagMcpClient().call(tool, arguments))
    except Exception as exc:  # noqa: BLE001 - 传输失败要降级，而不是拖垮整条图
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        log.error("MCP 调用失败: {}", exc)
        record = {
            "node": "retrieve",
            "tool": tool,
            "arguments": arguments,
            "elapsed_ms": elapsed_ms,
            "ok": False,
            "error_code": "MCP_UNAVAILABLE",
            "hits": 0,
        }
        document = Document(
            page_content=f"检索服务不可用：{exc}",
            metadata={
                "tool": tool,
                "error": {"code": "MCP_UNAVAILABLE", "message": str(exc)},
                "source_type": "tool_error",
                "doc_key": f"tool_error:{tool}:MCP_UNAVAILABLE",
            },
        )
        return {"documents": [document], "question": question, "tool_calls": [record]}

    elapsed_ms = int((time.perf_counter() - started) * 1000)
    error_code = _error_code(payload)
    raw_documents = dedupe_documents(to_documents(tool, payload))
    documents = apply_source_quota(
        raw_documents, require_nvd=bool(CVE_RE.search(effective))
    )
    if len(documents) != len(raw_documents):
        log.info(
            "source_type 配额: {} -> {} 条，来源分布 {}",
            len(raw_documents),
            len(documents),
            _distribution(documents),
        )
    record = {
        "node": "retrieve",
        "tool": tool,
        "arguments": arguments,
        "elapsed_ms": elapsed_ms,
        "ok": error_code is None,
        "error_code": error_code,
        "hits": len(documents),
    }
    log.info(
        "MCP 检索完成: tool={} hits={} error={} elapsed={}ms",
        tool,
        len(documents),
        error_code,
        elapsed_ms,
    )
    return {"documents": documents, "question": question, "tool_calls": [record]}

