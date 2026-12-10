"""SecPilot 评测执行器：在 Golden Set 上跑检索层 + 生成层指标，产出 eval/results/report.md。

用法：
    python eval/run_eval.py --layer all                # 检索层 + 生成层
    python eval/run_eval.py --layer retrieval --config all   # 额外跑 naive_search 消融
    python eval/run_eval.py --layer all --limit 3      # 冒烟
    python eval/run_eval.py --check-tools              # 只做 4 个 MCP 工具连通性检查

指标口径
--------
检索层（直接打 rag-core MCP，绕过 LLM，结果确定可复现）：
  * search_vulns 题：Recall@1/3/5、MRR@10、命中源精确匹配率（top-5 / top-10 全覆盖）
  * get_cve 题：found 命中率 + key_facts 字段准确率（标量精确查询，不算 Recall）
  * correlate_chain 题：链路节点覆盖率（expected_sources 在 nodes 中 found=true 的比例）
  * ``--config naive_search`` 消融：所有题都只用 search_vulns（等价于「不做工具路由」的朴素 RAG），
    用来量化 get_cve / correlate_chain 工具路由带来的增益。不需要改任何业务代码。

生成层（打主项目 /chat/stream，真实 LLM + 真实语料）：
  * 答案事实命中率（key_facts 覆盖率，确定性判分，不依赖 LLM 裁判）
  * 引用有效率（系统 citation_valid）、编造编号率（用 .id_index.json 独立复算）
  * 降级率、空答案率、路由准确率（实际 tool_call 是否命中 expected_tool）
  * 延迟 P50 / P95（服务端 elapsed_ms 与客户端墙钟）
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent))

import corpus_utils as cu  # noqa: E402

EVAL_DIR = Path(__file__).resolve().parent
DEFAULT_GOLDEN = EVAL_DIR / "golden_set.jsonl"
DEFAULT_RESULTS = EVAL_DIR / "results"

MCP_URL = os.environ.get("RAG_MCP_URL", "http://127.0.0.1:8765/mcp")
CHAT_URL = os.environ.get("SECPILOT_CHAT_URL", "http://127.0.0.1:8000/chat/stream")
MCP_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}

TOP_K = 10
LLM_NODE_NAMES = {"route_question", "grade_documents", "generate", "agentic_retrieve", "transform_query"}


# --------------------------------------------------------------------- 客户端
class McpClient:
    def __init__(self, url: str = MCP_URL, timeout: float = 300.0) -> None:
        self.url = url
        self._client = httpx.Client(timeout=timeout)

    def call(self, name: str, arguments: dict[str, Any], retries: int = 2) -> Any:
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        last_error: Exception | None = None
        for attempt in range(retries + 1):
            try:
                response = self._client.post(self.url, json=body, headers=MCP_HEADERS)
                response.raise_for_status()
                payload = response.json()
                if "error" in payload:
                    return {"error": {"code": "JSONRPC_ERROR", "message": str(payload["error"])}}
                content = payload["result"]["content"][0]["text"]
                return json.loads(content)
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                if attempt < retries:
                    time.sleep(2 * (attempt + 1))
        return {"error": {"code": "MCP_UNAVAILABLE", "message": str(last_error)}}

    def tools_list(self) -> Any:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        try:
            response = self._client.post(self.url, json=body, headers=MCP_HEADERS)
            response.raise_for_status()
            payload = response.json()
            return [tool.get("name") for tool in (payload.get("result") or {}).get("tools") or []]
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)}

    def close(self) -> None:
        self._client.close()


def chat_stream(query: str, chat_id: str, url: str = CHAT_URL, timeout: float = 600.0) -> dict[str, Any]:
    """跑一次 /chat/stream，把 SSE 事件收敛成结构化结果。"""
    started = time.perf_counter()
    events: list[tuple[str, dict[str, Any]]] = []
    error: str | None = None
    with httpx.Client(timeout=timeout) as client:
        with client.stream("POST", url, json={"chat_id": chat_id, "query": query}) as response:
            response.raise_for_status()
            current_event = ""
            for line in response.iter_lines():
                if line.startswith("event:"):
                    current_event = line.split(":", 1)[1].strip()
                elif line.startswith("data:"):
                    raw = line.split(":", 1)[1].strip()
                    try:
                        payload = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    events.append((current_event, payload))
    wall_ms = int((time.perf_counter() - started) * 1000)

    done: dict[str, Any] = {}
    citation: dict[str, Any] = {}
    tool_calls: list[dict[str, Any]] = []
    node_starts: list[str] = []
    node_ends: list[dict[str, Any]] = []
    tokens: list[str] = []
    for name, payload in events:
        if name == "done":
            done = payload
        elif name == "citation":
            citation = payload
        elif name == "tool_call":
            tool_calls.append(payload)
        elif name == "node_start":
            node_starts.append(str(payload.get("node") or ""))
        elif name == "node_end":
            node_ends.append(payload)
        elif name == "token":
            delta = str(payload.get("delta") or "")
            if payload.get("reset"):
                tokens = [delta] if delta else []
            elif delta:
                tokens.append(delta)
        elif name == "error":
            error = json.dumps(payload, ensure_ascii=False)

    return {
        "answer": str(done.get("answer") or "".join(tokens)),
        "streamed_answer": "".join(tokens),
        "route": str(done.get("route") or ""),
        "complexity": str(done.get("complexity") or ""),
        "citation_valid": bool(done.get("citation_valid")),
        "citation_checked": bool(done.get("citation_checked") or citation.get("checked")),
        "id_validation": str(done.get("id_validation") or citation.get("id_validation") or ""),
        "raw_hallucinated_ids": citation.get("raw_hallucinated_ids") or [],
        "raw_invalid_markers": citation.get("raw_invalid_markers") or [],
        "field_conflict": citation.get("field_conflict") or [],
        "citation_coverage": float(citation.get("citation_coverage") or 0.0),
        "citation_coverage_counts": citation.get("citation_coverage_counts") or {},
        "degraded": bool(done.get("degraded")),
        "sources": done.get("sources") or [],
        "hallucinated_ids_system": citation.get("hallucinated_ids") or [],
        "citation_event_present": bool(citation),
        "tool_calls": tool_calls,
        "node_starts": node_starts,
        "node_ends": node_ends,
        "node_timings": done.get("node_timings") or node_ends,
        "server_elapsed_ms": int(done.get("elapsed_ms") or 0),
        "wall_ms": wall_ms,
        "error": error,
    }


# --------------------------------------------------------------------- 判分工具
def _norm(text: Any) -> str:
    return " ".join(str(text or "").split()).lower()


def _fact_entities(
    fact: dict[str, Any], evidence: list[dict[str, Any]] | None = None
) -> set[str]:
    """从判分点显式字段或 evidence.doc_key 推断它描述的实体。"""
    explicit = fact.get("entity") or fact.get("cve_id")
    if explicit:
        return {item for item in cu.extract_ids(str(explicit)) if item}
    field = str(fact.get("fact") or "")
    entities: set[str] = set()
    for entry in list(fact.get("evidence") or []) + list(evidence or []):
        if not isinstance(entry, dict) or str(entry.get("field") or "") != field:
            continue
        if "value" in entry and not cu._values_equal(entry.get("value"), fact.get("value")):
            continue
        entities.update(cu.extract_ids(str(entry.get("doc_key") or "")))
    return entities


def fact_hits(
    answer: str,
    key_facts: list[dict[str, Any]],
    question: str = "",
    evidence: list[dict[str, Any]] | None = None,
) -> tuple[int, int, list[str]]:
    """返回 (严格命中数, 宽松命中数, 严格未命中的判分点)。

    多实体题额外要求「正确实体 + 字段值」出现在同一句，避免两个 CVE 的
    CVSS 对调后仍双双命中。
    """
    strict_hits = 0
    loose_hits = 0
    missed: list[str] = []
    question_ids = set(cu.extract_ids(question))
    sentences = [item.strip() for item in re.split(r"(?<=[。！？!?；;\n])", answer) if item.strip()]
    for fact in key_facts or []:
        value = str((fact or {}).get("value") or "").strip()
        if not value:
            continue
        aliases = (fact or {}).get("aliases")
        candidates = sentences
        if len(question_ids) >= 2:
            target_ids = _fact_entities(fact, evidence) or question_ids
            candidates = [
                sentence
                for sentence in sentences
                if target_ids & set(cu.extract_ids(sentence))
            ]
        strict_match = any(
            cu.fact_match(sentence, value, loose=False, aliases=aliases)
            for sentence in candidates
        )
        loose_match = strict_match or any(
            cu.fact_match(sentence, value, loose=True, aliases=aliases)
            for sentence in candidates
        )
        if strict_match:
            strict_hits += 1
            loose_hits += 1
        elif loose_match:
            loose_hits += 1
            missed.append(f"{(fact or {}).get('fact')}={value}")
        else:
            missed.append(f"{(fact or {}).get('fact')}={value}")
    return strict_hits, loose_hits, missed


def primary_ids(metadata: dict[str, Any]) -> set[str]:
    """一个 chunk 的「主实体编号」：用于判断它是不是关于某个期望来源的文档。"""
    ids: set[str] = set()
    for field in ("cve_id", "cwe_id", "capec_id", "attack_technique_id"):
        value = cu.normalize_id((metadata or {}).get(field))
        if value:
            ids.add(value)
    doc_key = str((metadata or {}).get("doc_key") or "")
    parts = doc_key.split(":")
    if len(parts) >= 2:
        value = cu.normalize_id(parts[1])
        if value:
            ids.add(value)
    return ids


def source_hit(metadata: dict[str, Any], source_type: str | None, source_id: str) -> bool:
    if source_id not in primary_ids(metadata):
        return False
    if source_type is None:
        return True
    return str((metadata or {}).get("source_type") or "").lower() == source_type


def ranks_for(expected: list[str], results: list[dict[str, Any]]) -> dict[str, int | None]:
    ranks: dict[str, int | None] = {}
    for raw in expected:
        source_type, source_id = cu.parse_source(raw)
        if not source_id:
            continue
        key = f"{source_type}:{source_id}" if source_type else source_id
        rank: int | None = None
        for index, hit in enumerate(results, start=1):
            if source_hit((hit or {}).get("metadata") or {}, source_type, source_id):
                rank = index
                break
        ranks[key] = rank
    return ranks


def recall_at(ranks: dict[str, int | None], k: int) -> float:
    if not ranks:
        return 0.0
    found = sum(1 for rank in ranks.values() if rank is not None and rank <= k)
    return found / len(ranks)


def reciprocal_rank(ranks: dict[str, int | None], k: int = 10) -> float:
    valid = [rank for rank in ranks.values() if rank is not None and rank <= k]
    if not valid:
        return 0.0
    return 1.0 / min(valid)


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    position = (len(ordered) - 1) * pct / 100.0
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    weight = position - lower
    return float(ordered[lower] * (1 - weight) + ordered[upper] * weight)


def mean(values: list[float]) -> float:
    return float(statistics.fmean(values)) if values else 0.0


# --------------------------------------------------------------------- 检索层
def eval_retrieval_item(
    item: dict[str, Any],
    client: McpClient,
    config: str,
) -> dict[str, Any]:
    expected = [str(src) for src in item.get("expected_sources") or []]
    expected_ids = [cu.parse_source(src)[1] for src in expected]
    expected_ids = [src for src in expected_ids if src]
    tool = item.get("expected_tool")
    question = str(item.get("question") or "")
    query = str(item.get("retrieval_query") or question)
    record: dict[str, Any] = {
        "id": item.get("id"),
        "question_type": item.get("question_type"),
        "expected_tool": tool,
        "config": config,
        "expected_sources": expected,
    }

    if config == "naive_search":
        tool = "search_vulns"

    if tool == "search_vulns":
        started = time.perf_counter()
        payload = client.call("search_vulns", {"query": query, "top_k": TOP_K})
        record["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
        if isinstance(payload, dict) and payload.get("error"):
            record.update({"ok": False, "error": payload["error"], "ranks": {}, "hits": 0})
            return record
        hits = payload if isinstance(payload, list) else []
        ranks = ranks_for(expected, hits)
        record.update(
            {
                "ok": True,
                "hits": len(hits),
                "ranks": ranks,
                "retrieved": [
                    {
                        "rank": index,
                        "doc_key": (hit.get("metadata") or {}).get("doc_key"),
                        "source_type": (hit.get("metadata") or {}).get("source_type"),
                        "rerank_score": hit.get("rerank_score"),
                    }
                    for index, hit in enumerate(hits, start=1)
                ],
                "recall@1": recall_at(ranks, 1),
                "recall@3": recall_at(ranks, 3),
                "recall@5": recall_at(ranks, 5),
                "recall@10": recall_at(ranks, 10),
                "mrr@10": reciprocal_rank(ranks, 10),
                "exact@5": 1.0 if ranks and all(r is not None and r <= 5 for r in ranks.values()) else 0.0,
                "exact@10": 1.0 if ranks and all(r is not None and r <= 10 for r in ranks.values()) else 0.0,
            }
        )
        return record

    if tool == "get_cve":
        cve_ids = [i for i in cu.extract_ids(question) if i.startswith("CVE-")]
        cve_id = cve_ids[0] if cve_ids else (expected_ids[0] if expected_ids else "")
        started = time.perf_counter()
        payload = client.call("get_cve", {"cve_id": cve_id})
        record["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
        record["cve_id"] = cve_id
        if not isinstance(payload, dict) or payload.get("error") or not payload.get("found"):
            record.update(
                {
                    "ok": False,
                    "error": (payload or {}).get("error"),
                    "found": False,
                    "field_accuracy": 0.0,
                }
            )
            return record
        serialized = json.dumps(payload, ensure_ascii=False)
        hits, _loose_hits, missed = fact_hits(
            serialized,
            item.get("key_facts") or [],
            str(item.get("question") or ""),
            item.get("evidence") or [],
        )
        total = len([f for f in (item.get("key_facts") or []) if str(f.get("value") or "").strip()])
        record.update(
            {
                "ok": True,
                "found": True,
                "field_hits": hits,
                "field_total": total,
                "field_accuracy": hits / total if total else 0.0,
                "missed_facts": missed,
                "cvss_score": payload.get("cvss_score"),
                "severity": payload.get("severity"),
                "in_kev": payload.get("in_kev"),
                "epss_score": payload.get("epss_score"),
            }
        )
        return record

    if tool == "get_cve_multi":
        cve_ids = [i for i in cu.extract_ids(question) if i.startswith("CVE-")]
        payloads: dict[str, Any] = {}
        started = time.perf_counter()
        for cve_id in cve_ids:
            payloads[cve_id] = client.call("get_cve", {"cve_id": cve_id})
        record["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
        record["cve_ids"] = cve_ids
        found_map = {
            cve_id: bool(isinstance(payload, dict) and payload.get("found"))
            for cve_id, payload in payloads.items()
        }
        serialized = json.dumps(payloads, ensure_ascii=False)
        hits, _loose_hits, missed = fact_hits(
            serialized,
            item.get("key_facts") or [],
            str(item.get("question") or ""),
            item.get("evidence") or [],
        )
        total = len([f for f in (item.get("key_facts") or []) if str(f.get("value") or "").strip()])
        record.update(
            {
                "ok": all(found_map.values()) if found_map else False,
                "found": all(found_map.values()) if found_map else False,
                "found_map": found_map,
                "field_hits": hits,
                "field_total": total,
                "field_accuracy": hits / total if total else 0.0,
                "missed_facts": missed,
            }
        )
        return record

    if tool == "correlate_chain":
        cve_ids = [i for i in cu.extract_ids(question) if i.startswith("CVE-")]
        cve_id = cve_ids[0] if cve_ids else (expected_ids[0] if expected_ids else "")
        started = time.perf_counter()
        payload = client.call("correlate_chain", {"cve_id": cve_id})
        record["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
        record["cve_id"] = cve_id
        if not isinstance(payload, dict) or payload.get("error"):
            record.update({"ok": False, "error": (payload or {}).get("error"), "chain_coverage": 0.0})
            return record
        nodes = payload.get("nodes") or []
        found_ids = {cu.normalize_id(node.get("id")) for node in nodes if node.get("found")}
        covered = [src for src in expected_ids if src in found_ids]
        record.update(
            {
                "ok": True,
                "found": bool(payload.get("found")),
                "node_count": len(nodes),
                "edge_count": len(payload.get("edges") or []),
                "mitigation_count": len(payload.get("mitigations") or []),
                "missing": payload.get("missing") or [],
                "covered": covered,
                "chain_coverage": len(covered) / len(expected_ids) if expected_ids else 0.0,
            }
        )
        return record

    record.update({"ok": False, "error": {"code": "UNSUPPORTED_TOOL", "message": str(tool)}})
    return record


# --------------------------------------------------------------------- 生成层
def eval_generation_item(item: dict[str, Any], run_id: str) -> dict[str, Any]:
    question = str(item.get("question") or "")
    chat_id = f"eval-{run_id}-{item.get('id')}"
    result = chat_stream(question, chat_id)
    answer = result["answer"]
    key_facts = item.get("key_facts") or []
    hits, loose_hits, missed = fact_hits(
        answer, key_facts, question, item.get("evidence") or []
    )
    total = len([f for f in key_facts if str(f.get("value") or "").strip()])

    answer_ids = cu.extract_ids(answer)
    registry = _registry_cache()
    hallucinated = [i for i in answer_ids if registry is not None and i not in registry]

    expected = [str(src) for src in item.get("expected_sources") or []]
    source_pairs: set[str] = set()
    for source in result["sources"]:
        identifier = cu.normalize_id((source or {}).get("identifier"))
        if identifier:
            source_pairs.add(identifier)
            source_type = str((source or {}).get("source_type") or "").lower()
            if source_type:
                source_pairs.add(f"{source_type}:{identifier}")
    for call in result["tool_calls"]:
        for value in (call.get("arguments") or {}).values():
            for identifier in cu.extract_ids(str(value)):
                source_pairs.add(identifier)

    tools_used = [str(call.get("tool") or "") for call in result["tool_calls"]]
    expected_tool = str(item.get("expected_tool") or "")
    if expected_tool == "get_cve_multi":
        looked_up: set[str] = set()
        for call in result["tool_calls"]:
            if str(call.get("tool") or "") != "get_cve":
                continue
            for value in (call.get("arguments") or {}).values():
                looked_up.update(i for i in cu.extract_ids(str(value)) if i.startswith("CVE-"))
        question_cves = {i for i in cu.extract_ids(question) if i.startswith("CVE-")}
        route_hit = bool(question_cves) and question_cves <= looked_up
    else:
        route_hit = expected_tool in tools_used if expected_tool else False

    covered_sources = 0
    for raw in expected:
        source_type, source_id = cu.parse_source(raw)
        if not source_id:
            continue
        if source_type:
            if f"{source_type}:{source_id}" in source_pairs:
                covered_sources += 1
        elif source_id in source_pairs:
            covered_sources += 1

    return {
        "id": item.get("id"),
        "question": question,
        "question_type": item.get("question_type"),
        "difficulty": item.get("difficulty"),
        "requires_multi_hop": item.get("requires_multi_hop"),
        "expected_tool": expected_tool,
        "tools_used": tools_used,
        "route_hit": route_hit,
        "route": result["route"],
        "complexity": result["complexity"],
        "answer": answer,
        "answer_len": len(answer),
        "empty_answer": not answer.strip(),
        "key_fact_hits": hits,
        "key_fact_hits_loose": loose_hits,
        "key_fact_total": total,
        "key_fact_coverage": hits / total if total else 0.0,
        "key_fact_coverage_loose": loose_hits / total if total else 0.0,
        "missed_facts": missed,
        "citation_valid": result["citation_valid"],
        "citation_checked": result["citation_checked"],
        "id_validation": result["id_validation"],
        "raw_hallucinated_ids": result["raw_hallucinated_ids"],
        "raw_invalid_markers": result["raw_invalid_markers"],
        "field_conflict": result["field_conflict"],
        "citation_coverage": result["citation_coverage"],
        "citation_coverage_counts": result["citation_coverage_counts"],
        "citation_event_present": result["citation_event_present"],
        "degraded": result["degraded"],
        "hallucinated_ids_system": result["hallucinated_ids_system"],
        "answer_ids": answer_ids,
        "hallucinated_ids_independent": hallucinated,
        "source_count": len(result["sources"]),
        "expected_source_coverage": (
            covered_sources / len(expected) if expected else 0.0
        ),
        "llm_node_calls": sum(1 for node in result["node_starts"] if node in LLM_NODE_NAMES),
        "node_starts": result["node_starts"],
        "node_ends": result["node_ends"],
        "node_timings": result["node_timings"],
        "server_elapsed_ms": result["server_elapsed_ms"],
        "wall_ms": result["wall_ms"],
        "error": result["error"],
    }


_REGISTRY: set[str] | None = None


def _registry_cache() -> set[str] | None:
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = cu.registry_ids() or set()
    return _REGISTRY


# --------------------------------------------------------------------- 汇总
def aggregate_retrieval(records: list[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        groups["all"].append(record)
        groups[f"type:{record.get('question_type')}"].append(record)
        groups[f"tool:{record.get('expected_tool')}"].append(record)

    summary: dict[str, Any] = {}
    for name, items in groups.items():
        semantic = [r for r in items if "recall@5" in r]
        get_cve = [
            r
            for r in items
            if r.get("expected_tool") in ("get_cve", "get_cve_multi") and "field_accuracy" in r
        ]
        chain = [r for r in items if r.get("expected_tool") == "correlate_chain" and "chain_coverage" in r]
        summary[name] = {
            "n": len(items),
            "semantic_n": len(semantic),
            "recall@1": mean([r["recall@1"] for r in semantic]),
            "recall@3": mean([r["recall@3"] for r in semantic]),
            "recall@5": mean([r["recall@5"] for r in semantic]),
            "recall@10": mean([r["recall@10"] for r in semantic]),
            "mrr@10": mean([r["mrr@10"] for r in semantic]),
            "exact@5": mean([r["exact@5"] for r in semantic]),
            "exact@10": mean([r["exact@10"] for r in semantic]),
            "get_cve_n": len(get_cve),
            "get_cve_found_rate": mean([1.0 if r.get("found") else 0.0 for r in get_cve]),
            "get_cve_field_accuracy": mean([r["field_accuracy"] for r in get_cve]),
            "chain_n": len(chain),
            "chain_coverage": mean([r["chain_coverage"] for r in chain]),
            "latency_p50_ms": percentile([float(r.get("elapsed_ms") or 0) for r in items], 50),
            "latency_p95_ms": percentile([float(r.get("elapsed_ms") or 0) for r in items], 95),
        }
    return summary


def paired_semantic_summary(
    golden: list[dict[str, Any]],
    records_by_config: dict[str, list[dict[str, Any]]],
) -> dict[str, Any] | None:
    """current 与 naive_search 只取同一批语义题，消除分母差异。"""
    if "current" not in records_by_config or "naive_search" not in records_by_config:
        return None
    semantic_ids = {
        str(item.get("id"))
        for item in golden
        if item.get("expected_tool") == "search_vulns"
    }
    if not semantic_ids:
        return None
    configs = {
        config: aggregate_retrieval(
            [r for r in records_by_config[config] if str(r.get("id")) in semantic_ids]
        )["all"]
        for config in ("current", "naive_search")
    }
    return {
        "n": len(semantic_ids),
        "question_ids": sorted(semantic_ids),
        "configs": configs,
    }


def aggregate_generation(records: list[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        groups["all"].append(record)
        groups[f"type:{record.get('question_type')}"].append(record)
        groups[f"difficulty:{record.get('difficulty')}"].append(record)
        groups[f"multihop:{record.get('requires_multi_hop')}"].append(record)

    summary: dict[str, Any] = {}
    for name, items in groups.items():
        total_ids = sum(len(r["answer_ids"]) for r in items)
        hallucinated = sum(len(r["hallucinated_ids_independent"]) for r in items)
        system_hallucinated = sum(len(r["hallucinated_ids_system"]) for r in items)
        fact_hits_total = sum(r["key_fact_hits"] for r in items)
        fact_loose_total = sum(r.get("key_fact_hits_loose", r["key_fact_hits"]) for r in items)
        fact_total = sum(r["key_fact_total"] for r in items)
        checked = [
            r for r in items
            if r.get("citation_checked") or r.get("id_validation") == "checked"
        ]
        citation_by_state: dict[str, dict[str, Any]] = {}
        for state in ("checked", "skipped", "unavailable", "skipped_web", ""):
            state_items = [r for r in items if str(r.get("id_validation") or "") == state]
            if state_items:
                citation_by_state[state or "unknown"] = {
                    "n": len(state_items),
                    "valid": sum(1 for r in state_items if r.get("citation_valid")),
                    "valid_rate": mean(
                        [1.0 if r.get("citation_valid") else 0.0 for r in state_items]
                    ),
                }
        node_values: dict[str, list[float]] = defaultdict(list)
        for record in items:
            for timing in record.get("node_timings") or record.get("node_ends") or []:
                node = str(timing.get("node") or "")
                if node:
                    node_values[node].append(float(timing.get("elapsed_ms") or 0))
        node_latency = {
            node: {
                "n": len(values),
                "p50_ms": percentile(values, 50),
                "p95_ms": percentile(values, 95),
            }
            for node, values in sorted(node_values.items())
        }
        summary[name] = {
            "n": len(items),
            "key_fact_coverage_micro": fact_hits_total / fact_total if fact_total else 0.0,
            "key_fact_coverage_loose_micro": fact_loose_total / fact_total if fact_total else 0.0,
            "key_fact_coverage_macro": mean([r["key_fact_coverage"] for r in items]),
            "key_fact_coverage_loose_macro": mean(
                [r.get("key_fact_coverage_loose", r["key_fact_coverage"]) for r in items]
            ),
            "full_cover_rate": mean([1.0 if r["key_fact_coverage"] >= 1.0 else 0.0 for r in items]),
            "full_cover_rate_loose": mean(
                [1.0 if r.get("key_fact_coverage_loose", r["key_fact_coverage"]) >= 1.0 else 0.0 for r in items]
            ),
            "citation_valid_rate": mean(
                [1.0 if r.get("citation_valid") else 0.0 for r in checked]
            ),
            "citation_valid_rate_all": mean(
                [1.0 if r.get("citation_valid") else 0.0 for r in items]
            ),
            "citation_checked_n": len(checked),
            "citation_by_state": citation_by_state,
            "citation_coverage": mean([float(r.get("citation_coverage") or 0.0) for r in items]),
            "field_conflict_rate": mean([1.0 if r.get("field_conflict") else 0.0 for r in items]),
            "node_latency": node_latency,
            "degraded_rate": mean([1.0 if r["degraded"] else 0.0 for r in items]),
            "empty_answer_rate": mean([1.0 if r["empty_answer"] else 0.0 for r in items]),
            "route_hit_rate": mean([1.0 if r["route_hit"] else 0.0 for r in items]),
            "expected_source_coverage": mean([r["expected_source_coverage"] for r in items]),
            "answer_ids_total": total_ids,
            "hallucinated_ids_independent": hallucinated,
            "hallucinated_id_rate": hallucinated / total_ids if total_ids else 0.0,
            "hallucinated_ids_system": system_hallucinated,
            "llm_node_calls_mean": mean([float(r["llm_node_calls"]) for r in items]),
            "server_p50_ms": percentile([float(r["server_elapsed_ms"]) for r in items], 50),
            "server_p95_ms": percentile([float(r["server_elapsed_ms"]) for r in items], 95),
            "wall_p50_ms": percentile([float(r["wall_ms"]) for r in items], 50),
            "wall_p95_ms": percentile([float(r["wall_ms"]) for r in items], 95),
            "error_count": sum(1 for r in items if r.get("error")),
        }
    return summary


def classify_bad_cases(
    golden: dict[str, dict[str, Any]],
    retrieval: dict[str, dict[str, Any]],
    generation: dict[str, dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item_id, gen in generation.items():
        item = golden.get(item_id, {})
        ret = retrieval.get(item_id, {})
        coverage = gen.get("key_fact_coverage_loose", gen["key_fact_coverage"])
        strict_coverage = gen["key_fact_coverage"]
        if coverage >= 1.0 and not gen["degraded"] and not gen["hallucinated_ids_independent"]:
            continue

        reasons: list[str] = []
        recall10 = ret.get("recall@10")
        recall5 = ret.get("recall@5")
        if ret.get("expected_tool") in ("get_cve", "get_cve_multi") or ret.get("config") == "naive_search":
            if ret.get("found") is False or (recall10 is not None and recall10 == 0.0):
                reasons.append("检索未召回")
        elif recall10 is not None and recall10 == 0.0:
            reasons.append("检索未召回")
        elif recall5 is not None and recall5 < 1.0 and recall10 and recall10 > 0.0:
            reasons.append("召回了但排序靠后")

        if gen["hallucinated_ids_independent"] or gen["hallucinated_ids_system"]:
            reasons.append("生成幻觉（编造编号）")
        if not gen["citation_valid"]:
            reasons.append("引用错误")
        if gen["degraded"]:
            reasons.append("降级输出")
        if not reasons and coverage < 1.0:
            reasons.append("生成未覆盖关键事实")
        if item.get("requires_multi_hop") and coverage < 1.0:
            reasons.append("多跳失败")

        for reason in reasons:
            buckets[reason].append(
                {
                    "id": item_id,
                    "question": gen["question"],
                    "question_type": gen["question_type"],
                    "coverage": round(coverage, 3),
                    "strict_coverage": round(strict_coverage, 3),
                    "missed_facts": gen["missed_facts"],
                    "recall@5": ret.get("recall@5"),
                    "recall@10": ret.get("recall@10"),
                    "degraded": gen["degraded"],
                    "answer": gen["answer"][:400],
                }
            )
    return buckets


# --------------------------------------------------------------------- 工具检查
def check_tools(client: McpClient) -> dict[str, Any]:
    results: dict[str, Any] = {}
    started = time.perf_counter()
    results["tools_list"] = client.tools_list()
    results["tools_list_elapsed_ms"] = int((time.perf_counter() - started) * 1000)

    checks = [
        ("get_cve", {"cve_id": "CVE-2024-3094"}, None),
        ("get_cve", {"cve_id": "CVE-9999-99999"}, "CVE_NOT_FOUND"),
        ("search_vulns", {"query": "log4j 反序列化 远程代码执行", "top_k": 5}, None),
        ("correlate_chain", {"cve_id": "CVE-2021-44228"}, None),
        ("prioritize", {"period": "30d", "top_k": 5}, None),
    ]
    results["calls"] = []
    for name, arguments, expect_error in checks:
        started = time.perf_counter()
        payload = client.call(name, arguments)
        elapsed = int((time.perf_counter() - started) * 1000)
        error_code = None
        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            error_code = str(payload["error"].get("code") or "")
        elif (
            isinstance(payload, list)
            and payload
            and isinstance(payload[0], dict)
            and isinstance(payload[0].get("error"), dict)
        ):
            error_code = str(payload[0]["error"].get("code") or "")
        entry: dict[str, Any] = {
            "tool": name,
            "arguments": arguments,
            "elapsed_ms": elapsed,
            "error_code": error_code,
            "ok": (error_code == expect_error),
            "expected_error": expect_error,
        }
        if name == "search_vulns" and isinstance(payload, list):
            entry["hits"] = len(payload)
            entry["top1"] = [
                (hit.get("metadata") or {}).get("doc_key") for hit in payload[:1]
            ]
        elif name == "prioritize" and isinstance(payload, list):
            entry["items"] = len(payload)
            entry["top"] = [
                {
                    "cve_id": (row or {}).get("cve_id"),
                    "score": (row or {}).get("score"),
                    "cvss_score": (row or {}).get("cvss_score"),
                    "epss_score": (row or {}).get("epss_score"),
                    "in_kev": (row or {}).get("in_kev"),
                }
                for row in payload[:5]
            ]
        elif name == "correlate_chain" and isinstance(payload, dict):
            entry["nodes"] = len(payload.get("nodes") or [])
            entry["edges"] = len(payload.get("edges") or [])
            entry["mitigations"] = len(payload.get("mitigations") or [])
            entry["missing"] = payload.get("missing") or []
        elif name == "get_cve" and isinstance(payload, dict):
            entry["found"] = payload.get("found")
            entry["cvss_score"] = payload.get("cvss_score")
            entry["severity"] = payload.get("severity")
            entry["epss_score"] = payload.get("epss_score")
            entry["in_kev"] = payload.get("in_kev")
        results["calls"].append(entry)
    return results


# --------------------------------------------------------------------- 报告
def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def compute_routing_gain(
    golden: list[dict[str, Any]],
    records_by_config: dict[str, list[dict[str, Any]]],
) -> dict[str, Any] | None:
    """量化「工具路由」相对「全部走 search_vulns」的增益。

    只看 expected_tool != search_vulns 的题：current 用 get_cve / get_cve_multi / correlate_chain
    精确取数，naive_search 只能用语义检索碰运气。
    """
    if "current" not in records_by_config or "naive_search" not in records_by_config:
        return None
    current = {str(r.get("id")): r for r in records_by_config["current"]}
    naive = {str(r.get("id")): r for r in records_by_config["naive_search"]}
    rows: list[dict[str, Any]] = []
    for item in golden:
        tool = item.get("expected_tool")
        if tool == "search_vulns":
            continue
        item_id = str(item.get("id"))
        cur = current.get(item_id, {})
        nai = naive.get(item_id, {})
        if tool == "correlate_chain":
            cur_ok = float(cur.get("chain_coverage") or 0.0) >= 1.0
        else:
            cur_ok = float(cur.get("field_accuracy") or 0.0) >= 1.0
        naive_ok = float(nai.get("exact@10") or 0.0) >= 1.0
        rows.append(
            {
                "id": item_id,
                "tool": tool,
                "current_ok": cur_ok,
                "naive_ok": naive_ok,
                "naive_recall@10": nai.get("recall@10"),
            }
        )
    if not rows:
        return None
    return {
        "n": len(rows),
        "current_ok": sum(1 for row in rows if row["current_ok"]),
        "naive_ok": sum(1 for row in rows if row["naive_ok"]),
        "rows": rows,
    }


def build_report(
    golden: list[dict[str, Any]],
    retrieval_summaries: dict[str, dict[str, Any]],
    generation_summary: dict[str, Any] | None,
    bad_cases: dict[str, list[dict[str, Any]]],
    tools_check: dict[str, Any] | None,
    run_meta: dict[str, Any],
    routing_gain: dict[str, Any] | None = None,
    paired_semantic: dict[str, Any] | None = None,
) -> str:
    lines: list[str] = []
    lines.append("# SecPilot 评测报告（EVAL-1）")
    lines.append("")
    lines.append(f"- 生成时间：{run_meta['timestamp']}")
    lines.append(f"- Golden Set：{run_meta['golden_count']} 条（{run_meta['golden_file']}）")
    lines.append(f"- 检索层配置：{', '.join(sorted(retrieval_summaries)) or '无'}")
    lines.append(f"- 生成层：{'已运行' if generation_summary else '未运行'}")
    lines.append(f"- MCP：{MCP_URL}；主项目：{CHAT_URL}")
    lines.append("")

    type_counter = Counter(item.get("question_type") for item in golden)
    tool_counter = Counter(item.get("expected_tool") for item in golden)
    multihop = sum(1 for item in golden if item.get("requires_multi_hop"))
    lines.append("## 1. Golden Set 构成")
    lines.append("")
    lines.append(
        _table(
            ["维度", "分布"],
            [
                ["问题类型", "，".join(f"{k} {v}" for k, v in type_counter.items())],
                ["期望工具", "，".join(f"{k} {v}" for k, v in tool_counter.items())],
                ["多跳题", f"{multihop} 条"],
                ["难度", "，".join(f"{k} {v}" for k, v in Counter(item.get('difficulty') for item in golden).items())],
            ],
        )
    )
    lines.append("")

    lines.append("## 2. 检索层指标")
    lines.append("")
    for config, summary in retrieval_summaries.items():
        lines.append(f"### 配置 `{config}`")
        lines.append("")
        rows = []
        for name, metrics in summary.items():
            semantic = metrics["semantic_n"] > 0
            rows.append(
                [
                    name,
                    str(metrics["n"]),
                    str(metrics["semantic_n"]),
                    _pct(metrics["recall@1"]) if semantic else "-",
                    _pct(metrics["recall@3"]) if semantic else "-",
                    _pct(metrics["recall@5"]) if semantic else "-",
                    _pct(metrics["recall@10"]) if semantic else "-",
                    f"{metrics['mrr@10']:.3f}" if semantic else "-",
                    _pct(metrics["exact@5"]) if semantic else "-",
                    _pct(metrics["exact@10"]) if semantic else "-",
                    _pct(metrics["get_cve_field_accuracy"]) if metrics["get_cve_n"] else "-",
                    _pct(metrics["chain_coverage"]) if metrics["chain_n"] else "-",
                    f"{metrics['latency_p50_ms']:.0f} / {metrics['latency_p95_ms']:.0f}",
                ]
            )
        lines.append(
            _table(
                [
                    "分组",
                    "题数",
                    "语义题",
                    "Recall@1",
                    "Recall@3",
                    "Recall@5",
                    "Recall@10",
                    "MRR@10",
                    "全覆盖@5",
                    "全覆盖@10",
                    "get_cve 字段准确率",
                    "攻击链覆盖率",
                    "P50/P95 (ms)",
                ],
                rows,
            )
        )
        lines.append("")

    if paired_semantic:
        lines.append("### 同题配对语义检索（current vs naive_search）")
        lines.append("")
        lines.append(
            f"仅比较 {paired_semantic['n']} 道 `search_vulns` 语义题，两个配置使用完全相同的题目集合。"
        )
        lines.append("")
        paired_rows = []
        for config in ("current", "naive_search"):
            metrics = paired_semantic["configs"][config]
            paired_rows.append(
                [
                    config,
                    str(metrics["semantic_n"]),
                    _pct(metrics["recall@1"]),
                    _pct(metrics["recall@5"]),
                    _pct(metrics["recall@10"]),
                    f"{metrics['mrr@10']:.3f}",
                    _pct(metrics["exact@10"]),
                    f"{metrics['latency_p50_ms']:.0f} / {metrics['latency_p95_ms']:.0f}",
                ]
            )
        lines.append(
            _table(
                ["配置", "题数", "Recall@1", "Recall@5", "Recall@10", "MRR@10", "全覆盖@10", "P50/P95 (ms)"],
                paired_rows,
            )
        )
        lines.append("")

    if routing_gain:
        lines.append("### 工具路由增益（current vs naive_search）")
        lines.append("")
        lines.append(
            "> 注：`naive_search` 的 all 行把 100 题全部当语义题计算，`current` 的 all 行只含 80 道语义题，"
            "两行不可直接对比；真正可比的是下面这组「靠工具路由才能拿全信息」的题。"
        )
        lines.append("")
        lines.append(
            f"只看 {routing_gain['n']} 道「靠工具路由才能拿全信息」的题"
            f"（get_cve / get_cve_multi / correlate_chain）："
            f"current 完整取到 {routing_gain['current_ok']}/{routing_gain['n']}，"
            f"naive_search（全部走 search_vulns）只有 {routing_gain['naive_ok']}/{routing_gain['n']}。"
        )
        lines.append("")
        failed = [row for row in routing_gain["rows"] if not row["naive_ok"]]
        if failed:
            lines.append(
                "naive_search 取不全的题（Recall@10 未全覆盖）："
                + "，".join(
                    f"`{row['id']}`({row['tool']}, R@10={row['naive_recall@10']})"
                    for row in failed[:12]
                )
            )
            lines.append("")

    if generation_summary:
        lines.append("## 3. 生成层指标（/chat/stream，真实 LLM + 真实语料）")
        lines.append("")
        rows = []
        for name, metrics in generation_summary.items():
            rows.append(
                [
                    name,
                    str(metrics["n"]),
                    _pct(metrics["key_fact_coverage_micro"]),
                    _pct(metrics["key_fact_coverage_loose_micro"]),
                    _pct(metrics["full_cover_rate"]),
                    _pct(metrics["full_cover_rate_loose"]),
                    _pct(metrics["citation_valid_rate"]),
                    _pct(metrics["hallucinated_id_rate"]),
                    _pct(metrics["degraded_rate"]),
                    _pct(metrics["route_hit_rate"]),
                    _pct(metrics["expected_source_coverage"]),
                    f"{metrics['llm_node_calls_mean']:.2f}",
                    f"{metrics['server_p50_ms']:.0f} / {metrics['server_p95_ms']:.0f}",
                ]
            )
        lines.append(
            _table(
                [
                    "分组",
                    "题数",
                    "事实命中率(严格)",
                    "事实命中率(宽松)",
                    "全命中(严格)",
                    "全命中(宽松)",
                    "引用有效率",
                    "编造编号率",
                    "降级率",
                    "路由准确率",
                    "期望源覆盖率",
                    "LLM 节点数",
                    "P50/P95 (ms)",
                ],
                rows,
            )
        )
        lines.append("")
        all_metrics = generation_summary.get("all") or {}
        if all_metrics.get("citation_by_state"):
            lines.append("引用校验按状态分分母（`citation_valid_rate` 只统计 checked）：")
            lines.append("")
            lines.append(
                _table(
                    ["状态", "题数", "有效数", "有效率"],
                    [
                        [state, str(values["n"]), str(values["valid"]), _pct(values["valid_rate"])]
                        for state, values in all_metrics["citation_by_state"].items()
                    ],
                )
            )
            lines.append("")
        if all_metrics.get("node_latency"):
            lines.append("节点耗时（按节点汇总所有调用，含重试）：")
            lines.append("")
            lines.append(
                _table(
                    ["节点", "调用数", "P50 (ms)", "P95 (ms)"],
                    [
                        [node, str(values["n"]), f"{values['p50_ms']:.0f}", f"{values['p95_ms']:.0f}"]
                        for node, values in all_metrics["node_latency"].items()
                    ],
                )
            )
            lines.append("")
        lines.append(
            "> 事实命中率 = key_facts 命中率（确定性判分，不依赖 LLM 裁判）。"
            "严格 = 字面包含；宽松 = 忽略中英文分隔符差异，并对中文短语用二元语法覆盖率 >= 0.6，"
            "避免同义改写被误判。编造编号率用 `.id_index.json`（421,959 个编号）独立复算，"
            "与系统自报 `hallucinated_ids` 互为交叉验证。"
        )
        lines.append("")

    if tools_check:
        lines.append("## 4. MCP 工具连通性（补充检查，不计入 100 题）")
        lines.append("")
        rows = []
        for call in tools_check.get("calls", []):
            detail = ""
            if call["tool"] == "get_cve":
                detail = f"found={call.get('found')} cvss={call.get('cvss_score')} epss={call.get('epss_score')} in_kev={call.get('in_kev')}"
                if call.get("error_code"):
                    detail += f" error={call['error_code']}"
            elif call["tool"] == "search_vulns":
                detail = f"hits={call.get('hits')} top1={call.get('top1')}"
            elif call["tool"] == "correlate_chain":
                detail = f"nodes={call.get('nodes')} edges={call.get('edges')} mitigations={call.get('mitigations')}"
            elif call["tool"] == "prioritize":
                detail = json.dumps(call.get("top"), ensure_ascii=False)
            rows.append(
                [
                    call["tool"],
                    json.dumps(call["arguments"], ensure_ascii=False),
                    "OK" if call["ok"] else "FAIL",
                    f"{call['elapsed_ms']}",
                    detail[:300],
                ]
            )
        lines.append(_table(["工具", "参数", "状态", "耗时(ms)", "结果摘要"], rows))
        lines.append("")

    lines.append("## 5. Bad Case 归因")
    lines.append("")
    if not bad_cases:
        lines.append("本次运行没有产生 Bad Case。")
        lines.append("")
    else:
        suggestions = {
            "检索未召回": "检查该题期望源是否被 EPSS 零向量/BM25 分词稀释；必要时提高 candidate_limit 或补齐语料。",
            "召回了但排序靠后": "精排 candidate_limit 偏小或 query 与 chunk 表述差异大；可考虑 query 改写或提高融合权重。",
            "生成幻觉（编造编号）": "编号校验已生效但答案仍带假编号，检查 degrade 是否被上游覆盖。",
            "引用错误": "角标与 sources 不匹配，检查 generate 的来源标注模板与 validate_citations 逻辑。",
            "降级输出": "重试 2 次后仍失败，检查上下文是否被截断或检索结果为空。",
            "生成未覆盖关键事实": "上下文里有事实但答案没写，检查 prompt 是否要求逐字段回答。",
            "多跳失败": "Agentic 轮次/工具数不足，或链路节点在库中缺失（found=false）。",
        }
        for reason, cases in sorted(bad_cases.items(), key=lambda kv: -len(kv[1])):
            lines.append(f"### {reason}（{len(cases)} 条）")
            lines.append("")
            lines.append(f"- 改进措施：{suggestions.get(reason, '待分析')}")
            lines.append("")
            for case in cases[:3]:
                lines.append(f"- `{case['id']}` [{case['question_type']}] {case['question']}")
                lines.append(
                    f"  - 事实命中率 宽松 {case['coverage']} / 严格 {case.get('strict_coverage')}，"
                    f"缺失：{', '.join(case['missed_facts']) or '无'}；"
                    f"Recall@5={case['recall@5']}，Recall@10={case['recall@10']}，降级={case['degraded']}"
                )
            lines.append("")

    lines.append("## 6. 局限与未做")
    lines.append("")
    lines.append("- 方案文档里的 5 组实验（baseline / +hybrid / +rerank / +graph / +mcp_validate）需要切换业务代码内部开关，"
                 "在「不修改 secpilot 与 rag-core src」的约束下无法运行；本次只跑当前最终版，"
                 "并用 `naive_search`（不做工具路由、全部走 search_vulns）作为可复现的检索层消融基线。")
    lines.append("- EPSS 语料是零向量、检索侧已排除语义召回，因此不作为语义检索题的期望目标，只用于 get_cve 标量回查与 evidence。")
    lines.append("- 事实命中率是确定性判分（key_facts 字面/别名命中），不是 RAGAS Faithfulness；Answer Relevancy 未做 LLM 裁判。")
    lines.append("- 生成层每题独立 chat_id，不测多轮会话。")
    lines.append("- Golden Set 里有少量题目共享同一 CVE 目标（参数查询与故障排查问同一漏洞的不同字段），覆盖面略偏窄。")
    lines.append("- 检索层指标里的 Recall 按「期望源类型 + 编号」精确匹配，一个期望源要对应类型的 chunk 才算命中。")
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------- 主流程
def load_golden(path: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                items.append(json.loads(line))
    return items


def run_retrieval(
    items: list[dict[str, Any]],
    config: str,
    workers: int,
    out_path: Path,
    reuse_from: list[dict[str, Any]] | None = None,
    existing: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """跑检索层。

    ``reuse_from``：naive_search 消融时，expected_tool 本来就是 search_vulns 的题
    与 current 配置的调用完全一致（同样的 query、同样的工具），直接复用其记录，
    只对 get_cve / get_cve_multi / correlate_chain 这些「靠工具路由才拿得到」的题重新打 MCP。
    ``existing``：--retry-failed 时保留已成功的旧记录，只补跑失败/缺失的题。
    """
    reused: dict[str, dict[str, Any]] = {}
    todo = items
    if reuse_from:
        by_id = {str(record.get("id")): record for record in reuse_from}
        todo = []
        for item in items:
            item_id = str(item.get("id"))
            if item.get("expected_tool") == "search_vulns" and item_id in by_id:
                record = dict(by_id[item_id])
                record["config"] = config
                reused[item_id] = record
            else:
                todo.append(item)
        print(f"[{config}] 复用 current 记录 {len(reused)} 条，实际调用 {len(todo)} 条", flush=True)

    records: list[dict[str, Any]] = []

    def work(item: dict[str, Any]) -> dict[str, Any]:
        client = McpClient()
        try:
            return eval_retrieval_item(item, client, config)
        finally:
            client.close()

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for index, record in enumerate(pool.map(work, todo), start=1):
            records.append(record)
            print(
                f"[retrieval:{config}] {index}/{len(todo)} {record.get('id')} "
                f"tool={record.get('expected_tool')} ok={record.get('ok')}",
                flush=True,
            )
    merged: dict[str, dict[str, Any]] = {}
    for record in existing or []:
        merged[str(record.get("id"))] = record
    for record in list(reused.values()) + records:
        merged[str(record.get("id"))] = record
    ordered = [merged[key] for key in sorted(merged)]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as handle:
        for record in ordered:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return ordered


def run_generation(
    items: list[dict[str, Any]],
    run_id: str,
    workers: int,
    out_path: Path,
    existing: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []

    def work(item: dict[str, Any]) -> dict[str, Any]:
        try:
            return eval_generation_item(item, run_id)
        except Exception as exc:  # noqa: BLE001
            return {
                "id": item.get("id"),
                "question": item.get("question"),
                "question_type": item.get("question_type"),
                "difficulty": item.get("difficulty"),
                "requires_multi_hop": item.get("requires_multi_hop"),
                "expected_tool": item.get("expected_tool"),
                "tools_used": [],
                "route_hit": False,
                "route": "",
                "complexity": "",
                "answer": "",
                "answer_len": 0,
                "empty_answer": True,
                "key_fact_hits": 0,
                "key_fact_hits_loose": 0,
                "key_fact_total": len(item.get("key_facts") or []),
                "key_fact_coverage": 0.0,
                "key_fact_coverage_loose": 0.0,
                "missed_facts": [],
                "citation_valid": False,
                "citation_checked": False,
                "id_validation": "",
                "raw_hallucinated_ids": [],
                "raw_invalid_markers": [],
                "field_conflict": [],
                "citation_coverage": 0.0,
                "citation_coverage_counts": {},
                "citation_event_present": False,
                "degraded": False,
                "hallucinated_ids_system": [],
                "answer_ids": [],
                "hallucinated_ids_independent": [],
                "source_count": 0,
                "expected_source_coverage": 0.0,
                "llm_node_calls": 0,
                "node_starts": [],
                "node_ends": [],
                "node_timings": [],
                "server_elapsed_ms": 0,
                "wall_ms": 0,
                "error": f"{type(exc).__name__}: {exc}",
            }

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for index, record in enumerate(pool.map(work, items), start=1):
            records.append(record)
            print(
                f"[generation] {index}/{len(items)} {record.get('id')} "
                f"coverage={record.get('key_fact_coverage'):.2f} "
                f"route_hit={record.get('route_hit')} degraded={record.get('degraded')} "
                f"elapsed={record.get('server_elapsed_ms')}ms",
                flush=True,
            )
    merged: dict[str, dict[str, Any]] = {}
    for record in existing or []:
        merged[str(record.get("id"))] = record
    for record in records:
        merged[str(record.get("id"))] = record
    ordered = [merged[key] for key in sorted(merged)]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as handle:
        for record in ordered:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return ordered


def rescore_generation(
    records: list[dict[str, Any]],
    golden_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """用当前 golden set（含别名）重新给已存的生成结果判分，不重新调用服务。"""
    for record in records:
        item = golden_by_id.get(str(record.get("id")))
        if not item:
            continue
        key_facts = item.get("key_facts") or []
        hits, loose_hits, missed = fact_hits(
            str(record.get("answer") or ""),
            key_facts,
            str(item.get("question") or ""),
            item.get("evidence") or [],
        )
        total = len([f for f in key_facts if str(f.get("value") or "").strip()])
        record["key_fact_hits"] = hits
        record["key_fact_hits_loose"] = loose_hits
        record["key_fact_total"] = total
        record["key_fact_coverage"] = hits / total if total else 0.0
        record["key_fact_coverage_loose"] = loose_hits / total if total else 0.0
        record["missed_facts"] = missed
        record["question"] = item.get("question", record.get("question"))
        record["expected_tool"] = item.get("expected_tool", record.get("expected_tool"))
    return records


def main() -> int:
    parser = argparse.ArgumentParser(description="SecPilot 评测执行器")
    parser.add_argument("--golden", default=str(DEFAULT_GOLDEN))
    parser.add_argument("--results-dir", default=str(DEFAULT_RESULTS))
    parser.add_argument("--layer", choices=("retrieval", "generation", "all"), default="all")
    parser.add_argument("--config", choices=("current", "naive_search", "all"), default="current")
    parser.add_argument("--limit", type=int, default=0, help="只跑前 N 题（冒烟）")
    parser.add_argument("--ids", default="", help="逗号分隔的题目 id，只跑这些题")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--check-tools", action="store_true", help="额外跑一次 4 工具连通性检查")
    parser.add_argument("--only-tools", action="store_true", help="只跑工具连通性检查后退出")
    parser.add_argument("--reuse-retrieval", action="store_true", help="复用 results/retrieval_*.jsonl，只重跑生成层")
    parser.add_argument("--retry-failed", action="store_true", help="只补跑检索层里 ok=False 或缺失的题")
    parser.add_argument(
        "--rescore",
        action="store_true",
        help="不调用任何服务：读取 results/ 下的检索与生成明细，用当前 golden set 重新判分并重出报告",
    )
    parser.add_argument("--skip-report", action="store_true")
    args = parser.parse_args()

    results_dir = Path(args.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    run_id = time.strftime("%Y%m%d-%H%M%S")

    golden = load_golden(Path(args.golden))
    if args.ids:
        wanted = {value.strip() for value in args.ids.split(",") if value.strip()}
        golden = [item for item in golden if str(item.get("id")) in wanted]
    if args.limit:
        golden = golden[: args.limit]
    golden_by_id = {str(item.get("id")): item for item in golden}
    print(f"Golden Set: {len(golden)} 题", flush=True)

    tools_check: dict[str, Any] | None = None
    if args.rescore:
        cached_tools = results_dir / "tools_check.json"
        if cached_tools.exists():
            tools_check = json.loads(cached_tools.read_text(encoding="utf-8"))
    elif args.check_tools or args.only_tools:
        client = McpClient()
        try:
            tools_check = check_tools(client)
        finally:
            client.close()
        (results_dir / "tools_check.json").write_text(
            json.dumps(tools_check, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        if args.only_tools:
            print(json.dumps(tools_check, ensure_ascii=False, indent=2))
            return 0

    retrieval_summaries: dict[str, dict[str, Any]] = {}
    retrieval_records_by_config: dict[str, list[dict[str, Any]]] = {}
    if args.rescore:
        for cache_path in sorted(results_dir.glob("retrieval_*.jsonl")):
            config = cache_path.stem.replace("retrieval_", "", 1)
            cached = [
                json.loads(line)
                for line in cache_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            records = [r for r in cached if str(r.get("id")) in golden_by_id]
            retrieval_records_by_config[config] = records
            retrieval_summaries[config] = aggregate_retrieval(records)
            print(f"[rescore] {cache_path.name}: {len(records)} 条", flush=True)
    elif args.layer in ("retrieval", "all"):
        configs = ["current", "naive_search"] if args.config == "all" else [args.config]
        for config in configs:
            cache_path = results_dir / f"retrieval_{config}.jsonl"
            existing: list[dict[str, Any]] | None = None
            todo_items = golden
            if (args.reuse_retrieval or args.retry_failed) and cache_path.exists():
                cached = [
                    json.loads(line)
                    for line in cache_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                cached = [r for r in cached if str(r.get("id")) in golden_by_id]
                if args.retry_failed:
                    ok_by_id = {str(r.get("id")): r for r in cached if r.get("ok")}
                    existing = list(ok_by_id.values())
                    todo_items = [
                        item for item in golden if str(item.get("id")) not in ok_by_id
                    ]
                    print(
                        f"[{config}] 保留成功 {len(existing)} 条，补跑 {len(todo_items)} 条",
                        flush=True,
                    )
                else:
                    records = cached
                    print(f"[reuse] {cache_path.name}: {len(records)} 条", flush=True)
            if not (args.reuse_retrieval and not args.retry_failed and cache_path.exists()):
                reuse_from = None
                if config == "naive_search":
                    current_cache = results_dir / "retrieval_current.jsonl"
                    if current_cache.exists():
                        reuse_from = [
                            json.loads(line)
                            for line in current_cache.read_text(encoding="utf-8").splitlines()
                            if line.strip()
                        ]
                records = run_retrieval(
                    todo_items,
                    config,
                    args.workers,
                    cache_path,
                    reuse_from=reuse_from,
                    existing=existing,
                )
            retrieval_records_by_config[config] = records
            retrieval_summaries[config] = aggregate_retrieval(records)

    generation_records: list[dict[str, Any]] = []
    generation_summary: dict[str, Any] | None = None
    if args.rescore:
        gen_path = results_dir / "generation.jsonl"
        if not gen_path.exists():
            print(f"[rescore] 缺少 {gen_path}")
            return 1
        cached = [
            json.loads(line)
            for line in gen_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        generation_records = rescore_generation(
            [r for r in cached if str(r.get("id")) in golden_by_id], golden_by_id
        )
        gen_path.write_text(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in generation_records) + "\n",
            encoding="utf-8",
        )
        generation_summary = aggregate_generation(generation_records)
        print(f"[rescore] generation.jsonl: {len(generation_records)} 条", flush=True)
    elif args.layer in ("generation", "all"):
        gen_path = results_dir / "generation.jsonl"
        existing_gen: list[dict[str, Any]] | None = None
        todo_gen = golden
        if args.retry_failed and gen_path.exists():
            cached = [
                json.loads(line)
                for line in gen_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            cached = [r for r in cached if str(r.get("id")) in golden_by_id]
            ok_by_id = {str(r.get("id")): r for r in cached if not r.get("error")}
            existing_gen = list(ok_by_id.values())
            todo_gen = [item for item in golden if str(item.get("id")) not in ok_by_id]
            print(f"[generation] 保留成功 {len(existing_gen)} 条，补跑 {len(todo_gen)} 条", flush=True)
        generation_records = run_generation(
            todo_gen,
            run_id,
            args.workers,
            gen_path,
            existing=existing_gen,
        )
        generation_summary = aggregate_generation(generation_records)

    primary_config = "current" if "current" in retrieval_records_by_config else (
        next(iter(retrieval_records_by_config), "")
    )
    retrieval_by_id = {
        str(record.get("id")): record
        for record in retrieval_records_by_config.get(primary_config, [])
    }
    generation_by_id = {str(record.get("id")): record for record in generation_records}
    bad_cases = classify_bad_cases(golden_by_id, retrieval_by_id, generation_by_id)
    routing_gain = compute_routing_gain(golden, retrieval_records_by_config)
    paired_semantic = paired_semantic_summary(golden, retrieval_records_by_config)

    metrics = {
        "run_id": run_id,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "golden_count": len(golden),
        "retrieval": retrieval_summaries,
        "routing_gain": routing_gain,
        "paired_semantic": paired_semantic,
        "generation": generation_summary,
        "bad_case_counts": {reason: len(cases) for reason, cases in bad_cases.items()},
        "tools_check": tools_check,
    }
    (results_dir / "metrics.json").write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    if not args.skip_report:
        report = build_report(
            golden,
            retrieval_summaries,
            generation_summary,
            bad_cases,
            tools_check,
            {
                "timestamp": metrics["timestamp"],
                "golden_count": len(golden),
                "golden_file": str(Path(args.golden)),
            },
            routing_gain=routing_gain,
            paired_semantic=paired_semantic,
        )
        (results_dir / "report.md").write_text(report, encoding="utf-8")
        print(f"报告已写入 {results_dir / 'report.md'}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
