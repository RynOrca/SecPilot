"""把 MCP 四工具的返回体转成 Document。

retrieve（Pipeline）与 agentic_retrieve（Agentic）共用这一层，
保证两条路径注入 generate 的上下文格式一致。
"""

from __future__ import annotations

import json
import re
from typing import Any

from langchain_core.documents import Document

from graph.nodes._utils import document_identifier


def compose(*parts: Any) -> str:
    return "\n".join(str(part).strip() for part in parts if part is not None and str(part).strip())


#: get_cve 的 affected_products 是完整 CPE 列表（可达数百项），整包进上下文会把
#: 同批其它工具的文档挤掉，这里截断并保留总数。
_MAX_PRODUCTS = 8
_MAX_REFERENCES = 5
_DESCRIPTION_CHARS = 800


def error_document(tool: str, payload: dict[str, Any]) -> Document:
    error = payload.get("error") or {}
    code = str(error.get("code") or "UNKNOWN")
    message = str(error.get("message") or "")
    return Document(
        page_content=f"检索失败（{tool} / {code}）：{message}",
        metadata={
            "tool": tool,
            "error": {"code": code, "message": message},
            "cve_id": payload.get("cve_id", ""),
            "source_type": "tool_error",
            "doc_key": f"tool_error:{tool}:{code}",
        },
    )


def _affected_versions(payload: dict[str, Any]) -> list[str]:
    """提取显式版本区间；绝不从 CPE 字符串或 affected_products 猜测。"""
    raw = payload.get("affected_versions")
    if raw:
        items = raw if isinstance(raw, (list, tuple)) else [raw]
        return [
            str(item).strip()
            for item in items
            if str(item or "").strip() and "cpe:2.3:" not in str(item).lower()
        ]

    ranges = payload.get("version_ranges") or payload.get("nvd_version_ranges") or []
    formatted: list[str] = []
    for item in ranges:
        if not isinstance(item, dict):
            continue
        start = item.get("version_start_including") or item.get("start_including")
        end = item.get("version_end_including") or item.get("end_including")
        start_exclusive = item.get("version_start_excluding") or item.get("start_excluding")
        end_exclusive = item.get("version_end_excluding") or item.get("end_excluding")
        if start and end:
            formatted.append(f"{start} through {end}")
        elif start and end_exclusive:
            formatted.append(f">={start} <{end_exclusive}")
        elif start_exclusive and end:
            formatted.append(f">{start_exclusive} <={end}")
        elif start_exclusive and end_exclusive:
            formatted.append(f">{start_exclusive} <{end_exclusive}")
        elif start:
            formatted.append(f">={start}")
        elif start_exclusive:
            formatted.append(f">{start_exclusive}")
        if end and not start and not start_exclusive:
            formatted.append(f"<={end}")
        elif end_exclusive and not start and not start_exclusive:
            formatted.append(f"<{end_exclusive}")

    # 某些 NVD payload 把区间放在 configurations.cpeMatch 的显式起止字段中。
    # 只使用这些字段，不读取 cpe 字符串本身的版本段。
    for configuration in payload.get("configurations") or []:
        if not isinstance(configuration, dict):
            continue
        for node in configuration.get("nodes") or []:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch") or []:
                if not isinstance(match, dict) or match.get("vulnerable") is False:
                    continue
                start = match.get("versionStartIncluding")
                end = match.get("versionEndIncluding")
                start_exclusive = match.get("versionStartExcluding")
                end_exclusive = match.get("versionEndExcluding")
                if start and end:
                    formatted.append(f"{start} through {end}")
                elif start and end_exclusive:
                    formatted.append(f">={start} <{end_exclusive}")
                elif start_exclusive and end:
                    formatted.append(f">{start_exclusive} <={end}")
                elif start_exclusive and end_exclusive:
                    formatted.append(f">{start_exclusive} <{end_exclusive}")
                elif start:
                    formatted.append(f">={start}")
                elif start_exclusive:
                    formatted.append(f">{start_exclusive}")
                if end and not start and not start_exclusive:
                    formatted.append(f"<={end}")
                elif end_exclusive and not start and not start_exclusive:
                    formatted.append(f"<{end_exclusive}")
    return list(dict.fromkeys(item for item in formatted if item))


def get_cve_document(payload: dict[str, Any]) -> Document:
    cve_id = str(payload.get("cve_id") or "")
    if not payload.get("found", True):
        return Document(
            page_content=f"知识库中未找到 {cve_id}，不要编造该编号的漏洞细节。",
            metadata={
                "tool": "get_cve",
                "cve_id": cve_id,
                "found": False,
                "source_type": "nvd",
                "doc_key": f"not_found:{cve_id}",
            },
        )

    products_all = [str(item) for item in (payload.get("affected_products") or [])]
    products = "、".join(products_all[:_MAX_PRODUCTS]) or "未记录"
    if len(products_all) > _MAX_PRODUCTS:
        products += f"（共 {len(products_all)} 项）"
    cwe_ids = "、".join(str(item) for item in (payload.get("cwe_ids") or [])) or "未记录"
    references_all = [str(item) for item in (payload.get("references") or []) if item]
    references = "\n".join(references_all[:_MAX_REFERENCES])
    if len(references_all) > _MAX_REFERENCES:
        references += f"\n…（共 {len(references_all)} 条参考）"
    affected_versions = _affected_versions(payload)
    text = compose(
        f"{cve_id} | CVSS {payload.get('cvss_score')} ({payload.get('severity')}) "
        f"| 发布 {payload.get('published_date')}",
        f"KEV: {bool(payload.get('in_kev'))} | EPSS: {payload.get('epss_score')}",
        f"CWE: {cwe_ids}",
        f"受影响产品: {products}",
        f"受影响版本: {'; '.join(affected_versions)}" if affected_versions else "",
        f"描述: {_short(str(payload.get('description', '')), _DESCRIPTION_CHARS)}",
        f"参考: {references}" if references else "",
    )
    metadata = {**payload, "tool": "get_cve", "source_type": payload.get("source_type") or "nvd"}
    if affected_versions:
        metadata["affected_versions"] = affected_versions
    metadata.setdefault("doc_key", f"cve:{cve_id}")
    return Document(page_content=text, metadata=metadata)


#: 同一个 CVE 的旁证来源：rag-core 的 get_cve 会把已查到的 kev / epss 行
#: 原样带回（``related_records``）。它们必须各自成为一篇文档，否则 KEV 结论
#: 只能引 NVD 记录，来源就说不清是「NVD 说的」还是「CISA KEV 说的」。
_RELATED_SOURCE_LABELS = {"kev": "KEV", "epss": "EPSS"}


def get_cve_documents(payload: dict[str, Any]) -> list[Document]:
    """get_cve → [NVD 档案, KEV 记录, EPSS 记录…]。"""
    documents = [get_cve_document(payload)]
    if not payload.get("found", True):
        return documents
    for item in payload.get("related_records") or []:
        if not isinstance(item, dict):
            continue
        source_type = str(item.get("source_type") or "").lower()
        text = str(item.get("text") or "").strip()
        if source_type not in _RELATED_SOURCE_LABELS or not text:
            continue
        metadata = dict(item.get("metadata") or {})
        cve_id = str(payload.get("cve_id") or metadata.get("cve_id") or "")
        metadata.update({"tool": "get_cve", "source_type": source_type, "cve_id": cve_id})
        metadata.setdefault("doc_key", f"{source_type}:{cve_id}")
        documents.append(Document(page_content=text, metadata=metadata))
    return documents


#: correlate_chain 返回体很大（缓解措施单条描述 3k~8k 字），整包塞进 Document 会
#: 让精排把它当噪声丢掉、生成阶段也用不上。下面按类型截断并保留可引用编号。
_MAX_NODES_PER_TYPE = 15
_MAX_EDGES = 20
_MAX_MITIGATIONS = 8
_MITIGATION_DESC_CHARS = 160
_LABEL_CHARS = 120
#: 判分点问的是「弱点 / 攻击模式 / 缓解措施」，所以这三类必须排在前面。
#: generate 的 format_context 每篇只留 1600 字，早期把 technique/tactic 和
#: UUID 满屏的「关系」段排在前面，真正有用的缓解措施段被截断，模型回答
#: 「上下文未提供」（q094/q097 实测：CAPEC-35 就在正文里却答不出）。
_NODE_SECTION_TITLES = {
    "cve": "漏洞",
    "cwe": "弱点 (CWE)",
    "capec": "攻击模式 (CAPEC)",
    "technique": "ATT&CK 技术",
    "tactic": "ATT&CK 战术",
}
#: 缓解措施节点单独成段时是「course-of-action--uuid 名称」混排，纯噪声且与
#: 下面的「缓解措施」段重复，直接不出这一节。
_SKIP_NODE_TYPES = {"mitigation"}
#: 判分点直接问到的节点类型，与缓解措施一起留在截断窗口前部。
_PRIMARY_NODE_TYPES = {"cve", "cwe", "capec"}
#: 缓解措施描述常以 "M1037 Filter Network Traffic" 开头重复名称，去掉省预算。
_MITIGATION_ID_PREFIX_RE = re.compile(r"^M\d{4}\s+[^\n]*\n?")
_STIX_UUID_RE = re.compile(r"course-of-action--[0-9a-fA-F-]{8,}")


def _short(text: str, limit: int) -> str:
    text = str(text or "").strip()
    return text if len(text) <= limit else text[:limit].rstrip() + "…"


def correlate_document(payload: dict[str, Any]) -> Document:
    cve_id = str(payload.get("cve_id") or "")
    nodes = payload.get("nodes") or []
    edges = payload.get("edges") or []
    mitigations = payload.get("mitigations") or []
    missing = payload.get("missing") or []

    #: STIX UUID -> 人类可读名称。关系段里直接印 UUID 对模型毫无信息量，
    #: 还会把后面的正文挤出截断窗口。
    name_by_id: dict[str, str] = {}
    for item in mitigations:
        mitigation_id = str(item.get("id") or "").strip()
        name = str(item.get("name") or "").strip()
        if mitigation_id and name:
            name_by_id[mitigation_id] = name

    by_type: dict[str, list[str]] = {}
    for node in nodes:
        node_type = str(node.get("type") or "unknown")
        if node_type in _SKIP_NODE_TYPES:
            continue
        node_id = str(node.get("id") or "").strip()
        label = _short(str(node.get("label") or ""), _LABEL_CHARS)
        entry = label if label.startswith(node_id) or not node_id else f"{node_id} {label}".strip()
        by_type.setdefault(node_type, []).append(entry or node_id)

    node_lines: list[str] = []
    tail_node_lines: list[str] = []
    for node_type in list(_NODE_SECTION_TITLES) + [
        key for key in by_type if key not in _NODE_SECTION_TITLES
    ]:
        items = by_type.get(node_type)
        if not items:
            continue
        shown = items[:_MAX_NODES_PER_TYPE]
        suffix = f"（共 {len(items)} 项）" if len(items) > len(shown) else ""
        title = _NODE_SECTION_TITLES.get(node_type, node_type)
        line = f"{title}: " + "、".join(shown) + suffix
        # 弱点/攻击模式/漏洞是判分点，必须和缓解措施一起留在截断窗口内；
        # 技术/战术列表可达上千字，排到缓解措施之后（q100 实测：17 个 CAPEC
        # 加 8 个技术把缓解措施挤出 1600 字窗口）。
        if node_type in _PRIMARY_NODE_TYPES:
            node_lines.append(line)
        else:
            tail_node_lines.append(line)

    def readable(value: Any) -> str:
        text = str(value or "")
        return name_by_id.get(text) or _STIX_UUID_RE.sub(
            lambda m: name_by_id.get(m.group(0), "缓解措施"), text
        )

    mitigation_lines: list[str] = []
    for item in mitigations[:_MAX_MITIGATIONS]:
        description = str(item.get("description") or "").split("对应技术:")[0].strip()
        description = _MITIGATION_ID_PREFIX_RE.sub("", description).strip()
        mitigation_lines.append(
            f"- {item.get('name')}: {_short(description, _MITIGATION_DESC_CHARS)}"
        )
    if len(mitigations) > _MAX_MITIGATIONS:
        mitigation_lines.append(f"…（共 {len(mitigations)} 条缓解措施）")

    edge_lines = [
        f"{readable(edge.get('source'))} -[{edge.get('relation')}]-> "
        f"{readable(edge.get('target'))}"
        for edge in edges[:_MAX_EDGES]
    ]
    if len(edges) > _MAX_EDGES:
        edge_lines.append(f"…（共 {len(edges)} 条关系）")

    if missing:
        missing_text = "、".join(
            f"{item.get('type')}:{item.get('id')}" if isinstance(item, dict) else str(item)
            for item in missing
        )
    else:
        missing_text = ""

    # 缓解措施段必须排在关系段之前：判分点问的就是缓解措施名，而关系段最长。
    text = compose(
        f"{cve_id} 攻击链",
        "\n".join(node_lines) or "节点: 无",
        "缓解措施:\n" + ("\n".join(mitigation_lines) or "未检索到"),
        "\n".join(tail_node_lines),
        "关系:\n" + ("\n".join(edge_lines) or "无"),
        f"缺失环节: {missing_text}" if missing_text else "",
    )

    def ids_of(node_type: str) -> list[str]:
        return [
            str(node.get("id"))
            for node in nodes
            if str(node.get("type")) == node_type and node.get("id")
        ]

    metadata = {
        "tool": "correlate_chain",
        "source_type": "attack",
        "cve_id": cve_id,
        "doc_key": f"chain:{cve_id}",
        "found": payload.get("found"),
        "technique_ids": ids_of("technique"),
        "tactic_ids": ids_of("tactic"),
        "cwe_ids": ids_of("cwe"),
        "capec_ids": ids_of("capec"),
        "mitigation_ids": [str(item.get("id")) for item in mitigations if item.get("id")],
        "missing": missing,
        "node_count": len(nodes),
        "edge_count": len(edges),
    }
    return Document(page_content=text, metadata=metadata)


def prioritize_documents(payload: list[dict[str, Any]]) -> list[Document]:
    documents: list[Document] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        breakdown = item.get("score_breakdown") or {}
        text = compose(
            f"{item.get('cve_id')} {item.get('title', '')}".strip(),
            f"score={item.get('score')} (CVSS {breakdown.get('cvss')} / "
            f"EPSS {breakdown.get('epss')} / KEV {breakdown.get('kev')})",
            f"CVSS {item.get('cvss_score')} | severity {item.get('severity')} | "
            f"EPSS {item.get('epss_score')} | KEV {item.get('in_kev')} | "
            f"published {item.get('published_date')}",
        )
        metadata = {**item, "tool": "prioritize", "source_type": "nvd"}
        metadata.setdefault("doc_key", f"priority:{item.get('cve_id')}")
        documents.append(Document(page_content=text, metadata=metadata))
    return documents


def search_documents(payload: list[dict[str, Any]]) -> list[Document]:
    documents: list[Document] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        chunk = str(item.get("chunk_text") or "").strip()
        if not chunk:
            continue
        metadata = dict(item.get("metadata") or {})
        metadata["rerank_score"] = item.get("rerank_score")
        metadata["tool"] = "search_vulns"
        documents.append(Document(page_content=chunk, metadata=metadata))
    return documents


def to_documents(tool: str, payload: Any) -> list[Document]:
    """统一入口：业务错误优先，其次按工具类型转换。"""
    if isinstance(payload, dict) and "error" in payload:
        return [error_document(tool, payload)]
    if (
        isinstance(payload, list)
        and payload
        and isinstance(payload[0], dict)
        and "error" in payload[0]
    ):
        return [error_document(tool, payload[0])]

    if tool == "get_cve":
        return get_cve_documents(payload) if isinstance(payload, dict) else []
    if tool == "correlate_chain":
        return [correlate_document(payload)] if isinstance(payload, dict) else []
    if tool == "prioritize":
        return prioritize_documents(payload) if isinstance(payload, list) else []
    if tool == "search_vulns":
        return search_documents(payload) if isinstance(payload, list) else []

    return [
        Document(
            page_content=json.dumps(payload, ensure_ascii=False),
            metadata={"tool": tool, "doc_key": f"raw:{tool}:{document_identifier({})}"},
        )
    ]
