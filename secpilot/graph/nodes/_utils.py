"""节点共用工具：文本格式化、来源抽取、同步/异步桥接。"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextvars
import re
from typing import Any, Callable

from langchain_core.documents import Document




def as_document_list(documents: Any) -> list[Document]:
    if isinstance(documents, Document):
        return [documents]
    if isinstance(documents, (list, tuple)):
        return [doc for doc in documents if isinstance(doc, Document)]
    return []


#: 来源标识前缀：同一个 CVE 会被 NVD / KEV / EPSS 三份记录分别命中，
#: 只写「CVE-2021-44228」无法区分是谁说的（P0-1 要求 KEV 结论能引 KEV 原文）。
_SOURCE_PREFIXES = {"kev": "KEV", "epss": "EPSS"}


def document_identifier(metadata: dict[str, Any]) -> str:
    """来源标识优先级：具体编号 > 文件名§章节 > 标题 > doc_key。

    非 NVD 的同编号来源加前缀（``KEV:CVE-2021-44228``），让引用能落到具体来源。
    """
    identifier = ""
    for key in ("cve_id", "attack_technique_id", "cwe_id", "capec_id"):
        value = metadata.get(key)
        if value:
            identifier = str(value)
            break
    if identifier:
        source_type = str(metadata.get("source_type") or "").lower()
        prefix = _SOURCE_PREFIXES.get(source_type)
        return f"{prefix}:{identifier}" if prefix else identifier
    filename = str(metadata.get("filename") or "").strip()
    section = str(metadata.get("section_path") or metadata.get("title") or "").strip()
    if filename and section:
        return f"{filename}§{section}"
    for value in (section, filename, metadata.get("title"), metadata.get("doc_key")):
        if value:
            return str(value)
    return ""


def build_sources(documents: Any, limit: int = 5) -> list[dict[str, Any]]:
    """从检索结果抽取 sources 列表（P0-3 契约）。"""
    sources: list[dict[str, Any]] = []
    seen: set[str] = set()
    for document in as_document_list(documents):
        metadata = document.metadata or {}
        identifier = document_identifier(metadata)
        if not identifier or identifier in seen:
            continue
        seen.add(identifier)
        score = metadata.get("rerank_score")
        try:
            score_value = float(score) if score is not None else None
        except (TypeError, ValueError):
            score_value = None
        sources.append(
            {
                "source_type": str(metadata.get("source_type") or metadata.get("tool") or ""),
                "identifier": identifier,
                "snippet": document.page_content[:240],
                "score": score_value,
            }
        )
        if len(sources) >= limit:
            break
    return sources


#: 语料把结构化字段放在正文**末尾**（ATT&CK 的战术/平台/缓解措施、CWE 的抽象
#: 层级/状态/相关弱点…）。按字数截断正好把它们切掉：实测 attack.jsonl 有 16.2%
#: 的行丢字段，导致 7 道题答案里写「上下文未提供战术/平台/缓解措施」。
_STRUCTURED_LABELS = (
    "战术",
    "平台",
    "检测建议",
    "缓解措施",
    "数据源",
    "影响",
    "技术编号",
    "编号",
    "抽象层级",
    "状态",
    "相关弱点",
    "相关攻击模式",
    "厂商",
    "产品",
    "处置要求",
    "修复截止日期",
    "勒索软件利用",
)
_STRUCTURED_TAIL_RE = re.compile(
    r"(?m)^(?:" + "|".join(_STRUCTURED_LABELS) + r")\s*[:：]"
)
_TRUNCATED_MARK = "…（已截断）"


def _truncate_keeping_fields(content: str, max_doc_chars: int) -> str:
    """按字数截断，但保住末尾的结构化字段。

    结构化字段被切掉时把它们前置到正文之前：LLM 先读到「战术/平台/缓解措施」，
    不会回答「上下文未提供」。字段块本身过长（≥ 预算一半）时不前置，避免把
    正文挤光。短文档原样返回。
    """
    if len(content) <= max_doc_chars:
        return content
    match = _STRUCTURED_TAIL_RE.search(content)
    fallback = content[:max_doc_chars].rstrip() + _TRUNCATED_MARK
    if match is None:
        return fallback
    start = match.start()
    # 字段已经落在截断窗口内，无需前置
    if start < max_doc_chars * 0.6:
        return fallback
    tail = content[start:].strip()
    if not tail or len(tail) >= max_doc_chars // 2:
        return fallback
    budget = max_doc_chars - len(tail) - len(_TRUNCATED_MARK) - 2
    if budget <= 0:
        return tail[:max_doc_chars]
    head = content[:budget].rstrip()
    return f"{tail}\n{_TRUNCATED_MARK}\n{head}"


#: 精确查询工具：针对题面实体直接取值，比语义召回更可信。
#: 仅在预算触顶需要排序时使用，不触顶时完全不影响原有顺序。
_EXACT_TOOLS = frozenset({"get_cve", "correlate_chain"})


def _doc_priority(document: Document, question: str) -> tuple:
    """触顶时的确定性准入优先级（字典序，无权重可调，避免调参过拟合）。

    1. 文档标识是否在题面里出现——用户点名的实体最该保住；
    2. 是否来自精确查询工具——get_cve / correlate_chain 是按实体取值，
       search_vulns 是语义召回；
    3. 精排分——**缺失记 -inf 而不是 0**，「没打过分」不等于「相关性低」；
    4. 调用方用 doc_key 做稳定 tie-break，保证输入顺序变化不改变结果。
    """
    metadata = document.metadata or {}
    identifier = document_identifier(metadata)
    named = 1 if identifier and question and identifier in question else 0
    exact = 1 if str(metadata.get("tool") or "") in _EXACT_TOOLS else 0
    try:
        score = float(metadata.get("rerank_score"))
    except (TypeError, ValueError):
        score = float("-inf")
    return (named, exact, score)


def format_context(
    documents: Any,
    max_chars: int = 16000,
    max_doc_chars: int = 1600,
    *,
    question: str = "",
    doc_floor_chars: int = 400,
    report: dict[str, Any] | None = None,
) -> str:
    """给生成节点的带来源标签上下文，供 LLM 标注 [来源: ...]。

    预算是**护栏而非配额**：正常题应当全量装下，触顶才降级。

    - **不触顶（常态）**：按原顺序全量渲染，行为与放宽前逐字一致。
    - **触顶**：不再「整篇 continue 跳过」（那会让唯一装着答案的文档
      一个字都进不去）。改为按 :func:`_doc_priority` 确定性排序 → 每篇先拿
      保底额度 → 剩余按优先级喂满 → 按额度压缩后塞入。任何一篇都保留
      ``[来源: identifier]``，与 ``validate_citations`` 的白名单口径一致。

    每篇先按 ``max_doc_chars`` 截断并保住末尾结构化字段，见
    :func:`_truncate_keeping_fields`。记账**计入 ``\\n\\n`` 分隔符**
    （旧实现漏算，实际输出比 max_chars 多 2×(篇数-1) 字符）。

    每篇还会加一行「【系统校准】」：主厂商、按 CVSS 重算的严重级别。原因是
    语料的 ``affected_products`` 是 CPE 列表，首个元素常是 OEM 集成产品
    （CVE-2021-44228 首项是 Siemens），直接取 [0] 会张冠李戴；severity 字段
    也会与 CVSS 冲突（10.0 却写 HIGH）。

    ``report`` 传入 dict 时写回被压缩/丢弃的文档，供 A/B 归因（旧实现
    静默丢弃，事后无法定位）。
    """
    docs = as_document_list(documents)
    if not docs:
        return ""

    identifiers: list[str] = []
    labels: list[str] = []
    contents: list[str] = []
    for index, document in enumerate(docs, start=1):
        metadata = document.metadata or {}
        identifier = document_identifier(metadata) or f"doc-{index}"
        content = _truncate_keeping_fields(
            document.page_content.strip(), max_doc_chars
        )
        calibration = calibration_line(metadata, content)
        label = f"[来源: {identifier}]"
        if calibration:
            label += f"\n{calibration}"
        identifiers.append(identifier)
        labels.append(label)
        contents.append(content)

    def head(pos: int, i: int) -> str:
        return f"[{pos}] {labels[i]}"

    # 每篇固定开销 = 头部 + 头部与正文之间的换行
    separators = 2 * (len(docs) - 1)
    orig_heads = [head(i + 1, i) for i in range(len(docs))]
    full_total = (
        sum(len(h) + 1 for h in orig_heads)
        + sum(len(c) for c in contents)
        + separators
    )

    if full_total <= max_chars:
        # 常态快路径：全量装得下，保持原顺序与原内容
        if report is not None:
            report.update({"bound": False, "dropped": [], "compressed": []})
        return "\n\n".join(
            f"{h}\n{c}" for h, c in zip(orig_heads, contents)
        )

    # ---- 触顶：确定性优先级 + 保底 + 按优先级喂满 ----
    order = sorted(
        range(len(docs)),
        key=lambda i: (
            tuple(-v for v in _doc_priority(docs[i], question)),
            str((docs[i].metadata or {}).get("doc_key") or identifiers[i]),
        ),
    )
    # 序号跟随**渲染顺序**而非原始下标，否则输入顺序一变输出就变。
    heads = {i: head(pos, i) for pos, i in enumerate(order, start=1)}
    overhead = {i: len(heads[i]) + 1 for i in order}
    available = max_chars - separators - sum(overhead.values())
    lengths = [len(c) for c in contents]
    alloc = [0] * len(docs)
    dropped: list[str] = []

    if available <= 0:
        # 病态输入：连头部都装不下。按优先级保留能装下的头部，其余记录丢弃。
        remaining = max_chars
        kept: list[str] = []
        for i in order:
            need = len(heads[i]) + (2 if kept else 0)
            if need > remaining:
                dropped.append(identifiers[i])
                continue
            remaining -= need
            kept.append(heads[i])
        if report is not None:
            report.update({"bound": True, "dropped": dropped, "compressed": []})
        return "\n\n".join(kept)

    # 1) 保底：按优先级发放，保证每篇至少留下来源标签 + 关键字段
    remaining = available
    for i in order:
        give = min(doc_floor_chars, lengths[i], remaining)
        alloc[i] = give
        remaining -= give
    # 2) 剩余按优先级喂满（不是 max-min 均分：公平不等于相关）
    for i in order:
        if remaining <= 0:
            break
        give = min(lengths[i] - alloc[i], remaining)
        alloc[i] += give
        remaining -= give

    blocks: list[str] = []
    compressed: list[str] = []
    for i in order:
        if alloc[i] <= 0:
            dropped.append(identifiers[i])
            continue
        body = (
            contents[i]
            if alloc[i] >= lengths[i]
            else _truncate_keeping_fields(contents[i], alloc[i])
        )
        # _truncate_keeping_fields 的回退分支会追加「…（已截断）」，可能超出
        # 额度若干字符；触顶路径必须硬夹逼，否则总预算会被逐篇累加突破。
        if len(body) > alloc[i]:
            body = body[: alloc[i]]
        if alloc[i] < lengths[i]:
            compressed.append(identifiers[i])
        blocks.append(f"{heads[i]}\n{body}")

    if report is not None:
        report.update({"bound": True, "dropped": dropped, "compressed": compressed})
    return "\n\n".join(blocks)


#: CVSS -> 严重级别（P0-1 要求严重级别必须与 CVSS 一致，以 CVSS 为准）
_SEVERITY_BANDS = (
    (9.0, "CRITICAL"),
    (7.0, "HIGH"),
    (4.0, "MEDIUM"),
    (0.1, "LOW"),
    (0.0, "NONE"),
)

#: CPE 2.3 形如 cpe:2.3:a:vendor:product:version...
_CPE_VENDOR_RE = re.compile(r"^cpe:2\.3:[aho\*\-]:(?P<vendor>[^:]+):", re.IGNORECASE)
#: 正文里的「受影响产品: xxx」清单会把 OEM 厂商名一起带进来（CVE-2021-44228 的
#: 30 条 CPE 全是 siemens 的 OEM 设备），厂商判定必须先剔掉这一段再匹配描述。
_PRODUCTS_LINE_RE = re.compile(r"(?m)^\s*受影响产品[:：].*$")


def severity_from_cvss(score: Any) -> str:
    """按 CVSS 基础分推严重级别；非法/缺失返回空串。"""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return ""
    for lower, label in _SEVERITY_BANDS:
        if value >= lower:
            return label
    return ""


def _vendor_from_product(item: str) -> str:
    match = _CPE_VENDOR_RE.match(item.strip())
    if match:
        vendor = match.group("vendor").strip()
        if vendor and vendor not in {"*", "-"}:
            return vendor
    # 非 CPE 形式（"Apache Software Foundation Apache Log4j2"）取首段
    token = str(item or "").strip().split(" ")[0]
    return token if token and len(token) <= 40 else ""


def primary_vendor(metadata: dict[str, Any], text: str = "") -> str:
    """判定主厂商（P0-1 规则 3）。

    优先级：① 出现在描述正文里的 vendor；② 出现频次最高的 vendor；
    ③ 判不出返回空串（调用方写「多厂商」）。
    绝不直接取 ``affected_products[0]``——首个元素常是 OEM 集成产品。
    """
    products = metadata.get("affected_products") or []
    if not isinstance(products, (list, tuple)):
        return ""
    vendors: list[str] = []
    for item in products:
        vendor = _vendor_from_product(str(item))
        if vendor:
            vendors.append(vendor)
    if not vendors:
        return ""

    # 只在「描述正文」里找厂商：先剔掉受影响产品清单，否则 CPE 里的 OEM
    # 厂商（siemens）会命中并抢走真正的上游厂商（apache）。
    narrative = _PRODUCTS_LINE_RE.sub("", str(text or "")).lower()
    if narrative.strip():
        hits = {vendor: narrative.count(vendor.lower()) for vendor in set(vendors)}
        hits = {vendor: count for vendor, count in hits.items() if count > 0}
        if hits:
            return max(hits.items(), key=lambda pair: (pair[1], -len(pair[0])))[0]

    counts: dict[str, int] = {}
    for vendor in vendors:
        counts[vendor] = counts.get(vendor, 0) + 1
    best = max(counts.items(), key=lambda pair: pair[1])
    # 所有 vendor 频次都是 1 且数量多时，说明是多厂商产品，不硬猜
    if best[1] == 1 and len(counts) > 2:
        return ""
    return best[0]


def calibration_line(metadata: dict[str, Any], text: str = "") -> str:
    """生成「【系统校准】」行；无可用字段时返回空串。"""
    parts: list[str] = []
    vendor = primary_vendor(metadata, text)
    if vendor:
        parts.append(f"主厂商: {vendor}")
    elif (metadata.get("affected_products") or []) and not vendor:
        parts.append("主厂商: 多厂商（受影响产品跨多个厂商）")

    # 语料把「缺失的 CVSS」存成 0.0，直接换算会写出 NONE 这种错误级别；
    # 只有 >0 的分数才做校准，缺失时保持沉默（由 prompt 要求「未知就说未知」）。
    try:
        score_value = float(metadata.get("cvss_score"))
    except (TypeError, ValueError):
        score_value = 0.0
    severity = severity_from_cvss(score_value) if score_value > 0 else ""
    if severity:
        raw = str(metadata.get("severity") or "").strip()
        note = f"严重级别: {severity}"
        if raw and raw.upper() != severity:
            note += f"（语料原值 {raw} 与 CVSS 不符，以此为准）"
        parts.append(note)

    if metadata.get("in_kev") is not None:
        parts.append(f"KEV: {'是' if metadata.get('in_kev') else '否'}")

    if not parts:
        return ""
    return "【系统校准】" + " | ".join(parts)


def dedupe_documents(documents: list[Document]) -> list[Document]:
    result: list[Document] = []
    seen: set[str] = set()
    for document in documents:
        metadata = document.metadata or {}
        key = str(metadata.get("doc_key") or metadata.get("id") or "")
        if not key:
            key = f"{document_identifier(metadata)}:{hash(document.page_content)}"
        if key in seen:
            continue
        seen.add(key)
        result.append(document)
    return result


#: 保事实紧凑（PERF-CACHE-B v2）：只丢「参考链接 / 纯 URL」与逐字重复行，
#: **散文事实原样保留**（版本区间、影响、修复版本常只写在描述里，q005 实测：
#: CPE 通配时 affected_versions 仅在散文，砍散文会丢判分点）。另从散文抽出
#: 版本区间单独成行，作为即使下游截断也不丢事实的保险。压缩收益主要来自
#: 去参考链接 + 去重 + 静态参考手册前缀，而非删事实。
_COMPACT_REF_LABEL_RE = re.compile(r"^(?:参考|参考链接|references?)\s*[:：]", re.IGNORECASE)
_COMPACT_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
#: 版本号 token：以数字开头、含至少一个小数点，允许字母/连字符（如 2.0-beta9、12.1.0.0）。
_COMPACT_VER = r"\d[\w.\-]*\.\d[\w.\-]*"
_COMPACT_RANGE_RE = re.compile(
    rf"({_COMPACT_VER})\s*(?:through|to|至|到|~|–|—)\s*({_COMPACT_VER})", re.IGNORECASE
)
_COMPACT_BEFORE_RE = re.compile(
    rf"(?:before|prior to|earlier than)\s+({_COMPACT_VER})", re.IGNORECASE
)


def _compact_content(content: str) -> str:
    """保事实压缩：去参考链接/URL + 去逐字重复行，散文与结构化字段全保留，
    并额外抽出受影响版本区间。无内容可留时退回截断原文，避免整篇丢光。"""
    raw = str(content or "")
    kept: list[str] = []
    seen: set[str] = set()
    for line in raw.splitlines():
        text = line.strip()
        if not text:
            continue
        if _COMPACT_REF_LABEL_RE.match(text) or _COMPACT_URL_RE.match(text):
            continue
        if text in seen:
            continue
        seen.add(text)
        kept.append(text)

    versions: list[str] = []
    for match in _COMPACT_RANGE_RE.finditer(raw):
        versions.append(f"{match.group(1)} through {match.group(2)}")
    for match in _COMPACT_BEFORE_RE.finditer(raw):
        versions.append(f"before {match.group(1)}")
    versions = list(dict.fromkeys(versions))
    if versions and not any(item.startswith("受影响版本") for item in kept):
        kept.append("受影响版本: " + "; ".join(versions))

    if not kept:
        return raw.strip()[:400]
    return "\n".join(kept)


def compact_documents(documents: Any) -> list[Document]:
    """把每篇正文压成结构化字段（metadata 原样保留，来源标签/校准/白名单口径不变）。

    仅供 simple 参数题的上下文渲染使用；sources 展示与返回仍用原始文档。
    """
    result: list[Document] = []
    for document in as_document_list(documents):
        result.append(
            Document(
                page_content=_compact_content(document.page_content),
                metadata=dict(document.metadata or {}),
            )
        )
    return result


def run_sync(factory: Callable[[], Any]) -> Any:
    """在同步 LangGraph 节点里执行 async 调用。

    没有运行中的事件循环时直接 asyncio.run；有的话丢到独立线程，
    避免 ``asyncio.run() cannot be called from a running event loop``。
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(factory())
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: asyncio.run(factory())).result()


class LLMTimeout(TimeoutError):
    """LLM 调用超过节点级硬超时。"""


def invoke_with_deadline(factory: Callable[[], Any], timeout_s: float) -> Any:
    """给同步 LLM 调用加节点级硬超时。

    ``ChatOpenAI(timeout=...)`` 传给 SDK 的是 connect/read 超时，read 超时按
    「两个 chunk 之间的间隔」计算：流式响应里服务端只要持续吐字节就不会触发。
    实测 qwen-plus 会偶发挂住连接，评测因此整条链路永久阻塞，所以必须在线程
    外层再兜一层总时长上限。超时后后台线程仍会挂住，由 Python 进程退出回收。
    """
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        # 复制当前 contextvars（含 LangChain 回调管理器）进工作线程，
        # 否则 llm.stream 的 on_chat_model_stream 传不到 astream_events，前端收不到 token。
        ctx = contextvars.copy_context()
        future = pool.submit(ctx.run, factory)
        try:
            return future.result(timeout=timeout_s)
        except concurrent.futures.TimeoutError as exc:
            raise LLMTimeout(f"LLM 调用超过 {timeout_s:.0f}s 未返回") from exc
