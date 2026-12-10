"""评测公用工具：从语料导出 JSONL 构建可检索编号集合 / doc_key 索引 / evidence 校验。

设计要点
--------
* **可检索集合**（RETRIEVABLE_FILES）= 真正写进 Milvus 且带真实向量的 5 类语料：
  nvd_subset_30d（8,551）/ kev（1,814）/ cwe（956）/ capec（558）/ attack（1,675）。
  EPSS 是零向量，检索侧已排除，因此**不能**作为语义检索的期望目标。
* **全量编号注册表**（.id_index.json）= 主项目 ``core/id_registry.py`` 用的同一份索引，
  用于判断「答案里出现的编号是否真实存在」（编造编号率的口径与线上系统一致）。
* evidence 校验把 golden set 的每条 ground truth 绑回语料字段，杜绝凭空编造。
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Iterable

DEFAULT_EXPORT_DIR = str(Path(__file__).resolve().parents[1] / "data" / "export")

#: 参与语义检索的语料文件（可作为 expected_sources）
RETRIEVABLE_FILES: tuple[str, ...] = (
    "nvd_subset_30d.jsonl",
    "kev.jsonl",
    "cwe.jsonl",
    "capec.jsonl",
    "attack.jsonl",
)

#: 允许作为 evidence 来源的文件（EPSS 只做标量回查，不参与语义召回）
EVIDENCE_FILES: tuple[str, ...] = RETRIEVABLE_FILES + ("epss.jsonl",)

#: 语料文件 -> source_type（用于把 evidence 还原成「类型:编号」的期望源）
SOURCE_TYPE_BY_FILE: dict[str, str] = {
    "nvd_subset_30d.jsonl": "nvd",
    "nvd.jsonl": "nvd",
    "kev.jsonl": "kev",
    "cwe.jsonl": "cwe",
    "capec.jsonl": "capec",
    "attack.jsonl": "attack",
    "epss.jsonl": "epss",
}

#: 可以出现在 expected_sources 里的 source_type 前缀（epss 不参与语义召回）
QUALIFIABLE_TYPES: tuple[str, ...] = ("nvd", "kev", "cwe", "capec", "attack")

#: 每种来源只接受自己 schema 里的主实体字段。不能把 nvd:CWE-506 当成
#: nvd:CVE-... 行上的 cwe_id 别名；那会让同一条文档被重复计为两个期望源。
SOURCE_ID_FIELDS: dict[str, tuple[str, ...]] = {
    "nvd": ("cve_id",),
    "kev": ("cve_id",),
    "cwe": ("cwe_id",),
    "capec": ("capec_id",),
    "attack": ("attack_technique_id",),
    "epss": ("cve_id",),
}


def _metadata_values(metadata: dict[str, Any], fields: tuple[str, ...]) -> set[str]:
    values: set[str] = set()
    for field in fields:
        raw = metadata.get(field)
        items = raw if isinstance(raw, (list, tuple, set)) else [raw]
        for item in items:
            normalized = normalize_id(item)
            if normalized:
                values.add(normalized)
    return values


def source_matches(
    metadata: dict[str, Any],
    source_type: str | None,
    source_id: str,
) -> bool:
    """schema-aware 来源匹配；ATT&CK 使用 attack_technique_id，不猜 doc_key。"""
    metadata = metadata or {}
    normalized_id = normalize_id(source_id)
    if not normalized_id:
        return False
    actual_type = str(metadata.get("source_type") or "").lower()
    if source_type and actual_type and actual_type != source_type:
        return False
    if source_type:
        fields = SOURCE_ID_FIELDS.get(source_type)
        if fields:
            return normalized_id in _metadata_values(metadata, fields)
    # 裸编号或未知来源类型：允许所有实体字段，并兼容 doc_key 的第二段。
    if normalized_id in _metadata_values(metadata, METADATA_ID_FIELDS):
        return True
    doc_key = str(metadata.get("doc_key") or "")
    parts = doc_key.split(":")
    return len(parts) >= 2 and normalize_id(parts[1]) == normalized_id


def build_source_index(
    docs: dict[str, dict[str, Any]],
) -> dict[tuple[str | None, str], set[str]]:
    """预建 ``(source_type, id) -> doc_keys`` 索引，避免全语料逐源扫描。"""
    index: dict[tuple[str | None, str], set[str]] = {}
    for doc_key, doc in docs.items():
        metadata = doc.get("metadata") or {}
        actual_type = str(metadata.get("source_type") or "").lower()
        for source_type, fields in SOURCE_ID_FIELDS.items():
            if actual_type and actual_type != source_type:
                continue
            for identifier in _metadata_values(metadata, fields):
                index.setdefault((source_type, identifier), set()).add(doc_key)
        for identifier in _metadata_values(metadata, METADATA_ID_FIELDS):
            index.setdefault((None, identifier), set()).add(doc_key)
    return index


def audit_expected_sources(
    item: dict[str, Any],
    docs: dict[str, dict[str, Any]] | None = None,
    source_index: dict[tuple[str | None, str], set[str]] | None = None,
) -> dict[str, Any]:
    """审计单题 expected_sources，返回不可解析项与解析详情。"""
    if source_index is None:
        source_index = build_source_index(docs or {})
    details: list[dict[str, Any]] = []
    invalid: list[str] = []
    for raw in item.get("expected_sources") or []:
        source_type, source_id = parse_source(raw)
        matches = sorted(source_index.get((source_type, source_id), set()))
        details.append(
            {
                "source": str(raw),
                "source_type": source_type,
                "source_id": source_id,
                "matched_doc_keys": matches,
                "status": "resolved" if matches else "invalid",
            }
        )
        if not matches:
            invalid.append(str(raw))
    return {
        "id": item.get("id"),
        "expected_sources": [str(value) for value in item.get("expected_sources") or []],
        "invalid_sources": invalid,
        "details": details,
    }


def parse_source(value: Any) -> tuple[str | None, str]:
    """解析期望源：``kev:CVE-2021-44228`` -> ("kev", "CVE-2021-44228")；裸编号 -> (None, ID)。"""
    text = str(value or "").strip()
    if ":" in text:
        prefix, _, rest = text.partition(":")
        prefix = prefix.strip().lower()
        if prefix in QUALIFIABLE_TYPES:
            normalized = normalize_id(rest)
            return (prefix if normalized else None), normalized
    return None, normalize_id(text)

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CWE_RE = re.compile(r"^CWE-\d+$")
CAPEC_RE = re.compile(r"^CAPEC-\d+$")
TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

ID_PATTERNS = (CVE_RE, CWE_RE, CAPEC_RE, TECH_RE)

#: 从自由文本里抽编号（顺序：长模式优先，避免 T1059 命中 T1059.001 的子串）
TEXT_ID_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE),
    re.compile(r"CAPEC-\d+", re.IGNORECASE),
    re.compile(r"CWE-\d+", re.IGNORECASE),
    re.compile(r"\bT\d{4}(?:\.\d{3})?\b"),
)

METADATA_ID_FIELDS = (
    "cve_id",
    "cwe_id",
    "cwe_ids",
    "capec_id",
    "capec_ids",
    "attack_technique_id",
    "attack_technique_ids",
    "related_ids",
)


def export_dir() -> Path:
    return Path(os.environ.get("SECPILOT_EXPORT_DIR") or DEFAULT_EXPORT_DIR)


def normalize_id(value: Any) -> str:
    text = str(value or "").strip().upper()
    if not text:
        return ""
    for pattern in ID_PATTERNS:
        if pattern.match(text):
            return text
    return ""


def extract_ids(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for pattern in TEXT_ID_PATTERNS:
        for match in pattern.finditer(text or ""):
            value = normalize_id(match.group(0))
            if value and value not in seen:
                seen.add(value)
                found.append(value)
    return found


def _iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def _metadata_ids(metadata: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for field in METADATA_ID_FIELDS:
        value = metadata.get(field)
        if isinstance(value, (list, tuple, set)):
            out.extend(normalize_id(item) for item in value)
        elif value:
            out.append(normalize_id(value))
    return [item for item in out if item]


def retrievable_ids(directory: Path | None = None) -> set[str]:
    """语义检索真正能召回的编号集合。"""
    base = directory or export_dir()
    ids: set[str] = set()
    for name in RETRIEVABLE_FILES:
        path = base / name
        if not path.exists():
            continue
        for payload in _iter_jsonl(path):
            ids.update(_metadata_ids(payload.get("metadata") or {}))
    return ids


def retrievable_pairs(directory: Path | None = None) -> set[str]:
    """``source_type:编号`` 集合，用于校验带类型前缀的期望源。"""
    base = directory or export_dir()
    pairs: set[str] = set()
    for name in RETRIEVABLE_FILES:
        path = base / name
        if not path.exists():
            continue
        source_type = SOURCE_TYPE_BY_FILE.get(name, "")
        for payload in _iter_jsonl(path):
            metadata = payload.get("metadata") or {}
            actual_type = str(metadata.get("source_type") or source_type)
            fields = SOURCE_ID_FIELDS.get(actual_type, METADATA_ID_FIELDS)
            for identifier in _metadata_values(metadata, fields):
                pairs.add(f"{actual_type}:{identifier}")
    return pairs


def cve_ids_in(file_name: str, directory: Path | None = None) -> set[str]:
    """某个语料文件里出现的 CVE 编号（用于判断 CVSS 等字段是否真实可得）。"""
    base = directory or export_dir()
    path = base / file_name
    ids: set[str] = set()
    if not path.exists():
        return ids
    for payload in _iter_jsonl(path):
        value = normalize_id((payload.get("metadata") or {}).get("cve_id"))
        if value:
            ids.add(value)
    return ids


def registry_ids(directory: Path | None = None) -> set[str] | None:
    """主项目 id_registry 使用的全量编号集合（读 .id_index.json 缓存）。"""
    base = directory or export_dir()
    cache = base / ".id_index.json"
    if not cache.exists():
        return None
    try:
        payload = json.loads(cache.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    ids = payload.get("ids")
    if not isinstance(ids, list):
        return None
    return {normalize_id(item) for item in ids} - {""}


def load_docs(
    doc_keys: set[str] | None = None,
    files: Iterable[str] = EVIDENCE_FILES,
    directory: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """按 doc_key 建索引。

    Args:
        doc_keys: 只保留这些 doc_key（None = 全量，仅建议用于小文件）。
        files: 要扫描的文件名。
    """
    base = directory or export_dir()
    docs: dict[str, dict[str, Any]] = {}
    for name in files:
        path = base / name
        if not path.exists():
            continue
        for payload in _iter_jsonl(path):
            metadata = payload.get("metadata") or {}
            key = str(metadata.get("doc_key") or "")
            if not key:
                continue
            if doc_keys is not None and key not in doc_keys:
                continue
            docs[key] = {
                "file": name,
                "metadata": metadata,
                "page_content": str(payload.get("page_content") or ""),
            }
    return docs


def _norm_ws(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


# --------------------------------------------------------------- 判分点匹配
#: 全角标点 -> 半角（仅标点，不动文字）。模型常用全角括号/逗号作答，
#: 与 golden 的半角写法是同一事实，不应判失（实测 q066/q070 战术名）。
_FULLWIDTH_PUNCT = {
    ord(a): b
    for a, b in [
        ("（", "("), ("）", ")"), ("［", "["), ("］", "]"),
        ("｛", "{"), ("｝", "}"), ("，", ","), ("：", ":"),
        ("；", ";"), ("！", "!"), ("？", "?"),
    ]
}


def _fold_fullwidth(text: Any) -> str:
    return str(text or "").translate(_FULLWIDTH_PUNCT)


def norm_strict(text: Any) -> str:
    """严格归一化：折叠空白 + 小写 + 全角标点转半角 + 括号前空格归一。"""
    value = " ".join(_fold_fullwidth(text).split()).lower()
    # 括号前有无空格属排版差异（credential-access (TA0006) vs credential-access（TA0006））
    return re.sub(r"\s+\(", "(", value)


def norm_loose(text: Any) -> str:
    """宽松归一化：去掉所有空白，全角标点转半角，并把中英文分隔符统一成逗号。"""
    value = _fold_fullwidth(text).lower()
    value = re.sub(r"\s+", "", value)
    value = re.sub(r"[、，,；;|/]+", ",", value)
    return value.strip(",")


#: 纯小数判分点（EPSS 概率等）：模型常四舍五入到 4 位（0.00139 -> 0.0014），
#: 与 golden 的 5 位是同一数值，按答案精度舍入后相等即视为命中。
_DECIMAL_RE = re.compile(r"\d+\.\d+")


def _is_negated(text: str, start: int) -> bool:
    """命中点前 8 字符是否是否定语境。"""
    prefix = text[max(0, start - 8) : start]
    return bool(re.search(r"(?:不是|并非|未达|不等于|并非为|不是为)\s*$", prefix))


def _contains_unnegated(text: str, expected: str) -> bool:
    start = text.find(expected)
    while start >= 0:
        if not _is_negated(text, start):
            return True
        start = text.find(expected, start + max(1, len(expected)))
    return False


def _decimal_round_match(answer: Any, expected: Any) -> bool:
    if not re.fullmatch(r"\d+\.\d+", str(expected or "").strip()):
        return False
    try:
        exp = float(expected)
    except (TypeError, ValueError):
        return False
    text = _fold_fullwidth(answer)
    # 反向漏判修复：golden 写 10.0、答案写「10」是同一个数，旧实现因
    # _DECIMAL_RE 强制要求小数点而判失。仅当 golden 小数部分全为 0 时，
    # 才额外接受整数写法，且要求该整数不是更长数字的一部分。
    if exp == int(exp):
        for match in re.finditer(rf"(?<![\d.]){int(exp)}(?![\d.])", text):
            if not _is_negated(text, match.start()):
                return True
    for match in _DECIMAL_RE.finditer(text):
        token = match.group(0)
        if _is_negated(text, match.start()):
            continue
        try:
            decimals = len(token.split(".")[1])
            # 精度下限：答案至少写到 4 位小数才允许舍入比对。旧实现没有下限，
            # 答案写 0.001 / 0.00 / 甚至 0.0 都能匹配 golden 0.00139——
            # 模型拒答时常用 0.0 占位，等于无条件送分。
            if decimals < 4:
                continue
            # 容差闸：只接受「按答案精度正确四舍五入」，不接受截断或粗写。
            if abs(float(token) - exp) > 0.5 * 10 ** (-decimals) + 1e-12:
                continue
            if abs(round(exp, decimals) - float(token)) < 1e-12:
                return True
        except (TypeError, ValueError):
            continue
    return False


#: 列表分隔符：判分点在严格口径下也忽略「顿号 / 逗号 / 分号」的写法差异。
_LIST_SEP = re.compile(r"[、，,；;|/]")


def _bigrams(text: str) -> set[str]:
    return {text[i : i + 2] for i in range(len(text) - 1)} if len(text) >= 2 else {text}


def _has_cjk(text: str) -> bool:
    return any("\u4e00" <= char <= "\u9fff" for char in text)


def fact_match(answer: Any, value: Any, loose: bool = False, aliases: Any = None) -> bool:
    """判断判分点 value 是否被 answer 覆盖。

    strict：字面包含（折叠空白 + 忽略大小写）。
    loose：再忽略分隔符差异；对中文短语改用二元语法覆盖率 >= 0.6，
    避免「源码仓库 / 源代码仓库」这类同义改写被误判为未命中。
    aliases：判分点的可接受等价写法（例如英文缓解措施的中文译名）。
    """
    candidates: list[str] = []
    primary = str(value or "").strip()
    if primary:
        candidates.append(primary)
    if isinstance(aliases, (list, tuple)):
        candidates.extend(str(item).strip() for item in aliases if str(item).strip())
    if not candidates:
        return False
    answer_strict = norm_strict(answer)
    answer_loose = norm_loose(answer)
    for expected in candidates:
        if _contains_unnegated(answer_strict, norm_strict(expected)):
            return True
        # P1-1: a pure separator difference is not a different fact —
        # "CWE-77, CWE-1336" and "CWE-77、CWE-1336" must score the same even
        # under the strict caliber (measured: 6 of the 56 missed points were
        # only 顿号/逗号, all of them multi-value lists).
        if _LIST_SEP.search(expected) and _contains_unnegated(
            answer_loose, norm_loose(expected)
        ):
            return True
        # 纯小数判分点接受按答案精度的四舍五入（EPSS 0.00139 vs 0.0014）。
        if _decimal_round_match(answer, expected):
            return True
    if not loose:
        return False
    for expected in candidates:
        if _contains_unnegated(answer_loose, norm_loose(expected)):
            return True
        if _has_cjk(expected) and len(expected) >= 4:
            expected_bigrams = _bigrams(expected)
            if expected_bigrams:
                overlap = len(expected_bigrams & _bigrams(str(answer or ""))) / len(expected_bigrams)
                if overlap >= 0.6 and not re.search(
                    r"(?:不是|并非|未达|不等于)\s*[^。；\n]{0,24}$",
                    str(answer or ""),
                ):
                    return True
    return False


def _values_equal(actual: Any, expected: Any) -> bool:
    if isinstance(actual, bool) or isinstance(expected, bool):
        def as_bool(value: Any) -> bool:
            if isinstance(value, bool):
                return value
            return str(value).strip().lower() in {"true", "1", "yes"}
        return as_bool(actual) == as_bool(expected)

    if isinstance(actual, (int, float)) and not isinstance(actual, bool):
        try:
            return abs(float(actual) - float(expected)) <= 1e-6
        except (TypeError, ValueError):
            return False

    if isinstance(actual, (list, tuple, set)):
        actual_list = [str(item) for item in actual]
        expected_list = expected if isinstance(expected, (list, tuple)) else [expected]
        return all(str(item) in actual_list for item in expected_list)

    actual_text = _norm_ws(str(actual))
    expected_text = _norm_ws(str(expected))
    if not expected_text:
        return False
    return actual_text == expected_text or expected_text in actual_text


def check_evidence(entry: dict[str, Any], docs: dict[str, dict[str, Any]]) -> tuple[bool, str]:
    """校验单条 evidence 是否与语料一致。"""
    if not isinstance(entry, dict):
        return False, "evidence 不是对象"

    file_name = str(entry.get("file") or "").strip()
    doc_key = str(entry.get("doc_key") or "").strip()
    field = str(entry.get("field") or "").strip()
    if file_name not in EVIDENCE_FILES:
        return False, f"file 非法: {file_name!r}（允许 {list(EVIDENCE_FILES)}）"
    if not doc_key:
        return False, "缺少 doc_key"
    if not field:
        return False, "缺少 field"
    if "value" not in entry:
        return False, "缺少 value"

    doc = docs.get(doc_key)
    if doc is None:
        return False, f"doc_key 在语料中不存在: {doc_key}"
    if doc["file"] != file_name:
        return False, f"doc_key 实际来自 {doc['file']}，与 file={file_name} 不符"

    expected = entry["value"]
    if field in ("page_content", "content", "text"):
        actual_text = _norm_ws(doc["page_content"])
        expected_text = _norm_ws(str(expected))
        if not expected_text:
            return False, "page_content 断言为空"
        if expected_text not in actual_text:
            return False, f"page_content 不含断言文本: {expected_text[:60]!r}"
        return True, "ok"

    key = field[len("metadata.") :] if field.startswith("metadata.") else field
    metadata = doc["metadata"]
    if key not in metadata:
        return False, f"metadata 无字段 {key!r}（doc_key={doc_key}）"
    if not _values_equal(metadata[key], expected):
        return False, f"字段 {key} 实际值 {metadata[key]!r} 与断言 {expected!r} 不一致"
    return True, "ok"
