"""文档切分：Markdown / JSON / STIX 2.1 三种适配器。

原则：
1. 保留原 Markdown 解析算法（元素级解析 + 父标题聚合 + 超长语义切分），只把
   embedding 换成统一实例，并补齐数据同步所需的 metadata；
2. JSON 用于 NVD / KEV / EPSS 这类「记录数组」，STIX 用于 MITRE ATT&CK bundle；
3. 所有产出都收敛到 LangChain Document，metadata 字段名与 Milvus schema 对齐。
"""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from langchain_core.documents import Document

from core.config import get_settings
from utils.log_utils import log

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CWE_PATTERN = re.compile(r"^CWE-\d+$")
CAPEC_PATTERN = re.compile(r"^CAPEC-\d+$")
ATTACK_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# ATT&CK kill_chain phase_name -> tactic ID（STIX 里只有短名，没有 TA 编号）
ATTACK_TACTIC_IDS: dict[str, str] = {
    "reconnaissance": "TA0043",
    "resource-development": "TA0042",
    "initial-access": "TA0001",
    "execution": "TA0002",
    "persistence": "TA0003",
    "privilege-escalation": "TA0004",
    "defense-evasion": "TA0005",
    "credential-access": "TA0006",
    "discovery": "TA0007",
    "lateral-movement": "TA0008",
    "collection": "TA0009",
    "command-and-control": "TA0011",
    "exfiltration": "TA0010",
    "impact": "TA0040",
}

SEVERITY_BY_SCORE = (
    (9.0, "CRITICAL"),
    (7.0, "HIGH"),
    (4.0, "MEDIUM"),
    (0.1, "LOW"),
)


def severity_from_score(score: float | None) -> str:
    if not score:
        return ""
    for threshold, name in SEVERITY_BY_SCORE:
        if score >= threshold:
            return name
    return "NONE"


def parse_date(value: Any) -> tuple[str, int]:
    """把 ISO / date 字符串归一成 (YYYY-MM-DD, epoch_seconds)；解析失败返回 ("", 0)。"""
    if not value:
        return "", 0
    text = str(value).strip()
    normalized = text.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        try:
            parsed = datetime.combine(date.fromisoformat(text[:10]), datetime.min.time())
        except ValueError:
            return "", 0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.date().isoformat(), int(parsed.timestamp())


def text_digest(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:16]


def compose_text(*parts: Any) -> str:
    chunks: list[str] = []
    for part in parts:
        if part is None:
            continue
        if isinstance(part, (list, tuple, set)):
            item = "、".join(str(x) for x in part if x not in (None, ""))
        else:
            item = str(part)
        item = item.strip()
        if item:
            chunks.append(item)
    return "\n".join(chunks)
















def extract_zip_member(zip_path: str | Path, member_suffix: str = ".xml") -> bytes:
    """读取 ZIP 中的第一个匹配成员（CWE 官方就是 xml.zip）。"""
    with zipfile.ZipFile(Path(zip_path)) as archive:
        for name in archive.namelist():
            if name.lower().endswith(member_suffix):
                return archive.read(name)
    raise ValueError(f"{zip_path} 中没有找到 {member_suffix} 文件")
