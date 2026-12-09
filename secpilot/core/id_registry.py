"""安全编号索引：CVE / CWE / CAPEC / ATT&CK 技术的存在性回查。

检索层统一到 rag-core 后，主项目不再直连 Milvus，所以 P0-4 的「回查真实存在」
改为：从语料导出（JSONL）构建本地 ID 索引，精确判断编号是否在知识库中。
CVE 的详细信息仍由 MCP 的 ``get_cve`` 提供；本索引只回答「这个编号有没有」。
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Iterable

from core.config import get_settings
from utils.log_utils import log

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CWE_PATTERN = re.compile(r"^CWE-\d+$")
CAPEC_PATTERN = re.compile(r"^CAPEC-\d+$")
TECHNIQUE_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")

#: 从答案文本里抽编号的顺序：长的先匹配，避免 T1059 命中 T1059.001 的子串
ANSWER_ID_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE),
    re.compile(r"CAPEC-\d+", re.IGNORECASE),
    re.compile(r"CWE-\d+", re.IGNORECASE),
    re.compile(r"\bT\d{4}(?:\.\d{3})?\b"),
)

#: JSONL metadata 中可能携带编号的字段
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


def normalize_identifier(value: str) -> str:
    """归一化大小写；不是四类编号则返回空串。"""
    text = str(value or "").strip().upper()
    if not text:
        return ""
    for pattern in (CVE_PATTERN, CWE_PATTERN, CAPEC_PATTERN, TECHNIQUE_PATTERN):
        if pattern.match(text):
            return text
    return ""


def extract_identifiers(text: str) -> list[str]:
    """按出现顺序抽取答案中的所有安全编号（去重）。"""
    found: list[str] = []
    seen: set[str] = set()
    for pattern in ANSWER_ID_PATTERNS:
        for match in pattern.finditer(text or ""):
            value = normalize_identifier(match.group(0))
            if value and value not in seen:
                seen.add(value)
                found.append(value)
    return found


class IdRegistry:
    """内存 ID 集合；为空时视为「索引不可用」，调用方应跳过编号校验。"""

    def __init__(self, ids: Iterable[str] | None = None) -> None:
        self._ids: set[str] = set()
        self.add_many(ids or ())

    def add_many(self, ids: Iterable[str]) -> None:
        for value in ids:
            normalized = normalize_identifier(str(value))
            if normalized:
                self._ids.add(normalized)

    @property
    def available(self) -> bool:
        return bool(self._ids)

    def __len__(self) -> int:
        return len(self._ids)

    def exists(self, identifier: str) -> bool:
        normalized = normalize_identifier(identifier)
        return bool(normalized) and normalized in self._ids

    # ------------------------------------------------------------ 构建
    @classmethod
    def from_jsonl_directory(
        cls,
        directory: str | Path,
        cache_path: str | Path | None = None,
    ) -> "IdRegistry":
        """Build the registry from every ``*.jsonl`` in ``directory``.

        Args:
            directory: Export directory holding the ``sync_*`` JSONL files.
            cache_path: Optional cache file. The cache stores the id list plus a
                manifest of ``{filename: [size, mtime]}``; it is reused only when
                the manifest still matches, so re-exports invalidate it. Parsing
                the full export (nvd 317 MB + epss 323 MB) takes ~28 s, the cache
                load ~1 s.
        """
        path = Path(directory)
        registry = cls()
        if not path.exists():
            log.warning("ID 索引目录不存在，编号校验将跳过: {}", path)
            return registry

        files = sorted(path.glob("*.jsonl"))
        if not files:
            log.warning("ID 索引目录没有 JSONL，编号校验将跳过: {}", path)
            return registry

        manifest = {
            file_path.name: [file_path.stat().st_size, int(file_path.stat().st_mtime)]
            for file_path in files
        }
        cache_file = Path(cache_path) if cache_path else path / ".id_index.json"

        cached = cls._load_cache(cache_file, manifest)
        if cached is not None:
            log.info(
                "ID 索引命中缓存: {} 个编号 <- {}", len(cached), cache_file
            )
            return cached

        for file_path in files:
            registry._add_file(file_path)
        log.info("ID 索引加载完成: {} 个编号，来自 {} 个文件", len(registry), len(files))
        cls._write_cache(cache_file, manifest, registry)
        return registry

    @staticmethod
    def _load_cache(cache_file: Path, manifest: dict[str, list[int]]) -> "IdRegistry | None":
        """Return a registry from cache when the manifest still matches."""
        if not cache_file.exists():
            return None
        try:
            payload = json.loads(cache_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("ID 索引缓存不可用，重新解析: {}", exc)
            return None
        if not isinstance(payload, dict) or payload.get("manifest") != manifest:
            return None
        ids = payload.get("ids")
        if not isinstance(ids, list):
            return None
        registry = IdRegistry()
        registry.add_many(str(item) for item in ids)
        return registry

    @staticmethod
    def _write_cache(
        cache_file: Path, manifest: dict[str, list[int]], registry: "IdRegistry"
    ) -> None:
        """Persist the id list; failures are non-fatal (cache is an optimisation)."""
        try:
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(
                json.dumps(
                    {"manifest": manifest, "ids": sorted(registry._ids)},
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
        except OSError as exc:
            log.warning("ID 索引缓存写入失败（忽略）: {}", exc)

    def _add_file(self, file_path: Path) -> None:
        with file_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                metadata = payload.get("metadata") or {}
                for field in METADATA_ID_FIELDS:
                    value = metadata.get(field)
                    if isinstance(value, (list, tuple, set)):
                        self.add_many(str(item) for item in value)
                    elif value:
                        self.add_many([str(value)])


@lru_cache(maxsize=1)
def get_registry() -> IdRegistry:
    settings = get_settings()
    path = settings.id_registry_path or settings.export_dir
    if not path:
        log.warning(
            "未配置 ID_REGISTRY_PATH / SECPILOT_EXPORT_DIR，编号存在性校验不可用"
        )
        return IdRegistry()
    return IdRegistry.from_jsonl_directory(path, settings.id_registry_cache or None)


