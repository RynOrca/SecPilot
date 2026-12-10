"""同步脚本公共能力：HTTP 重试、缓存下载、Document 组装、幂等写入、checkpoint。"""

from __future__ import annotations

import gzip
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import httpx
from langchain_core.documents import Document

from core.config import Settings, get_settings
from core.splitter import compose_text, severity_from_score, text_digest
from core.vectorstore import MilvusHybridStore, get_store
from utils.log_utils import log

DEFAULT_HEADERS = {"User-Agent": "SecPilot/0.2 (+data-sync)"}


def http_get_json(
    url: str,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """GET JSON，失败重试 HTTP_RETRIES 次（默认 3 次），指数退避。

    403/429/5xx 视为可重试；优先遵守 Retry-After。第 1 次是正式尝试，
    因此总请求次数 = 1 + HTTP_RETRIES。
    """
    settings = settings or get_settings()
    merged_headers = {**DEFAULT_HEADERS, **(headers or {})}
    max_attempts = settings.http_retries + 1
    last_error: Exception | None = None

    for attempt in range(1, max_attempts + 1):
        try:
            response = httpx.get(
                url,
                params=params,
                headers=merged_headers,
                timeout=settings.http_timeout,
                follow_redirects=True,
            )
            if response.status_code in (403, 429, 500, 502, 503, 504):
                if attempt >= max_attempts:
                    response.raise_for_status()
                retry_after = response.headers.get("Retry-After")
                wait = float(retry_after) if retry_after else min(2 ** attempt, 30)
                log.warning(
                    "HTTP {} {}，第 {}/{} 次，{}s 后重试",
                    response.status_code,
                    url,
                    attempt,
                    max_attempts,
                    wait,
                )
                time.sleep(wait)
                continue
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, json.JSONDecodeError) as exc:
            last_error = exc
            if attempt >= max_attempts:
                break
            wait = min(2 ** attempt, 30)
            log.warning("请求失败 {}（第 {} 次），{}s 后重试: {}", url, attempt, wait, exc)
            time.sleep(wait)

    raise RuntimeError(f"请求失败（已重试 {settings.http_retries} 次）: {url}") from last_error


def download_cached(
    url: str,
    filename: str,
    ttl_hours: int | None = None,
    force: bool = False,
    settings: Settings | None = None,
) -> Path:
    settings = settings or get_settings()
    settings.ensure_dirs()
    destination = settings.cache_dir / filename
    ttl = settings.cache_ttl_hours if ttl_hours is None else ttl_hours

    if destination.exists() and not force:
        age_hours = (time.time() - destination.stat().st_mtime) / 3600
        if age_hours < ttl:
            log.info("使用缓存 {}（{:.1f}h 前下载）", destination, age_hours)
            return destination

    log.info("下载 {} -> {}", url, destination)
    temporary = destination.parent / f"{destination.name}.part"
    with httpx.stream(
        "GET",
        url,
        headers=DEFAULT_HEADERS,
        timeout=settings.http_timeout,
        follow_redirects=True,
    ) as response:
        response.raise_for_status()
        with temporary.open("wb") as handle:
            for chunk in response.iter_bytes(65536):
                handle.write(chunk)
    temporary.replace(destination)
    return destination


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))




def build_document(
    text: str,
    source_type: str,
    *,
    doc_key: str,
    title: str,
    section_path: str = "",
    source: str = "",
    filetype: str = "",
    **metadata: Any,
) -> Document:
    """构造 Document，并保证 SecPilot 约定的 metadata 字段全部存在。

    必需字段：source_type / cve_id / cvss_score / severity / published_date /
    cwe_id / attack_tactic / attack_technique_id / epss_score / in_kev / section_path。
    """
    payload: dict[str, Any] = {
        "doc_key": doc_key,
        "source_type": source_type,
        "title": title[:500],
        "section_path": (section_path or title)[:1000],
        "source": source,
        "filename": source,
        "filetype": filetype or source_type,
        "category": "content",
        "chunk_index": 0,
        "char_count": len(text),
        # ---- 契约字段：先给默认值，脚本按需覆盖 ----
        "cve_id": "",
        "cvss_score": 0.0,
        "severity": "",
        "published_date": "",
        "published_ts": 0,
        "cwe_id": "",
        "capec_id": "",
        "attack_tactic": "",
        "attack_technique_id": "",
        "epss_score": 0.0,
        "in_kev": False,
        "related_ids": [],
        "affected_products": [],
        "references": [],
        "stix_id": "",
        "stix_type": "",
    }
    for key, value in metadata.items():
        if value is None:
            continue
        if isinstance(value, str) and not value.strip():
            continue
        payload[key] = value
    return Document(page_content=text, metadata=payload)


def make_doc_key(source_type: str, identifier: str, text: str = "") -> str:
    digest = text_digest(text)[:12] if text else "0"
    return f"{source_type}:{identifier}:{digest}"[:250]


def severity_for(score: float) -> str:
    return severity_from_score(score)


def load_kev_index(settings: Settings | None = None) -> dict[str, dict[str, Any]]:
    """KEV JSON -> {cve_id: vulnerability}，供 NVD 同步时标记 in_kev（可选）。"""
    settings = settings or get_settings()
    path = settings.cache_dir / "known_exploited_vulnerabilities.json"
    if not path.exists():
        log.warning("未找到 KEV 缓存 {}，跳过 KEV 标记（先跑 scripts/sync_kev.py）", path.name)
        return {}
    payload = read_json(path)
    return {
        str(item.get("cveID")): item
        for item in payload.get("vulnerabilities", [])
        if item.get("cveID")
    }




class JsonlExporter:
    """把 Document / 结构化记录写成 rag-core 可导入的 JSONL。

    同一个 exporter 实例对同一个 source_type 只打开一次文件；一次 sync 进程
    必须复用同一个实例，否则每页都会以 ``w`` 模式覆盖前文。

    - ``append=False``：写 ``<name>.jsonl.tmp``，``commit()`` 时原子替换目标文件；
      同步失败调用 ``close()`` 只删临时文件，旧语料保持不变。
    - ``append=True``：直接追加到目标文件，用于增量同步。
    """

    def __init__(self, directory: str | Path, *, append: bool = False) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.append = append
        self._handles: dict[str, Any] = {}
        self._pending: dict[str, tuple[Path, Path]] = {}
        self._seen: set[str] = set()
        self.counts: dict[str, int] = {}

    def _handle(self, source_type: str) -> Any:
        handle = self._handles.get(source_type)
        if handle is None:
            target = self.directory / f"{source_type}.jsonl"
            if self.append:
                handle = target.open("a", encoding="utf-8")
            else:
                temp = target.with_name(target.name + ".tmp")
                handle = temp.open("w", encoding="utf-8")
                self._pending[source_type] = (temp, target)
            self._handles[source_type] = handle
        return handle

    def write(self, text: str, metadata: dict[str, Any]) -> bool:
        content = (text or "").strip()
        source_type = str(metadata.get("source_type") or "internal")
        if not content:
            return False
        # 同一轮里窗口重试会重放已写过的文档，按 doc_key 去重，避免 JSONL 膨胀。
        doc_key = str(metadata.get("doc_key") or "").strip()
        if doc_key:
            if doc_key in self._seen:
                return False
            self._seen.add(doc_key)
        handle = self._handle(source_type)
        handle.write(
            json.dumps(
                {"page_content": content, "metadata": metadata},
                ensure_ascii=False,
                default=str,
            )
            + "\n"
        )
        self.counts[source_type] = self.counts.get(source_type, 0) + 1
        return True

    def flush(self) -> None:
        for handle in self._handles.values():
            handle.flush()

    def commit(self) -> None:
        """落盘：全量快照原子替换目标文件；追加模式只 flush。"""
        self.flush()
        for handle in self._handles.values():
            handle.close()
        self._handles.clear()
        for temp, target in self._pending.values():
            os.replace(temp, target)
        self._pending.clear()

    def close(self) -> None:
        """放弃未提交的临时文件并关闭句柄。"""
        for handle in self._handles.values():
            handle.close()
        self._handles.clear()
        for temp, _target in self._pending.values():
            try:
                temp.unlink()
            except FileNotFoundError:
                pass
        self._pending.clear()

    def __enter__(self) -> "JsonlExporter":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def export_documents(
    documents: Iterable[Document],
    directory: str | Path,
    label: str = "sync",
    *,
    exporter: JsonlExporter | None = None,
) -> int:
    """把 Document 按 source_type 导出为 JSONL，返回条数。

    传入 ``exporter`` 时复用它（跨页/跨窗口不覆盖）；否则创建一次性实例并提交。
    """
    exported = 0
    own = exporter is None
    active = exporter or JsonlExporter(directory)
    try:
        for document in documents:
            if active.write(document.page_content, dict(document.metadata or {})):
                exported += 1
        active.flush()
        if own:
            active.commit()
    finally:
        # 共享 exporter 由调用方统一 commit/close，这里绝不能 close（会删临时文件）。
        if own:
            active.close()
    log.info("{} 导出完成: {} 条 -> {}", label, exported, Path(directory))
    return exported


def export_records(
    records: Iterable[dict[str, Any]],
    directory: str | Path,
    filename: str,
    label: str = "sync",
) -> int:
    """把结构化记录（如 EPSS）导出为 JSONL；记录里的 ``text`` 作为 page_content。"""
    path = Path(directory)
    path.mkdir(parents=True, exist_ok=True)
    exported = 0
    with (path / filename).open("w", encoding="utf-8") as handle:
        for record in records:
            payload = dict(record)
            text = str(payload.pop("text", "") or "").strip()
            if not text:
                continue
            handle.write(
                json.dumps(
                    {"page_content": text, "metadata": payload},
                    ensure_ascii=False,
                    default=str,
                )
                + "\n"
            )
            exported += 1
    log.info("{} 导出完成: {} 条 -> {}", label, exported, path / filename)
    return exported


def ingest(
    documents: Iterable[Document],
    *,
    store: MilvusHybridStore | None = None,
    batch_size: int | None = None,
    skip_existing: bool = True,
    label: str = "sync",
    exporter: JsonlExporter | None = None,
) -> dict[str, int]:
    """写入或导出 Document。

    设置了 ``SECPILOT_EXPORT_DIR`` 时只导出 JSONL，不连接 Milvus；
    传入 ``exporter`` 时复用它，避免分页同步时每页覆盖前文。
    """
    settings = get_settings()
    docs = [document for document in documents if (document.page_content or "").strip()]
    if not docs:
        return {"total": 0, "inserted": 0, "skipped": 0, "exported": 0}

    if settings.export_dir:
        exported = export_documents(
            docs, settings.export_dir, label=label, exporter=exporter
        )
        return {"total": len(docs), "inserted": 0, "skipped": 0, "exported": exported}

    store = store or get_store()
    size = batch_size or settings.sync_batch_size
    store.ensure_collection()
    skipped = 0
    pending = docs
    if skip_existing:
        keys = [str(document.metadata.get("doc_key") or "") for document in docs]
        existing = store.existing_doc_keys(keys)
        pending = [
            document
            for document, key in zip(docs, keys)
            if key not in existing
        ]
        skipped = len(docs) - len(pending)

    inserted = 0
    for start in range(0, len(pending), size):
        batch = pending[start : start + size]
        inserted += store.add_documents(batch, batch_size=size, flush=False)
        log.info("{} 写入进度: {}/{}", label, inserted, len(pending))
    if inserted:
        store.flush()

    log.info("{} 完成: 新增 {}，跳过 {}，总计 {}", label, inserted, skipped, len(docs))
    return {"total": len(docs), "inserted": inserted, "skipped": skipped, "exported": 0}


def checkpoint_file(name: str, settings: Settings | None = None) -> Path:
    settings = settings or get_settings()
    settings.ensure_dirs()
    return settings.checkpoint_dir / f"{name}.json"


def read_checkpoint(name: str, settings: Settings | None = None) -> dict[str, Any]:
    path = checkpoint_file(name, settings)
    if not path.exists():
        return {}
    try:
        return read_json(path)
    except json.JSONDecodeError:
        log.warning("checkpoint 文件损坏，忽略: {}", path)
        return {}


def write_checkpoint(name: str, payload: dict[str, Any], settings: Settings | None = None) -> Path:
    path = checkpoint_file(name, settings)
    payload = {**payload, "updated_at": datetime.now(timezone.utc).isoformat()}
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def compose(*parts: Any) -> str:
    return compose_text(*parts)
