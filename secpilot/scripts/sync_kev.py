"""CISA KEV（已知在野利用漏洞目录）同步。

KEV 是整包快照，重跑会重复，所以默认 --recreate-source：先删掉 source_type="kev"
的旧文档再整体写入；不加该参数时按 doc_key 幂等跳过。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import get_settings
from core.splitter import parse_date
from core.vectorstore import get_store
from scripts._sync_common import (
    build_document,
    compose,
    download_cached,
    ingest,
    make_doc_key,
    read_json,
)
from utils.log_utils import log

SOURCE_TYPE = "kev"
CACHE_NAME = "known_exploited_vulnerabilities.json"


def build_kev_document(entry: dict, source_url: str):
    cve_id = str(entry.get("cveID") or "").strip()
    if not cve_id:
        return None

    name = str(entry.get("vulnerabilityName") or cve_id)
    description = str(entry.get("shortDescription") or "")
    action = str(entry.get("requiredAction") or "")
    due_date = str(entry.get("dueDate") or "")
    published_date, published_ts = parse_date(entry.get("dateAdded"))
    ransomware = str(entry.get("knownRansomwareCampaignUse") or "")
    vendor = str(entry.get("vendorProject") or "")
    product = str(entry.get("product") or "")
    versions = str(entry.get("notes") or "")
    cwe_ids = sorted({str(item).strip() for item in (entry.get("cwes") or []) if str(item).strip()})

    text = compose(
        cve_id,
        f"厂商: {vendor}" if vendor else "",
        f"产品: {product}" if product else "",
        name,
        description,
        f"处置要求: {action}" if action else "",
        f"修复截止日期: {due_date}" if due_date else "",
        f"勒索软件利用: {ransomware}" if ransomware else "",
        f"CWE: {', '.join(cwe_ids)}" if cwe_ids else "",
        versions,
    )
    if not text:
        return None

    metadata = {
        "cve_id": cve_id,
        "published_date": published_date,
        "published_ts": published_ts,
        "in_kev": True,
        "related_ids": cwe_ids,
    }
    if cwe_ids:
        metadata["cwe_id"] = cwe_ids[0]

    return build_document(
        text,
        SOURCE_TYPE,
        doc_key=make_doc_key(SOURCE_TYPE, cve_id),
        title=name,
        section_path=f"CISA-KEV/{cve_id}",
        source=source_url,
        filetype="json",
        **metadata,
    )


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="同步 CISA KEV")
    parser.add_argument("--recreate-source", action="store_true", help="先删除 source_type=kev 的旧文档")
    parser.add_argument("--refresh-cache", action="store_true")
    parser.add_argument("--file", type=Path, default=None, help="直接使用本地 KEV JSON，跳过下载")
    args = parser.parse_args()

    if args.file:
        path = args.file
        if not path.exists():
            raise SystemExit(f"文件不存在: {path}")
    else:
        path = download_cached(
            settings.kev_url,
            CACHE_NAME,
            ttl_hours=0 if args.refresh_cache else settings.cache_ttl_hours,
            settings=settings,
        )
    payload = read_json(path)
    entries = payload.get("vulnerabilities") or []
    log.info("KEV 条目数: {}", len(entries))

    documents = [
        document
        for document in (build_kev_document(entry, settings.kev_url) for entry in entries)
        if document is not None
    ]

    store = None
    deleted = 0
    if settings.export_dir:
        log.info("导出模式：只写 JSONL，不连接 Milvus -> {}", settings.export_dir)
        if args.recreate_source:
            log.warning("导出模式下 --recreate-source 会被忽略（每次导出覆盖同名文件）")
    else:
        store = get_store()
        store.ensure_collection()
        if args.recreate_source:
            deleted = store.delete_by_expr(f'source_type == "{SOURCE_TYPE}"')

    result = ingest(documents, store=store, skip_existing=not args.recreate_source, label=SOURCE_TYPE)
    log.info(
        "KEV 同步完成: 删除 {} 条旧文档，写入 {} 条，导出 {} 条",
        deleted,
        result["inserted"],
        result.get("exported", 0),
    )


if __name__ == "__main__":
    main()
