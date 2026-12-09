"""把旧 Milvus 集合导出为 rag-core 可导入的 JSONL。

适用场景：旧集合 ``secpilot_docs``（512 维）里已经有数据，需要迁移到
rag-core 的 ``secpilot``（1024 维）。若旧集合从未建立，请改用
``SECPILOT_EXPORT_DIR`` 导出模式重新跑 ``sync_*``，不要为了导出再灌一次旧库。

用法：
    python -m scripts.export_corpus
    python -m scripts.export_corpus --collection secpilot_docs --output D:/data/secpilot/export

输出：每个 source_type 一个 ``<source_type>.jsonl``，行格式
``{"page_content": "...", "metadata": {...}}``，与
``secpilot-rag-core/scripts/ingest_security_jsonl.py`` 对齐。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, TextIO

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pymilvus import MilvusClient

from core.config import get_settings
from utils.log_utils import log

EXCLUDE_FIELDS = {"id", "dense", "sparse"}


def _fallback_doc_key(source_type: str, text: str) -> str:
    digest = hashlib.sha1(text.encode("utf-8")).hexdigest()[:16]
    return f"{source_type}:{digest}"


def _collection_fields(client: MilvusClient, collection: str) -> list[str]:
    description = client.describe_collection(collection_name=collection)
    fields = description.get("fields") or []
    names = [
        str(field.get("name"))
        for field in fields
        if isinstance(field, dict) and field.get("name")
    ]
    return [name for name in names if name not in EXCLUDE_FIELDS]


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="导出旧 Milvus 集合为 JSONL")
    parser.add_argument("--collection", default=settings.collection_name)
    parser.add_argument("--output", type=Path, default=Path("data/export/secpilot"))
    parser.add_argument("--batch-size", type=int, default=1000)
    args = parser.parse_args()

    client_kwargs: dict[str, Any] = {
        "uri": settings.milvus_uri,
        "timeout": settings.milvus_timeout,
    }
    if settings.milvus_token:
        client_kwargs["token"] = settings.milvus_token.get_secret_value()
    if settings.milvus_db_name:
        client_kwargs["db_name"] = settings.milvus_db_name
    client = MilvusClient(**client_kwargs)

    if not client.has_collection(args.collection):
        raise SystemExit(
            f"集合不存在: {args.collection}。旧集合从未建立时，"
            "请用 SECPILOT_EXPORT_DIR 走 sync_* 导出模式，而不是重建旧库。"
        )

    fields = _collection_fields(client, args.collection)
    if "text" not in fields:
        raise SystemExit(f"集合 {args.collection} 缺少 text 字段，无法导出")

    args.output.mkdir(parents=True, exist_ok=True)
    handles: dict[str, TextIO] = {}
    counts: dict[str, int] = {}
    skipped = 0

    iterator = client.query_iterator(
        collection_name=args.collection,
        batch_size=args.batch_size,
        filter="",
        output_fields=fields,
    )
    try:
        while True:
            rows = iterator.next()
            if not rows:
                break
            for row in rows:
                text = str(row.get("text") or "").strip()
                if not text:
                    skipped += 1
                    continue
                source_type = str(row.get("source_type") or "internal")
                metadata = {
                    key: value
                    for key, value in row.items()
                    if key not in EXCLUDE_FIELDS and key != "text"
                }
                metadata["source_type"] = source_type
                if not metadata.get("doc_key"):
                    metadata["doc_key"] = _fallback_doc_key(source_type, text)
                metadata.setdefault("char_count", len(text))

                handle = handles.get(source_type)
                if handle is None:
                    handle = (args.output / f"{source_type}.jsonl").open("w", encoding="utf-8")
                    handles[source_type] = handle
                handle.write(
                    json.dumps(
                        {"page_content": text, "metadata": metadata},
                        ensure_ascii=False,
                        default=str,
                    )
                    + "\n"
                )
                counts[source_type] = counts.get(source_type, 0) + 1
    finally:
        iterator.close()
        for handle in handles.values():
            handle.close()

    total = sum(counts.values())
    print(f"\n导出目录: {args.output.resolve()}")
    for source_type in sorted(counts):
        print(f"  {source_type:<8} {counts[source_type]:>7} 条 -> {source_type}.jsonl")
    print(f"  合计     {total:>7} 条（跳过空文本 {skipped} 条）")
    log.info("旧集合导出完成: {} 条", total)


if __name__ == "__main__":
    main()
