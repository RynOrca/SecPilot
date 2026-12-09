"""EPSS（30 天利用概率）同步：每日 CSV 全量覆盖。

官方文件约 30 万行，每天整包更新。Milvus 2.5 没有 Partial Upsert，因此：
1. 先按 source_type="epss" 删除旧快照，再整包写入（真正的全量覆盖）；
2. EPSS 只用于按 cve_id 精确回查，不参与语义召回，所以走 insert_rows 直插：
   dense 写零向量、sparse 由服务端 BM25 函数生成，避免 30 万次 CPU embedding。

用法：
  python -m scripts.sync_epss                     # 全量覆盖，不过滤分数
  python -m scripts.sync_epss --min-epss 0.01     # 只保留分数 >= 0.01 的记录
  python -m scripts.sync_epss --file data/cache/epss_scores-current.csv.gz
"""

from __future__ import annotations

import argparse
import gzip
import itertools
import sys
from pathlib import Path
from typing import Any, Iterator

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import get_settings
from core.splitter import parse_date
from core.vectorstore import get_store
from scripts._sync_common import compose, download_cached, export_records
from utils.log_utils import log

SOURCE_TYPE = "epss"
CACHE_NAME = "epss_scores-current.csv.gz"
HEADER_PREFIX = ("cve", "epss", "percentile")


def read_score_date(path: Path) -> str:
    """首行注释里带评分日期：`#model_version:v1,score_date:2026-12-05T00:00:00+0000`。"""
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
        for _ in range(3):
            line = handle.readline()
            if not line.startswith("#"):
                break
            for part in line.lstrip("#").strip().split(","):
                if part.startswith("score_date:"):
                    return parse_date(part.split(":", 1)[1])[0]
    return ""


def iter_epss_rows(path: Path) -> Iterator[tuple[str, float, float]]:
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
        header_seen = False
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if not header_seen:
                header_seen = True
                continue
            parts = line.split(",")
            if len(parts) < 3:
                continue
            try:
                yield parts[0].strip(), float(parts[1]), float(parts[2])
            except ValueError:
                continue


def build_record(cve_id: str, epss: float, percentile: float, score_date: str, source: str) -> dict[str, Any]:
    text = compose(
        cve_id,
        f"EPSS 30 天利用概率: {epss:.4f}",
        f"百分位: {percentile:.4f}",
        f"评分日期: {score_date}",
    )
    return {
        "text": text,
        "doc_key": f"{SOURCE_TYPE}:{cve_id}",
        "source_type": SOURCE_TYPE,
        "title": f"{cve_id} EPSS {epss:.4f}",
        "section_path": f"EPSS/{cve_id}",
        "source": source,
        "filename": source,
        "filetype": "csv",
        "category": "content",
        "chunk_index": 0,
        "char_count": len(text),
        # SecPilot Document 契约：字段必须存在（EPSS 只填自身相关的）
        "cve_id": cve_id,
        "epss_score": epss,
        "published_date": score_date,
        "published_ts": parse_date(score_date)[1],
        "cvss_score": 0.0,
        "severity": "",
        "cwe_id": "",
        "capec_id": "",
        "attack_technique_id": "",
        "attack_tactic": "",
        "in_kev": False,
        "related_ids": [],
        "affected_products": [],
        "references": [],
        "stix_id": "",
        "stix_type": "",
    }


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="同步 EPSS 分数（全量覆盖）")
    parser.add_argument("--min-epss", type=float, default=0.0, help="只入库分数不低于该值的 CVE")
    parser.add_argument("--limit", type=int, default=0, help="最多入库条数，0 表示不限")
    parser.add_argument("--batch-size", type=int, default=settings.sync_row_batch_size)
    parser.add_argument("--refresh-cache", action="store_true")
    parser.add_argument("--file", type=Path, default=None, help="直接使用本地 csv.gz，跳过下载")
    args = parser.parse_args()

    if args.file:
        path = args.file
        if not path.exists():
            raise SystemExit(f"文件不存在: {path}")
    else:
        path = download_cached(
            settings.epss_url,
            CACHE_NAME,
            ttl_hours=0 if args.refresh_cache else 12,
            settings=settings,
        )

    score_date = read_score_date(path)
    if not list(itertools.islice(iter_epss_rows(path), 1)):
        raise SystemExit(f"EPSS 文件没有有效记录，保留旧快照不删除: {path}")
    log.info("EPSS 快照日期: {}，来源 {}", score_date or "未知", path)

    if settings.export_dir:
        def _records() -> Iterator[dict[str, Any]]:
            emitted = 0
            for cve_id, epss, percentile in iter_epss_rows(path):
                if args.min_epss and epss < args.min_epss:
                    continue
                yield build_record(cve_id, epss, percentile, score_date, settings.epss_url)
                emitted += 1
                if args.limit and emitted >= args.limit:
                    break

        exported = export_records(
            _records(), settings.export_dir, "epss.jsonl", label=SOURCE_TYPE
        )
        log.info(
            "EPSS 导出完成: {} 条 -> {}（min_epss={}）",
            exported,
            Path(settings.export_dir) / "epss.jsonl",
            args.min_epss,
        )
        return

    store = get_store()
    store.ensure_collection()
    deleted = store.delete_by_expr(f'source_type == "{SOURCE_TYPE}"')
    log.info("已删除旧 EPSS 快照 {} 条，开始全量写入", deleted)

    batch_size = max(1, args.batch_size)
    buffer: list[dict[str, Any]] = []
    inserted = 0
    scanned = 0

    for cve_id, epss, percentile in iter_epss_rows(path):
        scanned += 1
        if args.min_epss and epss < args.min_epss:
            continue
        buffer.append(build_record(cve_id, epss, percentile, score_date, settings.epss_url))
        if len(buffer) >= batch_size:
            inserted += store.insert_rows(buffer, batch_size=batch_size, flush=False)
            buffer.clear()
            if inserted % (batch_size * 20) < batch_size:
                log.info("EPSS 写入进度: {} 条（已扫描 {} 行）", inserted, scanned)
            if args.limit and inserted >= args.limit:
                break

    if buffer and not (args.limit and inserted >= args.limit):
        inserted += store.insert_rows(buffer, batch_size=batch_size, flush=False)

    store.flush()
    log.info(
        "EPSS 同步完成: 扫描 {} 行，写入 {} 条（min_epss={}，score_date={}）",
        scanned,
        inserted,
        args.min_epss,
        score_date,
    )


if __name__ == "__main__":
    main()
