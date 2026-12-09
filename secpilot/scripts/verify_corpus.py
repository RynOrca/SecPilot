"""语料校验：总数、metadata 字段完整性、CVE 编号格式、重复键、抽样打印。

校验项：
1. 集合存在且非空；
2. Milvus schema 包含 Document 契约要求的全部 metadata 字段；
3. 每种 source_type 的文档数与关键字段缺失率；
4. NVD 的 CVE 编号格式（^CVE-\\d{4}-\\d{4,7}$）；
5. doc_key 唯一性（幂等写入的前提）；
6. 抽样打印原始记录。

用法：
  python -m scripts.verify_corpus
  python -m scripts.verify_corpus --sample 3 --scan 500
退出码 1 表示校验不通过，可直接接进本地 CI。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import get_settings
from core.vectorstore import get_store
from utils.log_utils import log

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
SOURCE_TYPES = ("nvd", "attack", "cwe", "capec", "kev", "epss", "internal")

# Document 契约字段（docs/02 规定，缺一即视为不合格）
REQUIRED_FIELDS = (
    "source_type",
    "cve_id",
    "cvss_score",
    "severity",
    "published_date",
    "cwe_id",
    "attack_tactic",
    "attack_technique_id",
    "epss_score",
    "in_kev",
    "section_path",
)

# 每种来源必须非空的字段
COMPLETENESS_RULES: dict[str, tuple[tuple[str, Callable[[Any], bool]], ...]] = {
    "nvd": (
        ("cve_id", lambda v: bool(v)),
        ("cvss_score", lambda v: float(v or 0) > 0),
        ("severity", lambda v: bool(v)),
        ("published_date", lambda v: bool(v)),
        ("section_path", lambda v: bool(v)),
    ),
    "kev": (
        ("cve_id", lambda v: bool(v)),
        ("in_kev", lambda v: v is True),
        ("section_path", lambda v: bool(v)),
    ),
    "epss": (
        ("cve_id", lambda v: bool(v)),
        ("epss_score", lambda v: float(v or 0) > 0),
        ("section_path", lambda v: bool(v)),
    ),
    "attack": (("section_path", lambda v: bool(v)),),
    "cwe": (("cwe_id", lambda v: bool(v)), ("section_path", lambda v: bool(v))),
    "capec": (("capec_id", lambda v: bool(v)), ("section_path", lambda v: bool(v))),
    "internal": (("section_path", lambda v: bool(v)),),
}


def table(rows: list[tuple[str, ...]]) -> str:
    widths = [max(len(str(row[i])) for row in rows) for i in range(len(rows[0]))]
    return "\n".join(
        "  ".join(str(cell).ljust(widths[index]) for index, cell in enumerate(row))
        for row in rows
    )


def count_by_source(store: Any, source_type: str) -> int:
    rows = store.query_rows(
        f'source_type == "{source_type}"',
        output_fields=["count(*)"],
        limit=1,
    )
    return int(rows[0].get("count(*)", 0)) if rows else 0


def schema_field_names(store: Any) -> set[str]:
    description = store.client.describe_collection(collection_name=store.collection_name)
    fields = description.get("fields") or [] if isinstance(description, dict) else []
    names: set[str] = set()
    for field in fields:
        name = field.get("name") if isinstance(field, dict) else getattr(field, "name", None)
        if name:
            names.add(str(name))
    return names


def missing_fields(row: dict[str, Any], rules: tuple[tuple[str, Callable[[Any], bool]], ...]) -> list[str]:
    return [name for name, checker in rules if not checker(row.get(name))]


def sample_rows(store: Any, source_type: str, limit: int) -> list[dict[str, Any]]:
    return store.query_rows(f'source_type == "{source_type}"', limit=limit)


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="校验 SecPilot 语料")
    parser.add_argument("--sample", type=int, default=2, help="每种来源抽样打印条数，0 表示不打印")
    parser.add_argument("--scan", type=int, default=300, help="每种来源扫描多少行做完整性检查")
    args = parser.parse_args()

    log.info("集合: {} @ {}", settings.collection_name, settings.safe_milvus_uri)
    store = get_store()
    if not store.has_collection():
        raise SystemExit(f"集合 {settings.collection_name} 不存在，请先执行同步脚本")

    failures: list[str] = []
    warnings: list[str] = []

    # --- 1. schema 字段 -----------------------------------------------------
    fields = schema_field_names(store)
    absent = [name for name in REQUIRED_FIELDS if name not in fields]
    if absent:
        failures.append(f"Milvus schema 缺少契约字段: {', '.join(absent)}")

    # --- 2. 总量与分布 ------------------------------------------------------
    total = store.count()
    counts: dict[str, int] = {}
    table_rows: list[tuple[str, ...]] = [("source_type", "docs", "sampled", "缺失字段")]
    scan = max(1, args.scan)

    for source_type in SOURCE_TYPES:
        counts[source_type] = count_by_source(store, source_type)
        rows = sample_rows(store, source_type, scan) if counts[source_type] else []
        rules = COMPLETENESS_RULES.get(source_type, ())
        missing_counter: dict[str, int] = {}
        for row in rows:
            for name in missing_fields(row, rules):
                missing_counter[name] = missing_counter.get(name, 0) + 1
        missing_text = ", ".join(f"{name}({count})" for name, count in sorted(missing_counter.items())) or "-"
        table_rows.append((source_type, str(counts[source_type]), str(len(rows)), missing_text))

        if counts[source_type] == 0 and source_type != "internal":
            warnings.append(f"数据源为空: {source_type}")
        if missing_counter:
            detail = ", ".join(f"{name} 缺 {count} 条" for name, count in sorted(missing_counter.items()))
            failures.append(f"{source_type} 抽样 {len(rows)} 条存在字段缺失: {detail}")

    print(f"\n总文档数: {total}")
    print(table(table_rows))

    checkpoint_path = settings.data_dir / "checkpoint.json"
    if checkpoint_path.exists():
        checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        print(
            "\nNVD checkpoint: last_modified={} last_run={} total_synced={} windows={}".format(
                checkpoint.get("last_modified", "-"),
                checkpoint.get("last_run", "-"),
                checkpoint.get("total_synced", "-"),
                checkpoint.get("windows_completed", "-"),
            )
        )

    # --- 3. CVE 编号格式 + 重复 doc_key ------------------------------------
    nvd_rows = sample_rows(store, "nvd", max(scan, 200))
    invalid_cve = [
        str(row.get("cve_id"))
        for row in nvd_rows
        if row.get("cve_id") and not CVE_RE.match(str(row.get("cve_id")))
    ]
    empty_cve = [row for row in nvd_rows if not row.get("cve_id")]
    keys = [str(row.get("doc_key") or "") for row in nvd_rows]
    duplicates = sorted({key for key in keys if key and keys.count(key) > 1})

    print(f"\nNVD 抽样检查: {len(nvd_rows)} 条")
    print(f"  CVE 编号非法: {len(invalid_cve)}")
    print(f"  CVE 编号为空: {len(empty_cve)}")
    print(f"  重复 doc_key: {len(duplicates)}")
    if invalid_cve:
        failures.append(f"{len(invalid_cve)} 条 CVE 编号格式非法，例如 {invalid_cve[:3]}")
    if empty_cve:
        failures.append(f"{len(empty_cve)} 条 NVD 文档缺少 cve_id")
    if duplicates:
        failures.append(f"发现 {len(duplicates)} 个重复 doc_key，例如 {duplicates[:3]}")

    # --- 4. ATT&CK 技术编号 -------------------------------------------------
    attack_patterns = store.query_rows(
        'source_type == "attack" and stix_type == "attack-pattern"',
        limit=scan,
    ) if counts["attack"] else []
    missing_technique = [row for row in attack_patterns if not row.get("attack_technique_id")]
    print(f"\nATT&CK 技术抽样: {len(attack_patterns)} 条，缺 attack_technique_id: {len(missing_technique)}")
    if missing_technique:
        warnings.append(f"{len(missing_technique)} 条 attack-pattern 缺少 attack_technique_id")

    # --- 5. 抽样打印 --------------------------------------------------------
    if args.sample > 0:
        for source_type in SOURCE_TYPES:
            rows = sample_rows(store, source_type, args.sample)
            for row in rows:
                print(
                    "\n[{}] doc_key={}\n  cve={} cwe={} attack={} tactic={} cvss={} epss={} kev={} date={}\n  section={}\n  text={}...".format(
                        source_type,
                        row.get("doc_key"),
                        row.get("cve_id") or "-",
                        row.get("cwe_id") or row.get("capec_id") or "-",
                        row.get("attack_technique_id") or "-",
                        row.get("attack_tactic") or "-",
                        row.get("cvss_score"),
                        row.get("epss_score"),
                        row.get("in_kev"),
                        row.get("published_date") or "-",
                        row.get("section_path"),
                        str(row.get("text") or "")[:160].replace("\n", " "),
                    )
                )

    # --- 6. 结论 ------------------------------------------------------------
    if total == 0:
        failures.append("集合为空")
    for item in warnings:
        print(f"警告: {item}")
    if failures:
        print("\n校验失败:")
        for item in failures:
            print(f"  - {item}")
        raise SystemExit(1)
    print("\n校验通过")


if __name__ == "__main__":
    main()
