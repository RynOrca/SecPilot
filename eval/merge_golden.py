"""把 parts/*.jsonl 合并成 golden_set.jsonl（固定顺序 + 重复检查）。

用法：
    python eval/merge_golden.py
    python eval/merge_golden.py --parts param concept compare incident --out eval/golden_set.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import corpus_utils as cu  # noqa: E402
import fact_aliases  # noqa: E402

EVAL_DIR = Path(__file__).resolve().parent
DEFAULT_ORDER = ("param", "concept", "compare", "incident")


def apply_aliases(items: list[dict]) -> int:
    """给英文术语类判分点补中文别名（见 fact_aliases.py）。"""
    touched = 0
    for item in items:
        for fact in item.get("key_facts") or []:
            if not isinstance(fact, dict):
                continue
            aliases = fact_aliases.aliases_for(fact.get("value", ""))
            if aliases:
                fact["aliases"] = aliases
                touched += 1
    return touched


def qualify_sources(items: list[dict]) -> tuple[int, list[str]]:
    """把 expected_sources 从裸编号升级成 ``source_type:编号``（前提：每个期望编号都有 evidence）。

    升级后检索层要求命中**指定来源类型**的 chunk（例如问 KEV 修复截止日期就必须召回 kev chunk，
    只召回 nvd chunk 不算命中），指标更严格也更贴近答案实际需要。
    """
    doc_keys: set[str] = set()
    for item in items:
        for entry in item.get("evidence") or []:
            if isinstance(entry, dict) and entry.get("doc_key"):
                doc_keys.add(str(entry["doc_key"]))
    docs = cu.load_docs(doc_keys or None)

    upgraded = 0
    notes: list[str] = []
    for item in items:
        expected_ids = [cu.parse_source(src)[1] for src in item.get("expected_sources") or []]
        expected_ids = [src for src in expected_ids if src]
        if not expected_ids:
            continue

        pairs: dict[str, set[str]] = {}
        for entry in item.get("evidence") or []:
            if not isinstance(entry, dict):
                continue
            doc = docs.get(str(entry.get("doc_key") or ""))
            if not doc:
                continue
            metadata = doc["metadata"]
            source_type = str(metadata.get("source_type") or cu.SOURCE_TYPE_BY_FILE.get(doc["file"], ""))
            if source_type not in cu.QUALIFIABLE_TYPES:
                continue
            fields = cu.SOURCE_ID_FIELDS.get(source_type, cu.METADATA_ID_FIELDS)
            ids: set[str] = set(cu._metadata_values(metadata, fields))
            for identifier in ids:
                pairs.setdefault(identifier, set()).add(f"{source_type}:{identifier}")

        if all(identifier in pairs for identifier in expected_ids):
            new_sources: list[str] = []
            for identifier in expected_ids:
                new_sources.extend(sorted(pairs[identifier]))
            if new_sources != (item.get("expected_sources") or []):
                item["expected_sources"] = new_sources
                upgraded += 1
        else:
            missing = [identifier for identifier in expected_ids if identifier not in pairs]
            notes.append(f"{item.get('id')}: 保持裸编号（{missing} 无 evidence 支撑）")
    return upgraded, notes


def main() -> int:
    parser = argparse.ArgumentParser(description="合并 Golden Set 分片")
    parser.add_argument("--parts", nargs="*", default=list(DEFAULT_ORDER))
    parser.add_argument("--parts-dir", default=str(EVAL_DIR / "parts"))
    parser.add_argument("--out", default=str(EVAL_DIR / "golden_set.jsonl"))
    parser.add_argument("--no-qualify", action="store_true", help="不要把 expected_sources 升级成 type:ID")
    args = parser.parse_args()

    parts_dir = Path(args.parts_dir)
    items: list[dict] = []
    seen_ids: set[str] = set()
    seen_questions: dict[str, str] = {}
    problems: list[str] = []

    for name in args.parts:
        path = parts_dir / f"{name}.jsonl"
        if not path.exists():
            problems.append(f"分片缺失: {path}")
            continue
        count = 0
        with path.open("r", encoding="utf-8") as handle:
            for lineno, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError as exc:
                    problems.append(f"{path.name} 第 {lineno} 行解析失败: {exc}")
                    continue
                item_id = str(item.get("id") or "")
                if item_id in seen_ids:
                    problems.append(f"id 重复: {item_id}（{path.name} 第 {lineno} 行）")
                    continue
                question = " ".join(str(item.get("question") or "").split())
                if question in seen_questions:
                    problems.append(
                        f"题干重复: {item_id} 与 {seen_questions[question]}（{path.name} 第 {lineno} 行）"
                    )
                    continue
                seen_ids.add(item_id)
                seen_questions[question] = item_id
                items.append(item)
                count += 1
        print(f"{path.name}: {count} 条")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)

    if not args.no_qualify:
        upgraded, notes = qualify_sources(items)
        print(f"expected_sources 升级为 type:ID 的题目数: {upgraded}")
        for note in notes:
            print("  -", note)

    aliased = apply_aliases(items)
    print(f"补充中文别名的判分点数: {aliased}")

    with out.open("w", encoding="utf-8") as handle:
        for item in items:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")

    print(f"合并完成: {len(items)} 条 -> {out}")
    if problems:
        print(f"[WARN] {len(problems)} 个问题：")
        for message in problems:
            print("  -", message)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
