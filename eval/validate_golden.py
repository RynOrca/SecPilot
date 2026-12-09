"""Golden Set 校验器：schema / 数量 / 类型分布 / 编号存在性 / evidence 回查 / key_facts 自洽。

用法：
    python eval/validate_golden.py                       # 校验 eval/golden_set.jsonl（100 条强约束）
    python eval/validate_golden.py --file eval/parts/param.jsonl --expect-count 25 --no-type-balance

校验项（任何一条失败都会让退出码为 1）：
1. 字段齐全、类型正确、枚举合法、id 唯一且形如 q001
2. expected_sources 每个编号都能在「可检索语料」里找到（nvd_subset_30d/kev/cwe/capec/attack）；
   带 `source_type:` 前缀的还要求该类型下确实存在这个编号
3. question / ground_truth_answer 里出现的编号必须真实存在（全量注册表 .id_index.json）
4. evidence 逐条回查语料：doc_key 存在、字段值/正文片段与断言一致 —— 防止编造 ground truth
5. key_facts 的 value（或其 aliases）必须出现在 ground_truth_answer 里（答案与判分点自洽）
6. expected_tool 与问题形态一致：search_vulns 题干不得含 CVE 编号（否则线上必然走 get_cve）
7. get_cve / get_cve_multi 题的 CVE 必须在 nvd_subset_30d.jsonl 里（否则 rag-core 返回 CVE_NOT_FOUND）
8. 数量 / 四类均衡 / multi_hop 下限
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import corpus_utils as cu  # noqa: E402

QUESTION_TYPES = ("参数查询", "原理解释", "对比分析", "故障排查")
DIFFICULTIES = ("easy", "medium", "hard")
TOOLS = ("get_cve", "get_cve_multi", "search_vulns", "correlate_chain", "prioritize")

REQUIRED_FIELDS = (
    "id",
    "question",
    "ground_truth_answer",
    "expected_sources",
    "question_type",
    "requires_multi_hop",
    "difficulty",
    "expected_tool",
    "key_facts",
    "evidence",
)


def _norm(text: str) -> str:
    return " ".join(str(text or "").split()).lower()


def validate_item(
    item: dict[str, Any],
    retrievable: set[str],
    registry: set[str] | None,
    docs: dict[str, dict[str, Any]],
    nvd_subset_cves: set[str],
    retrievable_pairs: set[str] | None = None,
) -> list[str]:
    errors: list[str] = []
    item_id = str(item.get("id") or "<no-id>")

    for field in REQUIRED_FIELDS:
        if field not in item:
            errors.append(f"{item_id}: 缺少字段 {field}")
    if errors:
        return errors

    if not isinstance(item["id"], str) or not item["id"].startswith("q"):
        errors.append(f"{item_id}: id 必须是形如 q001 的字符串")

    question = item["question"]
    answer = item["ground_truth_answer"]
    if not isinstance(question, str) or len(question.strip()) < 6:
        errors.append(f"{item_id}: question 过短或不是字符串")
    if not isinstance(answer, str) or len(answer.strip()) < 10:
        errors.append(f"{item_id}: ground_truth_answer 过短或不是字符串")

    if item["question_type"] not in QUESTION_TYPES:
        errors.append(f"{item_id}: question_type 非法 {item['question_type']!r}")
    if item["difficulty"] not in DIFFICULTIES:
        errors.append(f"{item_id}: difficulty 非法 {item['difficulty']!r}")
    if not isinstance(item["requires_multi_hop"], bool):
        errors.append(f"{item_id}: requires_multi_hop 必须是 bool")
    if item["expected_tool"] not in TOOLS:
        errors.append(f"{item_id}: expected_tool 非法 {item['expected_tool']!r}")

    sources = item["expected_sources"]
    if not isinstance(sources, list) or not sources:
        errors.append(f"{item_id}: expected_sources 必须是非空数组")
        sources = []
    source_ids: set[str] = set()
    for src in sources:
        source_type, normalized = cu.parse_source(src)
        if not normalized:
            errors.append(f"{item_id}: expected_sources 含非法编号 {src!r}")
            continue
        source_ids.add(normalized)
        if source_type:
            if retrievable_pairs is None or f"{source_type}:{normalized}" not in retrievable_pairs:
                errors.append(
                    f"{item_id}: expected_source {source_type}:{normalized} 在可检索语料中不存在"
                )
        elif normalized not in retrievable:
            errors.append(f"{item_id}: expected_source {normalized} 不在可检索语料中")

    # 题干 / 答案里的编号必须真实存在
    for label, text in (("question", question), ("ground_truth_answer", answer)):
        for identifier in cu.extract_ids(str(text)):
            if registry is not None and identifier not in registry:
                errors.append(f"{item_id}: {label} 中的编号 {identifier} 在全量注册表中不存在")
            elif registry is None and identifier not in retrievable:
                errors.append(f"{item_id}: {label} 中的编号 {identifier} 不在可检索语料中")

    # key_facts 必须与 ground_truth_answer 自洽
    facts = item["key_facts"]
    if not isinstance(facts, list) or not facts:
        errors.append(f"{item_id}: key_facts 必须是非空数组")
        facts = []
    for fact in facts:
        if not isinstance(fact, dict) or "fact" not in fact or "value" not in fact:
            errors.append(f"{item_id}: key_facts 项必须含 fact/value")
            continue
        value = str(fact["value"]).strip()
        if not value:
            errors.append(f"{item_id}: key_fact {fact['fact']!r} 的 value 为空")
            continue
        aliases = fact.get("aliases")
        if aliases is not None:
            if not isinstance(aliases, list) or not all(
                isinstance(alias, str) and alias.strip() for alias in aliases
            ):
                errors.append(f"{item_id}: key_fact {fact['fact']!r} 的 aliases 必须是非空字符串数组")
                continue
        if not cu.fact_match(answer, value, loose=True, aliases=aliases):
            errors.append(
                f"{item_id}: key_fact {fact['fact']}={value!r} 未出现在 ground_truth_answer 中"
            )

    # evidence 回查
    evidence = item["evidence"]
    if not isinstance(evidence, list) or not evidence:
        errors.append(f"{item_id}: evidence 必须是非空数组")
        evidence = []
    for entry in evidence:
        ok, message = cu.check_evidence(entry, docs)
        if not ok:
            errors.append(f"{item_id}: evidence 校验失败 - {message}")

    # 工具与题干形态一致性
    tool = item["expected_tool"]
    question_ids = cu.extract_ids(str(question))
    question_cves = [i for i in question_ids if i.startswith("CVE-")]
    if tool == "search_vulns" and question_cves:
        errors.append(
            f"{item_id}: expected_tool=search_vulns 但题干含 CVE 编号 {question_cves}（线上会走 get_cve）"
        )
    if tool in ("get_cve", "correlate_chain") and len(question_cves) != 1:
        errors.append(f"{item_id}: expected_tool={tool} 需要题干恰好含 1 个 CVE 编号")
    if tool == "get_cve_multi" and len(question_cves) < 2:
        errors.append(f"{item_id}: expected_tool=get_cve_multi 需要题干含 2 个及以上 CVE 编号")
    if tool in ("get_cve", "correlate_chain", "get_cve_multi") and question_cves:
        missing = [cve for cve in question_cves if cve not in source_ids]
        if missing:
            errors.append(f"{item_id}: 题干 CVE {missing} 未列入 expected_sources")

    # get_cve / get_cve_multi 只能命中 NVD 子集：rag-core 已改为「只命中 KEV/EPSS 行时返回 CVE_NOT_FOUND」
    if tool in ("get_cve", "get_cve_multi") and question_cves:
        not_in_nvd = [cve for cve in question_cves if cve not in nvd_subset_cves]
        if not_in_nvd:
            errors.append(
                f"{item_id}: {not_in_nvd} 不在 nvd_subset_30d.jsonl 中，get_cve 会返回 CVE_NOT_FOUND，"
                "不能作为 get_cve/get_cve_multi 题（KEV/EPSS 字段请改用 search_vulns）"
            )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="校验 Golden Set")
    default_file = Path(__file__).resolve().parent / "golden_set.jsonl"
    parser.add_argument("--file", default=str(default_file))
    parser.add_argument("--export-dir", default=None)
    parser.add_argument("--expect-count", type=int, default=100)
    parser.add_argument("--expect-per-type", type=int, default=25)
    parser.add_argument("--min-multihop", type=int, default=25)
    parser.add_argument("--no-type-balance", action="store_true")
    parser.add_argument("--no-count-check", action="store_true")
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args()

    path = Path(args.file)
    if not path.exists():
        print(f"[FAIL] 文件不存在: {path}")
        return 1

    directory = Path(args.export_dir) if args.export_dir else cu.export_dir()
    items: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    with path.open("r", encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError as exc:
                parse_errors.append(f"第 {lineno} 行 JSON 解析失败: {exc}")

    retrievable = cu.retrievable_ids(directory)
    retrievable_pairs = cu.retrievable_pairs(directory)
    registry = cu.registry_ids(directory)
    nvd_subset_cves = cu.cve_ids_in("nvd_subset_30d.jsonl", directory)

    doc_keys: set[str] = set()
    for item in items:
        for entry in item.get("evidence") or []:
            if isinstance(entry, dict) and entry.get("doc_key"):
                doc_keys.add(str(entry["doc_key"]))
    docs = cu.load_docs(doc_keys or None, directory=directory)

    errors: list[str] = list(parse_errors)
    seen_ids: set[str] = set()
    for item in items:
        item_id = str(item.get("id") or "")
        if item_id in seen_ids:
            errors.append(f"{item_id}: id 重复")
        seen_ids.add(item_id)
        errors.extend(
            validate_item(item, retrievable, registry, docs, nvd_subset_cves, retrievable_pairs)
        )

    type_counter = Counter(str(item.get("question_type")) for item in items)
    multihop = sum(1 for item in items if item.get("requires_multi_hop") is True)
    tool_counter = Counter(str(item.get("expected_tool")) for item in items)
    difficulty_counter = Counter(str(item.get("difficulty")) for item in items)

    if not args.no_count_check and len(items) != args.expect_count:
        errors.append(f"条数不符: 期望 {args.expect_count}，实际 {len(items)}")
    if not args.no_type_balance:
        for qtype in QUESTION_TYPES:
            if type_counter.get(qtype, 0) != args.expect_per_type:
                errors.append(
                    f"类型分布不符: {qtype} 期望 {args.expect_per_type}，实际 {type_counter.get(qtype, 0)}"
                )
    if multihop < args.min_multihop:
        errors.append(f"multi_hop 数量不足: 期望 >= {args.min_multihop}，实际 {multihop}")

    summary = {
        "file": str(path),
        "count": len(items),
        "question_type": dict(type_counter),
        "expected_tool": dict(tool_counter),
        "difficulty": dict(difficulty_counter),
        "multi_hop": multihop,
        "retrievable_ids": len(retrievable),
        "registry_ids": len(registry) if registry is not None else None,
        "evidence_docs_loaded": len(docs),
        "error_count": len(errors),
    }

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if errors:
        print(f"\n[FAIL] {len(errors)} 个问题：")
        for message in errors[:200]:
            print("  -", message)
        if len(errors) > 200:
            print(f"  ... 另有 {len(errors) - 200} 条")
    else:
        print("\n[PASS] 全部校验通过")

    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps({"summary": summary, "errors": errors}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
