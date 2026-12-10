"""题库与语料的一致性自检（不调用 LLM、不读 .env、不连数据库）。

检查三件事：
1. golden_set / refusal_cases 的 JSON 能解析、id 不重复；
2. 每题的 expected_sources 都能在 data/project_docs.jsonl 里找到；
3. 每题的 key_facts.value 都能在对应来源切片的正文里字面命中，
   避免出现「题面问的东西语料里根本没有」这种无效题。

用法：
    python scripts/check_corpus.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "data" / "project_docs.jsonl"
GOLDEN = ROOT / "eval" / "golden_set.jsonl"
REFUSAL = ROOT / "eval" / "refusal_cases.jsonl"


def load_jsonl(path: Path) -> list[dict]:
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path.name}:{number} JSON 解析失败：{exc}") from exc
    return rows


def norm(text: str) -> str:
    """比较用归一化：去空白、统一大小写与全角符号。"""
    text = text.replace("－", "-").replace("—", "-").replace("～", "~")
    return re.sub(r"\s+", "", text).lower()


def main() -> int:
    corpus = load_jsonl(CORPUS)
    golden = load_jsonl(GOLDEN)
    refusal = load_jsonl(REFUSAL)

    by_key = {row["doc_key"]: row["text"] for row in corpus}
    problems: list[str] = []

    ids = [row["id"] for row in golden + refusal]
    if len(ids) != len(set(ids)):
        problems.append("题目 id 有重复")

    all_text = norm("\n".join(by_key.values()))

    for item in golden:
        qid = item["id"]
        sources = item.get("expected_sources") or []
        if not sources:
            problems.append(f"{qid} 缺 expected_sources")
        for key in sources:
            if key not in by_key:
                problems.append(f"{qid} 的来源 {key} 不在语料里")

        scoped = norm("\n".join(by_key.get(key, "") for key in sources)) or all_text
        for fact in item.get("key_facts") or []:
            value = str(fact.get("value") or "").strip()
            if not value:
                problems.append(f"{qid} 存在空 key_fact")
                continue
            if norm(value) not in scoped:
                where = "全库" if norm(value) in all_text else "全库也找不到"
                problems.append(
                    f"{qid} 关键事实 {value!r} 未在标注来源中命中（{where}）"
                )

    print(f"语料 {len(corpus)} 片，正题 {len(golden)} 道，拒答题 {len(refusal)} 道")
    if problems:
        print("\n发现问题：")
        for line in problems:
            print(f"  - {line}")
        return 1

    facts = sum(len(item.get("key_facts") or []) for item in golden)
    print(f"关键事实 {facts} 条，全部在标注来源中命中")
    print("自检通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
