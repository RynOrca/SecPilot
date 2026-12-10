#!/usr/bin/env python3
"""审计/清洗 Golden Set 的 expected_sources，并冻结版本与 SHA256。

默认只审计；发现非法期望源时退出码为 1。确认后加 ``--apply`` 才会修改
``eval/golden_set.jsonl``，同时生成审计报告和版本清单。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

EVAL_DIR = Path(__file__).resolve().parent
if str(EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(EVAL_DIR))

import corpus_utils as cu  # noqa: E402


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--golden", default=str(EVAL_DIR / "golden_set.jsonl"))
    parser.add_argument("--corpus-dir", default="")
    parser.add_argument("--report", default=str(EVAL_DIR / "golden_source_audit.json"))
    parser.add_argument("--manifest", default=str(EVAL_DIR / "golden_set_manifest.json"))
    parser.add_argument("--apply", action="store_true", help="删除非法期望源并写报告/清单")
    args = parser.parse_args()

    golden_path = Path(args.golden).resolve()
    corpus_dir = Path(args.corpus_dir).resolve() if args.corpus_dir else cu.export_dir()
    docs = cu.load_docs(directory=corpus_dir)
    if not docs:
        raise SystemExit(f"语料目录没有可审计文档：{corpus_dir}")
    source_index = cu.build_source_index(docs)

    before_hash = _sha256(golden_path)
    rows = _read_jsonl(golden_path)
    audits = [cu.audit_expected_sources(item, source_index=source_index) for item in rows]
    removed = [
        {"id": audit["id"], "source": source}
        for audit in audits
        for source in audit["invalid_sources"]
    ]

    print(f"golden: {golden_path}")
    print(f"corpus: {corpus_dir} ({len(docs)} doc_keys)")
    print(f"questions: {len(rows)}; invalid expected sources: {len(removed)}")
    for entry in removed:
        print(f"  {entry['id']}: {entry['source']}")

    if not removed:
        print("already clean: 不修改黄金集，也不覆盖已有审计记录")
        return 0
    if not args.apply:
        print("dry-run: 加 --apply 才会修改黄金集并写报告/清单")
        return 1

    cleaned = rows
    if args.apply and removed:
        invalid_by_id = {audit["id"]: set(audit["invalid_sources"]) for audit in audits}
        cleaned = []
        cleaned_lines: list[str] = []
        original_lines = golden_path.read_text(encoding="utf-8").splitlines()
        for index, item in enumerate(rows):
            invalid = invalid_by_id.get(item.get("id"), set())
            cleaned_item = {
                **item,
                "expected_sources": [
                    source
                    for source in item.get("expected_sources") or []
                    if str(source) not in invalid
                ],
            }
            cleaned.append(cleaned_item)
            # 未修改的题保持原始行格式；修改题也只替换 expected_sources 数组里的
            # 非法字符串，避免整行 JSON 重新格式化产生噪音。
            if invalid:
                match = re.search(r'("expected_sources"\s*:\s*\[)(.*?)(\])', original_lines[index])
                if not match:
                    raise RuntimeError(f"{item.get('id')} 缺少 expected_sources 数组")
                body = match.group(2)
                for source in invalid:
                    escaped = re.escape(json.dumps(source, ensure_ascii=False))
                    body = re.sub(rf",\s*{escaped}", "", body)
                    body = re.sub(rf"{escaped}\s*,\s*", "", body)
                    body = re.sub(rf"{escaped}", "", body)
                cleaned_lines.append(
                    original_lines[index][: match.start(2)]
                    + body
                    + original_lines[index][match.end(2) :]
                )
            else:
                cleaned_lines.append(original_lines[index])
        golden_path.write_text("\n".join(cleaned_lines) + "\n", encoding="utf-8")

    after_hash = _sha256(golden_path)
    remaining = [
        {"id": audit["id"], "source": source}
        for audit in (
            cu.audit_expected_sources(item, source_index=source_index)
            for item in cleaned
        )
        for source in audit["invalid_sources"]
    ]
    report = {
        "audit_version": "2.0",
        "golden_file": golden_path.name,
        "corpus_dir": str(corpus_dir),
        "question_count": len(cleaned),
        "expected_source_count": sum(len(item.get("expected_sources") or []) for item in cleaned),
        "before_sha256": before_hash,
        "after_sha256": after_hash,
        "removed_count": len(removed),
        "removed": removed,
        "remaining_invalid": remaining,
        "questions": audits,
    }
    report_path = Path(args.report).resolve()
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    manifest = {
        "version": "2.0",
        "file": golden_path.name,
        "sha256": after_hash,
        "question_count": len(cleaned),
        "expected_source_count": report["expected_source_count"],
        "source_audit": report_path.name,
        "frozen": True,
        "notes": "Schema-aware source resolver; invalid expected sources removed without changing question text.",
    }
    manifest_path = Path(args.manifest).resolve()
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"after: {after_hash}; remaining invalid: {len(remaining)}")
    print(f"report: {report_path}")
    print(f"manifest: {manifest_path}")
    return 0 if not remaining else 1


if __name__ == "__main__":
    raise SystemExit(main())
