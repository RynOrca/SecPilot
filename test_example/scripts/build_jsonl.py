"""把 docs/*.md 切成 SecPilot 可入库的 JSONL。

切片规则：
- 以二级标题 ``## `` 为界，一级标题与文档头信息单独成为「概述」片；
- 每个切片自带文档编号、标题、版本，脱离上下文也能读懂；
- doc_key 采用 ``文档编号#章节号``，例如 ``XLCP-API-005#3.1``，
  回答里的引用标签直接显示它，便于人工核对。

用法：
    python scripts/build_jsonl.py

输出：data/project_docs.jsonl
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
OUT = ROOT / "data" / "project_docs.jsonl"

DOC_NO_RE = re.compile(r"文档编号[：:]\s*([A-Z0-9\-]+)")
VERSION_RE = re.compile(r"版本[：:]\s*(V[0-9.]+)")
SECTION_RE = re.compile(r"^##\s+(.+?)\s*$")
TITLE_RE = re.compile(r"^#\s+(.+?)\s*$")
# 章节号形如 "3.1"、"5"；没有编号的章节用序号兜底
SEC_NO_RE = re.compile(r"^(\d+(?:\.\d+)*)")


def parse_doc(path: Path) -> tuple[str, str, str, list[tuple[str, str]]]:
    """返回 (文档编号, 标题, 版本, [(章节标题, 正文), ...])。"""
    raw = path.read_text(encoding="utf-8")
    lines = raw.splitlines()

    doc_no = (DOC_NO_RE.search(raw) or [None, path.stem])[1]
    version = (VERSION_RE.search(raw) or [None, ""])[1]
    title = next(
        (m.group(1) for line in lines if (m := TITLE_RE.match(line))), path.stem
    )

    sections: list[tuple[str, str]] = []
    current_title = "概述"
    buffer: list[str] = []
    for line in lines:
        if line.startswith("# ") and not line.startswith("## "):
            continue  # 一级标题已并入片头
        matched = SECTION_RE.match(line)
        if matched:
            body = "\n".join(buffer).strip()
            if body:
                sections.append((current_title, body))
            current_title = matched.group(1)
            buffer = []
        else:
            buffer.append(line)
    body = "\n".join(buffer).strip()
    if body:
        sections.append((current_title, body))
    return doc_no, title, version, sections


def main() -> None:
    records: list[dict] = []
    for path in sorted(DOCS.glob("*.md")):
        doc_no, doc_title, version, sections = parse_doc(path)
        for order, (section_title, body) in enumerate(sections, start=1):
            # 文档头的元信息片太短，没有检索价值
            if section_title == "概述" and len(body) < 120:
                continue
            sec_no = SEC_NO_RE.match(section_title)
            anchor = sec_no.group(1) if sec_no else f"s{order}"
            text = (
                f"【文档】{doc_no} {doc_title}（{version}）\n"
                f"【章节】{section_title}\n\n"
                f"{body}"
            )
            # section_path 与 doc_key 取同一个值：SecPilot 的来源标识优先用
            # 「filename§section_path」，这里不填 filename，标识就落成
            # ``XLCP-API-005#3``，短、唯一、人工可读，和题库的 expected_sources 对齐。
            doc_key = f"{doc_no}#{anchor}"
            records.append(
                {
                    "text": text,
                    "source_type": "project_doc",
                    "doc_key": doc_key,
                    "title": section_title,
                    "section_path": doc_key,
                    "source": path.name,
                    "category": "content",
                }
            )

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    total_chars = sum(len(r["text"]) for r in records)
    print(f"写出 {len(records)} 片 -> {OUT}")
    print(f"总字符数 {total_chars}，平均每片 {total_chars // max(len(records), 1)} 字")
    keys = [r["doc_key"] for r in records]
    assert len(keys) == len(set(keys)), "doc_key 有重复，检查章节号"
    print("doc_key 唯一性校验通过")


if __name__ == "__main__":
    main()
