# -*- coding: utf-8 -*-
"""导出器：分页复用不覆盖、全量原子替换、增量追加。"""

from __future__ import annotations

from pathlib import Path

from langchain_core.documents import Document

from scripts._sync_common import JsonlExporter, export_documents


def _doc(text: str) -> Document:
    return Document(page_content=text, metadata={"source_type": "nvd"})


def test_shared_exporter_keeps_all_pages(tmp_path: Path):
    exporter = JsonlExporter(tmp_path, append=False)
    export_documents([_doc("a")], tmp_path, exporter=exporter)
    export_documents([_doc("b")], tmp_path, exporter=exporter)
    export_documents([_doc("c")], tmp_path, exporter=exporter)

    target = tmp_path / "nvd.jsonl"
    assert not target.exists(), "commit 前不应替换目标文件"
    exporter.commit()

    lines = target.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    assert '"a"' in lines[0] and '"c"' in lines[2]
    assert not (tmp_path / "nvd.jsonl.tmp").exists()


def test_failed_full_sync_keeps_old_corpus(tmp_path: Path):
    target = tmp_path / "nvd.jsonl"
    target.write_text('{"page_content": "old"}\n', encoding="utf-8")

    exporter = JsonlExporter(tmp_path, append=False)
    export_documents([_doc("new")], tmp_path, exporter=exporter)
    exporter.close()  # 模拟同步失败：不 commit

    assert target.read_text(encoding="utf-8").strip() == '{"page_content": "old"}'
    assert not (tmp_path / "nvd.jsonl.tmp").exists()


def test_incremental_exporter_appends(tmp_path: Path):
    target = tmp_path / "nvd.jsonl"
    target.write_text('{"page_content": "old"}\n', encoding="utf-8")

    exporter = JsonlExporter(tmp_path, append=True)
    export_documents([_doc("new")], tmp_path, exporter=exporter)
    exporter.commit()

    lines = target.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert '"old"' in lines[0] and '"new"' in lines[1]


def test_one_off_export_still_replaces(tmp_path: Path):
    export_documents([_doc("a")], tmp_path)
    export_documents([_doc("b")], tmp_path)

    lines = (tmp_path / "nvd.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert '"b"' in lines[0]


def test_window_retry_deduplicates_doc_key(tmp_path: Path):
    exporter = JsonlExporter(tmp_path, append=False)
    first = {"source_type": "nvd", "doc_key": "nvd:CVE-2024-0001"}
    second = {"source_type": "nvd", "doc_key": "nvd:CVE-2024-0002"}

    assert exporter.write("first", first) is True
    assert exporter.write("first-again", first) is False  # 整窗重试重放
    assert exporter.write("second", second) is True
    exporter.commit()

    lines = (tmp_path / "nvd.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert "first-again" not in "\n".join(lines)
