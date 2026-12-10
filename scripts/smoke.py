#!/usr/bin/env python3
"""SecPilot 离线 smoke：小语料、图编译、引用校验；可选检查本地服务端口。"""

from __future__ import annotations

import argparse
import importlib
import json
import socket
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SECPILOT = ROOT / "secpilot"
if str(SECPILOT) not in sys.path:
    sys.path.insert(0, str(SECPILOT))

from langchain_core.documents import Document  # noqa: E402
from langgraph.checkpoint.memory import MemorySaver  # noqa: E402

citations = importlib.import_module("graph.nodes.validate_citations")
from graph.workflow import build_graph  # noqa: E402

CORPUS = ROOT / "data" / "smoke_corpus" / "nvd.jsonl"


def load_corpus() -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in CORPUS.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not 150 <= len(rows) <= 250:
        raise AssertionError(f"小语料数量异常：{len(rows)}（预期 150~250）")
    ids: set[str] = set()
    for row in rows:
        metadata = row.get("metadata") or {}
        identifier = str(metadata.get("cve_id") or "")
        if not identifier or identifier in ids:
            raise AssertionError(f"缺失或重复 cve_id：{identifier!r}")
        ids.add(identifier)
        for field in (
            "cvss_score",
            "published_date",
            "last_modified",
            "last_modified_ts",
            "synced_at",
            "synced_ts",
        ):
            if field not in metadata:
                raise AssertionError(f"{identifier} 缺少字段 {field}")
    return rows


def check_graph() -> None:
    graph = build_graph(MemorySaver())
    if graph is None:
        raise AssertionError("图编译返回空")


def check_citation(rows: list[dict[str, Any]]) -> str:
    row = rows[0]
    metadata = row["metadata"]
    identifier = str(metadata["cve_id"])
    score = metadata["cvss_score"]
    document = Document(page_content=row["page_content"], metadata=metadata)
    registry = SimpleNamespace(
        available=True,
        exists=lambda candidate: candidate.upper() == identifier.upper(),
    )
    original = citations.get_registry
    citations.get_registry = lambda: registry
    try:
        result = citations.validate_citations(
            {
                "generation": f"{identifier} 的 CVSS 评分为 {score} [来源: {identifier}]",
                "sources": [{"identifier": identifier, "source_type": "nvd"}],
                "documents": [document],
                "route": "vuln_lookup",
            }
        )
    finally:
        citations.get_registry = original
    if not result.get("citation_valid"):
        raise AssertionError(f"引用 smoke 失败：{result}")
    return identifier


def check_live() -> None:
    for host, port in (("127.0.0.1", 8000), ("127.0.0.1", 8765)):
        try:
            with socket.create_connection((host, port), timeout=2):
                print(f"[OK] {host}:{port}")
        except OSError as exc:
            raise AssertionError(f"服务未启动：{host}:{port}（{exc}）") from exc


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", help="额外检查 8000/8765 端口")
    args = parser.parse_args()

    rows = load_corpus()
    print(f"[OK] corpus: {len(rows)} rows")
    check_graph()
    print("[OK] graph: compiled")
    identifier = check_citation(rows)
    print(f"[OK] citation: {identifier}")
    if args.live:
        check_live()
    print("SMOKE PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
