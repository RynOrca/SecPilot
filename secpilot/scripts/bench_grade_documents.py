"""P0-2 改造前后对比：串行 LLM 评分 vs 并发评分 vs Cross-Encoder 精排。

用假的评分器/精排器测量调用次数与延迟，不依赖 API Key 和模型下载。

用法：
    python -m scripts.bench_grade_documents
    python -m scripts.bench_grade_documents --docs 8 --delay-ms 120
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path
from types import SimpleNamespace

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from graph.nodes._utils import run_sync


class FakeChain:
    """模拟 LLM 评分：每次调用耗时 delay 秒。"""

    def __init__(self, delay: float) -> None:
        self.delay = delay
        self.calls = 0

    def invoke(self, payload: dict) -> SimpleNamespace:
        self.calls += 1
        time.sleep(self.delay)
        return SimpleNamespace(binary_score="yes")

    async def ainvoke(self, payload: dict) -> SimpleNamespace:
        self.calls += 1
        await asyncio.sleep(self.delay)
        return SimpleNamespace(binary_score="yes")


class FakeReranker:
    """模拟 Cross-Encoder：一次批量打分，无 LLM 调用。"""

    def __init__(self, delay: float = 0.02) -> None:
        self.delay = delay
        self.calls = 0

    def score(self, query: str, passages: list[str]) -> list[float]:
        self.calls += 1
        time.sleep(self.delay)
        return [1.0 - index * 0.05 for index in range(len(passages))]


def bench_serial(chain: FakeChain, question: str, documents: list[str]) -> float:
    started = time.perf_counter()
    for document in documents:
        chain.invoke({"question": question, "document": document})
    return time.perf_counter() - started


async def _concurrent(chain: FakeChain, question: str, documents: list[str]) -> None:
    await asyncio.gather(
        *(chain.ainvoke({"question": question, "document": document}) for document in documents)
    )


def bench_concurrent(chain: FakeChain, question: str, documents: list[str]) -> float:
    started = time.perf_counter()
    run_sync(lambda: _concurrent(chain, question, documents))
    return time.perf_counter() - started


def bench_rerank(reranker: FakeReranker, question: str, documents: list[str]) -> float:
    started = time.perf_counter()
    reranker.score(question, documents)
    return time.perf_counter() - started


def main() -> None:
    parser = argparse.ArgumentParser(description="grade_documents 延迟对比")
    parser.add_argument("--docs", type=int, default=4, help="候选文档数（默认 4，与 RETRIEVAL_TOP_K 一致）")
    parser.add_argument("--delay-ms", type=float, default=100.0, help="模拟单次 LLM 评分延迟")
    parser.add_argument(
        "--real-reranker",
        action="store_true",
        help="额外用真实 bge-reranker-v2-m3 测一次（需 sentence-transformers）",
    )
    args = parser.parse_args()

    documents = [f"候选文档 {index}" for index in range(args.docs)]
    question = "CVE-2024-3094 影响哪些版本？"
    delay = args.delay_ms / 1000

    serial_chain = FakeChain(delay)
    serial_seconds = bench_serial(serial_chain, question, documents)

    concurrent_chain = FakeChain(delay)
    concurrent_seconds = bench_concurrent(concurrent_chain, question, documents)

    reranker = FakeReranker()
    rerank_seconds = bench_rerank(reranker, question, documents)

    rows = [
        ("模式", "LLM 调用", "总延迟", "平均/文档", "相对串行"),
        (
            "串行 LLM（旧）",
            str(serial_chain.calls),
            f"{serial_seconds * 1000:.0f} ms",
            f"{serial_seconds / len(documents) * 1000:.0f} ms",
            "1.00x",
        ),
        (
            "并发 LLM（降级）",
            str(concurrent_chain.calls),
            f"{concurrent_seconds * 1000:.0f} ms",
            f"{concurrent_seconds / len(documents) * 1000:.0f} ms",
            f"{serial_seconds / concurrent_seconds:.2f}x",
        ),
        (
            "Cross-Encoder（主路径）",
            "0",
            f"{rerank_seconds * 1000:.0f} ms",
            f"{rerank_seconds / len(documents) * 1000:.0f} ms",
            f"{serial_seconds / rerank_seconds:.2f}x",
        ),
    ]

    widths = [max(len(str(row[index])) for row in rows) for index in range(len(rows[0]))]
    for row in rows:
        print("  ".join(str(cell).ljust(widths[index]) for index, cell in enumerate(row)))

    if args.real_reranker:
        from core.reranker import get_reranker

        reranker_model = get_reranker()
        if reranker_model is None:
            raise SystemExit("精排不可用：pip install sentence-transformers 或设置 RERANK_ENABLED=true")
        texts = [
            f"CVE-2024-3094 影响 xz 5.6.0/5.6.1，CVSS 10.0（候选 {index}）"
            for index in range(args.docs)
        ]
        reranker_model.score("warmup", texts[:1])  # 预热，排除模型加载耗时
        started = time.perf_counter()
        scores = reranker_model.score(question, texts)
        real_seconds = time.perf_counter() - started
        print(
            f"\n真实精排（{reranker_model.model_name}，{args.docs} 篇）："
            f"{real_seconds * 1000:.0f} ms，LLM 调用 0 次"
        )
        print("scores:", [round(value, 3) for value in scores])

    print(
        f"\n结论：{len(documents)} 篇候选时，串行 {serial_chain.calls} 次 LLM 调用；"
        f"并发同为 {concurrent_chain.calls} 次但延迟降到 {concurrent_seconds * 1000:.0f} ms；"
        f"精排 0 次 LLM 调用，延迟 {rerank_seconds * 1000:.0f} ms。"
    )


if __name__ == "__main__":
    main()
