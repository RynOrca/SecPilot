"""本地 Cross-Encoder 精排（bge-reranker-v2-m3）。

作为 `grade_documents` 的主路径：一次批量打分替代 k 次串行 LLM 相关性判断。
模型/依赖不可用时返回 None，由调用方降级到并发 LLM 评分。
"""

from __future__ import annotations

from functools import lru_cache
from typing import Sequence

from core.config import get_settings
from utils.log_utils import log


class CrossEncoderReranker:
    def __init__(
        self,
        model_name: str,
        device: str,
        batch_size: int,
        max_length: int,
    ) -> None:
        self.model_name = model_name
        self.device = device
        self.batch_size = batch_size
        self.max_length = max_length
        self._model = None

    def _ensure_model(self):
        if self._model is None:
            from sentence_transformers import CrossEncoder

            log.info(
                "加载 Cross-Encoder: model={} device={} max_length={}",
                self.model_name,
                self.device,
                self.max_length,
            )
            self._model = CrossEncoder(
                self.model_name,
                device=self.device,
                max_length=self.max_length,
            )
        return self._model

    def score(self, query: str, passages: Sequence[str]) -> list[float]:
        """返回每个 passage 与 query 的相关性分数（原始 logits）。"""
        texts = [text for text in passages]
        if not texts:
            return []
        model = self._ensure_model()
        pairs = [(query, text) for text in texts]
        values = model.predict(
            pairs,
            batch_size=self.batch_size,
            show_progress_bar=False,
        )
        return [float(value) for value in values]


@lru_cache(maxsize=1)
def get_reranker() -> CrossEncoderReranker | None:
    settings = get_settings()
    if not settings.rerank_enabled:
        log.info("精排已关闭（RERANK_ENABLED=false），grade_documents 走 LLM 评分")
        return None
    try:
        import sentence_transformers  # noqa: F401
    except ImportError:
        log.warning("未安装 sentence-transformers，精排不可用，降级为并发 LLM 评分")
        return None
    return CrossEncoderReranker(
        model_name=settings.rerank_model,
        device=settings.rerank_device,
        batch_size=settings.rerank_batch_size,
        max_length=settings.rerank_max_length,
    )


