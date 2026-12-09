"""统一 Embedding 入口。

全项目（切分、入库、检索、MCP 工具）只允许从这里拿 embedding 实例，
避免原项目「切分用云端 OpenAI、检索用本地 bge」的向量空间不一致问题（B5）。
"""

from __future__ import annotations

from functools import lru_cache

from langchain_core.embeddings import Embeddings

from core.config import get_settings
from utils.log_utils import log


@lru_cache(maxsize=1)
def get_embeddings() -> Embeddings:
    settings = get_settings()

    if settings.embedding_backend == "local":
        from langchain_huggingface import HuggingFaceEmbeddings

        log.info(
            "Embedding: local model={} device={} normalize={}",
            settings.embedding_model,
            settings.embedding_device,
            settings.embedding_normalize,
        )
        return HuggingFaceEmbeddings(
            model_name=settings.embedding_model,
            model_kwargs={"device": settings.embedding_device},
            encode_kwargs={"normalize_embeddings": settings.embedding_normalize},
            cache_folder=str(settings.cache_dir / "huggingface"),
        )

    if settings.embedding_backend == "openai":
        from langchain_openai import OpenAIEmbeddings

        api_key = settings.embedding_api_key_value
        if not api_key:
            raise RuntimeError("EMBEDDING_BACKEND=openai 时必须配置 EMBEDDING_API_KEY 或 LLM_API_KEY")
        log.info("Embedding: openai model={} base_url={}", settings.embedding_model, settings.embedding_api_base or "-")
        kwargs = {
            "model": settings.embedding_model,
            "api_key": api_key,
            "chunk_size": settings.embedding_batch_size,
        }
        if settings.embedding_api_base:
            kwargs["base_url"] = settings.embedding_api_base
        return OpenAIEmbeddings(**kwargs)

    raise ValueError(f"不支持的 EMBEDDING_BACKEND: {settings.embedding_backend}")




