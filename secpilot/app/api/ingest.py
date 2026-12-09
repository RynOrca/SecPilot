"""检索层迁移后的文档接口（只读，legacy）。

写入 Milvus 的唯一入口已经收归 ``secpilot-rag-core/scripts/ingest_security_jsonl.py``。
主项目不再接收文档上传、也不再直接写 Milvus，所以这里只保留一个只读统计接口，
用于迁移期核对旧集合 ``secpilot_docs`` 与导出结果。

- 新语料：走 ``secpilot/scripts/sync_*`` + ``SECPILOT_EXPORT_DIR`` 导出 JSONL
- 入库：在 rag-core 仓库执行 ``scripts/ingest_security_jsonl.py``
"""

from __future__ import annotations

from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool

from app.schemas import CollectionStats
from core.vectorstore import get_store

router = APIRouter(prefix="/documents", tags=["legacy-documents"])


@router.get("/stats", response_model=CollectionStats, summary="旧集合只读统计（legacy）")
async def collection_stats() -> CollectionStats:
    """只读。迁移完成后本接口随 ``core/vectorstore.py`` 一起下线。"""
    stats = await run_in_threadpool(lambda: get_store().stats())
    return CollectionStats(**stats)
