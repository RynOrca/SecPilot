"""SecPilot FastAPI 入口。

启动：uvicorn app.main:app --host 127.0.0.1 --port 8000
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.concurrency import run_in_threadpool

from app.api import assets, chat, ingest, sessions, settings as settings_api, sync
from app.schemas import HealthResponse
from core.compat import patch_aiosqlite_is_alive
from core.config import Settings, get_settings
from core.vectorstore import get_store
from graph.workflow import build_graph, invocation_config
from utils.log_utils import log


def _warm_reranker() -> None:
    """后台预热 cross-encoder（PERF-2）。

    首次 ``score()`` 要加载 600MB 权重并跑 torch 的首次推理，实测 24s；不预热
    就全部砸在重启后的第一个请求上。放后台线程，不阻塞 /health 与端口就绪。
    """
    try:
        from core.reranker import get_reranker

        reranker = get_reranker()
        if reranker is None:
            return
        import time

        started = time.perf_counter()
        reranker.score("warmup query", ["warmup passage"])
        log.info("精排模型预热完成: {}ms", int((time.perf_counter() - started) * 1000))
    except Exception as exc:  # noqa: BLE001 - 预热失败不影响服务
        log.warning("精排模型预热失败（首个检索请求会变慢）: {}", exc)


async def _warmup_cache(graph) -> None:
    """启动后台预热一题，暖化 generate 的 system 前缀 KVCache。

    中转侧冷缓存时首个真实请求要全量 prefill ~3 万 token（可达数十秒甚至卡死），
    预热把系统前缀提前写进缓存，首个用户请求即可命中。预热会话用完即删，不留痕迹。
    """
    cid = "warmup-startup"
    question = "CVE-2021-44228 的 CVSS 评分是多少？"
    try:
        await graph.ainvoke(
            {"question": question, "history": [{"role": "user", "content": question}]},
            config=invocation_config(cid),
        )
        log.info("启动缓存预热完成（system 前缀已暖化）")
    except Exception as exc:  # noqa: BLE001 - 预热失败不影响服务
        log.warning("启动缓存预热失败（首个请求会冷启动）: {}", exc)
    finally:
        try:
            await graph.checkpointer.adelete_thread(cid)
        except Exception:  # noqa: BLE001
            pass


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        log.info(
            "{} v{} 启动 env={} milvus={} collection={} llm={} embedding={}",
            settings.app_name,
            settings.app_version,
            settings.app_env,
            settings.safe_milvus_uri,
            settings.collection_name,
            settings.llm_model,
            settings.embedding_model,
        )
        if not settings.llm_api_key_value:
            log.warning("未配置 LLM_API_KEY，问答接口会在调用模型时报错")
        import threading

        threading.Thread(target=_warm_reranker, name="rerank-warmup", daemon=True).start()
        rag_core = None
        if settings.rag_mode == "embedded":
            from core.rag_launcher import EmbeddedRagCore

            rag_core = EmbeddedRagCore(settings)
            threading.Thread(
                target=rag_core.start, name="rag-core-autostart", daemon=True
            ).start()
        try:
            if settings.checkpointer_backend == "memory":
                log.warning("CHECKPOINTER_BACKEND=memory，会话状态重启即丢；生产请改为 sqlite")
                application.state.graph = build_graph()
                asyncio.create_task(_warmup_cache(application.state.graph))
                yield
            else:
                # SSE 走 astream_events（async），SqliteSaver 不支持异步接口，
                # 因此 FastAPI 进程内使用 AsyncSqliteSaver（同一个 sqlite 库）。
                try:
                    from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
                except ImportError as exc:  # pragma: no cover - 依赖缺失时明确报错
                    raise RuntimeError(
                        "CHECKPOINTER_BACKEND=sqlite 需要 aiosqlite：pip install aiosqlite"
                    ) from exc

                # langgraph-checkpoint-sqlite 2.0.9 依赖 aiosqlite 的 is_alive()
                patch_aiosqlite_is_alive()

                settings.ensure_dirs()
                async with AsyncSqliteSaver.from_conn_string(
                    str(settings.checkpoint_db_path)
                ) as saver:
                    application.state.graph = build_graph(checkpointer=saver)
                    log.info("SSE Checkpointer: AsyncSqliteSaver -> {}", settings.checkpoint_db_path)
                    asyncio.create_task(_warmup_cache(application.state.graph))
                    yield
        finally:
            if rag_core is not None:
                rag_core.stop()

        log.info("{} 已停止", settings.app_name)

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="安全通告检索与应急响应 Agent",
        lifespan=lifespan,
    )

    allow_credentials = "*" not in settings.cors_origin_list
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=allow_credentials,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(chat.router)
    application.include_router(sessions.router)
    application.include_router(ingest.router)
    application.include_router(assets.router)
    application.include_router(settings_api.router)
    application.include_router(sync.router)

    @application.get("/health", response_model=HealthResponse, tags=["ops"])
    async def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            app=settings.app_name,
            version=settings.app_version,
            env=settings.app_env,
            llm_model=settings.llm_model,
            embedding_model=settings.embedding_model,
            collection=settings.collection_name,
            milvus_uri=settings.safe_milvus_uri,
        )

    @application.get("/health/storage", response_model=dict, tags=["ops"])
    async def storage_health() -> dict:
        return await run_in_threadpool(lambda: get_store().stats())

    return application


app = create_app()


if __name__ == "__main__":
    import uvicorn

    current = get_settings()
    uvicorn.run(
        "app.main:app",
        host=current.api_host,
        port=current.api_port,
        reload=current.app_env == "dev",
    )
