"""Milvus 混合检索封装。

一个集合同时承载稠密向量（HNSW/IP）与服务端 BM25 稀疏向量（jieba 分词），
查询走 langchain-milvus 的 RRF 融合检索；标量字段用于精确查询（CVE 编号、
时间区间、在野利用标记），供 MCP 工具复用。
"""

from __future__ import annotations

import threading
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Sequence

from langchain_core.documents import Document

from core.config import Settings, get_settings
from core.splitter import parse_date, severity_from_score, text_digest
from utils.log_utils import log

TEXT_MAX_LENGTH = 8192

VARCHAR_LIMITS: dict[str, int] = {
    "doc_key": 256,
    "source_type": 32,
    "title": 512,
    "section_path": 1024,
    "source": 1024,
    "filename": 256,
    "filetype": 32,
    "category": 64,
    "cve_id": 32,
    "cwe_id": 32,
    "capec_id": 32,
    "attack_technique_id": 32,
    "attack_tactic": 64,
    "severity": 16,
    "published_date": 32,
    "stix_id": 128,
    "stix_type": 64,
}

JSON_FIELDS = ("affected_products", "references", "related_ids")

# metadata 白名单：不在表里的键一律丢弃（Milvus 没有对应字段）
DEFAULT_METADATA: dict[str, Any] = {
    "doc_key": "",
    "source_type": "internal",
    "title": "",
    "section_path": "",
    "source": "",
    "filename": "",
    "filetype": "",
    "category": "content",
    "category_depth": 0,
    "chunk_index": 0,
    "char_count": 0,
    "cve_id": "",
    "cwe_id": "",
    "capec_id": "",
    "attack_technique_id": "",
    "attack_tactic": "",
    "cvss_score": 0.0,
    "severity": "",
    "published_date": "",
    "published_ts": 0,
    "epss_score": 0.0,
    "in_kev": False,
    "affected_products": [],
    "references": [],
    "related_ids": [],
    "stix_id": "",
    "stix_type": "",
}

OUTPUT_FIELDS: tuple[str, ...] = ("text", "id") + tuple(DEFAULT_METADATA.keys())

INT_FIELDS = ("category_depth", "chunk_index", "char_count", "published_ts")
FLOAT_FIELDS = ("cvss_score", "epss_score")


def _quote(value: str) -> str:
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _as_json_list(value: Any, limit: int = 50) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [item for item in value if item not in (None, "")][:limit]
    if isinstance(value, str):
        return [value] if value.strip() else []
    return [value]


def _truncate(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[:limit]


def normalize_metadata(metadata: dict[str, Any], page_content: str) -> dict[str, Any]:
    """把任意来源的 metadata 收敛成 Milvus schema 允许的键和类型。"""
    merged: dict[str, Any] = dict(DEFAULT_METADATA)
    merged.update({key: value for key, value in (metadata or {}).items() if key in DEFAULT_METADATA})

    text = (page_content or "").strip()
    if not merged["char_count"]:
        merged["char_count"] = len(text)
    if not merged["title"]:
        merged["title"] = merged["section_path"] or merged["filename"] or "未命名文档"
    if not merged["section_path"]:
        merged["section_path"] = merged["title"]
    if not merged["doc_key"]:
        merged["doc_key"] = f"{merged['source_type']}:{text_digest(text)}"

    if merged["published_date"] and not merged["published_ts"]:
        published_date, published_ts = parse_date(merged["published_date"])
        merged["published_date"], merged["published_ts"] = published_date, published_ts

    cvss = float(merged["cvss_score"] or 0.0)
    merged["cvss_score"] = max(0.0, min(cvss, 10.0))
    merged["epss_score"] = max(0.0, min(float(merged["epss_score"] or 0.0), 1.0))
    if not merged["severity"] and merged["cvss_score"] > 0:
        merged["severity"] = severity_from_score(merged["cvss_score"])
    merged["severity"] = str(merged["severity"]).upper()[:16]
    merged["in_kev"] = bool(merged["in_kev"])

    for field, limit in VARCHAR_LIMITS.items():
        merged[field] = _truncate(str(merged[field] or ""), limit)
    for field in INT_FIELDS:
        merged[field] = int(merged[field] or 0)
    for field in FLOAT_FIELDS:
        merged[field] = float(merged[field] or 0.0)
    for field in JSON_FIELDS:
        merged[field] = _as_json_list(merged[field])
    return merged


class MilvusHybridStore:
    """集合生命周期 + 写入 + 混合检索 + 标量精确查询。"""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.collection_name = self.settings.collection_name
        self._client: Any | None = None
        self._store: Any | None = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------ 连接管理
    @property
    def client(self) -> Any:
        if self._client is None:
            from pymilvus import MilvusClient

            kwargs: dict[str, Any] = {
                "uri": self.settings.milvus_uri,
                "timeout": self.settings.milvus_timeout,
            }
            if self.settings.milvus_token:
                kwargs["token"] = self.settings.milvus_token.get_secret_value()
            if self.settings.milvus_db_name:
                kwargs["db_name"] = self.settings.milvus_db_name
            self._client = MilvusClient(**kwargs)
            log.info("MilvusClient 已创建: {}", self.settings.safe_milvus_uri)
        return self._client

    @property
    def store(self) -> Any:
        """langchain-milvus 包装，负责 embedding 与 BM25 函数绑定。"""
        if self._store is None:
            with self._lock:
                if self._store is None:
                    from langchain_milvus import BM25BuiltInFunction, Milvus

                    from core.embeddings import get_embeddings

                    connection_args: dict[str, Any] = {"uri": self.settings.milvus_uri}
                    if self.settings.milvus_token:
                        connection_args["token"] = self.settings.milvus_token.get_secret_value()
                    if self.settings.milvus_db_name:
                        connection_args["db_name"] = self.settings.milvus_db_name

                    self._store = Milvus(
                        embedding_function=get_embeddings(),
                        collection_name=self.collection_name,
                        builtin_function=BM25BuiltInFunction(),
                        vector_field=["dense", "sparse"],
                        consistency_level=self.settings.milvus_consistency_level,
                        auto_id=True,
                        connection_args=connection_args,
                    )
                    log.info("LangChain Milvus 已连接: {}", self.collection_name)
        return self._store

    def has_collection(self) -> bool:
        return bool(self.client.has_collection(self.collection_name))

    def ensure_loaded(self) -> None:
        self.client.load_collection(collection_name=self.collection_name)

    # ------------------------------------------------------------ 集合定义
    def create_collection(self, recreate: bool = False) -> bool:
        """建集合。默认幂等（已存在直接返回 False），只有显式 recreate 才删。"""
        from pymilvus import DataType, Function, FunctionType, IndexType

        exists = self.has_collection()
        if exists and not recreate:
            log.info("集合已存在，跳过创建: {}", self.collection_name)
            return False
        if exists and recreate:
            log.warning("重建集合，先删除: {}", self.collection_name)
            self.client.drop_collection(collection_name=self.collection_name)

        schema = self.client.create_schema()
        schema.add_field(field_name="id", datatype=DataType.INT64, is_primary=True, auto_id=True)
        schema.add_field(
            field_name="text",
            datatype=DataType.VARCHAR,
            max_length=TEXT_MAX_LENGTH,
            enable_analyzer=True,
            analyzer_params={"tokenizer": "jieba", "filter": ["cnalphanumonly"]},
        )
        schema.add_field(field_name="dense", datatype=DataType.FLOAT_VECTOR, dim=self.settings.dense_dim)
        schema.add_field(field_name="sparse", datatype=DataType.SPARSE_FLOAT_VECTOR)

        for field, limit in VARCHAR_LIMITS.items():
            schema.add_field(field_name=field, datatype=DataType.VARCHAR, max_length=limit)
        for field in ("category_depth", "chunk_index", "char_count", "published_ts"):
            schema.add_field(field_name=field, datatype=DataType.INT64)
        for field in FLOAT_FIELDS:
            schema.add_field(field_name=field, datatype=DataType.FLOAT)
        schema.add_field(field_name="in_kev", datatype=DataType.BOOL)
        for field in JSON_FIELDS:
            schema.add_field(field_name=field, datatype=DataType.JSON)

        schema.add_function(
            Function(
                name="text_bm25_emb",
                input_field_names=["text"],
                output_field_names=["sparse"],
                function_type=FunctionType.BM25,
            )
        )

        index_params = self.client.prepare_index_params()
        index_params.add_index(
            field_name="sparse",
            index_name="sparse_inverted_index",
            index_type="SPARSE_INVERTED_INDEX",
            metric_type="BM25",
            params={
                "inverted_index_algo": "DAAT_MAXSCORE",
                "bm25_k1": self.settings.bm25_k1,
                "bm25_b": self.settings.bm25_b,
            },
        )
        index_params.add_index(
            field_name="dense",
            index_name="dense_hnsw_index",
            index_type=IndexType.HNSW,
            metric_type="IP",
            params={"M": self.settings.hnsw_m, "efConstruction": self.settings.hnsw_ef_construction},
        )
        for field in ("doc_key", "cve_id", "source_type", "published_ts"):
            index_params.add_index(field_name=field, index_name=f"{field}_inverted", index_type="INVERTED")

        self.client.create_collection(
            collection_name=self.collection_name,
            schema=schema,
            index_params=index_params,
        )
        log.info("集合创建完成: {} (dense_dim={})", self.collection_name, self.settings.dense_dim)
        return True

    def ensure_collection(self) -> None:
        if not self.has_collection():
            self.create_collection(recreate=False)
        self.ensure_loaded()

    def drop_collection(self) -> None:
        log.warning("删除集合: {}", self.collection_name)
        self.client.drop_collection(collection_name=self.collection_name)

    # ------------------------------------------------------------ 写入
    def add_documents(
        self,
        documents: Sequence[Document],
        batch_size: int | None = None,
        flush: bool = True,
    ) -> int:
        """写入文档，返回成功提交的条数。metadata 会被收敛到 schema 允许的字段。"""
        if not documents:
            return 0
        self.ensure_loaded()

        size = batch_size or self.settings.milvus_batch_size
        inserted = 0
        for start in range(0, len(documents), size):
            batch = documents[start : start + size]
            texts: list[str] = []
            metadatas: list[dict[str, Any]] = []
            for document in batch:
                text = (document.page_content or "").strip()
                if not text:
                    continue
                texts.append(_truncate(text, TEXT_MAX_LENGTH))
                metadatas.append(normalize_metadata(document.metadata, text))
            if not texts:
                continue
            self.store.add_texts(texts=texts, metadatas=metadatas)
            inserted += len(texts)
        if flush:
            self.flush()
        log.info("写入完成: {} 条 -> {}", inserted, self.collection_name)
        return inserted

    def flush(self) -> None:
        self.client.flush(collection_name=self.collection_name)

    def insert_rows(
        self,
        records: Sequence[dict[str, Any]],
        batch_size: int = 1000,
        flush: bool = True,
    ) -> int:
        """结构化记录直接入库，跳过 embedding。

        用于 EPSS 这类只靠 cve_id 标量查询、从不参与语义召回的数据源：
        密集向量写零向量，稀疏向量仍由服务端 BM25 函数根据 text 生成。
        这样 30 万行 EPSS 不需要在 CPU 上跑 30 万次 embedding。
        """
        if not records:
            return 0
        self.ensure_loaded()

        zero_dense = [0.0] * self.settings.dense_dim
        rows: list[dict[str, Any]] = []
        for record in records:
            text = str(record.get("text") or "").strip()
            if not text:
                continue
            row = normalize_metadata(record, text)
            row["text"] = _truncate(text, TEXT_MAX_LENGTH)
            row["dense"] = zero_dense
            rows.append(row)

        inserted = 0
        size = max(1, batch_size)
        for start in range(0, len(rows), size):
            self.client.insert(collection_name=self.collection_name, data=rows[start : start + size])
            inserted += len(rows[start : start + size])
        if flush:
            self.flush()
        log.info("直插完成: {} 条 -> {}（零向量，跳过 embedding）", inserted, self.collection_name)
        return inserted

    def existing_doc_keys(self, keys: Iterable[str], chunk_size: int = 200) -> set[str]:
        """幂等写入用：查出已存在的 doc_key。"""
        unique = [key for key in dict.fromkeys(keys) if key]
        found: set[str] = set()
        for start in range(0, len(unique), chunk_size):
            batch = unique[start : start + chunk_size]
            expr = "doc_key in [" + ", ".join(_quote(key) for key in batch) + "]"
            rows = self.query_rows(expr, output_fields=["doc_key"], limit=len(batch))
            found.update(str(row.get("doc_key") or "") for row in rows)
        return found

    def delete_by_expr(self, expr: str) -> int:
        result = self.client.delete(collection_name=self.collection_name, filter=expr)
        deleted = int(result.get("delete_count", 0)) if isinstance(result, dict) else 0
        log.warning("按条件删除 {} 条: {}", deleted, expr)
        return deleted

    # ------------------------------------------------------------ 检索
    def _build_expr(self, extra_expr: str | None = None) -> str | None:
        parts: list[str] = []
        if self.settings.retrieval_filter_category:
            parts.append(f"category == {_quote(self.settings.retrieval_filter_category)}")
        if extra_expr:
            parts.append(f"({extra_expr})")
        return " and ".join(parts) if parts else None

    def search_documents(
        self,
        query: str,
        top_k: int | None = None,
        extra_expr: str | None = None,
    ) -> list[Document]:
        """RRF 融合检索（dense + BM25），返回去重后的 Document。"""
        if not query or not query.strip():
            return []
        self.ensure_loaded()

        retriever = self.store.as_retriever(
            search_type="similarity",
            search_kwargs={
                "k": top_k or self.settings.retrieval_top_k,
                "score_threshold": self.settings.retrieval_score_threshold,
                "ranker_type": "rrf",
                "ranker_params": {"k": self.settings.retrieval_rrf_k},
                "expr": self._build_expr(extra_expr),
            },
        )
        hits = retriever.invoke(query.strip())

        deduped: list[Document] = []
        seen: set[str] = set()
        for document in hits:
            key = str(document.metadata.get("doc_key") or text_digest(document.page_content))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(document)
        return deduped

    # ------------------------------------------------------------ 标量查询
    def query_rows(
        self,
        expr: str,
        output_fields: Sequence[str] | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        self.ensure_loaded()
        return list(
            self.client.query(
                collection_name=self.collection_name,
                filter=expr,
                output_fields=list(output_fields or OUTPUT_FIELDS),
                limit=limit,
            )
        )

    def query_by_ids_in(
        self,
        field: str,
        values: Iterable[str],
        output_fields: Sequence[str] | None = None,
        chunk_size: int = 200,
        extra_expr: str | None = None,
    ) -> list[dict[str, Any]]:
        """按 VARCHAR 字段的 IN 条件查询，自动分片避免表达式过长。"""
        unique = [value for value in dict.fromkeys(values) if value]
        rows: list[dict[str, Any]] = []
        for start in range(0, len(unique), chunk_size):
            batch = unique[start : start + chunk_size]
            expr = f"{field} in [" + ", ".join(_quote(value) for value in batch) + "]"
            if extra_expr:
                expr = f"{expr} and ({extra_expr})"
            rows.extend(self.query_rows(expr, output_fields=output_fields, limit=len(batch) * 4))
        return rows

    def count(self) -> int:
        if not self.has_collection():
            return 0
        rows = self.client.query(
            collection_name=self.collection_name,
            filter="",
            output_fields=["count(*)"],
        )
        if not rows:
            return 0
        return int(rows[0].get("count(*)", 0))

    def stats(self) -> dict[str, Any]:
        return {
            "collection": self.collection_name,
            "exists": self.has_collection(),
            "row_count": self.count(),
            "dense_dim": self.settings.dense_dim,
            "milvus_uri": self.settings.safe_milvus_uri,
        }

    @staticmethod
    def rows_to_documents(rows: Iterable[dict[str, Any]]) -> list[Document]:
        documents: list[Document] = []
        for row in rows:
            metadata = {
                key: value
                for key, value in row.items()
                if key not in ("id", "text", "dense", "sparse")
            }
            documents.append(Document(page_content=str(row.get("text") or ""), metadata=metadata))
        return documents




@lru_cache(maxsize=1)
def get_store() -> MilvusHybridStore:
    """全项目共用一个向量库实例（API / 图节点 / MCP 工具 / 脚本）。"""
    return MilvusHybridStore()
