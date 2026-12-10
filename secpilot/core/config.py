"""SecPilot 统一配置入口。

所有可变配置一律走 .env / 环境变量，代码里不再出现任何 IP、base_url、密钥、
集合名或绝对路径。字段名与 .env.example 一一对应（大小写不敏感）。
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import AliasChoices, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent
COLLECTION_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,254}$")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ------------------------------------------------------------------ 应用
    app_name: str = "SecPilot"
    app_version: str = "0.2.0"
    app_env: Literal["dev", "test", "prod"] = "dev"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    # 默认 "*"：Electron 渲染进程跑在 file:// 下（origin 为 null），不在白名单里
    # 会被 CORS 拦掉；主进程另有 CORS shim 兜底。生产部署请改成具体域名。
    cors_origins: str = "*"

    # ------------------------------------------------------------------ 路径
    data_dir: Path = BASE_DIR / "data"
    log_level: Literal["TRACE", "DEBUG", "INFO", "SUCCESS", "WARNING", "ERROR"] = "INFO"

    # ------------------------------------------------------------------ Milvus
    milvus_uri: str = "http://localhost:19530"
    milvus_token: SecretStr | None = None
    milvus_db_name: str = ""
    milvus_timeout: float = 10.0
    milvus_consistency_level: Literal["Strong", "Session", "Bounded", "Eventually"] = "Strong"
    collection_name: str = "secpilot_docs"
    dense_dim: int = 512
    hnsw_m: int = 16
    hnsw_ef_construction: int = 64
    hnsw_ef: int = 64
    bm25_k1: float = 1.2
    bm25_b: float = 0.75
    milvus_batch_size: int = 64

    # --------------------------------------------------------------- Embedding
    embedding_backend: Literal["local", "openai"] = "local"
    embedding_model: str = "BAAI/bge-small-zh-v1.5"
    embedding_device: str = "cpu"
    embedding_normalize: bool = True
    embedding_batch_size: int = 32
    embedding_api_base: str = ""
    embedding_api_key: SecretStr | None = None

    # ------------------------------------------------------------------- LLM
    llm_model: str = "gpt-4o-mini"
    llm_base_url: str = ""
    llm_api_key: SecretStr | None = None
    llm_temperature: float = 0.0
    # SDK connect/read 超时。opencode 推理模型经中转延迟波动大，复杂题单次生成
    # 可能 >60s；放宽到 120s 让慢生成在节点级硬超时（llm_node_deadline）内完成，
    # 避免读超时×重试全失败而降级。快调用不受影响。
    # 实测延迟由**解码**主导：wall_s ≈ 12.7 + 0.0675 × 答案字数（R²=0.60），
    # 固定开销（检索+agent决策+prefill）仅 12.7s，答案每多 1000 字 +67s。
    # 当前模型便宜但吐字慢，故把超时放宽到 300s 级，避免长答案被硬超时降级。
    llm_timeout: float = 280.0
    llm_max_retries: int = 2
    # 推理模型的思考强度（low/high/max）。RAG 事实抽取只需忠实复述上下文，
    # low 可大幅降低延迟与输出 token；仅对支持 reasoning 的端点（opencode）下发。
    llm_reasoning_effort: str = "low"
    # 节点级硬超时：SDK 的 read timeout 在流式响应下会被逐 chunk 重置而失效，
    # 需要一层总时长上限兜底，否则上游偶发挂住会让整条请求永久阻塞。
    # 150s < 前端 180s 耐心：中转卡住时尽快降级返回摘录，而非静默挂到前端判卡死。
    # 正常生成 P95≈101s 仍在此上限内，不误伤慢题。
    llm_node_deadline: float = 150.0

    # --------------------------------------------------------- 上下文预算
    # 定位是**护栏**不是配额：正常题不该触顶，触顶即病态输入。
    # 实测（eval/probes/probe_sweep.py）：攻击链 7 题共 7 篇/题，全量保留最多
    # 4445 token；语料主体是英文，换算比 3.80 字符/token（不是 1.5）。
    # 6000 字符 ≈ 1500 token，导致 21 个判分点里 8 个因「整篇跳过」丢失；
    # 抬到 12000 即 21/21，16000 留冗余且在这些题上不再增加任何内容。
    context_max_chars: int = 16000
    # 单篇防洪上限：实测 1600 未砍掉任何判分点（末尾字段前置已覆盖），
    # 放宽到 6000 只让上下文涨 40% 而判分点零增长，故保持 1600。
    context_doc_max_chars: int = 1600
    # 触顶时的单篇保底：保证任何一篇都不会「一个字都没进」，
    # 来源标签与末尾结构化字段仍在，引用白名单与 prompt 呈现保持一致。
    context_doc_floor_chars: int = 400
    # 紧凑上下文（PERF-CACHE-B）：仅对 simple 参数题生效——只保留结构化关键字段
    # （CVSS/EPSS/KEV/CWE/厂商/产品/版本/缓解措施…）+ 来源标签 + 校准行，去掉冗余
    # prose 描述与参考链接，并叠加一段静态 schema 前缀。未命中 token 变少 →
    # 保事实紧凑上下文（PERF-CACHE-B v2）：默认开启。仅 simple 参数题生效——
    # 散文事实原样保留（版本区间/影响/修复版本），只去参考链接/URL 与逐字重复行，
    # 并抽出受影响版本区间作保险；叠加静态参考手册前缀把 KVCache 推向 ~85%+。
    # 复杂/推理题仍走全文。golden_set 无 URL 类判分点，去参考链接不影响准确率。
    context_compact_enabled: bool = True

    # ----------------------------------------------------------------- 检索
    retrieval_top_k: int = 4
    retrieval_score_threshold: float = 0.1
    retrieval_rrf_k: int = 100
    retrieval_filter_category: str = "content"

    # ------------------------------------------------------------- 图执行/会话
    checkpointer_backend: Literal["memory", "sqlite"] = "sqlite"
    recursion_limit: int = 25
    max_citations: int = 5

    # --------------------------------------------------------- 精排 / 评分
    rerank_enabled: bool = True
    rerank_model: str = "BAAI/bge-reranker-v2-m3"
    rerank_device: str = "cpu"
    rerank_batch_size: int = 16
    rerank_max_length: int = 512
    # bge-reranker 输出原始 logits，0.0 约等于「弱相关」分界
    rerank_threshold: float = 0.0
    rerank_top_k: int = 4

    # ------------------------------------------------------------- 引用校验
    # 严格模式：答案里的 CVE/CWE/CAPEC/T 编号必须能在语料 ID 索引中查到
    citation_strict: bool = True
    max_hallucination_retries: int = 2
    # 为空时自动使用 EXPORT_DIR 下的 JSONL 建 ID 索引
    id_registry_path: str = ""
    # ID 索引缓存文件；为空时默认写到索引目录下的 .id_index.json
    # （按各 JSONL 的 size+mtime 失效，命中缓存可把 27s 的全量解析降到 ~1s）
    id_registry_cache: str = ""

    # --------------------------------------------------------- Agentic 模式
    agentic_max_rounds: int = 3
    agentic_top_k: int = 5
    agentic_max_tools_per_round: int = 4

    # ----------------------------------------------------------------- 联网
    web_search_enabled: bool = True
    web_search_max_results: int = 2
    tavily_api_key: SecretStr | None = None

    # ----------------------------------------------------------------- 文档
    upload_max_mb: int = 20
    upload_allowed_extensions: str = ".md,.markdown,.json,.txt"
    chunk_semantic_enabled: bool = True
    chunk_semantic_threshold: int = 5000
    chunk_semantic_percentile: int = 95
    chunk_overlap: int = 200
    max_text_chars: int = 8000

    # ----------------------------------------------------------------- 同步
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: SecretStr | None = None
    # 默认 0.0：CPE 区间匹配需要完整语料，CVSS 过滤会把「无 CVSS」的
    # 老 CVE / 拒收记录一起丢掉，导致 Flask/PyYAML 这类老漏洞漏检。
    # 无 CVSS 的记录保留 cvss_score=None（nullable），不写 0.0 冒充真实分数。
    nvd_cvss_min: float = 0.0
    nvd_years_back: int = 3
    nvd_rate_limit_seconds: float = 6.0
    nvd_page_size: int = 2000
    nvd_min_sync_interval_minutes: int = 120
    kev_url: str = (
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
        "known_exploited_vulnerabilities.json"
    )
    epss_url: str = "https://epss.cyentia.com/epss_scores-current.csv.gz"
    attack_url: str = (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
        "enterprise-attack/enterprise-attack.json"
    )
    cwe_url: str = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
    capec_url: str = "https://capec.mitre.org/data/xml/capec_latest.xml"
    http_timeout: float = 60.0
    http_retries: int = 3
    cache_ttl_hours: int = 24
    sync_batch_size: int = 64
    sync_row_batch_size: int = 1000

    # --------------------------------------------------------------- 优先级
    priority_weight_cvss: float = 0.3
    priority_weight_epss: float = 0.4
    priority_weight_kev: float = 0.3
    prioritize_scan_limit: int = 2000

    # ------------------------------------------------------------------- MCP
    # 检索层统一到 secpilot-rag-core：主项目只做 MCP 客户端，不再启动自己的服务
    mcp_url: str = "http://127.0.0.1:8765/mcp"
    mcp_timeout: float = 30.0
    # ------------------------------------------------------- RAG 部署模式
    # remote：连接外部 rag-core（现状，WSL/docker Milvus 或用户自建服务）。
    # embedded：本机自动拉起 rag-core 子进程，后端为 Milvus Lite 本地库，
    # 新用户零配置；rag_core_root 指向 secpilot-rag-core 仓库/打包目录。
    rag_mode: Literal["remote", "embedded"] = "remote"
    rag_core_root: str = ""
    rag_core_python: str = ""  # 留空 = <root>/.venv 下的解释器
    rag_embedded_milvus_uri: str = ""  # 留空 = LOCALAPPDATA/secpilot-rag/milvus.db
    rag_embedded_milvus_uri_bgem3: str = ""  # 留空 = LOCALAPPDATA/secpilot-rag/milvus_bgem3.db
    rag_embedding: Literal["dashscope", "bge-m3"] = "dashscope"
    rag_core_startup_timeout: float = 240.0
    # 仅用于文档/脚本中引用 rag-core 的启动参数，主项目不再监听这些端口
    mcp_server_name: str = "secpilot-retrieval"
    mcp_host: str = "127.0.0.1"
    mcp_port: int = 8765
    mcp_path: str = "/mcp"

    # ------------------------------------------------------------- 语料导出
    # 设置后 sync_* 只导出 JSONL，不写 Milvus（数据写入唯一入口是 rag-core）
    export_dir: str = Field(
        default="",
        validation_alias=AliasChoices("SECPILOT_EXPORT_DIR", "EXPORT_DIR"),
    )

    # ------------------------------------------------------------- validators
    @field_validator("collection_name")
    @classmethod
    def _check_collection_name(cls, value: str) -> str:
        if not COLLECTION_NAME_PATTERN.match(value):
            raise ValueError("COLLECTION_NAME 只能包含字母、数字、下划线，且不能以数字开头")
        return value

    @field_validator("dense_dim", "retrieval_top_k", "milvus_batch_size", "sync_batch_size")
    @classmethod
    def _check_positive(cls, value: int) -> int:
        if value <= 0:
            raise ValueError("该配置必须为正整数")
        return value

    @field_validator("llm_temperature")
    @classmethod
    def _check_temperature(cls, value: float) -> float:
        if not 0.0 <= value <= 2.0:
            raise ValueError("LLM_TEMPERATURE 必须在 0~2 之间")
        return value

    @field_validator("priority_weight_cvss", "priority_weight_epss", "priority_weight_kev")
    @classmethod
    def _check_weight(cls, value: float) -> float:
        if not 0.0 <= value <= 1.0:
            raise ValueError("优先级权重必须在 0~1 之间")
        return value

    @model_validator(mode="after")
    def _check_chunk_params(self) -> "Settings":
        if self.chunk_overlap >= self.max_text_chars:
            raise ValueError("CHUNK_OVERLAP 必须小于 MAX_TEXT_CHARS")
        if self.retrieval_top_k > 50:
            raise ValueError("RETRIEVAL_TOP_K 过大，请控制在 50 以内")
        weight_sum = self.priority_weight_cvss + self.priority_weight_epss + self.priority_weight_kev
        if abs(weight_sum - 1.0) > 1e-6:
            raise ValueError("优先级权重之和必须等于 1.0")
        return self

    # -------------------------------------------------------------- shortcuts
    @property
    def cors_origin_list(self) -> list[str]:
        origins = [item.strip() for item in self.cors_origins.split(",") if item.strip()]
        return origins or ["http://localhost:3000"]

    @property
    def allowed_extensions(self) -> tuple[str, ...]:
        items = [item.strip().lower() for item in self.upload_allowed_extensions.split(",") if item.strip()]
        return tuple(items) or (".md", ".json")

    @property
    def llm_api_key_value(self) -> str:
        return self.llm_api_key.get_secret_value() if self.llm_api_key else ""

    @property
    def tavily_api_key_value(self) -> str:
        return self.tavily_api_key.get_secret_value() if self.tavily_api_key else ""

    @property
    def nvd_api_key_value(self) -> str:
        return self.nvd_api_key.get_secret_value() if self.nvd_api_key else ""

    @property
    def embedding_api_key_value(self) -> str:
        if self.embedding_api_key:
            return self.embedding_api_key.get_secret_value()
        return self.llm_api_key_value

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"

    @property
    def checkpoint_dir(self) -> Path:
        return self.data_dir / "checkpoints"

    @property
    def checkpoint_db_path(self) -> Path:
        return self.data_dir / "checkpointer.db"

    @property
    def safe_milvus_uri(self) -> str:
        """日志/健康检查里使用的脱敏 URI（去掉 user:password）。"""
        parts = urlsplit(self.milvus_uri)
        if not parts.username and not parts.password:
            return self.milvus_uri
        netloc = parts.hostname or ""
        if parts.port:
            netloc = f"{netloc}:{parts.port}"
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))

    def ensure_dirs(self) -> None:
        for path in (self.data_dir, self.upload_dir, self.cache_dir, self.checkpoint_dir):
            path.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_dirs()
    return settings
