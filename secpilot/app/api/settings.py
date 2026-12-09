"""配置读写接口。

设置页按分组展示可配项，写入 ``secpilot/.env``。密钥类字段只写不读：
GET 返回掩码，PUT 传回掩码或空串时跳过，不会把明文回传给前端。

注意：多数模块在 import 期就取了 ``get_settings()`` 单例，改完 .env 后
只有重启主项目 API 才完全生效；接口会在响应里标出 ``restart_required``。
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from core.config import BASE_DIR, get_settings

router = APIRouter(prefix="/settings", tags=["settings"])

ENV_PATH = BASE_DIR / ".env"
MASK = "••••••••"

# --------------------------------------------------------------------- 分组定义
# type: text | number | bool | select | secret
# restart: 该项改动是否必须重启后端才生效（几乎全部为 True）
SCHEMA: list[dict[str, Any]] = [
    {
        "key": "model",
        "label": "模型",
        "desc": "生成层使用的大模型。改动后需重启后端。",
        "fields": [
            {"key": "LLM_MODEL", "label": "模型 ID", "type": "text",
             "hint": "如 gpt-4o-mini、qwen-plus、deepseek-chat"},
            {"key": "LLM_BASE_URL", "label": "Base URL", "type": "text",
             "hint": "OpenAI 兼容端点，如 https://api.openai.com/v1"},
            {"key": "LLM_API_KEY", "label": "API Key", "type": "secret"},
            {"key": "LLM_TEMPERATURE", "label": "温度", "type": "number",
             "min": 0, "max": 2, "step": 0.1, "hint": "0 最稳定，RAG 事实抽取建议 0"},
            {"key": "LLM_TIMEOUT", "label": "单次调用超时（秒）", "type": "number", "min": 1},
            {"key": "LLM_MAX_RETRIES", "label": "失败重试次数", "type": "number", "min": 0},
            {"key": "LLM_REASONING_EFFORT", "label": "推理强度", "type": "select",
             "options": ["low", "high", "max"],
             "hint": "仅对支持 reasoning 的端点下发；low 更快"},
            {"key": "LLM_NODE_DEADLINE", "label": "节点硬超时（秒）", "type": "number", "min": 1,
             "hint": "流式响应下 SDK 超时会被逐 chunk 重置，靠这一层兜底"},
        ],
    },
    {
        "key": "embedding",
        "label": "嵌入模型",
        "desc": "向量化用的 embedding 模型。改模型必须重建集合（维度会变）。",
        "fields": [
            {"key": "EMBEDDING_BACKEND", "label": "后端", "type": "select",
             "options": ["local", "openai"]},
            {"key": "EMBEDDING_MODEL", "label": "模型", "type": "text",
             "hint": "本地如 BAAI/bge-small-zh-v1.5；远程填模型 ID"},
            {"key": "EMBEDDING_DEVICE", "label": "设备", "type": "text", "hint": "cpu / cuda"},
            {"key": "EMBEDDING_API_BASE", "label": "远程 Base URL", "type": "text",
             "hint": "backend=openai 时生效"},
            {"key": "EMBEDDING_API_KEY", "label": "远程 API Key", "type": "secret",
             "hint": "留空则复用 LLM_API_KEY"},
            {"key": "EMBEDDING_BATCH_SIZE", "label": "批大小", "type": "number", "min": 1},
            {"key": "EMBEDDING_NORMALIZE", "label": "归一化", "type": "bool"},
        ],
    },
    {
        "key": "rag",
        "label": "RAG 检索",
        "desc": "向量库、召回与精排参数。调参后建议跑一次检索层评测。",
        "fields": [
            {"key": "MILVUS_URI", "label": "Milvus 地址", "type": "text",
             "hint": "如 http://localhost:19530"},
            {"key": "MILVUS_TOKEN", "label": "Milvus Token", "type": "secret"},
            {"key": "COLLECTION_NAME", "label": "集合名", "type": "text",
             "hint": "只能字母数字下划线，且不以数字开头"},
            {"key": "DENSE_DIM", "label": "向量维度", "type": "number", "min": 1,
             "hint": "bge-small-zh-v1.5 为 512"},
            {"key": "RETRIEVAL_TOP_K", "label": "召回 TopK", "type": "number", "min": 1, "max": 50},
            {"key": "RETRIEVAL_SCORE_THRESHOLD", "label": "召回分数阈值", "type": "number",
             "min": 0, "max": 1, "step": 0.01},
            {"key": "RETRIEVAL_RRF_K", "label": "RRF 融合常数", "type": "number", "min": 1,
             "hint": "混合检索排序融合用，常规 60~100"},
            {"key": "RERANK_ENABLED", "label": "启用精排", "type": "bool"},
            {"key": "RERANK_MODEL", "label": "精排模型", "type": "text",
             "hint": "BAAI/bge-reranker-v2-m3"},
            {"key": "RERANK_TOP_K", "label": "精排保留数", "type": "number", "min": 1},
            {"key": "RERANK_THRESHOLD", "label": "精排阈值", "type": "number",
             "hint": "bge-reranker 输出 logits，0.0 约等于弱相关分界"},
            {"key": "MAX_CITATIONS", "label": "最大引用数", "type": "number", "min": 1},
            {"key": "CITATION_STRICT", "label": "严格引用校验", "type": "bool",
             "hint": "开启后答案里的编号必须能在语料里查到，编造会被拦下"},
            {"key": "AGENTIC_MAX_ROUNDS", "label": "Agentic 最大轮数", "type": "number", "min": 1},
            {"key": "AGENTIC_TOP_K", "label": "Agentic 每轮 TopK", "type": "number", "min": 1},
            {"key": "AGENTIC_MAX_TOOLS_PER_ROUND", "label": "每轮最多工具数", "type": "number", "min": 1},
        ],
    },
    {
        "key": "mcp",
        "label": "MCP",
        "desc": "检索层统一走 secpilot-rag-core 的 MCP 服务。",
        "fields": [
            {"key": "MCP_URL", "label": "MCP 地址", "type": "text",
             "hint": "默认 http://127.0.0.1:8765/mcp"},
            {"key": "MCP_TIMEOUT", "label": "超时（秒）", "type": "number", "min": 1},
            {"key": "MCP_HOST", "label": "主机", "type": "text"},
            {"key": "MCP_PORT", "label": "端口", "type": "number", "min": 1},
            {"key": "MCP_PATH", "label": "路径", "type": "text"},
            {"key": "MCP_SERVER_NAME", "label": "服务名", "type": "text"},
        ],
    },
    {
        "key": "sync",
        "label": "数据同步",
        "desc": "CVE / KEV / EPSS 等语料的拉取与增量更新参数。",
        "fields": [
            {"key": "SECPILOT_EXPORT_DIR", "label": "语料导出目录", "type": "text",
             "hint": "sync_* 只导出 JSONL 到这里；CPE 索引也从这里的 nvd.jsonl 构建"},
            {"key": "NVD_BASE_URL", "label": "NVD API 地址", "type": "text"},
            {"key": "NVD_API_KEY", "label": "NVD API Key", "type": "secret",
             "hint": "有 Key 限流 50 次/30 秒，无 Key 只有 5 次/30 秒"},
            {"key": "NVD_CVSS_MIN", "label": "入库最低 CVSS", "type": "number",
             "min": 0, "max": 10, "step": 0.1, "hint": "低于该分值的 CVE 不入库"},
            {"key": "NVD_YEARS_BACK", "label": "全量回溯年数", "type": "number", "min": 1},
            {"key": "NVD_RATE_LIMIT_SECONDS", "label": "限流窗口（秒）", "type": "number", "min": 0},
            {"key": "NVD_PAGE_SIZE", "label": "分页大小", "type": "number", "min": 1, "max": 2000},
            {"key": "NVD_MIN_SYNC_INTERVAL_MINUTES", "label": "最小同步间隔（分钟）", "type": "number",
             "min": 1, "hint": "官方建议增量最多每 2 小时一次"},
            {"key": "KEV_URL", "label": "KEV 数据源", "type": "text"},
            {"key": "EPSS_URL", "label": "EPSS 数据源", "type": "text"},
            {"key": "ATTACK_URL", "label": "ATT&CK 数据源", "type": "text"},
            {"key": "CWE_URL", "label": "CWE 数据源", "type": "text"},
            {"key": "CAPEC_URL", "label": "CAPEC 数据源", "type": "text"},
            {"key": "HTTP_TIMEOUT", "label": "HTTP 超时（秒）", "type": "number", "min": 1},
            {"key": "HTTP_RETRIES", "label": "HTTP 重试次数", "type": "number", "min": 0},
        ],
    },
    {
        "key": "web",
        "label": "联网搜索",
        "desc": "知识库答不上时是否允许联网补充。",
        "fields": [
            {"key": "WEB_SEARCH_ENABLED", "label": "启用联网", "type": "bool"},
            {"key": "WEB_SEARCH_MAX_RESULTS", "label": "最多结果数", "type": "number", "min": 1},
            {"key": "TAVILY_API_KEY", "label": "Tavily API Key", "type": "secret"},
        ],
    },
    {
        "key": "app",
        "label": "应用",
        "desc": "服务与日志的基础配置。",
        "fields": [
            {"key": "APP_ENV", "label": "运行环境", "type": "select",
             "options": ["dev", "test", "prod"]},
            {"key": "API_HOST", "label": "监听地址", "type": "text"},
            {"key": "API_PORT", "label": "监听端口", "type": "number", "min": 1, "max": 65535},
            {"key": "LOG_LEVEL", "label": "日志级别", "type": "select",
             "options": ["TRACE", "DEBUG", "INFO", "SUCCESS", "WARNING", "ERROR"]},
            {"key": "CORS_ORIGINS", "label": "允许的跨域来源", "type": "text",
             "hint": "逗号分隔；Electron 端已由主进程补放行头"},
        ],
    },
]

# env 名 -> Settings 字段名（pydantic-settings 默认字段名大写；export_dir 有别名）
_FIELD_BY_ENV: dict[str, str] = {}
for _group in SCHEMA:
    for _f in _group["fields"]:
        _FIELD_BY_ENV[_f["key"]] = _f["key"].lower()

_FIELD_BY_ENV["SECPILOT_EXPORT_DIR"] = "export_dir"

_SECRET_FIELDS = {
    f["key"] for g in SCHEMA for f in g["fields"] if f["type"] == "secret"
}

_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=")


# --------------------------------------------------------------------- 工具
def _read_env_lines() -> list[str]:
    if not ENV_PATH.exists():
        return []
    return ENV_PATH.read_text(encoding="utf-8").splitlines()


def _current_value(env_key: str, settings: Any) -> Any:
    attr = _FIELD_BY_ENV.get(env_key)
    if not attr or not hasattr(settings, attr):
        return ""
    raw = getattr(settings, attr)
    if hasattr(raw, "get_secret_value"):
        raw = raw.get_secret_value()
    if raw is None:
        return ""
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return raw
    if isinstance(raw, Path):
        return str(raw)
    return str(raw)


def _write_env(updates: dict[str, str]) -> list[str]:
    """把 updates 写进 .env：已存在的键原地替换，不存在的追加到末尾。

    返回实际被改动的键名列表。
    """
    lines = _read_env_lines()
    remaining = dict(updates)
    changed: list[str] = []

    for i, line in enumerate(lines):
        m = _LINE_RE.match(line)
        if not m:
            continue
        key = m.group(1)
        if key in remaining:
            lines[i] = f"{key}={remaining.pop(key)}"
            changed.append(key)

    if remaining:
        if lines and lines[-1].strip():
            lines.append("")
        for key, value in remaining.items():
            lines.append(f"{key}={value}")
            changed.append(key)

    ENV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return changed


# --------------------------------------------------------------------- 模型
class ValuesUpdate(BaseModel):
    values: dict[str, str]




# --------------------------------------------------------------------- 端点
@router.get("/schema")
async def get_schema() -> dict[str, Any]:
    """返回设置页的分组结构（不含任何当前值）。"""
    return {"groups": SCHEMA, "env_path": str(ENV_PATH)}


@router.get("/values")
async def get_values() -> dict[str, Any]:
    """返回各字段当前值；密钥只给掩码。"""
    settings = get_settings()
    out: dict[str, Any] = {}
    for group in SCHEMA:
        for f in group["fields"]:
            key = f["key"]
            raw = _current_value(key, settings)
            if f["type"] == "secret":
                has = bool(str(raw))
                out[key] = {
                    "value": "",
                    "has_value": has,
                    "masked": MASK if has else "",
                }
            else:
                out[key] = {"value": raw, "has_value": bool(str(raw)), "masked": ""}
    return {"values": out, "env_path": str(ENV_PATH), "env_exists": ENV_PATH.exists()}


@router.put("/values")
async def put_values(payload: ValuesUpdate) -> dict[str, Any]:
    """写入 .env。密钥字段传空串或掩码时跳过（不覆盖已有值）。"""
    known = {f["key"] for g in SCHEMA for f in g["fields"]}
    unknown = sorted(set(payload.values) - known)
    if unknown:
        raise HTTPException(status_code=400, detail=f"未知配置项：{', '.join(unknown)}")

    to_write: dict[str, str] = {}
    skipped: list[str] = []
    for key, value in payload.values.items():
        text = str(value).strip()
        if key in _SECRET_FIELDS and (not text or text == MASK):
            skipped.append(key)
            continue
        to_write[key] = text

    if not to_write:
        return {"updated": [], "skipped": skipped, "restart_required": False,
                "env_path": str(ENV_PATH)}

    changed = _write_env(to_write)
    # 清缓存，让后续请求读到新值；但 import 期已取单例的模块仍需重启才生效
    get_settings.cache_clear()
    return {
        "updated": changed,
        "skipped": skipped,
        "restart_required": True,
        "env_path": str(ENV_PATH),
        "note": "已写入 .env。多数模块在启动时缓存了配置，重启主项目 API 后完全生效。",
    }


@router.post("/reveal")
async def reveal(payload: ValuesUpdate) -> dict[str, Any]:
    """按需取回单个密钥明文（设置页的「显示」按钮）。"""
    key = next(iter(payload.values), "")
    if key not in _SECRET_FIELDS:
        raise HTTPException(status_code=400, detail="该字段不是密钥")
    settings = get_settings()
    return {"key": key, "value": str(_current_value(key, settings) or "")}
