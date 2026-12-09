"""rag-core 四工具的 OpenAI function schema（Agentic 模式绑定用）。

契约与 rag-core security server 保持一致；主项目不再从服务端动态拉 schema，
避免每次问答多一次握手，也保证离线可测。
"""

from __future__ import annotations

from typing import Any

MCP_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "get_cve",
            "description": (
                "按 CVE 编号精确查询漏洞档案（标量精确匹配，不走向量检索）。"
                "用户给出明确编号、或需要确认编号是否存在/影响产品/CVSS/KEV/EPSS 时调用。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "cve_id": {
                        "type": "string",
                        "description": "CVE 编号，如 CVE-2024-3094",
                        "pattern": r"^CVE-\d{4}-\d{4,7}$",
                    }
                },
                "required": ["cve_id"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_vulns",
            "description": (
                "语义检索安全知识库（稠密 + BM25 + 精排）。"
                "用于自然语言问题，或需要按 severity / 发布日期过滤的检索。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "自然语言检索问题"},
                    "severity": {
                        "type": "string",
                        "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"],
                        "description": "可选严重等级过滤",
                    },
                    "since": {
                        "type": "string",
                        "description": "可选发布日期下界，格式 YYYY-MM-DD",
                    },
                    "top_k": {"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
                },
                "required": ["query"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "correlate_chain",
            "description": (
                "返回 CVE→CWE→CAPEC→ATT&CK 技术→战术的攻击链与缓解措施。"
                "用于攻击链、利用方式、怎么防、缓解措施类问题；必须提供 CVE 编号。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "cve_id": {
                        "type": "string",
                        "description": "CVE 编号，如 CVE-2021-44228",
                    }
                },
                "required": ["cve_id"],
                "additionalProperties": False,
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "prioritize",
            "description": (
                "按 CVSS/EPSS/KEV 加权排序给定时间窗口内最该优先修复的漏洞。"
                "用于「本周最该修什么」「值班交接」类问题。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "period": {
                        "type": "string",
                        "description": "时间窗口：1d/7d/30d/90d/365d/all",
                        "default": "7d",
                    },
                    "top_k": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10},
                },
                "additionalProperties": False,
            },
        },
    },
]

MCP_TOOL_NAMES: tuple[str, ...] = tuple(
    schema["function"]["name"] for schema in MCP_TOOL_SCHEMAS
)
