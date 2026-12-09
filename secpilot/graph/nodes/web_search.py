"""联网兜底节点（Tavily）。"""

from __future__ import annotations

from langchain_core.documents import Document

from core.config import get_settings
from core.llm import get_web_search_tool
from graph.state import GraphState
from utils.log_utils import log


def web_search(state: GraphState) -> dict:
    log.info("---WEB SEARCH---")
    settings = get_settings()
    if not settings.web_search_enabled:
        raise RuntimeError("WEB_SEARCH_ENABLED=false，无法执行联网兜底")

    question = (state.get("question") or "").strip()
    results = get_web_search_tool().invoke({"query": question})
    contents = [item.get("content", "") for item in results if isinstance(item, dict)]
    joined = "\n".join(content for content in contents if content)
    document = Document(
        page_content=joined,
        metadata={
            "doc_key": "web_search:current",
            "source_type": "web_search",
            "title": question,
            "section_path": question,
            "source": "tavily",
            "filename": "web_search",
            "filetype": "web",
            "category": "content",
        },
    )
    log.info("联网检索返回 {} 条结果", len(contents))
    return {"documents": document, "question": question}
