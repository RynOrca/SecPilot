"""查询重写节点：把问题改写成更适合向量检索的形式，并累加计数。"""

from __future__ import annotations

from functools import lru_cache

from langchain_core.output_parsers import StrOutputParser
from langchain_core.prompts import ChatPromptTemplate

from core.llm import get_llm
from graph.state import GraphState
from utils.log_utils import log


@lru_cache(maxsize=1)
def _rewriter_chain():
    system = (
        "作为问题重写器，您需要将输入问题转换为更适合向量数据库检索的优化版本。\n"
        "请分析输入问题并理解其背后的语义意图/真实含义。\n"
        "安全场景下保留 CVE、CWE、CAPEC、ATT&CK 编号和产品名等关键实体，不要臆造编号。"
    )
    prompt = ChatPromptTemplate.from_messages(
        [
            ("system", system),
            ("human", "这是初始问题: \n\n {question} \n 请生成一个优化后的问题。"),
        ]
    )
    return prompt | get_llm() | StrOutputParser()


def transform_query(state: GraphState) -> dict:
    log.info("---TRANSFORM QUERY---")
    question = state.get("question") or ""
    documents = state.get("documents")
    transform_count = int(state.get("transform_count", 0) or 0)

    better_question = _rewriter_chain().invoke({"question": question})
    log.info("重写后的查询: {}", better_question)
    return {
        "documents": documents,
        "question": better_question,
        "transform_count": transform_count + 1,
    }
