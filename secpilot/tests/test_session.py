# -*- coding: utf-8 -*-
"""会话持久化：SqliteSaver + 同一 thread_id 多轮上下文。"""

from __future__ import annotations

import sqlite3
from typing import TypedDict

import pytest
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.constants import END, START
from langgraph.graph import StateGraph

import graph.workflow as workflow
from core.config import get_settings


class SessionState(TypedDict, total=False):
    question: str
    history: list[str]


def record_turn(state: SessionState) -> dict:
    history = list(state.get("history") or [])
    history.append(str(state.get("question") or ""))
    return {"history": history}


def build_session_graph(db_path) -> object:
    connection = sqlite3.connect(str(db_path), check_same_thread=False)
    graph = StateGraph(SessionState)
    graph.add_node("record", record_turn)
    graph.add_edge(START, "record")
    graph.add_edge("record", END)
    return graph.compile(checkpointer=SqliteSaver(connection))


def test_same_thread_id_sees_previous_context(tmp_path):
    graph = build_session_graph(tmp_path / "checkpointer.db")
    config = {"configurable": {"thread_id": "chat-1"}}

    first = graph.invoke({"question": "CVE-2024-3094 是什么"}, config=config)
    second = graph.invoke({"question": "它影响哪些版本"}, config=config)

    assert first["history"] == ["CVE-2024-3094 是什么"]
    assert second["history"] == ["CVE-2024-3094 是什么", "它影响哪些版本"]

    other = graph.invoke(
        {"question": "另一个会话"},
        config={"configurable": {"thread_id": "chat-2"}},
    )
    assert other["history"] == ["另一个会话"]


def test_invocation_config_uses_chat_id_and_recursion_limit():
    config = workflow.invocation_config("chat-9")
    assert config["configurable"]["thread_id"] == "chat-9"
    assert config["recursion_limit"] == get_settings().recursion_limit


def test_default_checkpointer_is_sqlite(tmp_path, monkeypatch):
    settings = get_settings().model_copy(
        update={"data_dir": tmp_path, "checkpointer_backend": "sqlite"}
    )
    monkeypatch.setattr(workflow, "get_settings", lambda: settings)

    saver = workflow.build_checkpointer()

    assert type(saver).__name__ == "SqliteSaver"
    assert settings.checkpoint_db_path.exists()


@pytest.mark.parametrize("chat_id", ["", None])
def test_invocation_config_rejects_empty_chat_id(chat_id):
    with pytest.raises(ValueError):
        workflow.invocation_config(chat_id)


# ----------------------------------------------------------------------
# 08 任务书：多轮追问 history（operator.add 追加）+ generate 历史消息 + 指代消解
# ----------------------------------------------------------------------

from langchain_core.messages import AIMessage, HumanMessage
from langgraph.checkpoint.memory import MemorySaver

from graph.state import GraphState
from graph.nodes.generate import _HISTORY_MAX_ITEMS, _history_messages
from graph.nodes.route import _prior_turn, _rewrite_followup
from app.api.sessions import _clean_msg, _title, _updated_at


def _history_graph():
    def noop(state):
        return {}

    g = StateGraph(GraphState)
    g.add_node("n", noop)
    g.add_edge(START, "n")
    g.add_edge("n", END)
    return g.compile(checkpointer=MemorySaver())


def test_history_reducer_appends_across_turns():
    g = _history_graph()
    config = {"configurable": {"thread_id": "t1"}}
    g.invoke({"question": "q1", "history": [{"role": "user", "content": "q1"}]}, config)
    g.invoke({"question": "q2", "history": [{"role": "user", "content": "q2"}]}, config)
    hist = g.get_state(config).values["history"]
    assert [h["content"] for h in hist] == ["q1", "q2"]  # 追加而非覆盖


def test_history_messages_drop_trailing_user_and_keep_order():
    hist = [
        {"role": "user", "content": "q1"},
        {"role": "assistant", "content": "a1 [来源: CVE-2021-44228]"},
        {"role": "user", "content": "q2"},  # 入口刚追加的本轮 user，应去掉
    ]
    msgs = _history_messages(hist, "q2")
    assert len(msgs) == 2
    assert isinstance(msgs[0], HumanMessage) and msgs[0].content == "q1"
    assert isinstance(msgs[1], AIMessage)
    assert "[来源: CVE-2021-44228]" in msgs[1].content  # 引用标记原样保留


def test_history_messages_truncate_from_head():
    hist = []
    for i in range(20):
        hist.append({"role": "user", "content": f"q{i}"})
        hist.append({"role": "assistant", "content": f"a{i}"})
    hist.append({"role": "user", "content": "current"})
    msgs = _history_messages(hist, "current")
    assert len(msgs) <= _HISTORY_MAX_ITEMS
    # 从头砍：保住尾部，最后一条历史应是 a19
    assert msgs[-1].content == "a19"


def test_prior_turn_and_rewrite_fallback():
    hist = [
        {"role": "user", "content": "q1"},
        {"role": "assistant", "content": "a1"},
        {"role": "user", "content": "q2"},
    ]
    assert _prior_turn(hist) == ("q1", "a1")
    # 无上一轮答案 → 不改写、不调 LLM，退回空串
    assert _rewrite_followup("q2", []) == ""
    assert _rewrite_followup("q2", [{"role": "user", "content": "q2"}]) == ""


def test_session_helpers():
    hist = [
        {"role": "user", "content": "# CVE-2021-44228 的 CVSS？\n第二行", "created_at": "2026-12-09T13:00:00+08:00"},
        {"role": "assistant", "content": "a1", "sources": [{"identifier": "CVE-2021-44228"}], "route": "vuln_lookup", "created_at": "2026-12-09T13:01:00+08:00"},
    ]
    title = _title(hist)
    assert len(title) <= 20 and "\n" not in title and "#" not in title
    assert _updated_at(hist) == "2026-12-09T13:01:00+08:00"
    user_msg = _clean_msg(hist[0])
    asst_msg = _clean_msg(hist[1])
    assert "sources" not in user_msg and "route" not in user_msg
    assert asst_msg["sources"] and asst_msg["route"] == "vuln_lookup"


def test_heartbeat_emitted_on_event_gap(monkeypatch):
    """事件空档超过心跳间隔时，_event_stream 应发 heartbeat（前端知道请求存活）。"""
    import asyncio

    import app.api.chat as chat_mod
    from app.schemas import ChatRequest

    monkeypatch.setattr(chat_mod, "HEARTBEAT_INTERVAL_S", 0.2)

    class FakeGraph:
        async def astream_events(self, *_a, **_k):
            yield {"event": "on_chain_start", "name": "route_question", "data": {}}
            await asyncio.sleep(0.5)  # 空档 > 0.2s → 触发心跳
            yield {"event": "on_chain_end", "name": "route_question", "data": {"output": {}}}

        async def aupdate_state(self, *_a, **_k):
            return None

    async def collect():
        return [
            s
            async for s in chat_mod._event_stream(
                FakeGraph(), {"configurable": {"thread_id": "hb"}},
                ChatRequest(chat_id="hb", query="q"),
            )
        ]

    out = asyncio.run(collect())
    assert any("event: heartbeat" in s for s in out)
