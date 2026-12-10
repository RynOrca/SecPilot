"""节点耗时落盘回归。"""

from __future__ import annotations

from graph.workflow import _timed_node


def test_timed_node_appends_timing_to_state_output():
    calls = []

    def node(state):
        calls.append(state["question"])
        return {"generation": "ok"}

    result = _timed_node("generate", node)({"question": "q"})

    assert calls == ["q"]
    assert result["generation"] == "ok"
    assert len(result["node_timings"]) == 1
    timing = result["node_timings"][0]
    assert timing["node"] == "generate"
    assert timing["started_at"]
    assert timing["ended_at"]
    assert timing["elapsed_ms"] >= 0
