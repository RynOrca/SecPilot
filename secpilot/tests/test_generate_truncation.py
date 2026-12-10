"""生成节点截断收尾测试：不把残缺语法静默当作完整答案。"""

from types import SimpleNamespace

from graph.nodes.generate import _finalize_generation


def _response(reason: str):
    return SimpleNamespace(response_metadata={"finish_reason": reason})


def test_length_limit_stops_at_complete_sentence_and_marks_truncation():
    text, truncated = _finalize_generation(
        "## 结论\nCVSS 为 10.0。\n入口侧（WAF/网关）对 ${",
        _response("length"),
    )
    assert truncated is True
    assert text == "## 结论\nCVSS 为 10.0。\n\n（回答被截断）"
    assert "${" not in text


def test_unclosed_code_fence_is_removed_and_marked():
    text, truncated = _finalize_generation(
        "## 结论\n完整。\n```bash\ncurl http://example",
        _response("stop"),
    )
    assert truncated is True
    assert "```" not in text
    assert "curl" not in text
    assert text.endswith("（回答被截断）")


def test_incomplete_url_is_not_silently_delivered():
    text, truncated = _finalize_generation(
        "## 结论\n完整。\n参考 https://example.com/unfinis",
        _response("max_tokens"),
    )
    assert truncated is True
    assert "https://" not in text
    assert text.endswith("（回答被截断）")


def test_complete_answer_is_unchanged():
    original = "## 结论\nCVSS 为 10.0 [来源: CVE-2021-44228]。"
    assert _finalize_generation(original, _response("stop")) == (original, False)
