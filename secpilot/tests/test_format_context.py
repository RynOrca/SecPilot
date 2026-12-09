"""format_context 截断行为的单测（P0-1）。

回归背景：ATT&CK 把「战术/平台/检测建议/缓解措施」放在正文末尾，按字数截断
正好把它们切掉，7 道题因此答「上下文未提供战术/平台/缓解措施」。实测
attack.jsonl 16.2% 的行受影响。
"""

from __future__ import annotations

import importlib

from langchain_core.documents import Document

utils = importlib.import_module("graph.nodes._utils")

ATTACK_TAIL = """战术: stealth, privilege-escalation (TA0004)
平台: Windows
检测建议:
缓解措施: Behavior Prevention on Endpoint"""


def _attack_doc(body_len: int = 3000) -> Document:
    body = "Adversaries may abuse this technique to gain privileges. " * (
        body_len // 60 + 1
    )
    text = f"T1055 Process Injection\n{body[:body_len]}\n{ATTACK_TAIL}"
    return Document(
        page_content=text,
        metadata={
            "source_type": "attack",
            "attack_technique_id": "T1055",
            "doc_key": "attack:attack-pattern--uuid",
        },
    )


def test_short_document_untouched():
    doc = Document(page_content="短文本", metadata={"cve_id": "CVE-2024-3094"})
    out = utils.format_context([doc], max_doc_chars=1600)
    assert "短文本" in out and "已截断" not in out


def test_long_document_keeps_structured_fields():
    out = utils.format_context([_attack_doc()], max_doc_chars=1600)
    for token in ("战术", "平台", "TA0004", "缓解措施", "Behavior Prevention"):
        assert token in out, f"丢失字段 {token}"
    # 字段必须出现在正文之前（否则仍可能被后续截断/注意力丢掉）
    assert out.index("战术:") < out.index("Adversaries may abuse")


def test_truncated_length_respects_budget():
    out = utils._truncate_keeping_fields(_attack_doc().page_content, 1600)
    assert len(out) <= 1600
    assert out.startswith("战术:")


def test_no_structured_tail_falls_back_to_head():
    text = "纯正文" * 1000
    out = utils._truncate_keeping_fields(text, 200)
    assert len(out) <= 200 + len("…（已截断）")
    assert out.startswith("纯正文")


def test_oversized_tail_not_frontloaded():
    # 尾部字段块超过预算一半：前置会把正文挤光，应回退普通截断
    body = "正文" * 900  # 1800 字
    tail = "\n".join(f"状态: {i}" for i in range(120))  # ~700 字
    out = utils._truncate_keeping_fields(body + "\n" + tail, 1600)
    assert out.startswith("正文")


def test_cwe_tail_fields_frontloaded():
    body = "Weakness description. " * 200
    text = f"{body}\n抽象层级: Class\n状态: Draft\n缓解措施: Input validation"
    out = utils._truncate_keeping_fields(text, 800)
    assert "抽象层级" in out and "缓解措施" in out


def test_fields_already_inside_window_not_moved():
    # 字段起点在窗口 60% 以内：保持原顺序，不重排
    text = "A" * 900 + "\n战术: x\n平台: y"
    out = utils._truncate_keeping_fields(text, 1600)
    assert out.startswith("A")


def test_context_respects_total_budget():
    docs = [_attack_doc() for _ in range(6)]
    out = utils.format_context(docs, max_chars=6000, max_doc_chars=1600)
    assert len(out) <= 6000
    assert "战术" in out

# ------------------------------------------------- P0-1 厂商 / 严重级别校准


def test_primary_vendor_ignores_first_oem_product():
    """CVE-2021-44228 的 affected_products[0] 是 Siemens 的 OEM 集成产品。"""
    metadata = {
        "affected_products": [
            "cpe:2.3:a:siemens:qms_vehicle_software_architect:1.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
            "cpe:2.3:a:apache:log4j:2.15.0:*:*:*:*:*:*:*",
        ]
    }
    text = "Apache Log4j2 2.14.1 JNDI 注入，远程代码执行"
    assert utils.primary_vendor(metadata, text) == "apache"
    assert "主厂商: apache" in utils.calibration_line(metadata, text)


def test_primary_vendor_without_text_uses_most_frequent():
    metadata = {
        "affected_products": [
            "cpe:2.3:a:vendor_a:p:1.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:vendor_b:p:1.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:vendor_b:p:2.0:*:*:*:*:*:*:*",
        ]
    }
    assert utils.primary_vendor(metadata, "") == "vendor_b"


def test_primary_vendor_ambiguous_returns_empty():
    metadata = {
        "affected_products": [
            "cpe:2.3:a:a:p:1.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:b:p:1.0:*:*:*:*:*:*:*",
            "cpe:2.3:a:c:p:1.0:*:*:*:*:*:*:*",
        ]
    }
    assert utils.primary_vendor(metadata, "") == ""
    assert "多厂商" in utils.calibration_line(metadata, "")


def test_severity_derived_from_cvss_overrides_corpus():
    metadata = {"cvss_score": 10.0, "severity": "HIGH"}
    line = utils.calibration_line(metadata, "")
    assert "CRITICAL" in line and "语料原值 HIGH" in line


def test_calibration_injected_into_context():
    doc = Document(
        page_content="Apache Log4j2 RCE",
        metadata={
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "severity": "HIGH",
            "affected_products": ["cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"],
            "in_kev": True,
        },
    )
    out = utils.format_context([doc])
    assert "【系统校准】" in out
    assert "主厂商: apache" in out
    assert "严重级别: CRITICAL" in out
    assert "KEV: 是" in out
