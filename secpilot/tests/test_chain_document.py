"""correlate_document 排版预算的单测（攻击链失分修复）。

回归背景：攻击链题的判分点是「弱点 CWE + 攻击模式 CAPEC + 缓解措施名」，
但旧版把「缓解条目」节（STIX UUID + 长描述）排在前面、「缓解措施:」名称清单
排在最末。1600 字截断后名称清单被切掉，模型只能看到 CAPEC 却答不出缓解措施。
实测 q097 截断后只剩第一条缓解措施，q098/q100 的缓解措施名完全消失。

fixture 按 rag-core correlate_chain 的真实返回构造：node.id 是可读编号
（CWE-346 / CAPEC-141 / T1557.002），edge 用 source/target/relation，
mitigated-by 边的 target 是 course-of-action UUID，M#### 前缀在 description
里而不在 name 里。
"""

from __future__ import annotations

import importlib

tool_docs = importlib.import_module("graph.nodes.tool_docs")
utils = importlib.import_module("graph.nodes._utils")

_MIT_UUID = "course-of-action--12241367-a8b7-49b4-b86e-2236901ba50c"


def _chain_payload(capec_count=17, technique_count=8, mitigation_count=15):
    nodes = [
        {
            "id": "CVE-2026-116592",
            "type": "cve",
            "label": "CVE-2026-116592 undici is an HTTP client for Node.js.",
        },
        {"id": "CWE-346", "type": "cwe", "label": "CWE-346 Origin Validation Error"},
        {"id": "CAPEC-141", "type": "capec", "label": "CAPEC-141 Cache Poisoning"},
    ]
    for i in range(capec_count):
        nodes.append(
            {
                "id": "CAPEC-%d" % (100 + i),
                "type": "capec",
                "label": "CAPEC-%d Some Rather Long Attack Pattern Name Here" % (100 + i),
            }
        )
    for i in range(technique_count):
        nodes.append(
            {
                "id": "T15%02d" % i,
                "type": "technique",
                "label": "T15%02d A Technique With A Fairly Long English Name" % i,
            }
        )
    nodes.append({"id": "TA0006", "type": "tactic", "label": "TA0006"})

    mitigations = []
    for i in range(mitigation_count):
        mid = "M%d" % (1000 + i)
        name = "Mitigation Number %d" % i
        mitigations.append(
            {
                "id": "course-of-action--%08d-0000-0000-0000-000000000000" % i,
                "name": name,
                "description": "%s %s\n" % (mid, name) + "说明文字。" * 40
                + "\n对应技术: attack-pattern--035bb001-ab69-4a0b-9f6c-2de8b09e1b9d",
            }
        )
    # golden 判分点：缓解措施名 Filter Network Traffic（排第 3）
    mitigations[2]["id"] = _MIT_UUID
    mitigations[2]["name"] = "Filter Network Traffic"
    mitigations[2]["description"] = (
        "M1037 Filter Network Traffic\n使用网络设备限制不必要的流量。"
        "\n对应技术: attack-pattern--035bb001-ab69-4a0b-9f6c-2de8b09e1b9d"
    )
    return {
        "cve_id": "CVE-2026-116592",
        "found": True,
        "nodes": nodes,
        "edges": [
            {"source": "CVE-2026-116592", "target": "CWE-346", "relation": "has-weakness"},
            {"source": "CWE-346", "target": "CAPEC-141", "relation": "exploited-by"},
            {"source": "T1500", "target": _MIT_UUID, "relation": "mitigated-by"},
        ],
        "mitigations": mitigations,
        "missing": [],
    }


def test_mitigation_names_survive_truncation():
    doc = tool_docs.correlate_document(_chain_payload())
    cut = utils._truncate_keeping_fields(doc.page_content, 1600)
    assert "CWE-346" in cut
    assert "CAPEC-141" in cut
    assert "Filter Network Traffic" in cut


def test_mitigation_section_precedes_technique_section():
    text = tool_docs.correlate_document(_chain_payload()).page_content
    assert text.index("缓解措施:") < text.index("ATT&CK 技术:")


def test_mitigation_section_precedes_edge_section():
    text = tool_docs.correlate_document(_chain_payload()).page_content
    assert text.index("缓解措施:") < text.index("关系:")


def test_mitigated_by_edge_renders_name_not_uuid():
    text = tool_docs.correlate_document(_chain_payload()).page_content
    assert _MIT_UUID not in text
    assert "T1500 -[mitigated-by]-> Filter Network Traffic" in text


def test_no_stix_uuid_anywhere_in_document():
    text = tool_docs.correlate_document(_chain_payload()).page_content
    assert "course-of-action--" not in text
    assert "attack-pattern--" not in text


def test_no_duplicate_mitigation_entry_section():
    text = tool_docs.correlate_document(_chain_payload()).page_content
    assert "缓解条目:" not in text


def test_mitigation_description_drops_repeated_id_prefix():
    text = tool_docs.correlate_document(_chain_payload()).page_content
    line = next(
        line for line in text.splitlines() if line.startswith("- Filter Network Traffic:")
    )
    # name 已给出措施名，描述不应再重复 "M1037 Filter Network Traffic"
    assert "M1037" not in line
    assert "使用网络设备限制不必要的流量" in line


def test_chain_document_shorter_than_legacy_layout():
    text = tool_docs.correlate_document(_chain_payload()).page_content
    assert len(text) < 4200