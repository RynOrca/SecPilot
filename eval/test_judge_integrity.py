"""判分口径回归测试（T2 审计后的修复）。

运行：cd 项目根，用项目 venv 执行 pytest eval/test_judge_integrity.py -q

锁住三条已修的判分缺陷，防止再被放宽回去：
1. CRITICAL 的别名「严重」是字段名「严重级别」的前缀，会把拒答句判成命中；
2. User Execution 的「用户打开/执行」等变体是照答案措辞造的过拟合词；
3. _decimal_round_match 无精度下限，答案写 0.0 也能匹配 golden 0.00139。
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import corpus_utils as cu  # noqa: E402
import run_eval as ev  # noqa: E402
from fact_aliases import ALIASES as FACT_ALIASES  # noqa: E402


REFUSAL = "根据现有资料无法确切回答。上下文中未出现相关记录，因此无法给出其 CVSS 基础评分和严重级别。"


def test_refusal_does_not_score_critical():
    aliases = FACT_ALIASES.get("CRITICAL", [])
    assert cu.fact_match(REFUSAL, "CRITICAL", aliases=aliases) is False


def test_critical_alias_drops_field_name_prefix():
    assert "严重" not in FACT_ALIASES.get("CRITICAL", [])


def test_known_alias_drops_known_good_prefix():
    # 「已知」是 known-good（已知良好）的前缀，会误判勒索软件利用状态
    assert "已知" not in FACT_ALIASES.get("Known", [])
    assert cu.fact_match("采用已知良好的输入验证策略", "Known", aliases=FACT_ALIASES.get("Known", [])) is False


def test_real_critical_answers_still_hit():
    aliases = FACT_ALIASES.get("CRITICAL", [])
    assert cu.fact_match("severity 为 CRITICAL", "CRITICAL", aliases=aliases) is True
    assert cu.fact_match("严重性：危急", "CRITICAL", aliases=aliases) is True


def test_user_execution_alias_not_overfitted():
    aliases = FACT_ALIASES.get("User Execution", [])
    assert aliases == ["用户执行"]
    assert cu.fact_match("依赖用户打开/执行附件来获得执行", "User Execution", aliases=aliases) is False
    assert cu.fact_match("该技术依赖用户执行", "User Execution", aliases=aliases) is True


def test_decimal_round_requires_four_digits():
    assert cu._decimal_round_match("0.0014", "0.00139") is True
    for coarse in ("0.001", "0.00", "0.0"):
        assert cu._decimal_round_match(coarse, "0.00139") is False, coarse
    assert cu._decimal_round_match("风险等级 0.0", "0.00139") is False
    assert cu._decimal_round_match("0.67", "0.66633") is False


def test_decimal_round_accepts_correct_rounding():
    assert cu._decimal_round_match("0.0017", "0.00166") is True
    assert cu._decimal_round_match("0.1653", "0.16526") is True


def test_integer_form_matches_trailing_zero_golden():
    # golden 10.0、答案写 10 是同一个数，不应漏判
    assert cu.fact_match("CVSS 10", "10.0") is True
    # 但不能把 10 当成 100/10.5 的一部分
    assert cu._decimal_round_match("CVSS 100", "10.0") is False
    assert cu._decimal_round_match("CVSS 10.5", "10.0") is False


def test_one_decimal_cvss_still_literal():
    assert cu.fact_match("评分 9.8", "9.8") is True


def test_negated_value_does_not_score():
    assert cu.fact_match("CVSS 不是 9.8，而是 10.0", "9.8") is False
    assert cu.fact_match("CVSS 不是 9.8，而是 10.0", "10.0") is True
    assert cu.fact_match("EPSS 并非 0.00139", "0.00139") is False
    assert cu.fact_match("EPSS 未达 0.5", "0.5") is False


def test_multi_entity_requires_correct_entity_field_binding():
    facts = [
        {"fact": "cvss_score", "value": "10.0"},
        {"fact": "cvss_score", "value": "9.8"},
    ]
    evidence = [
        {"doc_key": "nvd:CVE-2024-3094:0", "field": "cvss_score", "value": 10.0},
        {"doc_key": "nvd:CVE-2021-44228:0", "field": "cvss_score", "value": 9.8},
    ]
    question = "CVE-2024-3094 和 CVE-2021-44228 的 CVSS 各是多少？"
    swapped = "CVE-2024-3094 的 CVSS 为 9.8。CVE-2021-44228 的 CVSS 为 10.0。"
    correct = "CVE-2024-3094 的 CVSS 为 10.0。CVE-2021-44228 的 CVSS 为 9.8。"
    assert ev.fact_hits(swapped, facts, question, evidence)[0] == 0
    assert ev.fact_hits(correct, facts, question, evidence)[0] == 2


def test_paired_semantic_uses_same_denominator(monkeypatch):
    golden = [
        {"id": f"q{i:03d}", "expected_tool": "search_vulns" if i < 80 else "get_cve"}
        for i in range(100)
    ]
    records = {
        "current": [{"id": item["id"], "expected_tool": item["expected_tool"]} for item in golden],
        "naive_search": [{"id": item["id"], "expected_tool": "search_vulns"} for item in golden],
    }
    monkeypatch.setattr(
        ev,
        "aggregate_retrieval",
        lambda rows: {"all": {"semantic_n": sum(1 for r in rows if r["expected_tool"] == "search_vulns")}},
    )
    paired = ev.paired_semantic_summary(golden, records)
    assert paired["n"] == 80
    assert paired["configs"]["current"]["semantic_n"] == 80
    assert paired["configs"]["naive_search"]["semantic_n"] == 80


def test_citation_rate_uses_checked_denominator_and_node_latency():
    base = {
        "answer_ids": ["CVE-2024-3094"],
        "hallucinated_ids_independent": [],
        "hallucinated_ids_system": [],
        "key_fact_hits": 1,
        "key_fact_hits_loose": 1,
        "key_fact_total": 1,
        "key_fact_coverage": 1.0,
        "key_fact_coverage_loose": 1.0,
        "citation_valid": True,
        "citation_checked": False,
        "id_validation": "skipped",
        "degraded": False,
        "empty_answer": False,
        "route_hit": True,
        "expected_source_coverage": 1.0,
        "llm_node_calls": 1,
        "server_elapsed_ms": 100,
        "wall_ms": 120,
        "error": "",
        "node_timings": [{"node": "generate", "elapsed_ms": 80}],
    }
    checked = {**base, "citation_checked": True, "id_validation": "checked"}
    summary = ev.aggregate_generation([base, checked])["all"]
    assert summary["citation_checked_n"] == 1
    assert summary["citation_valid_rate"] == 1.0
    assert summary["citation_by_state"]["skipped"]["n"] == 1
    assert summary["node_latency"]["generate"]["p95_ms"] == 80.0


def test_attack_source_uses_technique_id_not_doc_key_prefix():
    metadata = {
        "source_type": "attack",
        "doc_key": "attack:attack-pattern--f3e2f1b0-9a1e-4f2d-8c11-2b0f7a6d9e10",
        "attack_technique_id": "T1078",
    }
    assert ev.source_hit(metadata, "attack", "T1078") is True
    assert ev.ranks_for(["attack:T1078"], [{"metadata": metadata}]) == {"attack:T1078": 1}


def test_source_type_does_not_alias_foreign_entity_field():
    nvd_row = {
        "source_type": "nvd",
        "doc_key": "nvd:CVE-2024-3094:0",
        "cve_id": "CVE-2024-3094",
        "cwe_id": "CWE-506",
    }
    assert cu.source_matches(nvd_row, "nvd", "CVE-2024-3094") is True
    assert cu.source_matches(nvd_row, "nvd", "CWE-506") is False
    assert cu.source_matches(nvd_row, None, "CWE-506") is True


def test_source_audit_flags_invalid_nvd_cwe_alias():
    docs = {
        "nvd:CVE-2024-3094:0": {
            "metadata": {
                "source_type": "nvd",
                "doc_key": "nvd:CVE-2024-3094:0",
                "cve_id": "CVE-2024-3094",
                "cwe_id": "CWE-506",
            }
        },
        "cwe:CWE-506:0": {
            "metadata": {
                "source_type": "cwe",
                "doc_key": "cwe:CWE-506:0",
                "cwe_id": "CWE-506",
            }
        },
    }
    item = {"id": "q", "expected_sources": ["nvd:CVE-2024-3094", "cwe:CWE-506", "nvd:CWE-506"]}
    audit = cu.audit_expected_sources(item, docs)
    assert audit["invalid_sources"] == ["nvd:CWE-506"]
    assert audit["details"][0]["matched_doc_keys"] == ["nvd:CVE-2024-3094:0"]
    assert audit["details"][1]["matched_doc_keys"] == ["cwe:CWE-506:0"]


def test_retrievable_pairs_are_schema_aware(tmp_path):
    nvd = {
        "metadata": {
            "source_type": "nvd",
            "cve_id": "CVE-2024-3094",
            "cwe_id": "CWE-506",
        }
    }
    cwe = {"metadata": {"source_type": "cwe", "cwe_id": "CWE-506"}}
    (tmp_path / "nvd_subset_30d.jsonl").write_text(json.dumps(nvd) + "\n", encoding="utf-8")
    (tmp_path / "cwe.jsonl").write_text(json.dumps(cwe) + "\n", encoding="utf-8")
    pairs = cu.retrievable_pairs(tmp_path)
    assert "nvd:CVE-2024-3094" in pairs
    assert "cwe:CWE-506" in pairs
    assert "nvd:CWE-506" not in pairs


def test_golden_set_v2_manifest_is_frozen_and_clean():
    eval_dir = Path(__file__).resolve().parent
    golden_path = eval_dir / "golden_set.jsonl"
    manifest = json.loads((eval_dir / "golden_set_manifest.json").read_text(encoding="utf-8"))
    audit = json.loads((eval_dir / "golden_source_audit.json").read_text(encoding="utf-8"))
    assert manifest["version"] == "2.0"
    assert manifest["frozen"] is True
    assert manifest["sha256"] == hashlib.sha256(golden_path.read_bytes()).hexdigest()
    assert manifest["question_count"] == 100
    assert audit["removed_count"] == 16
    assert audit["remaining_invalid"] == []

    rows = [json.loads(line) for line in golden_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    for row in rows:
        for source in row.get("expected_sources") or []:
            assert not (source.startswith("nvd:CWE-") or source.startswith("kev:CWE-"))
