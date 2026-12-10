# -*- coding: utf-8 -*-
"""资产匹配：CPE 版本区间、unknown 隔离、产品别名与旧库迁移。

全部离线：临时 data_dir + 临时 nvd.jsonl，不读 Milvus、不发网络请求。
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from core import assets
from core.config import get_settings


def _cpe(criteria: str, vulnerable: bool = True, **bounds: str) -> dict:
    item = {"criteria": criteria, "vulnerable": vulnerable}
    item.update(bounds)
    return item


def _record(cve_id: str, affected: list[dict], *, cvss: float | None = 7.5) -> dict:
    return {
        "page_content": f"{cve_id}\n{cve_id} description for testing",
        "metadata": {
            "cve_id": cve_id,
            "cvss_score": cvss,
            "severity": "HIGH",
            "published_date": "2020-01-01",
            "in_kev": False,
            "epss_score": 0.1,
            "affected_products": [item["criteria"] for item in affected],
            "affected_cpes": affected,
        },
    }


def _write_jsonl(path: Path, records: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def _records() -> list[dict]:
    return [
        _record(
            "CVE-2019-1010083",
            [
                _cpe(
                    "cpe:2.3:a:palletsprojects:flask:*:*:*:*:*:*:*:*",
                    versionEndExcluding="1.0",
                )
            ],
        ),
        _record(
            "CVE-2020-1747",
            [
                _cpe(
                    "cpe:2.3:a:pyyaml:pyyaml:*:*:*:*:*:*:*:*",
                    versionStartIncluding="5.1",
                    versionEndExcluding="5.3.1",
                )
            ],
        ),
        _record(
            "CVE-2018-18074",
            [
                _cpe(
                    "cpe:2.3:a:python:requests:*:*:*:*:*:*:*:*",
                    versionEndExcluding="2.20.0",
                )
            ],
        ),
        _record(
            "CVE-2024-0001",
            [{"criteria": "cpe:2.3:a:acme:unknownlib:*:*:*:*:*:*:*:*", "vulnerable": True}],
        ),
        _record(
            "CVE-2024-0002",
            [{"criteria": "cpe:2.3:a:sqlalchemy:sqlalchemy:*:*:*:*:*:*:*:*", "vulnerable": True}],
        ),
        _record(
            "CVE-2024-0003",
            [
                _cpe("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", vulnerable=False),
                _cpe(
                    "cpe:2.3:a:python:requests:*:*:*:*:*:*:*:*",
                    versionEndExcluding="2.20.0",
                ),
            ],
        ),
    ]


@pytest.fixture
def env(tmp_path: Path, monkeypatch):
    settings = get_settings().model_copy(
        update={"data_dir": tmp_path, "export_dir": str(tmp_path)}
    )
    settings.ensure_dirs()
    monkeypatch.setattr(assets, "get_settings", lambda: settings)
    _write_jsonl(tmp_path / "nvd.jsonl", _records())
    assets.build_cpe_index(tmp_path, force=True)
    return settings


def _new_project(items: list[dict]) -> str:
    project = assets.create_project("测试项目")
    assets.add_assets(project["id"], items)
    return project["id"]


def _find(items: list[dict], cve_id: str) -> dict | None:
    return next((item for item in items if item["cve_id"] == cve_id), None)


def test_flask_range_end_excluding(env):
    project_id = _new_project(
        [{"product": "flask", "version": "0.12.2", "source": "pypi"}]
    )
    result = assets.match_project(project_id)
    finding = _find(result["findings"], "CVE-2019-1010083")
    assert finding is not None
    assert finding["match_relation"] == "in_range"
    assert finding["version_relation"] == "in_range"
    assert finding["match_confidence"] == pytest.approx(0.95)
    assert finding["base_risk_score"] >= finding["risk_score"] > 0
    assert finding["cpe_version_end_excluding"] == "1.0"


def test_pyyaml_range_start_including_end_excluding(env):
    project_id = _new_project(
        [{"product": "PyYAML", "version": "5.1", "source": "pypi"}]
    )
    result = assets.match_project(project_id)
    assert _find(result["findings"], "CVE-2020-1747") is not None

    out_project = _new_project(
        [{"product": "PyYAML", "version": "5.3.1", "source": "pypi"}]
    )
    out_result = assets.match_project(out_project)
    assert _find(out_result["findings"], "CVE-2020-1747") is None
    assert _find(out_result["suspected"], "CVE-2020-1747") is None


def test_requests_alias_hit(env):
    # source=manual 时生态约束不可用，必须靠别名 python:requests
    project_id = _new_project(
        [{"product": "requests", "version": "2.19.1", "source": "manual"}]
    )
    result = assets.match_project(project_id)
    finding = _find(result["findings"], "CVE-2018-18074")
    assert finding is not None
    assert finding["match_source"] == "alias"
    assert finding["cpe_vendor"] == "python"


def test_unknown_goes_to_suspected_not_findings(env):
    project_id = _new_project(
        [{"vendor": "acme", "product": "unknownlib", "version": "1.0", "source": "manual"}]
    )
    result = assets.match_project(project_id)
    assert _find(result["findings"], "CVE-2024-0001") is None
    suspected = _find(result["suspected"], "CVE-2024-0001")
    assert suspected is not None
    assert suspected["match_relation"] == "unknown"
    assert suspected["match_confidence"] == pytest.approx(0.45)
    assert result["suspected_count"] == 1


def test_vulnerable_false_is_ignored(env):
    project_id = _new_project(
        [{"product": "requests", "version": "2.19.1", "source": "manual"}]
    )
    result = assets.match_project(project_id)
    # CVE-2024-0003 只有平台约束 + 一个 requests 区间，仍应命中一次，不因平台条目翻倍
    assert _find(result["findings"], "CVE-2024-0003") is not None
    assert result["matched"] == len(result["findings"])


def test_sqlalchemyda_does_not_match_sqlalchemy(env):
    project_id = _new_project(
        [{"product": "sqlalchemyda", "version": "1.0", "source": "manual"}]
    )
    result = assets.match_project(project_id)
    assert _find(result["findings"], "CVE-2024-0002") is None
    assert _find(result["suspected"], "CVE-2024-0002") is None
    assert result["unresolved"][0]["product"] == "sqlalchemyda"


def test_product_aliases():
    assert assets.alias_target("requests") == ("python", "requests")
    assert assets.alias_target("jinja2") == ("palletsprojects", "jinja")
    assert assets.alias_target("pillow") == ("python", "pillow")
    assert assets.alias_target("pyyaml") == ("pyyaml", "pyyaml")
    assert assets.alias_target("flask") == ("palletsprojects", "flask")
    assert assets.alias_target("django") == ("djangoproject", "django")


def test_suggest_vendors_prefers_alias(env):
    candidates = assets.suggest_vendors("flask")
    assert candidates
    assert candidates[0]["vendor"] == "palletsprojects"
    assert candidates[0]["product"] == "flask"


def test_version_relation_unparsable_is_unknown():
    assert assets.version_relation(">=2.0", "*") == "unknown"
    assert assets.version_relation("${x.version}", "*") == "unknown"
    assert assets.version_relation("1.0", "*") == "unknown"
    assert assets.version_relation("1.0", "1.0") == "exact"
    assert assets.version_relation("2.14", "2.14.1") == "partial"
    assert assets.version_relation(
        "1.0", "*", version_end_excluding="2.0"
    ) == "in_range"
    assert assets.version_relation(
        "3.0", "*", version_end_excluding="2.0"
    ) == "out_of_range"
    assert assets.version_relation("3.0", "*", vulnerable=False) == "out_of_range"


def test_legacy_db_upgrade_and_legacy_jsonl_rebuild(tmp_path: Path, monkeypatch):
    """旧 assets.db（无区间列）+ 旧 JSONL（无 affected_cpes）升级不报错。"""
    settings = get_settings().model_copy(
        update={"data_dir": tmp_path, "export_dir": str(tmp_path)}
    )
    settings.ensure_dirs()
    monkeypatch.setattr(assets, "get_settings", lambda: settings)

    connection = sqlite3.connect(str(tmp_path / "assets.db"))
    connection.executescript(
        """
        CREATE TABLE cpe_index (
            vendor TEXT NOT NULL, product TEXT NOT NULL, version TEXT NOT NULL,
            part TEXT NOT NULL, cve_id TEXT NOT NULL, cvss_score REAL,
            severity TEXT, published_date TEXT, in_kev INTEGER DEFAULT 0,
            epss_score REAL, description TEXT
        );
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO cpe_index (vendor, product, version, part, cve_id, cvss_score,
            severity, published_date, in_kev, epss_score, description)
        VALUES ('palletsprojects', 'flask', '0.12.2', 'a', 'CVE-2000-0001', 5.0,
            'MEDIUM', '2000-01-01', 0, 0.0, 'legacy row');
        """
    )
    connection.commit()
    connection.close()

    # 幂等迁移：补列且不动已有行
    assets.init_db()
    assets.init_db()
    with sqlite3.connect(str(tmp_path / "assets.db")) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(cpe_index)")}
        assert {
            "vulnerable",
            "version_start_including",
            "version_start_excluding",
            "version_end_including",
            "version_end_excluding",
        } <= columns
        legacy = conn.execute(
            "SELECT vulnerable, version_end_excluding FROM cpe_index WHERE cve_id='CVE-2000-0001'"
        ).fetchone()
        assert legacy == (1, None)

    # 旧 JSONL 只有 affected_products，索引构建必须照常工作
    legacy_record = {
        "page_content": "CVE-2000-0002\nlegacy product only",
        "metadata": {
            "cve_id": "CVE-2000-0002",
            "cvss_score": 6.0,
            "severity": "MEDIUM",
            "published_date": "2000-01-01",
            "affected_products": ["cpe:2.3:a:palletsprojects:flask:0.12.2:*:*:*:*:*:*:*"],
        },
    }
    _write_jsonl(tmp_path / "nvd.jsonl", [legacy_record])

    result = assets.build_cpe_index(tmp_path, force=True)
    assert result["skipped"] is False
    assert result["cpe_rows"] == 1
    assert result["schema_version"] >= assets.CPE_INDEX_SCHEMA_VERSION
    with sqlite3.connect(str(tmp_path / "assets.db")) as conn:
        row = conn.execute(
            "SELECT vulnerable, version_end_excluding FROM cpe_index WHERE cve_id='CVE-2000-0002'"
        ).fetchone()
        assert row == (1, None)

    # 旧数据重建后也能正常匹配：写死版本 0.12.2 相同 -> exact
    project_id = _new_project(
        [{"product": "flask", "version": "0.12.2", "source": "pypi"}]
    )
    matched = assets.match_project(project_id)
    assert _find(matched["findings"], "CVE-2000-0002") is not None
