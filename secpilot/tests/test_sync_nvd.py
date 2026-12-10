# -*- coding: utf-8 -*-
"""sync_nvd：--limit 必须在页内截断（DATA-5）。"""

from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone

import pytest

from core.config import get_settings

nvd = importlib.import_module("scripts.sync_nvd")

PAGE_SIZE = 50


def make_item(index: int) -> dict:
    return {
        "cve": {
            "id": f"CVE-2024-{10000 + index}",
            "published": "2024-03-29T00:00:00.000",
            "lastModified": "2024-04-01T00:00:00.000",
            "descriptions": [{"lang": "en", "value": f"test vulnerability {index}"}],
            "metrics": {
                "cvssMetricV31": [
                    {"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
                ]
            },
            "weaknesses": [{"description": [{"value": "CWE-79"}]}],
            "configurations": [
                {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:vendor:product:1.0"}]}]}
            ],
            "references": [{"url": "https://example.com"}],
        }
    }


@pytest.fixture
def captured(monkeypatch):
    settings = get_settings().model_copy(
        update={"nvd_cvss_min": 0.0, "nvd_rate_limit_seconds": 0.0}
    )
    docs: list = []
    monkeypatch.setattr(nvd, "get_settings", lambda: settings)
    monkeypatch.setattr(nvd, "load_kev_index", lambda s=None, **kw: {})
    monkeypatch.setattr(
        nvd,
        "fetch_page",
        lambda settings, params, api_key, limiter: {
            "totalResults": PAGE_SIZE,
            "vulnerabilities": [make_item(index) for index in range(PAGE_SIZE)],
        },
    )

    def _ingest(documents, **kwargs):
        docs.extend(documents)
        return {
            "total": len(documents),
            "inserted": 0,
            "skipped": 0,
            "exported": len(documents),
        }

    monkeypatch.setattr(nvd, "ingest", _ingest)
    return docs


def run(limit: int, hits_before: int = 0) -> tuple[int, bool]:
    end = datetime.now(timezone.utc)
    return nvd.sync_window(
        end - timedelta(days=1),
        end,
        mode="incremental",
        settings=nvd.get_settings(),
        api_key="",
        limiter=nvd.RollingRateLimiter(5),
        kev_index={},
        limit=limit,
        hits_before=hits_before,
    )


def test_limit_truncates_within_page(captured):
    hits, completed = run(limit=5)
    assert len(captured) == 5, len(captured)
    assert hits == 5
    assert completed is False  # 停在窗口中间，不推进 checkpoint


def test_limit_accounts_for_previous_windows(captured):
    hits, completed = run(limit=5, hits_before=3)
    assert len(captured) == 2
    assert hits == 2
    assert completed is False


def test_limit_already_reached_skips_ingest(captured):
    hits, completed = run(limit=5, hits_before=5)
    assert captured == []
    assert hits == 0
    assert completed is False


def test_no_limit_keeps_whole_page(captured):
    hits, completed = run(limit=0)
    assert len(captured) == PAGE_SIZE
    assert hits == PAGE_SIZE
    assert completed is True


def test_sync_metadata_has_filterable_timestamps(captured):
    run(limit=1)
    metadata = captured[0].metadata
    assert metadata["last_modified"] == "2024-04-01T00:00:00.000"
    assert metadata["last_modified_ts"] > 0
    assert metadata["synced_at"]
    assert metadata["synced_ts"] > 0


def test_extract_affected_cpes_keeps_range_fields():
    cve = {
        "configurations": [
            {
                "nodes": [
                    {
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:palletsprojects:flask:*:*:*:*:*:*:*:*",
                                "versionStartIncluding": "0.10",
                                "versionEndExcluding": "1.0",
                            },
                            {
                                "vulnerable": False,
                                "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
                            },
                        ],
                        "children": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:palletsprojects:flask:1.0:*:*:*:*:*:*:*",
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
        ]
    }

    affected = nvd.extract_affected_cpes(cve)
    assert len(affected) == 3
    assert affected[0] == {
        "criteria": "cpe:2.3:a:palletsprojects:flask:*:*:*:*:*:*:*:*",
        "vulnerable": True,
        "versionStartIncluding": "0.10",
        "versionEndExcluding": "1.0",
    }
    assert affected[1]["vulnerable"] is False
    assert "versionEndExcluding" not in affected[1]
    # 旧字段保持 string 列表，顺序与去重规则不变
    assert nvd.extract_products(cve) == [
        "cpe:2.3:a:palletsprojects:flask:*:*:*:*:*:*:*:*",
        "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
        "cpe:2.3:a:palletsprojects:flask:1.0:*:*:*:*:*:*:*",
    ]


def test_document_keeps_affected_cpes_and_nullable_cvss():
    settings = get_settings().model_copy(update={"nvd_cvss_min": 0.0})
    item = make_item(0)
    cve = item["cve"]
    cve.pop("metrics")  # 无 CVSS：默认 0.0 时必须保留为 None
    cve["configurations"] = [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:palletsprojects:flask:*:*:*:*:*:*:*:*",
                            "versionEndExcluding": "1.0",
                        }
                    ]
                }
            ]
        }
    ]

    document = nvd.build_nvd_document(item, settings, {})
    assert document is not None
    assert document.metadata["cvss_score"] is None
    assert document.metadata["affected_products"] == [
        "cpe:2.3:a:palletsprojects:flask:*:*:*:*:*:*:*:*"
    ]
    assert document.metadata["affected_cpes"] == [
        {
            "criteria": "cpe:2.3:a:palletsprojects:flask:*:*:*:*:*:*:*:*",
            "vulnerable": True,
            "versionEndExcluding": "1.0",
        }
    ]


def test_parse_start_date():
    assert nvd.parse_start_date("2024-01-01") == datetime(2024, 1, 1, tzinfo=timezone.utc)
    assert nvd.parse_start_date("2024-01-01T08:00:00+08:00") == datetime(
        2024, 1, 1, tzinfo=timezone.utc
    )
    with pytest.raises(ValueError):
        nvd.parse_start_date("not-a-date")
