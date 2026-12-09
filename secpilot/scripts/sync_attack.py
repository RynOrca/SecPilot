"""MITRE ATT&CK Enterprise STIX 2.1 同步（stix2 MemoryStore）。

数据源：GitHub mitre-attack/attack-stix-data 的 enterprise-attack.json。
用 stix2 解析并装入 MemoryStore，按对象类型查询，保留两类关系：
- technique -> tactic：优先 kill_chain_phases，其次 x-mitre-tactic 的 uses 关系；
- technique -> mitigation：course-of-action 的 mitigates 关系（双写入双方 metadata）。

提取对象：attack-pattern / course-of-action / intrusion-set / malware。

用法：
  python -m scripts.sync_attack --recreate-source
  python -m scripts.sync_attack --file data/cache/enterprise-attack.json   # 离线/CI
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from stix2 import Filter, MemoryStore, parse

from core.config import Settings, get_settings
from core.splitter import ATTACK_TACTIC_IDS, parse_date
from core.vectorstore import get_store
from scripts._sync_common import build_document, compose, download_cached, ingest, read_json
from utils.log_utils import log

SOURCE_TYPE = "attack"
CACHE_NAME = "enterprise-attack.json"
OBJECT_TYPES = ("attack-pattern", "course-of-action", "intrusion-set", "malware")


def load_memory_store(path: Path) -> MemoryStore:
    payload = read_json(path)
    bundle = parse(payload, allow_custom=True)
    store = MemoryStore()
    for obj in bundle.objects:
        store.add(obj)
    log.info("STIX bundle 已装入 MemoryStore: {} 个对象", len(bundle.objects))
    return store


def external_id(obj: Any) -> str:
    for reference in getattr(obj, "external_references", None) or []:
        source_name = reference.get("source_name") if isinstance(reference, dict) else getattr(reference, "source_name", "")
        value = reference.get("external_id") if isinstance(reference, dict) else getattr(reference, "external_id", "")
        if source_name == "mitre-attack" and value:
            return str(value)
    return ""


def is_active(obj: Any) -> bool:
    return not getattr(obj, "revoked", False) and not getattr(obj, "x_mitre_deprecated", False)


def _tactic_records(store: MemoryStore, technique_ids: set[str]) -> dict[str, list[tuple[str, str]]]:
    """technique stix id -> [(tactic 短名, TAxxxx)]，从 uses 关系指向的 x-mitre-tactic 解析。"""
    result: dict[str, list[tuple[str, str]]] = {}
    for relationship in store.query([Filter("type", "=", "relationship")]):
        if relationship.relationship_type != "uses":
            continue
        if relationship.source_ref not in technique_ids:
            continue
        target = store.get(relationship.target_ref)
        if target is None or getattr(target, "type", "") != "x-mitre-tactic":
            continue
        result.setdefault(relationship.source_ref, []).append((str(target.name), external_id(target)))
    return result


def _relations(store: MemoryStore) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """返回 (technique -> mitigation stix ids, source -> uses targets)。"""
    mitigations: dict[str, list[str]] = {}
    uses: dict[str, list[str]] = {}
    for relationship in store.query([Filter("type", "=", "relationship")]):
        source_ref = str(relationship.source_ref)
        target_ref = str(relationship.target_ref)
        if relationship.relationship_type == "mitigates":
            mitigations.setdefault(target_ref, []).append(source_ref)
        elif relationship.relationship_type == "uses":
            uses.setdefault(source_ref, []).append(target_ref)
    return mitigations, uses


def _kill_chain_tactics(obj: Any) -> list[tuple[str, str]]:
    tactics: list[tuple[str, str]] = []
    for phase in getattr(obj, "kill_chain_phases", None) or []:
        name = str(getattr(phase, "phase_name", "") or "")
        tactic_id = ATTACK_TACTIC_IDS.get(name, "")
        if name or tactic_id:
            tactics.append((name, tactic_id))
    return tactics


def _build_technique(
    obj: Any,
    settings: Settings,
    tactic_map: dict[str, list[tuple[str, str]]],
    mitigations: dict[str, list[str]],
    uses: dict[str, list[str]],
    store: MemoryStore,
) -> Any:
    external = external_id(obj)
    tactics = _kill_chain_tactics(obj) or tactic_map.get(obj.id, [])
    tactic_names = [name for name, _ in tactics if name]
    tactic_ids = [tactic_id for _, tactic_id in tactics if tactic_id]

    mitigation_ids = sorted(set(mitigations.get(obj.id, [])))
    mitigation_names: list[str] = []
    for mitigation_id in mitigation_ids:
        mitigation = store.get(mitigation_id)
        if mitigation is not None and getattr(mitigation, "name", ""):
            mitigation_names.append(str(mitigation.name))

    related = sorted(set(mitigation_ids) | set(uses.get(obj.id, [])))
    text = compose(
        f"{external} {obj.name}".strip(),
        getattr(obj, "description", ""),
        f"战术: {', '.join(tactic_names)} ({', '.join(tactic_ids)})" if tactic_ids else ", ".join(tactic_names),
        f"平台: {', '.join(getattr(obj, 'x_mitre_platforms', None) or [])}",
        f"检测建议: {getattr(obj, 'x_mitre_detection', '')}",
        f"缓解措施: {'; '.join(mitigation_names)}" if mitigation_names else "",
    )
    if not text:
        return None

    metadata: dict[str, Any] = {
        "attack_technique_id": external,
        "attack_tactic": tactic_ids[0] if tactic_ids else "",
        "related_ids": related,
        "stix_id": obj.id,
        "stix_type": "attack-pattern",
    }
    published_date, published_ts = parse_date(getattr(obj, "created", None))
    if published_date:
        metadata["published_date"] = published_date
        metadata["published_ts"] = published_ts

    return build_document(
        text,
        SOURCE_TYPE,
        doc_key=f"attack:{obj.id}",
        title=f"{external} {obj.name}".strip(),
        section_path=f"ATT&CK/technique/{obj.name}",
        source=settings.attack_url,
        filetype="stix.json",
        **metadata,
    )


def _build_mitigation(obj: Any, settings: Settings, technique_ids: list[str]) -> Any:
    external = external_id(obj)
    text = compose(
        f"{external} {obj.name}".strip(),
        getattr(obj, "description", ""),
        f"对应技术: {', '.join(technique_ids)}" if technique_ids else "",
    )
    if not text:
        return None
    return build_document(
        text,
        SOURCE_TYPE,
        doc_key=f"attack:{obj.id}",
        title=str(obj.name),
        section_path=f"ATT&CK/mitigation/{obj.name}",
        source=settings.attack_url,
        filetype="stix.json",
        related_ids=technique_ids,
        stix_id=obj.id,
        stix_type="course-of-action",
    )


def _build_group_or_malware(obj: Any, settings: Settings, technique_ids: list[str]) -> Any:
    external = external_id(obj)
    aliases = [str(alias) for alias in (getattr(obj, "aliases", None) or [])]
    text = compose(
        f"{external} {obj.name}".strip(),
        getattr(obj, "description", ""),
        f"别名: {', '.join(aliases)}" if aliases else "",
        f"使用的技术: {', '.join(technique_ids)}" if technique_ids else "",
    )
    if not text:
        return None
    metadata: dict[str, Any] = {
        "related_ids": technique_ids,
        "stix_id": obj.id,
        "stix_type": str(obj.type),
    }
    published_date, published_ts = parse_date(getattr(obj, "created", None))
    if published_date:
        metadata["published_date"] = published_date
        metadata["published_ts"] = published_ts

    return build_document(
        text,
        SOURCE_TYPE,
        doc_key=f"attack:{obj.id}",
        title=str(obj.name),
        section_path=f"ATT&CK/{obj.type}/{obj.name}",
        source=settings.attack_url,
        filetype="stix.json",
        **metadata,
    )


def build_documents(store: MemoryStore, settings: Settings) -> list[Any]:
    techniques = [
        obj for obj in store.query([Filter("type", "=", "attack-pattern")]) if is_active(obj)
    ]
    technique_ids = {obj.id for obj in techniques}
    tactic_map = _tactic_records(store, technique_ids)
    mitigations, uses = _relations(store)

    mitigations_by_technique: dict[str, list[str]] = {}
    for technique_id, mitigation_ids in mitigations.items():
        if technique_id in technique_ids:
            mitigations_by_technique[technique_id] = sorted(set(mitigation_ids))

    technique_ids_by_mitigation: dict[str, list[str]] = {}
    for technique_id, mitigation_ids in mitigations_by_technique.items():
        for mitigation_id in mitigation_ids:
            technique_ids_by_mitigation.setdefault(mitigation_id, []).append(technique_id)

    documents: list[Any] = []
    for obj in techniques:
        document = _build_technique(obj, settings, tactic_map, mitigations, uses, store)
        if document is not None:
            documents.append(document)

    for obj in store.query([Filter("type", "=", "course-of-action")]):
        if not is_active(obj):
            continue
        document = _build_mitigation(obj, settings, technique_ids_by_mitigation.get(obj.id, []))
        if document is not None:
            documents.append(document)

    for object_type in ("intrusion-set", "malware"):
        for obj in store.query([Filter("type", "=", object_type)]):
            if not is_active(obj):
                continue
            used = [ref for ref in uses.get(obj.id, []) if ref in technique_ids]
            document = _build_group_or_malware(obj, settings, sorted(set(used)))
            if document is not None:
                documents.append(document)

    counts: dict[str, int] = {}
    for document in documents:
        counts[document.metadata["stix_type"]] = counts.get(document.metadata["stix_type"], 0) + 1
    log.info("ATT&CK 文档构成: {}", counts)
    return documents


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="同步 MITRE ATT&CK")
    parser.add_argument("--recreate-source", action="store_true", help="先删除 source_type=attack 的旧文档")
    parser.add_argument("--refresh-cache", action="store_true")
    parser.add_argument("--file", type=Path, default=None, help="直接使用本地 STIX json，跳过下载")
    args = parser.parse_args()

    if args.file:
        path = args.file
        if not path.exists():
            raise SystemExit(f"文件不存在: {path}")
    else:
        path = download_cached(
            settings.attack_url,
            CACHE_NAME,
            ttl_hours=0 if args.refresh_cache else 168,
            settings=settings,
        )

    store = load_memory_store(path)
    documents = build_documents(store, settings)
    if not documents:
        raise SystemExit("ATT&CK 解析结果为空，检查 STIX 文件是否正确")

    milvus = None
    deleted = 0
    if settings.export_dir:
        log.info("导出模式：只写 JSONL，不连接 Milvus -> {}", settings.export_dir)
        if args.recreate_source:
            log.warning("导出模式下 --recreate-source 会被忽略（每次导出覆盖同名文件）")
    else:
        milvus = get_store()
        milvus.ensure_collection()
        if args.recreate_source:
            deleted = milvus.delete_by_expr(f'source_type == "{SOURCE_TYPE}"')

    result = ingest(documents, store=milvus, skip_existing=not args.recreate_source, label=SOURCE_TYPE)
    log.info(
        "ATT&CK 同步完成: 删除 {} 条旧文档，写入 {} 条，导出 {} 条",
        deleted,
        result["inserted"],
        result.get("exported", 0),
    )


if __name__ == "__main__":
    main()
