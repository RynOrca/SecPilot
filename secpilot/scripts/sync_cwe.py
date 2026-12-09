"""CWE / CAPEC 同步（MITRE 官方 XML）。

CWE 官方提供 cwec_latest.xml.zip；CAPEC 提供 capec_latest.xml。
两者交叉引用是 correlate_chain 的数据基础：
CWE --Related_Attack_Patterns--> CAPEC --Taxonomy_Mapping(ATT&CK)--> Txxxx。
"""

from __future__ import annotations

import argparse
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.config import get_settings
from core.splitter import extract_zip_member
from core.vectorstore import get_store
from scripts._sync_common import build_document, compose, download_cached, ingest, make_doc_key
from utils.log_utils import log

CWE_CACHE = "cwec_latest.xml.zip"
CAPEC_CACHE = "capec_latest.xml"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(element: ElementTree.Element, name: str) -> list[ElementTree.Element]:
    return [child for child in list(element) if _local(child.tag) == name]


def _child(element: ElementTree.Element, name: str) -> ElementTree.Element | None:
    for child in list(element):
        if _local(child.tag) == name:
            return child
    return None


def _attr(element: ElementTree.Element, name: str) -> str:
    for key, value in element.attrib.items():
        if _local(key) == name:
            return str(value or "").strip()
    return ""


def _normalized_text(element: ElementTree.Element | None) -> str:
    if element is None:
        return ""
    return " ".join(" ".join(element.itertext()).split())


def _child_text(element: ElementTree.Element, name: str) -> str:
    return _normalized_text(_child(element, name))


def _collect_ids(
    parent: ElementTree.Element,
    container_name: str,
    item_name: str,
    id_attr: str,
    prefix: str,
    limit: int = 50,
) -> list[str]:
    ids: list[str] = []
    for container in _children(parent, container_name):
        for item in _children(container, item_name):
            value = _attr(item, id_attr)
            if value:
                ids.append(f"{prefix}{value}")
    return list(dict.fromkeys(ids))[:limit]


def parse_cwe(xml_bytes: bytes, source: str) -> list:
    root = ElementTree.fromstring(xml_bytes)
    container = _child(root, "Weaknesses")
    if container is None:
        raise ValueError("CWE XML 结构异常：缺少 Weaknesses 节点")

    documents = []
    for weakness in _children(container, "Weakness"):
        status = _attr(weakness, "Status")
        if status.lower() == "deprecated":
            continue
        cwe_id = f"CWE-{_attr(weakness, 'ID')}"
        name = _attr(weakness, "Name")
        description = _child_text(weakness, "Description")
        extended = _child_text(weakness, "Extended_Description")

        related_weaknesses = _collect_ids(
            weakness, "Related_Weaknesses", "Related_Weakness", "CWE_ID", "CWE-"
        )
        capec_ids = _collect_ids(
            weakness, "Related_Attack_Patterns", "Related_Attack_Pattern", "CAPEC_ID", "CAPEC-"
        )

        mitigations: list[str] = []
        mitigation_root = _child(weakness, "Potential_Mitigations")
        if mitigation_root is not None:
            for mitigation in _children(mitigation_root, "Mitigation"):
                text = _child_text(mitigation, "Description") or _normalized_text(mitigation)
                if text:
                    mitigations.append(text)

        text = compose(
            cwe_id,
            name,
            f"抽象层级: {_attr(weakness, 'Abstraction')}",
            f"状态: {status}" if status else "",
            description,
            extended,
            f"相关弱点: {', '.join(related_weaknesses)}" if related_weaknesses else "",
            f"相关攻击模式: {', '.join(capec_ids)}" if capec_ids else "",
            "缓解措施:",
            "\n".join(f"- {item}" for item in mitigations[:5]),
        )
        if not text:
            continue

        documents.append(
            build_document(
                text,
                "cwe",
                doc_key=make_doc_key("cwe", cwe_id),
                title=f"{cwe_id} {name}".strip(),
                section_path=f"CWE/{cwe_id}",
                source=source,
                filetype="xml",
                cwe_id=cwe_id,
                related_ids=sorted(set(related_weaknesses + capec_ids)),
            )
        )
    return documents


def parse_capec(xml_bytes: bytes, source: str) -> list:
    root = ElementTree.fromstring(xml_bytes)
    container = _child(root, "Attack_Patterns")
    if container is None:
        raise ValueError("CAPEC XML 结构异常：缺少 Attack_Patterns 节点")

    documents = []
    for pattern in _children(container, "Attack_Pattern"):
        status = _attr(pattern, "Status")
        if status.lower() in ("deprecated", "obsolete"):
            continue
        capec_id = f"CAPEC-{_attr(pattern, 'ID')}"
        name = _attr(pattern, "Name")
        description = _child_text(pattern, "Description") or _child_text(pattern, "Summary")

        cwe_ids = _collect_ids(pattern, "Related_Weaknesses", "Related_Weakness", "CWE_ID", "CWE-")

        attack_ids: list[str] = []
        taxonomy_root = _child(pattern, "Taxonomy_Mappings")
        if taxonomy_root is not None:
            for mapping in _children(taxonomy_root, "Taxonomy_Mapping"):
                # 官方 XML 写的是 Taxonomy_Name="ATTACK"，没有 & 符号；两种写法都兼容
                taxonomy_name = _attr(mapping, "Taxonomy_Name").upper().replace("&", "")
                if "ATTACK" not in taxonomy_name:
                    continue
                # Entry_ID 形如 1574.010（无 T 前缀），统一归一成 ATT&CK 编号 T1574.010
                entry = _child_text(mapping, "Entry_ID").upper()
                if entry:
                    attack_ids.append(f"T{entry.lstrip('T')}")

        mitigations: list[str] = []
        mitigation_root = _child(pattern, "Mitigations")
        if mitigation_root is not None:
            for mitigation in _children(mitigation_root, "Mitigation"):
                text = _normalized_text(mitigation)
                if text:
                    mitigations.append(text)

        text = compose(
            capec_id,
            name,
            f"抽象层级: {_attr(pattern, 'Abstraction')}",
            f"状态: {status}" if status else "",
            description,
            f"相关弱点: {', '.join(cwe_ids)}" if cwe_ids else "",
            f"对应 ATT&CK 技术: {', '.join(attack_ids)}" if attack_ids else "",
            "缓解措施:",
            "\n".join(f"- {item}" for item in mitigations[:5]),
        )
        if not text:
            continue

        documents.append(
            build_document(
                text,
                "capec",
                doc_key=make_doc_key("capec", capec_id),
                title=f"{capec_id} {name}".strip(),
                section_path=f"CAPEC/{capec_id}",
                source=source,
                filetype="xml",
                capec_id=capec_id,
                related_ids=sorted(set(cwe_ids + attack_ids)),
            )
        )
    return documents


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="同步 CWE 与 CAPEC")
    parser.add_argument("--recreate-source", action="store_true", help="先删除 source_type in (cwe, capec) 的旧文档")
    parser.add_argument("--refresh-cache", action="store_true")
    parser.add_argument("--cwe-file", type=Path, default=None, help="本地 CWE xml.zip，跳过下载")
    parser.add_argument("--capec-file", type=Path, default=None, help="本地 CAPEC xml，跳过下载")
    args = parser.parse_args()

    if args.cwe_file:
        cwe_zip = args.cwe_file
    else:
        cwe_zip = download_cached(
            settings.cwe_url, CWE_CACHE, ttl_hours=0 if args.refresh_cache else 168, settings=settings
        )
    if args.capec_file:
        capec_xml = args.capec_file
    else:
        capec_xml = download_cached(
            settings.capec_url, CAPEC_CACHE, ttl_hours=0 if args.refresh_cache else 168, settings=settings
        )
    for path in (cwe_zip, capec_xml):
        if not path.exists():
            raise SystemExit(f"文件不存在: {path}")

    documents = parse_cwe(extract_zip_member(cwe_zip, ".xml"), settings.cwe_url)
    documents += parse_capec(capec_xml.read_bytes(), settings.capec_url)
    log.info("CWE + CAPEC 解析出 {} 个 Document", len(documents))

    store = None
    deleted = 0
    if settings.export_dir:
        log.info("导出模式：只写 JSONL，不连接 Milvus -> {}", settings.export_dir)
        if args.recreate_source:
            log.warning("导出模式下 --recreate-source 会被忽略（每次导出覆盖同名文件）")
    else:
        store = get_store()
        store.ensure_collection()
        if args.recreate_source:
            deleted = store.delete_by_expr('source_type == "cwe" or source_type == "capec"')

    result = ingest(documents, store=store, skip_existing=not args.recreate_source, label="cwe+capec")
    log.info(
        "CWE/CAPEC 同步完成: 删除 {} 条旧文档，写入 {} 条，导出 {} 条",
        deleted,
        result["inserted"],
        result.get("exported", 0),
    )


if __name__ == "__main__":
    main()
