"""资产清单与 CPE 匹配。

用途：把「安全通告检索」升级成「应急响应」——用户登记自己的项目用了哪些
组件（vendor / product / version），系统反查 NVD 语料里哪些 CVE 影响这些组件，
并按风险高低排序。

数据来源：`export_dir/nvd.jsonl` 的 `metadata.affected_products`（标准 CPE 2.3），
覆盖率实测 100%。

已知限制：导出的 CPE 里 version 字段大量是 ``*``（NVD 的
versionStartIncluding / versionEndExcluding 范围信息在导出时没有保留）。
因此版本匹配分三级：

- ``exact``    CPE 版本与资产版本一致，可直接判定中招
- ``partial``  CPE 版本是资产版本的下位（``2.14`` 命中 ``2.14.1``），判定中招
- ``unknown``  CPE 版本是 ``*``，只知道该产品受影响，需人工确认版本
- ``mismatch`` 版本明确不同，不算中招（不进结果）
"""

from __future__ import annotations

import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

from core.config import get_settings
from utils.log_utils import log

# --------------------------------------------------------------------------- 常量

_CPE_PREFIX = "cpe:2.3:"
_INDEX_BATCH = 5000

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL,
    vendor      TEXT DEFAULT '',
    product     TEXT NOT NULL,
    version     TEXT DEFAULT '',
    part        TEXT DEFAULT 'a',
    source      TEXT DEFAULT 'manual',
    raw         TEXT DEFAULT '',
    note        TEXT DEFAULT '',
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assets_project ON assets(project_id);
CREATE INDEX IF NOT EXISTS idx_assets_vp      ON assets(vendor, product);

CREATE TABLE IF NOT EXISTS cpe_index (
    vendor         TEXT NOT NULL,
    product        TEXT NOT NULL,
    version        TEXT NOT NULL,
    part           TEXT NOT NULL,
    cve_id         TEXT NOT NULL,
    cvss_score     REAL,
    severity       TEXT,
    published_date TEXT,
    in_kev         INTEGER DEFAULT 0,
    epss_score     REAL,
    description    TEXT
);
CREATE INDEX IF NOT EXISTS idx_cpe_vp ON cpe_index(vendor, product);
CREATE INDEX IF NOT EXISTS idx_cpe_p  ON cpe_index(product);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


# --------------------------------------------------------------------------- 工具


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def norm(text: str | None) -> str:
    """归一化 vendor / product / version：去空白、转小写、下划线与空格转连字符。"""
    if not text:
        return ""
    return re.sub(r"[\s_]+", "-", str(text).strip().lower())


def db_path() -> Path:
    settings = get_settings()
    settings.ensure_dirs()
    return Path(settings.data_dir) / "assets.db"


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path()))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)


# --------------------------------------------------------------------------- CPE 解析


def parse_cpe(cpe: str) -> tuple[str, str, str, str] | None:
    """解析 CPE 2.3 字符串，返回 ``(part, vendor, product, version)``。

    ``cpe:2.3:a:druva:insync:6.8.0:*:*:*:*:macos:*:*`` -> ``('a','druva','insync','6.8.0')``
    """
    if not cpe or not cpe.startswith(_CPE_PREFIX):
        return None
    seg = cpe[len(_CPE_PREFIX):].split(":")
    if len(seg) < 5:
        return None
    part, vendor, product, version = seg[0], seg[1], seg[2], seg[3]
    if not product or product in ("*", "-"):
        return None
    return part, norm(vendor), norm(product), (version or "*").strip().lower()


def split_cpes(raw: Any) -> Iterator[str]:
    """遍历 ``affected_products``。

    导出语料里该字段是 **list[str]**；为兼容手工构造的字符串输入，
    同时支持 ``;`` 分隔的字符串。
    """
    if not raw:
        return
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, str) and item.strip():
                yield item.strip()
        return
    for item in str(raw).split(";"):
        item = item.strip()
        if item:
            yield item


def version_relation(asset_version: str, cpe_version: str) -> str:
    """判断资产版本与 CPE 版本的关系。"""
    cpe_version = (cpe_version or "").strip().lower()
    if cpe_version in ("", "*", "-"):
        return "unknown"
    asset_version = (asset_version or "").strip().lower()
    if not asset_version:
        return "unknown"
    if asset_version == cpe_version:
        return "exact"
    # 2.14 命中 2.14.1
    if cpe_version.startswith(asset_version + ".") or asset_version.startswith(cpe_version + "."):
        return "partial"
    return "mismatch"


def risk_score(cvss: float | None, epss: float | None, in_kev: bool) -> float:
    """风险分 0-100 = CVSS 归一化 50 + EPSS 30 + KEV 20。

    旧公式 ``cvss*10 * (0.3+0.7*epss) * (1.5 if kev)`` 在真实数据上会饱和：
    KEV 条目的 EPSS 普遍 >0.9，cvss 8.0 / epss 0.99 / kev 就会算出 120 再被 min 截到 100，
    导致前几十条全部并列 100，排序失去区分度。改成分项加权后不再饱和。

    参考取值：
    10.0 / 0.97 / KEV → 99.1 critical    10.0 / 0.50 / 否 → 65.0 high
     7.5 / 0.02 / 否 → 38.1 medium        5.0 / 0.001 / 否 → 25.0 low
    """
    cvss = float(cvss or 0.0)
    epss = min(max(float(epss or 0.0), 0.0), 1.0)
    score = (cvss / 10.0) * 50.0 + epss * 30.0 + (20.0 if in_kev else 0.0)
    return round(min(score, 100.0), 1)


def risk_level(score: float) -> str:
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


# --------------------------------------------------------------------------- CPE 索引构建


def index_status() -> dict[str, Any]:
    init_db()
    with connect() as conn:
        rows = conn.execute("SELECT COUNT(*) AS n FROM cpe_index").fetchone()["n"]
        built = conn.execute("SELECT value FROM meta WHERE key='cpe_index_built_at'").fetchone()
        cves = conn.execute("SELECT COUNT(DISTINCT cve_id) AS n FROM cpe_index").fetchone()["n"]
    return {
        "cpe_rows": rows,
        "cve_count": cves,
        "built_at": built["value"] if built else None,
        "ready": rows > 0,
    }


def _load_epss(root: Path) -> dict[str, float]:
    """读 ``epss.jsonl`` 建 ``{cve_id: epss_score}``。

    NVD 导出行里的 ``epss_score`` 实测恒为 0（EPSS 是独立数据源，导出时没合并），
    所以索引构建时在这里补齐，否则风险分排序会退化成只看 CVSS。
    """
    src = root / "epss.jsonl"
    if not src.exists():
        log.warning("找不到 {}，EPSS 将全部为 0", src)
        return {}
    mapping: dict[str, float] = {}
    with src.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            meta = obj.get("metadata") or {}
            cve_id = meta.get("cve_id")
            score = meta.get("epss_score")
            if cve_id and score is not None:
                try:
                    mapping[cve_id] = float(score)
                except (TypeError, ValueError):
                    continue
    log.info("EPSS 载入 {} 条", len(mapping))
    return mapping


def build_cpe_index(export_dir: str | Path | None = None, *, force: bool = False) -> dict[str, Any]:
    """从 ``nvd.jsonl`` 流式构建 CPE 索引。耗时约 30 秒（151,707 行）。"""
    init_db()
    settings = get_settings()
    root = Path(export_dir or settings.export_dir or "")
    if not root:
        raise ValueError("未配置 export_dir（SECPILOT_EXPORT_DIR），无法定位 nvd.jsonl")
    src = root / "nvd.jsonl"
    if not src.exists():
        raise FileNotFoundError(f"找不到 {src}")

    status = index_status()
    if status["ready"] and not force:
        return {**status, "skipped": True}

    started = _now()
    log.info("开始构建 CPE 索引：{}", src)
    epss_map = _load_epss(root)

    with connect() as conn:
        conn.execute("DELETE FROM cpe_index")
        conn.commit()

    total_lines = 0
    total_cpes = 0
    buffer: list[tuple] = []

    with connect() as conn:
        with src.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                total_lines += 1
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                meta = obj.get("metadata") or {}
                cve_id = meta.get("cve_id")
                if not cve_id:
                    continue
                desc = (obj.get("page_content") or "").split("\n")
                # page_content 第 2 行是英文描述
                description = desc[1].strip() if len(desc) > 1 else ""
                cvss = meta.get("cvss_score")
                severity = meta.get("severity")
                published = meta.get("published_date")
                in_kev = 1 if meta.get("in_kev") else 0
                # NVD 行的 epss_score 恒为 0，用 epss.jsonl 补齐
                epss = epss_map.get(cve_id)
                if epss is None:
                    epss = meta.get("epss_score")

                seen: set[tuple[str, str, str]] = set()
                for cpe in split_cpes(meta.get("affected_products")):
                    parsed = parse_cpe(cpe)
                    if not parsed:
                        continue
                    part, vendor, product, version = parsed
                    key = (vendor, product, version)
                    if key in seen:
                        continue
                    seen.add(key)
                    buffer.append(
                        (vendor, product, version, part, cve_id, cvss, severity, published, in_kev, epss, description)
                    )
                    total_cpes += 1

                if len(buffer) >= _INDEX_BATCH:
                    conn.executemany(
                        "INSERT INTO cpe_index (vendor, product, version, part, cve_id, cvss_score,"
                        " severity, published_date, in_kev, epss_score, description)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        buffer,
                    )
                    conn.commit()
                    buffer.clear()

        if buffer:
            conn.executemany(
                "INSERT INTO cpe_index (vendor, product, version, part, cve_id, cvss_score,"
                " severity, published_date, in_kev, epss_score, description)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                buffer,
            )
            conn.commit()
            buffer.clear()

        conn.execute(
            "INSERT INTO meta(key, value) VALUES('cpe_index_built_at', ?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (started,),
        )
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('cpe_index_source', ?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(src),),
        )
        conn.commit()

    result = index_status()
    log.info("CPE 索引完成：{} 行 CVE / {} 条 CPE", result["cve_count"], result["cpe_rows"])
    return {**result, "source_lines": total_lines, "cpe_inserted": total_cpes, "skipped": False}


# --------------------------------------------------------------------------- 项目 CRUD


def create_project(name: str, description: str = "") -> dict[str, Any]:
    init_db()
    pid = uuid.uuid4().hex[:12]
    now = _now()
    with connect() as conn:
        conn.execute(
            "INSERT INTO projects (id, name, description, created_at, updated_at) VALUES (?,?,?,?,?)",
            (pid, name.strip(), description.strip(), now, now),
        )
        conn.commit()
    return get_project(pid)


def get_project(project_id: str) -> dict[str, Any]:
    init_db()
    with connect() as conn:
        row = conn.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        if not row:
            raise KeyError(f"项目不存在：{project_id}")
        count = conn.execute(
            "SELECT COUNT(*) AS n FROM assets WHERE project_id=?", (project_id,)
        ).fetchone()["n"]
    data = dict(row)
    data["asset_count"] = count
    return data


def list_projects() -> list[dict[str, Any]]:
    init_db()
    with connect() as conn:
        rows = conn.execute(
            "SELECT p.*, (SELECT COUNT(*) FROM assets a WHERE a.project_id=p.id) AS asset_count"
            " FROM projects p ORDER BY p.created_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def delete_project(project_id: str) -> bool:
    init_db()
    with connect() as conn:
        conn.execute("DELETE FROM assets WHERE project_id=?", (project_id,))
        cur = conn.execute("DELETE FROM projects WHERE id=?", (project_id,))
        conn.commit()
    return cur.rowcount > 0


# --------------------------------------------------------------------------- 资产 CRUD


def add_assets(project_id: str, items: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    init_db()
    get_project(project_id)  # 校验项目存在
    now = _now()
    created: list[dict[str, Any]] = []
    rows: list[tuple] = []
    for item in items:
        product = (item.get("product") or "").strip()
        if not product:
            continue
        aid = uuid.uuid4().hex[:12]
        rows.append(
            (
                aid,
                project_id,
                norm(item.get("vendor")),
                product.strip(),
                (item.get("version") or "").strip(),
                (item.get("part") or "a").strip().lower(),
                (item.get("source") or "manual").strip(),
                (item.get("raw") or "").strip(),
                (item.get("note") or "").strip(),
                now,
            )
        )
        created.append({"id": aid, "product": product})
    if rows:
        with connect() as conn:
            conn.executemany(
                "INSERT INTO assets (id, project_id, vendor, product, version, part, source, raw, note, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                rows,
            )
            conn.execute("UPDATE projects SET updated_at=? WHERE id=?", (now, project_id))
            conn.commit()
    return created


def list_assets(project_id: str) -> list[dict[str, Any]]:
    init_db()
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM assets WHERE project_id=? ORDER BY created_at DESC, product ASC",
            (project_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def delete_asset(asset_id: str) -> bool:
    init_db()
    with connect() as conn:
        cur = conn.execute("DELETE FROM assets WHERE id=?", (asset_id,))
        conn.commit()
    return cur.rowcount > 0


def clear_assets(project_id: str) -> int:
    init_db()
    with connect() as conn:
        cur = conn.execute("DELETE FROM assets WHERE project_id=?", (project_id,))
        conn.commit()
    return cur.rowcount


# --------------------------------------------------------------------------- 匹配


# --------------------------------------------------------------------------- 匹配


# Maven / npm / PyPI 的构件名常带模块后缀，而 CPE 里登记的是主产品名。
# 例：``log4j-core``（Maven artifactId）在 CPE 里是 ``apache:log4j``。
_MODULE_SUFFIXES = (
    "-core", "-api", "-common", "-client", "-server", "-lib", "-libs",
    "-utils", "-web", "-all", "-runtime", "-impl", "-bootstrap", "-bom",
    "-starter", "-starter-web", "-dependencies", "-parent", "-agent",
)


def product_variants(product: str) -> list[str]:
    """给出资产产品名的候选 CPE product 名，按可信度从高到低。"""
    key = norm(product)
    if not key:
        return []
    out: list[str] = [key]

    def push(cand: str) -> None:
        cand = norm(cand)
        if cand and cand not in out:
            out.append(cand)

    # 逐步剥掉模块后缀：log4j-core → log4j
    base = key
    for _ in range(3):
        for suffix in _MODULE_SUFFIXES:
            if base.endswith(suffix) and len(base) > len(suffix) + 1:
                base = base[: -len(suffix)]
                push(base)
                break
        else:
            break

    # 生态前缀：PyPI 的 requests 在 CPE 里是 python-requests:requests
    push(f"python-{key}")
    push(key.replace("_", "-"))
    return out


def _lookup_product(conn: sqlite3.Connection, vendor: str, product: str) -> list[sqlite3.Row]:
    """按 vendor + 产品名候选查 CPE 索引，逐级放宽。"""
    for name in product_variants(product):
        if vendor:
            rows = conn.execute(
                "SELECT * FROM cpe_index WHERE vendor=? AND product=?", (vendor, name)
            ).fetchall()
            if rows:
                return rows
        rows = conn.execute("SELECT * FROM cpe_index WHERE product=?", (name,)).fetchall()
        if rows:
            return rows

    # 最后一步：双向子串匹配（应对 CPE product 是资产名的子串，如 log4j-core ⊃ log4j）
    key = norm(product)
    if not key:
        return []
    rows = conn.execute(
        "SELECT * FROM cpe_index WHERE product LIKE ? LIMIT 400", (f"%{key}%",)
    ).fetchall()
    if rows:
        return rows
    return conn.execute(
        "SELECT * FROM cpe_index WHERE ? LIKE '%' || product || '%'"
        " AND length(product) >= 4 LIMIT 400",
        (key,),
    ).fetchall()


def match_project(project_id: str, *, limit: int = 500) -> dict[str, Any]:
    """把项目资产与 CPE 索引比对，返回按风险分降序的中招清单。"""
    init_db()
    assets = list_assets(project_id)
    if not assets:
        return {"project_id": project_id, "assets": 0, "matched": 0, "findings": [], "unresolved": []}

    status = index_status()
    if not status["ready"]:
        raise RuntimeError("CPE 索引尚未构建，请先调用 POST /assets/index/build")

    findings: dict[str, dict[str, Any]] = {}
    unresolved: list[dict[str, Any]] = []

    with connect() as conn:
        for asset in assets:
            vendor = norm(asset["vendor"])
            product = norm(asset["product"])
            if not product:
                continue

            rows = _lookup_product(conn, vendor, product)

            if not rows:
                unresolved.append(
                    {"asset_id": asset["id"], "product": asset["product"], "vendor": asset["vendor"],
                     "version": asset["version"], "reason": "CPE 索引里找不到该产品"}
                )
                continue

            for row in rows:
                rel = version_relation(asset["version"], row["version"])
                if rel == "mismatch":
                    continue
                cve_id = row["cve_id"]
                score = risk_score(row["cvss_score"], row["epss_score"], bool(row["in_kev"]))
                item = findings.get(cve_id)
                if item is None or score > item["risk_score"]:
                    findings[cve_id] = {
                        "cve_id": cve_id,
                        "cvss_score": row["cvss_score"],
                        "severity": row["severity"],
                        "published_date": row["published_date"],
                        "in_kev": bool(row["in_kev"]),
                        "epss_score": row["epss_score"],
                        "description": row["description"],
                        "risk_score": score,
                        "risk_level": risk_level(score),
                        "version_relation": rel,
                        "asset_id": asset["id"],
                        "asset_vendor": asset["vendor"],
                        "asset_product": asset["product"],
                        "asset_version": asset["version"],
                        "cpe_vendor": row["vendor"],
                        "cpe_product": row["product"],
                        "cpe_version": row["version"],
                    }
                elif rel == "exact" and item["version_relation"] != "exact":
                    item["version_relation"] = "exact"
                    item["asset_id"] = asset["id"]
                    item["asset_product"] = asset["product"]
                    item["asset_version"] = asset["version"]
                    item["cpe_version"] = row["version"]

    ordered = sorted(
        findings.values(),
        key=lambda f: (f["risk_score"], f["cvss_score"] or 0),
        reverse=True,
    )[:limit]

    return {
        "project_id": project_id,
        "assets": len(assets),
        "matched": len(findings),
        "returned": len(ordered),
        "findings": ordered,
        "unresolved": unresolved,
        "index": status,
    }


# --------------------------------------------------------------------------- 厂商推断


def suggest_vendors(product: str, *, limit: int = 8) -> list[dict[str, Any]]:
    """给产品名找候选 vendor，用于导入依赖文件后自动补全。

    精确匹配优先：``requests`` 应当返回 ``python-requests:requests``，
    而不是靠子串把 ``github:pull-requests-and-issues`` 顶上来。
    """
    init_db()
    key = norm(product)
    if not key:
        return []
    sql = (
        "SELECT vendor, product, COUNT(DISTINCT cve_id) AS cve_count"
        " FROM cpe_index WHERE {cond}"
        " GROUP BY vendor, product ORDER BY cve_count DESC LIMIT ?"
    )
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    with connect() as conn:
        for name in product_variants(key):
            rows = conn.execute(sql.format(cond="product=?"), (name, limit)).fetchall()
            for row in rows:
                pair = (row["vendor"], row["product"])
                if pair not in seen:
                    seen.add(pair)
                    out.append(dict(row))
            if out:
                break
        if not out:
            rows = conn.execute(
                sql.format(cond="product LIKE ?"), (f"%{key}%", limit)
            ).fetchall()
            out = [dict(r) for r in rows]
    return out[:limit]
