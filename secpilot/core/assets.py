"""资产清单与 CPE 匹配。

用途：把「安全通告检索」升级成「应急响应」——用户登记自己的项目用了哪些
组件（vendor / product / version），系统反查 NVD 语料里哪些 CVE 影响这些组件，
并按风险高低排序。

数据来源：``export_dir/nvd.jsonl`` 的 ``metadata.affected_cpes``（完整 CPE 匹配条件，
含版本区间与 ``vulnerable``）；旧语料只有 ``metadata.affected_products`` 时仍可构建。

旧语料遗留：早期导出的 CPE 只有 criteria、没有区间字段，version 段大量是 ``*``；
这类记录只能判定到 ``unknown``，需重建索引并重拉 NVD 才能补齐区间。
版本关系（``version_relation``）：

- ``exact``        CPE 写死了版本且与资产版本一致
- ``in_range``     命中了 versionStart/End 区间（含/不含端点按 NVD 语义）
- ``partial``      CPE 版本是资产版本的下位（``2.14`` 命中 ``2.14.1``）
- ``unknown``      CPE 版本是 ``*`` / ``-`` 且无区间，或版本不可解析
- ``out_of_range`` 有区间但资产版本落在区间外
- ``mismatch``     写死版本且明确不同

``unknown`` 只进 ``suspected``（待人工确认），绝不进主 ``findings``；
``out_of_range`` / ``mismatch`` 直接丢弃。

资产本身没有精确版本（导入时只有 ``>=2.0`` 这类范围约束或 ``${x.version}``
变量）时不参与判定，直接进 ``unresolved``，等用户补上版本再检测。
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

#: cpe_index 结构版本：2 起带 CPE 版本区间与 vulnerable 字段。
#: 旧库通过 ALTER TABLE 幂等补列，不删数据；索引内容缺失区间时重建即可补齐。
CPE_INDEX_SCHEMA_VERSION = 2

#: 资产产品名 -> CPE ``vendor:product`` 的别名表（PyPI 包名与 NVD 命名的常见错位）。
PRODUCT_ALIASES: dict[str, str] = {
    "requests": "python:requests",
    "jinja2": "palletsprojects:jinja",
    "pillow": "python:pillow",
    "pyyaml": "pyyaml:pyyaml",
    "flask": "palletsprojects:flask",
    "django": "djangoproject:django",
}

#: 生态 -> 候选 vendor（按优先级）。资产表 ``source`` 记录 pypi/npm 等生态。
_ECOSYSTEM_VENDORS: dict[str, tuple[str, ...]] = {
    "pypi": ("python", "pypi", "pyyaml", "palletsprojects", "djangoproject"),
    "pip": ("python",),
    "npm": ("npmjs", "nodejs", "npm"),
    "yarn": ("npmjs", "nodejs", "npm"),
}

#: 关系 -> 置信度（参与 risk_score 折算）。
_MATCH_CONFIDENCE: dict[str, float] = {
    "exact": 1.0,
    "in_range": 0.95,
    "partial": 0.8,
    "unknown": 0.45,
}

#: 子串候选（产品名只是相似）的置信度，只能进 suspected。
_SUBSTRING_CONFIDENCE = 0.35

#: cpe_index 新增列：列名 -> DDL。旧库用 ALTER TABLE 幂等补齐。
_CPE_INDEX_COLUMNS: dict[str, str] = {
    "vulnerable": "INTEGER DEFAULT 1",
    "version_start_including": "TEXT",
    "version_start_excluding": "TEXT",
    "version_end_including": "TEXT",
    "version_end_excluding": "TEXT",
}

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
    vulnerable     INTEGER DEFAULT 1,
    version_start_including TEXT,
    version_start_excluding TEXT,
    version_end_including   TEXT,
    version_end_excluding   TEXT,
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


def _migrate_cpe_index(conn: sqlite3.Connection) -> None:
    """给旧版 assets.db 幂等补列（不删表、不动已有行）。"""
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(cpe_index)")}
    for column, ddl in _CPE_INDEX_COLUMNS.items():
        if column not in existing:
            conn.execute(f"ALTER TABLE cpe_index ADD COLUMN {column} {ddl}")
    conn.commit()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        _migrate_cpe_index(conn)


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


_NUMERIC_VERSION_RE = re.compile(r"^v?(\d+(?:\.\d+)*)(?:[-+~][0-9a-z.\-+]+)?$")
_VERSION_OPERATORS = ("<", ">", "=", "~", "^", "*", "|", "，", ",", " ")


def parse_version(value: Any) -> tuple[int, ...] | None:
    """把 ``1.2.3`` / ``v1.2`` 解析成可比较的整数元组。

    范围表达式（``>=2.0``）、通配符（``1.*``）、变量（``${x.version}``）
    一律返回 ``None``，由调用方判为 ``unknown``，绝不猜成某个具体版本。
    """
    text = str(value or "").strip().lower()
    if not text:
        return None
    if any(token in text for token in _VERSION_OPERATORS):
        return None
    match = _NUMERIC_VERSION_RE.match(text)
    if not match:
        return None
    try:
        return tuple(int(part) for part in match.group(1).split("."))
    except ValueError:
        return None


def compare_versions(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    """逐段比较版本元组，缺失段补 0（``1.0`` == ``1.0.0``）。"""
    size = max(len(left), len(right))
    padded_left = left + (0,) * (size - len(left))
    padded_right = right + (0,) * (size - len(right))
    return (padded_left > padded_right) - (padded_left < padded_right)


def _is_prefix_version(short: tuple[int, ...], long: tuple[int, ...]) -> bool:
    return len(short) < len(long) and long[: len(short)] == short


def version_relation(
    asset_version: str,
    cpe_version: str,
    *,
    version_start_including: str | None = None,
    version_start_excluding: str | None = None,
    version_end_including: str | None = None,
    version_end_excluding: str | None = None,
    vulnerable: bool = True,
) -> str:
    """判断资产版本与 CPE 版本/区间的关系。

    区间优先于 criteria 里的 version 段：NVD 的受影响范围通常写成
    ``criteria=.../flask:*`` + ``versionEndExcluding=1.0``。
    ``vulnerable=False`` 是运行平台约束，不参与中招判定。
    """
    if not vulnerable:
        return "out_of_range"

    bounds = {
        "start_including": version_start_including,
        "start_excluding": version_start_excluding,
        "end_including": version_end_including,
        "end_excluding": version_end_excluding,
    }
    has_range = any(str(value or "").strip() for value in bounds.values())

    asset = parse_version(asset_version)
    if asset is None:
        return "unknown"

    if has_range:
        parsed: dict[str, tuple[int, ...]] = {}
        for name, value in bounds.items():
            text = str(value or "").strip()
            if not text:
                continue
            parsed_bound = parse_version(text)
            if parsed_bound is None:
                # 区间边界不可解析：无法判定，交给人工确认，不能误杀。
                return "unknown"
            parsed[name] = parsed_bound
        if "start_including" in parsed and compare_versions(asset, parsed["start_including"]) < 0:
            return "out_of_range"
        if "start_excluding" in parsed and compare_versions(asset, parsed["start_excluding"]) <= 0:
            return "out_of_range"
        if "end_including" in parsed and compare_versions(asset, parsed["end_including"]) > 0:
            return "out_of_range"
        if "end_excluding" in parsed and compare_versions(asset, parsed["end_excluding"]) >= 0:
            return "out_of_range"
        return "in_range"

    cpe = parse_version(cpe_version)
    if cpe is None:
        # ``*`` / ``-`` / 不可解析：只知道产品受影响，版本需人工确认。
        return "unknown"
    if compare_versions(asset, cpe) == 0:
        return "exact"
    if _is_prefix_version(asset, cpe) or _is_prefix_version(cpe, asset):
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
        schema = conn.execute(
            "SELECT value FROM meta WHERE key='cpe_index_schema_version'"
        ).fetchone()
    try:
        schema_version = int(schema["value"]) if schema else 0
    except (TypeError, ValueError):
        schema_version = 0
    return {
        "cpe_rows": rows,
        "cve_count": cves,
        "built_at": built["value"] if built else None,
        "ready": rows > 0,
        "schema_version": schema_version,
        "schema_current": schema_version >= CPE_INDEX_SCHEMA_VERSION,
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


_CPE_INDEX_INSERT = (
    "INSERT INTO cpe_index (vendor, product, version, part, cve_id, cvss_score, severity,"
    " published_date, in_kev, epss_score, vulnerable, version_start_including,"
    " version_start_excluding, version_end_including, version_end_excluding, description)"
    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)


def _iter_affected_cpes(metadata: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """优先读新字段 ``affected_cpes``；旧语料回落到 ``affected_products``。"""
    affected = metadata.get("affected_cpes")
    if isinstance(affected, list) and affected:
        for item in affected:
            if isinstance(item, dict) and item.get("criteria"):
                yield item
        return
    for cpe in split_cpes(metadata.get("affected_products")):
        yield {"criteria": cpe, "vulnerable": True}


def _bound(value: Any) -> str | None:
    text = str(value or "").strip().lower()
    return text or None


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
    # 旧结构索引（缺区间字段）即使有数据也要重建，否则区间信息永远是空的。
    if status["ready"] and status["schema_current"] and not force:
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

                seen: set[tuple[Any, ...]] = set()
                for match in _iter_affected_cpes(meta):
                    parsed = parse_cpe(str(match.get("criteria") or ""))
                    if not parsed:
                        continue
                    part, vendor, product, version = parsed
                    start_including = _bound(match.get("versionStartIncluding"))
                    start_excluding = _bound(match.get("versionStartExcluding"))
                    end_including = _bound(match.get("versionEndIncluding"))
                    end_excluding = _bound(match.get("versionEndExcluding"))
                    vulnerable = 1 if match.get("vulnerable", True) else 0
                    key = (
                        vendor, product, version,
                        start_including, start_excluding, end_including, end_excluding,
                        vulnerable,
                    )
                    if key in seen:
                        continue
                    seen.add(key)
                    buffer.append(
                        (
                            vendor, product, version, part, cve_id, cvss, severity, published,
                            in_kev, epss, vulnerable,
                            start_including, start_excluding, end_including, end_excluding,
                            description,
                        )
                    )
                    total_cpes += 1

                if len(buffer) >= _INDEX_BATCH:
                    conn.executemany(_CPE_INDEX_INSERT, buffer)
                    conn.commit()
                    buffer.clear()

        if buffer:
            conn.executemany(_CPE_INDEX_INSERT, buffer)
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
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('cpe_index_schema_version', ?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(CPE_INDEX_SCHEMA_VERSION),),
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


def set_asset_versions(project_id: str, items: Iterable[dict[str, Any]]) -> int:
    """给已登记的组件补精确版本，返回实际更新的条数。

    只改属于该项目的资产；补完顺手清掉导入时写的「待补版本」备注。
    """
    init_db()
    get_project(project_id)  # 校验项目存在
    now = _now()
    updated = 0
    with connect() as conn:
        for item in items:
            asset_id = (item.get("asset_id") or "").strip()
            version = (item.get("version") or "").strip()
            if not asset_id or not version:
                continue
            cur = conn.execute(
                "UPDATE assets"
                " SET version=?, note=CASE WHEN note LIKE '待补版本%' THEN '' ELSE note END"
                " WHERE id=? AND project_id=?",
                (version, asset_id, project_id),
            )
            updated += cur.rowcount
        if updated:
            conn.execute("UPDATE projects SET updated_at=? WHERE id=?", (now, project_id))
        conn.commit()
    return updated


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

    # 生态前缀：PyPI 的 requests 在 CPE 里可能是 python:requests / python-requests
    push(f"python-{key}")
    push(key.replace("_", "-"))
    return out


def alias_target(product: str) -> tuple[str, str] | None:
    """查产品别名表，返回归一化的 ``(vendor, product)``。"""
    for name in product_variants(product):
        target = PRODUCT_ALIASES.get(name)
        if not target:
            continue
        vendor, _, prod = target.partition(":")
        if vendor and prod:
            return norm(vendor), norm(prod)
    return None


def _lookup_product(
    conn: sqlite3.Connection,
    vendor: str,
    product: str,
    ecosystem: str = "",
) -> tuple[list[sqlite3.Row], str]:
    """按「精确 vendor+product → 生态约束 → 别名 → 精确 product → 子串候选」查索引。

    返回 ``(rows, match_source)``。只有前四级算产品命中；``substring``
    仅作候选，调用方必须把它降级到 ``suspected``，不能当确认结果。
    """
    names = product_variants(product)

    # 1) 精确 vendor + product
    if vendor:
        for name in names:
            rows = conn.execute(
                "SELECT * FROM cpe_index WHERE vendor=? AND product=?", (vendor, name)
            ).fetchall()
            if rows:
                return rows, "vendor_product"

    # 2) ecosystem 约束：pypi/npm 等生态有稳定的 vendor 集合
    eco_key = norm(ecosystem) or norm(vendor)
    for eco_vendor in _ECOSYSTEM_VENDORS.get(eco_key, ()):
        for name in names:
            rows = conn.execute(
                "SELECT * FROM cpe_index WHERE vendor=? AND product=?", (eco_vendor, name)
            ).fetchall()
            if rows:
                return rows, "ecosystem"

    # 3) 别名表（PyPI 名与 NVD 命名错位，如 jinja2 -> palletsprojects:jinja）
    target = alias_target(product)
    if target:
        rows = conn.execute(
            "SELECT * FROM cpe_index WHERE vendor=? AND product=?", target
        ).fetchall()
        if rows:
            return rows, "alias"

    # 4) 精确 product（vendor 未登记/推断失败时仍可凭产品名定位）
    for name in names:
        rows = conn.execute("SELECT * FROM cpe_index WHERE product=?", (name,)).fetchall()
        if rows:
            return rows, "product"

    # 5) 子串仅作候选。只做「CPE product 包含资产名」单向匹配；
    #    反向 ``? LIKE '%' || product || '%'`` 会让 sqlalchemyda 前缀命中
    #    sqlalchemy 这类不同产品，已删除。
    for name in names:
        if len(name) < 3:
            continue
        rows = conn.execute(
            "SELECT * FROM cpe_index WHERE product LIKE ? LIMIT 400", (f"%{name}%",)
        ).fetchall()
        if rows:
            return rows, "substring"
    return [], ""


#: 关系强弱，用于同一 CVE 多次命中时保留最强证据。
_RELATION_RANK: dict[str, int] = {
    "exact": 5,
    "in_range": 4,
    "partial": 3,
    "unknown": 2,
    "out_of_range": 1,
    "mismatch": 0,
}


def _match_item(
    row: sqlite3.Row,
    asset: dict[str, Any],
    *,
    relation: str,
    source: str,
    base_risk: float,
) -> dict[str, Any]:
    confidence = (
        _SUBSTRING_CONFIDENCE if source == "substring" else _MATCH_CONFIDENCE.get(relation, 0.4)
    )
    score = round(base_risk * confidence, 1)
    return {
        "cve_id": row["cve_id"],
        "cvss_score": row["cvss_score"],
        "severity": row["severity"],
        "published_date": row["published_date"],
        "in_kev": bool(row["in_kev"]),
        "epss_score": row["epss_score"],
        "description": row["description"],
        "base_risk_score": base_risk,
        "risk_score": score,
        "risk_level": risk_level(score),
        # 旧字段保留，前端/脚本可能已在读
        "version_relation": relation,
        "match_relation": relation,
        "match_confidence": confidence,
        "match_source": source,
        "asset_id": asset["id"],
        "asset_vendor": asset["vendor"],
        "asset_product": asset["product"],
        "asset_version": asset["version"],
        "cpe_vendor": row["vendor"],
        "cpe_product": row["product"],
        "cpe_version": row["version"],
        "cpe_version_start_including": row["version_start_including"],
        "cpe_version_start_excluding": row["version_start_excluding"],
        "cpe_version_end_including": row["version_end_including"],
        "cpe_version_end_excluding": row["version_end_excluding"],
    }


def _item_is_better(candidate: dict[str, Any], current: dict[str, Any] | None) -> bool:
    if current is None:
        return True
    candidate_rank = (_RELATION_RANK.get(candidate["match_relation"], 0), candidate["risk_score"])
    current_rank = (_RELATION_RANK.get(current["match_relation"], 0), current["risk_score"])
    return candidate_rank > current_rank


def match_project(project_id: str, *, limit: int = 500) -> dict[str, Any]:
    """把项目资产与 CPE 索引比对，返回按风险分降序的中招清单。

    - ``exact`` / ``in_range`` / ``partial`` → ``findings``（确认中招）
    - ``unknown`` / 子串候选 → ``suspected``（待人工确认）
    - ``out_of_range`` / ``mismatch`` / ``vulnerable=False`` → 丢弃
    """
    init_db()
    assets = list_assets(project_id)
    if not assets:
        return {
            "project_id": project_id, "assets": 0, "matched": 0, "suspected_count": 0,
            "findings": [], "suspected": [], "unresolved": [],
        }

    status = index_status()
    if not status["ready"]:
        raise RuntimeError("CPE 索引尚未构建，请先调用 POST /assets/index/build")

    findings: dict[str, dict[str, Any]] = {}
    suspected: dict[str, dict[str, Any]] = {}
    unresolved: list[dict[str, Any]] = []

    with connect() as conn:
        for asset in assets:
            vendor = norm(asset["vendor"])
            product = norm(asset["product"])
            if not product:
                continue

            # 没有精确版本的组件（导入时的范围约束 / 变量版本）不参与判定：
            # 拿范围去比 CPE 要么全中要么全不中，只会误导。先让用户补版本。
            if not (asset["version"] or "").strip():
                unresolved.append(
                    {"asset_id": asset["id"], "product": asset["product"], "vendor": asset["vendor"],
                     "version": "", "reason": "没有精确版本，先在「待补版本」里补上再检测"}
                )
                continue

            rows, source = _lookup_product(conn, vendor, product, asset.get("source") or "")

            if not rows:
                unresolved.append(
                    {"asset_id": asset["id"], "product": asset["product"], "vendor": asset["vendor"],
                     "version": asset["version"], "reason": "CPE 索引里找不到该产品"}
                )
                continue

            for row in rows:
                if not int(row["vulnerable"] if row["vulnerable"] is not None else 1):
                    # 这是 CPE 平台约束（vulnerable=false），不是受影响产品
                    continue
                if source == "substring":
                    # 产品名只是相似候选，版本关系无权定性
                    relation = "unknown"
                else:
                    relation = version_relation(
                        asset["version"],
                        row["version"],
                        version_start_including=row["version_start_including"],
                        version_start_excluding=row["version_start_excluding"],
                        version_end_including=row["version_end_including"],
                        version_end_excluding=row["version_end_excluding"],
                    )
                if relation in ("out_of_range", "mismatch"):
                    continue

                base_risk = risk_score(row["cvss_score"], row["epss_score"], bool(row["in_kev"]))
                item = _match_item(
                    row, asset, relation=relation, source=source, base_risk=base_risk
                )

                if relation in ("exact", "in_range", "partial"):
                    bucket = findings
                else:
                    bucket = suspected
                    item["reason"] = (
                        "产品名仅子串匹配（候选），需确认是否同一产品"
                        if source == "substring"
                        else "CPE 未给出可判定的版本区间（version=* / 无区间），需人工确认版本"
                    )

                current = bucket.get(item["cve_id"])
                if _item_is_better(item, current):
                    bucket[item["cve_id"]] = item

    # 同一 CVE 只要有一条确认命中，就不再重复列进 suspected
    suspected = {key: value for key, value in suspected.items() if key not in findings}

    ordered = sorted(
        findings.values(),
        key=lambda item: (item["risk_score"], item["cvss_score"] or 0),
        reverse=True,
    )[:limit]
    ordered_suspected = sorted(
        suspected.values(),
        key=lambda item: (item["base_risk_score"], item["cvss_score"] or 0),
        reverse=True,
    )[:limit]

    return {
        "project_id": project_id,
        "assets": len(assets),
        "matched": len(findings),
        "returned": len(ordered),
        "suspected_count": len(suspected),
        "findings": ordered,
        "suspected": ordered_suspected,
        "unresolved": unresolved,
        "index": status,
    }


# --------------------------------------------------------------------------- 厂商推断


def suggest_vendors(product: str, *, limit: int = 8) -> list[dict[str, Any]]:
    """给产品名找候选 vendor，用于导入依赖文件后自动补全。

    别名优先：``jinja2`` 直接对应 ``palletsprojects:jinja``；其次精确 product，
    最后才用子串，避免 ``github:pull-requests-and-issues`` 顶掉 ``python:requests``。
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
        target = alias_target(key)
        if target:
            rows = conn.execute(
                sql.format(cond="vendor=? AND product=?"), (*target, limit)
            ).fetchall()
            out = [dict(row) for row in rows]
        if not out:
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
