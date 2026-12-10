"""NVD CVE API 2.0 同步。

官方约束（逐条落实）：
- lastModStartDate/lastModEndDate 与 pubStartDate/pubEndDate 都必须成对出现；
- 单个日期区间最大 120 个连续自然日，超长自动切成多个 <=120 天切片；
- resultsPerPage 上限 2000；
- 限流：无 Key 5 次/滚动 30 秒，有 Key 50 次/滚动 30 秒（RollingRateLimiter）；
- 官方建议增量最多每 2 小时一次（NVD_MIN_SYNC_INTERVAL_MINUTES，默认 120）；
- 日期格式 ISO-8601 扩展格式，如 2026-12-05T10:00:00Z；
- API Key 放请求头 apiKey（大小写敏感），值读 .env 的 NVD_API_KEY；
- 失败重试 3 次，指数退避（scripts/_sync_common.http_get_json）；
- 只入库 CVSS >= NVD_CVSS_MIN（默认 0.0，保留全部；无 CVSS 的记录 cvss_score=None）；
- CPE 匹配条件完整保留 criteria / vulnerable / versionStart(In|Ex)cluding /
  versionEnd(In|Ex)cluding，写入 metadata.affected_cpes，旧 affected_products 继续保留；

lastModified 的两个陷阱（已在代码中区分处理）：
1. 会变：NVD 发布新 CVE、分析后改变状态、CNA 修改已发布记录 -> lastModified 更新，增量能抓到。
2. 不会变：vulnStatus 改为 "Undergoing Analysis"、NVD 修改此前关联的 CPE 记录 ->
   lastModified 不动，只靠增量会漏掉受影响产品变更。
因此：增量同步会漏 CPE 更新，必须周期性执行 --full 做兜底；--full 结束后把增量
起点回退 120 天，让下一轮增量覆盖「老 CVE 被重新分析」的窗口。

用法：
  python -m scripts.sync_nvd --full --recreate
  python -m scripts.sync_nvd --incremental
  python -m scripts.sync_nvd --incremental --days 3 --force
  python -m scripts.sync_nvd --full --start-date 2024-01-01
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from langchain_core.documents import Document

from core.config import Settings, get_settings
from core.splitter import parse_date
from core.vectorstore import get_store
from scripts._sync_common import (
    JsonlExporter,
    build_document,
    compose,
    http_get_json,
    ingest,
    load_kev_index,
    make_doc_key,
    severity_for,
)
from utils.log_utils import log

MAX_WINDOW_DAYS = 120
RATE_LIMIT_PERIOD_SECONDS = 30.0
CHECKPOINT_NAME = "checkpoint.json"


# --------------------------------------------------------------------- 工具
class RollingRateLimiter:
    """滚动窗口限流：保证任意 period 秒内不超过 max_calls 次请求。"""

    def __init__(self, max_calls: int, period_seconds: float = RATE_LIMIT_PERIOD_SECONDS) -> None:
        if max_calls <= 0:
            raise ValueError("max_calls 必须大于 0")
        self.max_calls = max_calls
        self.period = period_seconds
        self._calls: deque[float] = deque()

    def acquire(self) -> None:
        now = time.monotonic()
        self._prune(now)
        if len(self._calls) >= self.max_calls:
            wait = self.period - (now - self._calls[0]) + 0.05
            log.info("触发 NVD 限流窗口，等待 {:.1f}s", wait)
            time.sleep(max(wait, 0.0))
            self._prune(time.monotonic())
        self._calls.append(time.monotonic())

    def _prune(self, now: float) -> None:
        while self._calls and now - self._calls[0] >= self.period:
            self._calls.popleft()


def format_nvd_time(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_start_date(value: str) -> datetime:
    """解析 ``--start-date``：支持 ``YYYY-MM-DD`` 与完整 ISO-8601。

    无时区按 UTC 处理；返回值统一为 UTC，供 pubStartDate / lastModStartDate 使用。
    """
    text = (value or "").strip()
    if not text:
        raise ValueError("--start-date 不能为空")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"--start-date 格式无效：{value}（示例：2024-01-01）") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def iter_windows(
    start: datetime,
    end: datetime,
    max_days: int = MAX_WINDOW_DAYS,
) -> Iterator[tuple[datetime, datetime]]:
    """把 [start, end) 切成若干 <=max_days 天的窗口，保证成对日期参数不越界。"""
    if max_days < 1 or max_days > MAX_WINDOW_DAYS:
        raise ValueError(f"窗口天数必须在 1~{MAX_WINDOW_DAYS} 之间")
    if start >= end:
        return
    cursor = start
    while cursor < end:
        window_end = min(cursor + timedelta(days=max_days), end)
        yield cursor, window_end
        cursor = window_end


def checkpoint_path(settings: Settings) -> Path:
    return settings.data_dir / CHECKPOINT_NAME


def read_checkpoint(settings: Settings) -> dict[str, Any]:
    """读取 data/checkpoint.json；兼容上一版 data/checkpoints/nvd.json。"""
    path = checkpoint_path(settings)
    if not path.exists():
        legacy = settings.checkpoint_dir / "nvd.json"
        if legacy.exists():
            log.warning("发现旧 checkpoint {}，自动迁移到 {}", legacy, path)
            path.write_text(legacy.read_text(encoding="utf-8"), encoding="utf-8")
        else:
            return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        log.warning("checkpoint 损坏，按无 checkpoint 处理: {}", path)
        return {}


def write_checkpoint(settings: Settings, payload: dict[str, Any]) -> Path:
    path = checkpoint_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


# ----------------------------------------------------------------- 解析 CVE
def extract_cvss(cve: dict[str, Any]) -> tuple[float | None, str]:
    """取该 CVE 可用的最高 CVSS 分数（v4 > v3.1 > v3.0 > v2），并归一化严重等级。

    完全没有 CVSS 指标时返回 ``(None, "")``，由上层保留为 nullable，
    不再用 0.0 冒充真实分数（0.0 会被误判成「已知无风险」）。
    """
    metrics = cve.get("metrics") or {}
    best_score: float | None = None
    best_severity = ""
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key) or []:
            data = entry.get("cvssData") or {}
            try:
                score = float(data.get("baseScore") or 0.0)
            except (TypeError, ValueError):
                continue
            if best_score is None or score > best_score:
                best_score = score
                best_severity = str(data.get("baseSeverity") or entry.get("baseSeverity") or "")
    return best_score, best_severity.upper()


def extract_description(cve: dict[str, Any]) -> str:
    descriptions = cve.get("descriptions") or []
    for entry in descriptions:
        if entry.get("lang") == "en" and entry.get("value"):
            return str(entry["value"]).strip()
    for entry in descriptions:
        if entry.get("value"):
            return str(entry["value"]).strip()
    return ""


#: cpeMatch 里与版本区间相关的字段（NVD 原始 camelCase 命名）。
_CPE_RANGE_FIELDS = (
    "versionStartIncluding",
    "versionStartExcluding",
    "versionEndIncluding",
    "versionEndExcluding",
)


def extract_affected_cpes(cve: dict[str, Any], limit: int = 30) -> list[dict[str, Any]]:
    """从 ``configurations.nodes[].cpeMatch``（含 children）提取完整 CPE 匹配条件。

    旧实现只保留 ``criteria``，把 ``versionStartIncluding`` /
    ``versionEndExcluding`` 等区间字段全丢了，导致 ``.../flask:*`` 这类 CPE
    无法判断真实受影响版本。这里原样保留区间与 ``vulnerable``：
    ``vulnerable=False`` 的条目是运行平台约束，不是受影响产品。
    """
    affected: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()

    def walk(nodes: list[dict[str, Any]]) -> None:
        for node in nodes:
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria")
                if not criteria:
                    continue
                item: dict[str, Any] = {
                    "criteria": str(criteria),
                    "vulnerable": bool(match.get("vulnerable", True)),
                }
                for field in _CPE_RANGE_FIELDS:
                    value = match.get(field)
                    if value:
                        item[field] = str(value)
                key = tuple(item.get(field) for field in ("criteria", *_CPE_RANGE_FIELDS)) + (
                    item["vulnerable"],
                )
                if key in seen:
                    continue
                seen.add(key)
                affected.append(item)
            walk(node.get("children") or [])

    for configuration in cve.get("configurations") or []:
        walk(configuration.get("nodes") or [])
    return affected[:limit]


def extract_products(cve: dict[str, Any], limit: int = 30) -> list[str]:
    """提取受影响 CPE 字符串列表（旧字段 ``affected_products``，供检索兼容）。"""
    products = [item["criteria"] for item in extract_affected_cpes(cve, limit=limit)]
    return list(dict.fromkeys(products))[:limit]


def extract_cwe_ids(cve: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    for weakness in cve.get("weaknesses") or []:
        for description in weakness.get("description") or []:
            value = str(description.get("value") or "").strip()
            if value.startswith("CWE-"):
                ids.append(value)
    return sorted(set(ids))


def build_nvd_document(
    item: dict[str, Any],
    settings: Settings,
    kev_index: dict[str, dict[str, Any]],
) -> Document | None:
    cve = item.get("cve") or {}
    cve_id = str(cve.get("id") or "")
    if not cve_id:
        return None

    score, severity = extract_cvss(cve)
    if score is None:
        # 无 CVSS 的记录保留为 nullable；只有显式抬高了 --cvss-min 才过滤掉。
        if settings.nvd_cvss_min > 0:
            return None
    elif score < settings.nvd_cvss_min:
        return None
    if not severity and score is not None:
        severity = severity_for(score)

    description = extract_description(cve)
    published_date, published_ts = parse_date(cve.get("published"))
    cwe_ids = extract_cwe_ids(cve)
    affected_cpes = extract_affected_cpes(cve)
    products = [item["criteria"] for item in affected_cpes]
    references = [
        str(reference.get("url"))
        for reference in (cve.get("references") or [])
        if reference.get("url")
    ][:10]
    last_modified = str(cve.get("lastModified") or "")
    last_modified_date, last_modified_ts = parse_date(last_modified)
    synced_now = datetime.now(timezone.utc)
    synced_at = synced_now.isoformat(timespec="seconds")
    synced_ts = int(synced_now.timestamp())

    text = compose(
        cve_id,
        description,
        f"CVSS: {score} ({severity})" if score is not None else "",
        f"发布时间: {published_date}",
        f"最后修改: {last_modified}",
        f"CWE: {', '.join(cwe_ids)}" if cwe_ids else "",
        f"受影响产品: {'; '.join(products)}" if products else "",
        f"参考链接: {'; '.join(references)}" if references else "",
    )
    if not text:
        return None

    metadata: dict[str, Any] = {
        "cve_id": cve_id,
        "cvss_score": score,
        "severity": severity,
        "published_date": published_date,
        "published_ts": published_ts,
        "last_modified": last_modified,
        "last_modified_date": last_modified_date,
        "last_modified_ts": last_modified_ts,
        "synced_at": synced_at,
        "synced_ts": synced_ts,
        "related_ids": cwe_ids,
        # 旧字段保留：Milvus / 检索链路按字符串列表消费，兼容不动。
        "affected_products": products,
        # 新字段：完整 CPE 匹配条件（含版本区间与 vulnerable）。
        "affected_cpes": affected_cpes,
        "references": references,
        "in_kev": cve_id in kev_index,
    }
    if cwe_ids:
        metadata["cwe_id"] = cwe_ids[0]

    document = build_document(
        text,
        "nvd",
        doc_key=make_doc_key("nvd", cve_id),
        title=f"{cve_id} {description[:80]}".strip(),
        section_path=f"NVD/{cve_id}",
        source=f"{settings.nvd_base_url}?cveId={cve_id}",
        filetype="api",
        **metadata,
    )
    if score is None:
        # build_document 对 None 会回落成 0.0；这里显式置空，保持 nullable 语义。
        document.metadata["cvss_score"] = None
    return document


# ------------------------------------------------------------------- 同步
def fetch_page(
    settings: Settings,
    params: dict[str, Any],
    api_key: str,
    limiter: RollingRateLimiter,
) -> dict[str, Any]:
    limiter.acquire()
    headers = {"apiKey": api_key} if api_key else {}
    return http_get_json(settings.nvd_base_url, params=params, headers=headers, settings=settings)


def sync_window(
    start: datetime,
    end: datetime,
    *,
    mode: str,
    settings: Settings,
    api_key: str,
    limiter: RollingRateLimiter,
    kev_index: dict[str, dict[str, Any]],
    limit: int,
    hits_before: int,
    exporter: JsonlExporter | None = None,
) -> tuple[int, bool]:
    """同步一个日期窗口，返回 (本窗口入库文档数, 是否完整跑完)。"""
    prefix = "pub" if mode == "full" else "lastMod"
    page_size = min(max(1, settings.nvd_page_size), 2000)
    start_index = 0
    window_hits = 0
    fetched = 0
    completed = True
    truncated = False
    started_at = time.perf_counter()

    log.info("NVD 窗口 {} ~ {} ({})", format_nvd_time(start), format_nvd_time(end), prefix)
    while True:
        params = {
            f"{prefix}StartDate": format_nvd_time(start),
            f"{prefix}EndDate": format_nvd_time(end),
            "startIndex": start_index,
            "resultsPerPage": page_size,
            "noRejected": "",
        }
        payload = fetch_page(settings, params, api_key, limiter)
        vulnerabilities = payload.get("vulnerabilities") or []
        total_results = int(payload.get("totalResults") or 0)
        if not vulnerabilities:
            break

        documents = [
            document
            for document in (
                build_nvd_document(item, settings, kev_index) for item in vulnerabilities
            )
            if document is not None
        ]
        if limit:
            remaining = limit - (hits_before + window_hits)
            if remaining <= 0:
                truncated = truncated or bool(documents)
                documents = []
            elif len(documents) > remaining:
                truncated = True
                log.info("--limit {}：本页 {} 条截断为 {} 条", limit, len(documents), remaining)
                documents = documents[:remaining]
        if documents:
            result = ingest(documents, label="nvd", exporter=exporter)
            window_hits += result["inserted"] + result.get("exported", 0)

        fetched += len(vulnerabilities)
        start_index += len(vulnerabilities)
        elapsed = time.perf_counter() - started_at
        log.info(
            "NVD 分页 {}: 本页 {} 条，命中 {} 条，累计 {}/{}，用时 {:.1f}s",
            start_index - len(vulnerabilities),
            len(vulnerabilities),
            len(documents),
            start_index,
            total_results,
            elapsed,
        )

        if start_index >= total_results:
            break
        if limit and hits_before + window_hits >= limit:
            log.warning("达到 --limit {}，停在窗口中间，本次不推进 checkpoint", limit)
            completed = False
            break
        time.sleep(max(settings.nvd_rate_limit_seconds, 0.0))

    if truncated:
        log.warning("--limit 截断导致本窗口未完整同步，不推进 checkpoint")
        completed = False

    log.info(
        "NVD 窗口完成: 拉取 {} 条，入库 {} 条，窗口跨度 {:.1f} 天",
        fetched,
        window_hits,
        (end - start).total_seconds() / 86400,
    )
    return window_hits, completed


def main() -> None:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="同步 NVD CVE 数据到 Milvus")
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--full", action="store_true", help="按 pubStartDate/pubEndDate 全量拉取")
    mode_group.add_argument("--incremental", action="store_true", help="按 lastModStartDate/lastModEndDate 增量拉取")
    parser.add_argument("--days", type=int, default=0, help="增量回看天数（覆盖 checkpoint）")
    parser.add_argument(
        "--start-date",
        default="",
        help="显式指定同步起点（YYYY-MM-DD 或 ISO-8601）；不传则沿用原有逻辑",
    )
    parser.add_argument("--cvss-min", type=float, default=settings.nvd_cvss_min)
    parser.add_argument("--limit", type=int, default=0, help="本次最多入库多少个文档，0 表示不限")
    parser.add_argument("--recreate", action="store_true", help="先删集合再重建（破坏性）")
    parser.add_argument("--refresh-cache", action="store_true", help="强制重新下载 KEV 缓存")
    parser.add_argument("--force", action="store_true", help="忽略「增量间隔至少 2 小时」限制")
    args = parser.parse_args()

    mode = "full" if args.full else "incremental"
    settings = settings.model_copy(update={"nvd_cvss_min": args.cvss_min})
    now = datetime.now(timezone.utc)
    checkpoint = read_checkpoint(settings)

    # 官方建议增量最多每 2 小时一次
    if mode == "incremental" and not args.force:
        last_run = checkpoint.get("last_run")
        if last_run:
            try:
                elapsed = now - datetime.fromisoformat(str(last_run).replace("Z", "+00:00"))
            except ValueError:
                elapsed = None
            if elapsed is not None and elapsed < timedelta(minutes=settings.nvd_min_sync_interval_minutes):
                log.warning(
                    "上次增量同步距今 {:.0f} 分钟，未达到 {} 分钟间隔，跳过；需要强制执行加 --force",
                    elapsed.total_seconds() / 60,
                    settings.nvd_min_sync_interval_minutes,
                )
                return

    exporter: JsonlExporter | None = None
    if settings.export_dir:
        if args.recreate:
            parser.error("导出模式（SECPILOT_EXPORT_DIR）不连接 Milvus，--recreate 无意义")
        # 全量写临时文件、成功后原子替换；增量直接追加，避免覆盖旧语料。
        exporter = JsonlExporter(settings.export_dir, append=(mode != "full"))
        log.info("导出模式：只写 JSONL，不连接 Milvus -> {}", settings.export_dir)
    else:
        store = get_store()
        if args.recreate:
            store.create_collection(recreate=True)
        else:
            store.ensure_collection()

    if args.refresh_cache:
        from scripts._sync_common import download_cached

        download_cached(settings.kev_url, "known_exploited_vulnerabilities.json", ttl_hours=0, settings=settings)

    kev_index = load_kev_index(settings)
    api_key = settings.nvd_api_key_value
    max_calls = 50 if api_key else 5
    limiter = RollingRateLimiter(max_calls=max_calls, period_seconds=RATE_LIMIT_PERIOD_SECONDS)
    log.info(
        "NVD 模式={} apiKey={} 限流={}次/{}s 页大小={} CVSS>={}",
        mode,
        "有" if api_key else "无",
        max_calls,
        int(RATE_LIMIT_PERIOD_SECONDS),
        min(settings.nvd_page_size, 2000),
        args.cvss_min,
    )

    if args.start_date:
        try:
            start = parse_start_date(args.start_date)
        except ValueError as exc:
            parser.error(str(exc))
    elif mode == "full":
        if settings.nvd_years_back <= 0:
            parser.error("NVD_YEARS_BACK 必须大于 0")
        start = now - timedelta(days=365 * settings.nvd_years_back)
    elif args.days:
        start = now - timedelta(days=args.days)
    elif checkpoint.get("last_modified"):
        start = datetime.fromisoformat(str(checkpoint["last_modified"]).replace("Z", "+00:00"))
    else:
        log.warning("没有 checkpoint，增量退化为最近 30 天")
        start = now - timedelta(days=30)

    start = min(start, now)
    windows = list(iter_windows(start, now))
    log.info(
        "同步区间 {} ~ {}，跨度 {:.1f} 天，切成 {} 个窗口",
        format_nvd_time(start),
        format_nvd_time(now),
        (now - start).total_seconds() / 86400,
        len(windows),
    )
    if not windows:
        log.info("区间为空，无需同步")
        return

    base_total = int(checkpoint.get("total_synced", 0))
    inserted_total = 0
    completed_windows = 0
    success = False

    try:
        for window_start, window_end in windows:
            # NVD 偶发 503：整窗重试，导出的 doc_key 去重会消掉已写入的重复行。
            for attempt in range(1, 4):
                try:
                    window_hits, completed = sync_window(
                        window_start,
                        window_end,
                        mode=mode,
                        settings=settings,
                        api_key=api_key,
                        limiter=limiter,
                        kev_index=kev_index,
                        limit=args.limit,
                        hits_before=inserted_total,
                        exporter=exporter,
                    )
                    break
                except RuntimeError as exc:
                    if attempt >= 3:
                        raise
                    wait = 30 * attempt
                    log.warning(
                        "窗口 {} ~ {} 同步失败（第 {}/3 次），{}s 后重试: {}",
                        format_nvd_time(window_start),
                        format_nvd_time(window_end),
                        attempt,
                        wait,
                        exc,
                    )
                    time.sleep(wait)
            inserted_total += window_hits
            if not completed:
                write_checkpoint(
                    settings,
                    {
                        "last_modified": checkpoint.get("last_modified") or format_nvd_time(start),
                        "last_run": format_nvd_time(now),
                        "mode": mode,
                        "cvss_min": args.cvss_min,
                        "total_synced": base_total + inserted_total,
                        "windows_completed": int(checkpoint.get("windows_completed", 0)) + completed_windows,
                        "partial": True,
                    },
                )
                break

            completed_windows += 1
            cursor = window_end
            if mode == "full":
                # 全量按发布日拉取；把增量起点回退 120 天，补齐「老 CVE 被重新分析」的更新
                cursor = max(window_end - timedelta(days=MAX_WINDOW_DAYS), start)
            write_checkpoint(
                settings,
                {
                    "last_modified": format_nvd_time(cursor),
                    "last_run": format_nvd_time(now),
                    "mode": mode,
                    "cvss_min": args.cvss_min,
                    "total_synced": base_total + inserted_total,
                    "windows_completed": int(checkpoint.get("windows_completed", 0)) + completed_windows,
                    "last_window_start": format_nvd_time(window_start),
                    "last_window_end": format_nvd_time(window_end),
                    "partial": False,
                },
            )

        success = completed_windows == len(windows)
    finally:
        if exporter is not None:
            if success:
                exporter.commit()
            else:
                # 全量同步未完整跑完时丢弃临时快照，保留旧语料；增量已写入的保留。
                exporter.close()

    log.info("NVD 同步结束：本次入库 {} 条，完成 {}/{} 个窗口", inserted_total, completed_windows, len(windows))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log.warning("用户中断：checkpoint 保留在上一个完整窗口，下次增量会自动续跑")
        raise SystemExit(130)
