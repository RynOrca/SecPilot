"""资产清单与中招判定接口。

把「安全通告检索」升级成「应急响应」：用户登记项目用了哪些组件，
系统反查 NVD 语料（100% 覆盖 CPE 2.3），按风险分输出中招清单。

- 项目 CRUD：``/assets/projects``
- 资产 CRUD：``/assets/projects/{id}/items``
- 依赖文件导入：``POST /assets/projects/{id}/import``（单文件）
  与 ``POST /assets/projects/{id}/import-batch``（多文件，供「选文件夹自动扫描」用）
- 中招判定：``POST /assets/projects/{id}/match``
- CPE 索引：``/assets/index/status``、``POST /assets/index/build``
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from core import assets as store
from core import dep_parsers
from utils.log_utils import log

router = APIRouter(prefix="/assets", tags=["assets"])


# --------------------------------------------------------------------------- 模型


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=400)


class AssetItem(BaseModel):
    vendor: str = Field(default="", max_length=120)
    product: str = Field(min_length=1, max_length=160)
    version: str = Field(default="", max_length=60)
    part: str = Field(default="a", max_length=2)
    source: str = Field(default="manual", max_length=24)
    raw: str = Field(default="", max_length=300)
    note: str = Field(default="", max_length=200)


class AssetBatch(BaseModel):
    items: list[AssetItem] = Field(min_length=1, max_length=5000)


# 单文件 / 批量导入的上限
_MAX_FILE_BYTES = 8 * 1024 * 1024
_MAX_BATCH_FILES = 200
_MAX_BATCH_BYTES = 64 * 1024 * 1024


# --------------------------------------------------------------------------- 项目


@router.get("/projects", summary="项目列表")
async def list_projects() -> dict[str, Any]:
    return {"projects": await run_in_threadpool(store.list_projects)}


@router.post("/projects", summary="新建项目")
async def create_project(payload: ProjectCreate) -> dict[str, Any]:
    return await run_in_threadpool(store.create_project, payload.name, payload.description)


@router.get("/projects/{project_id}", summary="项目详情")
async def get_project(project_id: str) -> dict[str, Any]:
    try:
        return await run_in_threadpool(store.get_project, project_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.delete("/projects/{project_id}", summary="删除项目及其资产")
async def delete_project(project_id: str) -> dict[str, Any]:
    ok = await run_in_threadpool(store.delete_project, project_id)
    if not ok:
        raise HTTPException(status_code=404, detail="项目不存在")
    return {"deleted": True, "project_id": project_id}


# --------------------------------------------------------------------------- 资产


@router.get("/projects/{project_id}/items", summary="资产清单")
async def list_items(project_id: str) -> dict[str, Any]:
    try:
        items = await run_in_threadpool(store.list_assets, project_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"project_id": project_id, "count": len(items), "items": items}


@router.post("/projects/{project_id}/items", summary="批量新增资产")
async def add_items(project_id: str, payload: AssetBatch) -> dict[str, Any]:
    try:
        created = await run_in_threadpool(
            store.add_assets, project_id, [i.model_dump() for i in payload.items]
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"project_id": project_id, "created": len(created), "ids": [c["id"] for c in created]}


@router.delete("/items/{asset_id}", summary="删除单条资产")
async def delete_item(asset_id: str) -> dict[str, Any]:
    ok = await run_in_threadpool(store.delete_asset, asset_id)
    if not ok:
        raise HTTPException(status_code=404, detail="资产不存在")
    return {"deleted": True, "asset_id": asset_id}


@router.delete("/projects/{project_id}/items", summary="清空项目资产")
async def clear_items(project_id: str) -> dict[str, Any]:
    removed = await run_in_threadpool(store.clear_assets, project_id)
    return {"project_id": project_id, "removed": removed}


# --------------------------------------------------------------------------- 导入


@router.get("/supported-files", summary="支持的依赖文件")
async def supported_files() -> dict[str, Any]:
    return {"filenames": dep_parsers.supported_filenames()}


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def _parse_one(name: str, raw: bytes) -> dict[str, Any]:
    """解析单个依赖文件，返回 ``{filename, parsed, errors, payload, review, pending}``（不落库）。

    ``pending`` 是没有精确版本、需要用户补全的条目，``index`` 指向 ``payload`` 里的位置。
    """
    empty = {"filename": name, "parsed": 0, "errors": [], "payload": [], "review": [], "pending": []}
    if len(raw) > _MAX_FILE_BYTES:
        return {**empty, "errors": ["文件超过 8MB"]}

    parsed, errors = dep_parsers.parse_file(name, _decode(raw))
    if not parsed:
        return {**empty, "errors": errors}

    payload: list[dict[str, Any]] = []
    review: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    for dep in parsed:
        vendor, confidence = dep_parsers.infer_vendor(
            dep["name"], dep.get("ecosystem", ""), dep.get("group"), store.suggest_vendors
        )
        locked = dep.get("locked", True)
        constraint = dep.get("constraint", "")
        item = {
            "vendor": vendor,
            "product": dep["name"],
            # 没锁版本的不给 version：拿范围去比 CPE 只会误导，留给用户补
            "version": dep.get("version", "") if locked else "",
            "part": "a",
            "source": dep.get("ecosystem", "import"),
            "raw": dep.get("raw", ""),
            "note": "" if locked else f"待补版本：{constraint or '未锁定'}",
        }
        if not locked:
            pending.append(
                {"index": len(payload), "product": dep["name"], "constraint": constraint or "未锁定"}
            )
        payload.append(item)
        if confidence == "none":
            review.append(
                {"product": dep["name"], "version": item["version"],
                 "reason": "CPE 索引里找不到同名产品，需手动指定 vendor"}
            )
    return {
        "filename": name,
        "parsed": len(parsed),
        "errors": errors,
        "payload": payload,
        "review": review,
        "pending": pending,
    }


def _pending_with_ids(pending: list[dict[str, Any]], created: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """把待补版本条目配上刚落库的 asset_id（created 与 payload 按顺序一一对应）。"""
    out: list[dict[str, Any]] = []
    for p in pending:
        idx = p["index"]
        if idx < len(created):
            out.append(
                {"asset_id": created[idx]["id"], "product": p["product"], "constraint": p["constraint"]}
            )
    return out


@router.post("/projects/{project_id}/import", summary="导入依赖清单文件")
async def import_file(project_id: str, file: UploadFile = File(...)) -> dict[str, Any]:
    try:
        await run_in_threadpool(store.get_project, project_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    name = file.filename or "unknown"
    raw = await file.read()
    result = await run_in_threadpool(_parse_one, name, raw)

    created: list[dict[str, Any]] = []
    if result["payload"]:
        created = await run_in_threadpool(store.add_assets, project_id, result["payload"])
        log.info("导入 {} -> {} 条依赖 / 新增 {} 条资产", name, result["parsed"], len(created))

    return {
        "filename": name,
        "parsed": result["parsed"],
        "created": len(created),
        "errors": result["errors"],
        "needs_review": result["review"],
        "needs_version": _pending_with_ids(result["pending"], created),
        "items": result["payload"][:200],
    }


@router.post("/projects/{project_id}/import-batch", summary="批量导入依赖清单文件")
async def import_files(project_id: str, files: list[UploadFile] = File(...)) -> dict[str, Any]:
    """一次导入多个依赖文件（前端「选文件夹自动扫描」用）。

    同名同版本的组件在多个文件里重复出现时只入库一条，避免 monorepo
    里同一个包被登记多遍。
    """
    try:
        await run_in_threadpool(store.get_project, project_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    if len(files) > _MAX_BATCH_FILES:
        raise HTTPException(status_code=413, detail=f"一次最多导入 {_MAX_BATCH_FILES} 个文件")

    total_bytes = 0
    results: list[dict[str, Any]] = []
    merged: list[dict[str, Any]] = []
    merged_pending: list[dict[str, Any]] = []   # index 指向 merged
    seen: set[tuple[str, str, str, str]] = set()
    duplicates = 0

    for upload in files:
        raw = await upload.read()
        total_bytes += len(raw)
        if total_bytes > _MAX_BATCH_BYTES:
            raise HTTPException(status_code=413, detail="本次导入文件总大小超过 64MB")

        name = upload.filename or "unknown"
        result = await run_in_threadpool(_parse_one, name, raw)

        # 去重后 payload 的下标会变，记一张「旧下标 -> 新下标」的表给待补版本用
        index_map: dict[int, int] = {}
        for i, item in enumerate(result["payload"]):
            key = (
                store.norm(item["vendor"]),
                store.norm(item["product"]),
                (item["version"] or "").strip().lower(),
                item["part"],
            )
            if key in seen:
                duplicates += 1
                continue
            seen.add(key)
            index_map[i] = len(merged)
            merged.append(item)

        for p in result["pending"]:
            new_index = index_map.get(p["index"])
            if new_index is not None:
                merged_pending.append(
                    {"index": new_index, "product": p["product"], "constraint": p["constraint"]}
                )

        results.append(
            {
                "filename": name,
                "parsed": result["parsed"],
                "errors": result["errors"],
                "needs_review": result["review"],
            }
        )

    created: list[dict[str, Any]] = []
    if merged:
        created = await run_in_threadpool(store.add_assets, project_id, merged)

    needs_version = _pending_with_ids(merged_pending, created)
    log.info(
        "批量导入 {} 个文件 -> {} 条依赖 / 新增 {} 条资产（去重 {} 条，待补版本 {} 条）",
        len(results), sum(r["parsed"] for r in results), len(created), duplicates, len(needs_version),
    )
    return {
        "project_id": project_id,
        "files": len(results),
        "parsed": sum(r["parsed"] for r in results),
        "created": len(created),
        "duplicates": duplicates,
        "needs_review": [x for r in results for x in r["needs_review"]],
        "needs_version": needs_version,
        "results": results,
    }


class VersionUpdate(BaseModel):
    asset_id: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=60)


class VersionBatch(BaseModel):
    items: list[VersionUpdate] = Field(min_length=1, max_length=5000)


@router.post("/projects/{project_id}/items/version", summary="批量补全组件版本")
async def set_versions(project_id: str, payload: VersionBatch) -> dict[str, Any]:
    """给导入时只有范围约束 / 变量版本的组件补上精确版本。"""
    try:
        updated = await run_in_threadpool(
            store.set_asset_versions, project_id, [i.model_dump() for i in payload.items]
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    log.info("项目 {} 补全 {} 个组件版本", project_id, updated)
    return {"project_id": project_id, "updated": updated}


# --------------------------------------------------------------------------- 匹配


@router.post("/projects/{project_id}/match", summary="中招判定")
async def match(project_id: str, limit: int = Query(default=500, ge=1, le=5000)) -> dict[str, Any]:
    try:
        return await run_in_threadpool(store.match_project, project_id, limit=limit)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/suggest", summary="按产品名推断候选 vendor")
async def suggest(product: str = Query(min_length=1, max_length=160)) -> dict[str, Any]:
    return {"product": product, "candidates": await run_in_threadpool(store.suggest_vendors, product)}


# --------------------------------------------------------------------------- 索引


@router.get("/index/status", summary="CPE 索引状态")
async def index_status() -> dict[str, Any]:
    return await run_in_threadpool(store.index_status)


@router.post("/index/build", summary="构建 CPE 索引（耗时 1-3 分钟）")
async def index_build(force: bool = Query(default=False)) -> dict[str, Any]:
    try:
        return await run_in_threadpool(store.build_cpe_index, None, force=force)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
