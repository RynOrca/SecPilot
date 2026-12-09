"""资产清单与中招判定接口。

把「安全通告检索」升级成「应急响应」：用户登记项目用了哪些组件，
系统反查 NVD 语料（100% 覆盖 CPE 2.3），按风险分输出中招清单。

- 项目 CRUD：``/assets/projects``
- 资产 CRUD：``/assets/projects/{id}/items``
- 依赖文件导入：``POST /assets/projects/{id}/import``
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


@router.post("/projects/{project_id}/import", summary="导入依赖清单文件")
async def import_file(project_id: str, file: UploadFile = File(...)) -> dict[str, Any]:
    try:
        await run_in_threadpool(store.get_project, project_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    raw = await file.read()
    if len(raw) > 8 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="文件超过 8MB")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", errors="replace")

    name = file.filename or "unknown"
    parsed, errors = await run_in_threadpool(dep_parsers.parse_file, name, text)
    if not parsed:
        return {"filename": name, "parsed": 0, "created": 0, "errors": errors, "items": []}

    def _build() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        payload: list[dict[str, Any]] = []
        review: list[dict[str, Any]] = []
        for dep in parsed:
            vendor, confidence = dep_parsers.infer_vendor(
                dep["name"], dep.get("ecosystem", ""), dep.get("group"), store.suggest_vendors
            )
            item = {
                "vendor": vendor,
                "product": dep["name"],
                "version": dep.get("version", ""),
                "part": "a",
                "source": dep.get("ecosystem", "import"),
                "raw": dep.get("raw", ""),
            }
            payload.append(item)
            if confidence == "none":
                review.append(
                    {"product": dep["name"], "version": dep.get("version", ""),
                     "reason": "CPE 索引里找不到同名产品，需手动指定 vendor"}
                )
        return payload, review

    payload, review = await run_in_threadpool(_build)
    created = await run_in_threadpool(store.add_assets, project_id, payload)

    log.info("导入 {} -> {} 条依赖 / 新增 {} 条资产", name, len(parsed), len(created))
    return {
        "filename": name,
        "parsed": len(parsed),
        "created": len(created),
        "errors": errors,
        "needs_review": review,
        "items": payload[:200],
    }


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
