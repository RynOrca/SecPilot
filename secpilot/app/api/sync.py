"""语料同步与增量更新。

一键增量更新分两步串行执行：

1. ``python -m scripts.sync_nvd --incremental`` —— 从 NVD API 2.0 拉增量，
   导出 JSONL 到 ``SECPILOT_EXPORT_DIR``；
2. 重建本地 CPE 索引 —— 中招判定走这个 SQLite 索引，**重建完立即生效**。

检索层（rag-core / Milvus）入库**不在默认流程里**：``ingest_security_jsonl.py``
是整文件幂等 upsert，会把 15 万行重新 embedding 一遍，成本极高。
需要时用 ``with_ingest=true`` 显式开启，或在 rag-core 侧单独跑。
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from core.assets import build_cpe_index, index_status
from core.config import BASE_DIR, get_settings

router = APIRouter(prefix="/sync", tags=["sync"])

CORE_ROOT = Path(os.environ.get("SECPILOT_CORE_ROOT", r"D:\Code\项目\secpilot-rag-core"))

# 数据源 -> 同步脚本模块
SOURCES: dict[str, dict[str, str]] = {
    "nvd": {"label": "NVD CVE", "module": "scripts.sync_nvd", "file": "nvd.jsonl"},
    "kev": {"label": "CISA KEV", "module": "scripts.sync_kev", "file": "kev.jsonl"},
    "epss": {"label": "EPSS 评分", "module": "scripts.sync_epss", "file": "epss.jsonl"},
    "attack": {"label": "MITRE ATT&CK", "module": "scripts.sync_attack", "file": "attack.jsonl"},
    "cwe": {"label": "CWE 弱点", "module": "scripts.sync_cwe", "file": "cwe.jsonl"},
    "capec": {"label": "CAPEC 攻击模式", "module": "scripts.sync_capec", "file": "capec.jsonl"},
}

# 只有 NVD 会影响 CPE 索引；其余源重建索引没有意义
_REINDEX_SOURCES = {"nvd"}

_TASKS: dict[str, dict[str, Any]] = {}
_LOCK = threading.Lock()
_RUNNING: set[str] = set()


class RunRequest(BaseModel):
    source: str = "nvd"
    mode: str = "incremental"          # incremental | full
    days: int | None = None
    with_ingest: bool = False          # 是否顺带写入检索层（高成本）


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _tail(text: str, lines: int = 40) -> str:
    parts = [ln for ln in (text or "").splitlines() if ln.strip()]
    return "\n".join(parts[-lines:])


def _set(task_id: str, **fields: Any) -> None:
    with _LOCK:
        task = _TASKS.get(task_id)
        if task is not None:
            task.update(fields)


def _step_start(task_id: str, idx: int) -> None:
    with _LOCK:
        steps = _TASKS[task_id]["steps"]
        steps[idx]["status"] = "running"
        steps[idx]["started_at"] = _now()


def _step_end(task_id: str, idx: int, status: str, detail: str = "") -> None:
    with _LOCK:
        steps = _TASKS[task_id]["steps"]
        steps[idx]["status"] = status
        steps[idx]["finished_at"] = _now()
        if detail:
            steps[idx]["detail"] = detail


def _run_subprocess(cmd: list[str], cwd: Path, timeout: int = 7200) -> tuple[bool, str]:
    env = dict(os.environ)
    settings = get_settings()
    if settings.export_dir:
        env["SECPILOT_EXPORT_DIR"] = str(settings.export_dir)
    try:
        proc = subprocess.run(
            cmd, cwd=str(cwd), env=env, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, "超时（%ds）" % timeout
    except FileNotFoundError as exc:
        return False, "找不到可执行文件：%s" % exc
    out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    return proc.returncode == 0, _tail(out)


def _worker(task_id: str, req: RunRequest) -> None:
    try:
        settings = get_settings()
        meta = SOURCES[req.source]

        # ---- 步骤 1：拉取同步
        _step_start(task_id, 0)
        cmd = [sys.executable, "-m", meta["module"]]
        if req.mode == "full":
            cmd.append("--full")
        else:
            cmd.append("--incremental")
            if req.days:
                cmd += ["--days", str(req.days)]
            cmd.append("--force")
        ok, detail = _run_subprocess(cmd, BASE_DIR)
        _step_end(task_id, 0, "done" if ok else "failed", detail)
        if not ok:
            _set(task_id, status="failed", message="同步失败", finished_at=_now())
            return

        # ---- 步骤 2：重建 CPE 索引（仅 NVD）
        if req.source in _REINDEX_SOURCES:
            _step_start(task_id, 1)
            try:
                result = build_cpe_index(force=True)
                _step_end(
                    task_id, 1, "done",
                    "CPE %s 条 / CVE %s 个" % (result.get("cpe_rows"), result.get("cve_count")),
                )
            except Exception as exc:  # noqa: BLE001
                _step_end(task_id, 1, "failed", str(exc))
                _set(task_id, status="failed", message="索引重建失败", finished_at=_now())
                return

        # ---- 步骤 3：写入检索层（可选，高成本）
        if req.with_ingest:
            idx = 2 if req.source in _REINDEX_SOURCES else 1
            _step_start(task_id, idx)
            core_py = CORE_ROOT / ".venv" / "Scripts" / "python.exe"
            if not core_py.exists():
                _step_end(task_id, idx, "failed", "找不到 rag-core 解释器：%s" % core_py)
                _set(task_id, status="failed", message="入库失败", finished_at=_now())
                return
            export = Path(settings.export_dir) if settings.export_dir else None
            if not export:
                _step_end(task_id, idx, "failed", "未配置 SECPILOT_EXPORT_DIR")
                _set(task_id, status="failed", message="入库失败", finished_at=_now())
                return
            ok, detail = _run_subprocess(
                [str(core_py), "scripts/ingest_security_jsonl.py",
                 "--input", str(export / meta["file"])],
                CORE_ROOT,
            )
            _step_end(task_id, idx, "done" if ok else "failed", detail)
            if not ok:
                _set(task_id, status="failed", message="入库失败", finished_at=_now())
                return

        _set(task_id, status="done", message="完成", finished_at=_now())
    except Exception as exc:  # noqa: BLE001
        _set(task_id, status="failed", message="异常：%s" % exc, finished_at=_now())
    finally:
        with _LOCK:
            _RUNNING.discard(task_id)


# --------------------------------------------------------------------- 端点
@router.get("/sources")
async def list_sources() -> dict[str, Any]:
    return {
        "sources": [
            {"key": k, "label": v["label"], "file": v["file"]}
            for k, v in SOURCES.items()
        ],
        "core_root": str(CORE_ROOT),
        "index": index_status(),
    }


@router.post("/run")
async def run_sync(req: RunRequest) -> dict[str, Any]:
    if req.source not in SOURCES:
        raise HTTPException(status_code=400, detail="未知数据源：%s" % req.source)
    if req.mode not in ("incremental", "full"):
        raise HTTPException(status_code=400, detail="mode 只能是 incremental 或 full")

    with _LOCK:
        if _RUNNING:
            raise HTTPException(
                status_code=409,
                detail="已有同步任务在跑（%s），请等它结束" % ", ".join(sorted(_RUNNING)),
            )

    steps: list[dict[str, Any]] = [
        {"name": "拉取 %s（%s）" % (SOURCES[req.source]["label"],
                                  "全量" if req.mode == "full" else "增量"),
         "status": "pending", "detail": ""},
    ]
    if req.source in _REINDEX_SOURCES:
        steps.append({"name": "重建 CPE 中招索引", "status": "pending", "detail": ""})
    if req.with_ingest:
        steps.append({"name": "写入检索层 Milvus（整文件重新 embedding）",
                      "status": "pending", "detail": ""})

    task_id = uuid.uuid4().hex[:12]
    task = {
        "id": task_id,
        "source": req.source,
        "mode": req.mode,
        "days": req.days,
        "with_ingest": req.with_ingest,
        "status": "running",
        "message": "运行中",
        "created_at": _now(),
        "finished_at": "",
        "steps": steps,
    }
    with _LOCK:
        _TASKS[task_id] = task
        _RUNNING.add(task_id)

    threading.Thread(target=_worker, args=(task_id, req), daemon=True).start()
    return task


@router.get("/tasks")
async def list_tasks() -> dict[str, Any]:
    with _LOCK:
        tasks = sorted(_TASKS.values(), key=lambda t: t["created_at"], reverse=True)
        running = sorted(_RUNNING)
    return {"tasks": tasks[:20], "running": running}


@router.get("/tasks/{task_id}")
async def get_task(task_id: str) -> dict[str, Any]:
    with _LOCK:
        task = _TASKS.get(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="任务不存在")
    return task
