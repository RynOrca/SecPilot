"""嵌入模式：本机自动拉起 rag-core MCP 子进程（Milvus Lite 后端）。

remote 模式（默认）不经过本模块。embedded 模式下主应用启动时：

1. 解析 ``settings.mcp_url`` 得到 host/port（单一事实来源，客户端无需改 URL）；
2. 端口已在监听 → 直接复用（幂等，绝不杀别人的进程）；
3. 否则以 ``MILVUS_URI=<本地 Lite 库>`` 拉起 ``scripts/serve_security_http.py``，
   轮询端口直到就绪或超时；子进程日志落盘到 data/logs/ragcore_embedded.log；
4. 主应用退出时只终止**自己拉起**的进程。

reranker/embedding 的 API key 由 rag-core 自己的 .env 加载，本模块不读取、
不传递任何凭据；``MILVUS_URI`` 通过 OS env 注入（rag-core 的 .env 不覆盖 OS env）。
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from utils.log_utils import log


def _default_port_probe(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _ui_embedding() -> str:
    """从 Electron 的 ragmode.json 读取 emb（dashscope / bge-m3）。

    Electron 把用户选择写在 userData/ragmode.json；读不到就返回空，
    由 RAG_EMBEDDING 或默认值兜底。只读非敏感配置，不碰 .env。
    """
    appdata = os.environ.get("APPDATA")
    candidates = []
    if appdata:
        candidates.append(Path(appdata) / "secpilot-desktop" / "ragmode.json")
    if sys.platform == "darwin":
        candidates.append(
            Path.home() / "Library" / "Application Support" / "secpilot-desktop" / "ragmode.json"
        )
    for path in candidates:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        value = str(data.get("emb") or "").strip().lower()
        if value in {"dashscope", "bge-m3"}:
            return value
    return ""


def default_lite_uri() -> Path:
    """与 rag-core `_ascii_data_root` 对齐的每用户本地库路径（ASCII 安全）。"""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / ".cache"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "secpilot-rag" / "milvus.db"


class EmbeddedRagCore:
    """管理本机 rag-core 子进程的生命周期（可注入 popen/probe 便于离线单测）。"""

    def __init__(
        self,
        settings: Any,
        popen: Callable[..., Any] | None = None,
        port_probe: Callable[[str, int], bool] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._settings = settings
        self._popen = popen or subprocess.Popen
        self._probe = port_probe or _default_port_probe
        self._sleep = sleep or time.sleep
        self._proc: Any | None = None

    @property
    def owns_process(self) -> bool:
        return self._proc is not None

    def _resolve_python(self, root: Path) -> Path:
        configured = str(getattr(self._settings, "rag_core_python", "") or "")
        if configured:
            return Path(configured)
        if os.name == "nt":
            return root / ".venv" / "Scripts" / "python.exe"
        return root / ".venv" / "bin" / "python"

    def start(self) -> bool:
        """拉起（或复用）rag-core；返回是否就绪。失败只记日志，不抛异常。"""
        parsed = urlparse(self._settings.mcp_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 8765

        if self._probe(host, port):
            log.info("嵌入模式：{}:{} 已在监听，复用现有 rag-core", host, port)
            return True

        root = Path(str(getattr(self._settings, "rag_core_root", "") or ""))
        if not root.is_dir():
            log.error("嵌入模式：RAG_CORE_ROOT 未配置或不存在（{}），无法自动拉起 rag-core", root)
            return False
        python = self._resolve_python(root)
        if not python.is_file():
            log.error("嵌入模式：找不到 rag-core 解释器 {}", python)
            return False
        script = root / "scripts" / "serve_security_http.py"
        if not script.is_file():
            log.error("嵌入模式：缺少启动脚本 {}", script)
            return False

        embedding = (
            str(os.environ.get("RAG_EMBEDDING") or "").strip().lower()
            or _ui_embedding()
            or str(getattr(self._settings, "rag_embedding", "dashscope") or "dashscope").lower()
        )
        if embedding not in {"dashscope", "bge-m3"}:
            embedding = "dashscope"
        lite_default = default_lite_uri()
        if embedding == "bge-m3":
            lite_uri = str(
                getattr(self._settings, "rag_embedded_milvus_uri_bgem3", "") or ""
            ) or str(lite_default.with_name("milvus_bgem3.db"))
        else:
            lite_uri = str(
                getattr(self._settings, "rag_embedded_milvus_uri", "") or ""
            ) or str(lite_default)
        Path(lite_uri).parent.mkdir(parents=True, exist_ok=True)

        env = os.environ.copy()
        # pymilvus 把 MILVUS_URI 当远程 http 地址解析，本地 .db 路径必须走
        # SECPILOT_MILVUS_URI（rag-core settings 优先读它）。
        env.pop("MILVUS_URI", None)
        env["SECPILOT_MILVUS_URI"] = lite_uri
        if embedding == "bge-m3":
            env.update(
                {
                    "SECPILOT_EMBEDDING_PROVIDER": "local",
                    "SECPILOT_EMBEDDING_MODEL": "BAAI/bge-m3",
                    "SECPILOT_EMBEDDING_DEVICE": "cpu",
                    "SECPILOT_EMBEDDING_BATCH_SIZE": "16",
                    "SECPILOT_EMBEDDING_MAX_LENGTH": "512",
                }
            )
        else:
            env.update(
                {
                    "SECPILOT_EMBEDDING_PROVIDER": "openai",
                    "SECPILOT_EMBEDDING_MODEL": "text-embedding-v4",
                    "SECPILOT_EMBEDDING_BATCH_SIZE": "10",
                    "SECPILOT_EMBEDDING_MAX_LENGTH": "512",
                }
            )
        env.setdefault("HF_ENDPOINT", "https://hf-mirror.com")
        env["PYTHONIOENCODING"] = "utf-8"

        log_dir = Path(self._settings.data_dir) / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "ragcore_embedded.log"

        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        log.info(
            "嵌入模式：拉起 rag-core {}:{}（模型: {}，Milvus Lite: {}）",
            host,
            port,
            embedding,
            lite_uri,
        )
        try:
            with open(log_path, "ab") as out:
                self._proc = self._popen(
                    [str(python), str(script), "--host", host, "--port", str(port)],
                    cwd=str(root),
                    env=env,
                    stdout=out,
                    stderr=subprocess.STDOUT,
                    creationflags=flags,
                )
        except Exception as exc:  # noqa: BLE001 - 启动失败不拖垮主应用
            log.error("嵌入模式：rag-core 子进程启动失败: {}", exc)
            self._proc = None
            return False

        deadline = time.monotonic() + float(
            getattr(self._settings, "rag_core_startup_timeout", 240.0)
        )
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                log.error(
                    "嵌入模式：rag-core 提前退出（code={}），详见 {}",
                    self._proc.returncode,
                    log_path,
                )
                self._proc = None
                return False
            if self._probe(host, port):
                log.info("嵌入模式：rag-core 就绪 {}:{}", host, port)
                return True
            self._sleep(1.0)
        log.error("嵌入模式：rag-core 就绪超时，详见 {}", log_path)
        return False

    def stop(self) -> None:
        """只终止自己拉起的进程；复用的外部进程一律不动。"""
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                proc.kill()
            log.info("嵌入模式：已停止本机 rag-core 子进程")
        except Exception as exc:  # noqa: BLE001
            log.warning("嵌入模式：停止 rag-core 失败: {}", exc)