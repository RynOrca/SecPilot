"""嵌入模式 rag-core 启动器单测（全离线：注入 fake popen/probe/进程）。"""
from __future__ import annotations

from types import SimpleNamespace

from core.rag_launcher import EmbeddedRagCore, default_lite_uri


class FakeProc:
    def __init__(self, exit_code=None):
        self._exit = exit_code
        self.returncode = exit_code
        self.terminated = False
        self.killed = False

    def poll(self):
        return self._exit

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.killed = True


def _settings(tmp_path, **overrides):
    root = tmp_path / "rag-core"
    (root / "scripts").mkdir(parents=True)
    (root / "scripts" / "serve_security_http.py").write_text("# stub", encoding="utf-8")
    py = tmp_path / "python.exe"
    py.write_text("stub", encoding="utf-8")
    base = dict(
        mcp_url="http://127.0.0.1:8799/mcp",
        rag_core_root=str(root),
        rag_core_python=str(py),
        rag_embedded_milvus_uri=str(tmp_path / "lite" / "milvus.db"),
        rag_core_startup_timeout=5.0,
        data_dir=str(tmp_path / "data"),
    )
    base.update(overrides)
    return SimpleNamespace(**base)


def test_reuse_existing_listener(tmp_path):
    calls = []
    s = _settings(tmp_path)
    launcher = EmbeddedRagCore(
        s, popen=lambda *a, **k: calls.append(1), port_probe=lambda h, p: True
    )
    assert launcher.start() is True
    assert calls == []
    assert launcher.owns_process is False
    launcher.stop()  # 不动外部进程


def test_missing_root_fails(tmp_path):
    s = _settings(tmp_path, rag_core_root=str(tmp_path / "nope"))
    spawned = []
    launcher = EmbeddedRagCore(
        s, popen=lambda *a, **k: spawned.append(1), port_probe=lambda h, p: False
    )
    assert launcher.start() is False
    assert spawned == []


def test_spawn_env_and_readiness(tmp_path):
    s = _settings(tmp_path)
    captured = {}
    proc = FakeProc()
    probes = iter([False, True])  # 启动前未监听 → 启动后就绪

    def fake_popen(args, **kwargs):
        captured["args"] = args
        captured["env"] = kwargs.get("env")
        captured["cwd"] = kwargs.get("cwd")
        return proc

    launcher = EmbeddedRagCore(
        s,
        popen=fake_popen,
        port_probe=lambda h, p: next(probes),
        sleep=lambda _: None,
    )
    assert launcher.start() is True
    assert launcher.owns_process is True
    assert captured["env"]["SECPILOT_MILVUS_URI"] == s.rag_embedded_milvus_uri
    assert "MILVUS_URI" not in captured["env"]
    assert captured["cwd"] == s.rag_core_root
    assert "--port" in captured["args"] and "8799" in captured["args"]
    assert captured["args"][0] == s.rag_core_python
    launcher.stop()
    assert proc.terminated is True
    assert launcher.owns_process is False


def test_early_exit_detected(tmp_path):
    s = _settings(tmp_path)
    launcher = EmbeddedRagCore(
        s,
        popen=lambda *a, **k: FakeProc(exit_code=1),
        port_probe=lambda h, p: False,
        sleep=lambda _: None,
    )
    assert launcher.start() is False
    assert launcher.owns_process is False


def test_timeout(tmp_path):
    s = _settings(tmp_path, rag_core_startup_timeout=0.0)
    launcher = EmbeddedRagCore(
        s,
        popen=lambda *a, **k: FakeProc(),
        port_probe=lambda h, p: False,
        sleep=lambda _: None,
    )
    assert launcher.start() is False


def test_stop_without_ownership_noop(tmp_path):
    s = _settings(tmp_path)
    launcher = EmbeddedRagCore(s, port_probe=lambda h, p: True)
    launcher.start()
    launcher.stop()  # 不应抛异常


def test_default_lite_uri_ascii():
    p = default_lite_uri()
    assert str(p).isascii()
    assert p.name == "milvus.db"
    assert "secpilot-rag" in str(p)


def test_config_default_mode_remote():
    from core.config import Settings

    s = Settings(_env_file=None)
    assert s.rag_mode == "remote"
    assert s.rag_core_startup_timeout == 240.0