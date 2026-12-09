"""按依赖顺序串行执行全部数据同步。

顺序：ATT&CK / CWE+CAPEC 先建交叉引用基础 -> KEV/EPSS 建标记 -> NVD 最后（量大）。
每个子脚本独立进程执行，任一失败立即中断。
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STEPS = ("sync_attack", "sync_cwe", "sync_kev", "sync_epss", "sync_nvd")


def main() -> None:
    parser = argparse.ArgumentParser(description="串行执行 SecPilot 数据同步")
    parser.add_argument("--full", action="store_true", help="NVD 全量同步（默认增量）")
    parser.add_argument("--recreate", action="store_true", help="重建 Milvus 集合（破坏性）")
    parser.add_argument("--recreate-source", action="store_true", help="各数据源按 source_type 覆盖写入")
    parser.add_argument("--refresh-cache", action="store_true", help="强制重新下载所有缓存文件")
    parser.add_argument("--force", action="store_true", help="忽略 NVD 增量 2 小时间隔限制")
    args = parser.parse_args()

    for step in STEPS:
        command = [sys.executable, "-m", f"scripts.{step}"]
        if step == "sync_nvd":
            command.append("--full" if args.full else "--incremental")
            if args.recreate:
                command.append("--recreate")
        elif args.recreate_source or args.recreate:
            command.append("--recreate-source")
        if args.refresh_cache:
            command.append("--refresh-cache")
        if step == "sync_nvd" and args.force:
            command.append("--force")

        print(f"\n=== 执行 {' '.join(command)} ===", flush=True)
        completed = subprocess.run(command, cwd=PROJECT_ROOT, check=False)
        if completed.returncode != 0:
            raise SystemExit(f"{step} 失败，退出码 {completed.returncode}")

    print("\n全部同步任务完成", flush=True)


if __name__ == "__main__":
    main()
