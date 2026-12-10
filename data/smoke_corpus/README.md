# 可分发小型语料

- `nvd.jsonl`：200 条真实 NVD CVE 记录，固定包含 Log4Shell（CVE-2021-44228）和 xz（CVE-2024-3094）。
- `manifest.json`：来源、数量、许可与用途说明。
- 仅用于离线 smoke 和最小本地演示，不用于复现 100 题评测指标。

重新生成或同步完整数据请使用主仓库的 `secpilot/scripts/sync_nvd.py`。
