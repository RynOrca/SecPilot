# eval/ —— SecPilot 评测体系（EVAL-1）

简历里的 Recall@K / MRR / 编造编号率等数字，**唯一来源**是本目录产出的 `results/report.md`。

## 文件

| 文件 | 作用 |
| --- | --- |
| `golden_set.jsonl` | 100 条问答对（4 类 × 25），每条带 `key_facts`（自动判分点）与 `evidence`（回查语料的证据） |
| `parts/` | 四个分片的原始构造结果（参数查询 / 原理解释 / 对比分析 / 故障排查） |
| `merge_golden.py` | 合并分片 + 把 `expected_sources` 升级为 `type:ID` + 给英文判分点补中文别名；v2 已冻结，日常评测不要重跑 |
| `fact_aliases.py` | 英文术语 → 常见中文译名（ATT&CK 缓解措施/战术等），用于判分点别名 |
| `audit_golden_sources.py` | 按实体字段审计期望源；`--apply` 只清理非法来源，并生成 manifest / 审计报告 |
| `golden_set_manifest.json` / `golden_source_audit.json` | Golden Set v2 的 SHA256、版本冻结记录与清洗明细 |
| `validate_golden.py` | Golden Set 校验器：schema / 数量 / 类型分布 / 编号存在性 / evidence 回查 / key_facts 自洽 / 工具形态一致性 |
| `corpus_utils.py` | 语料工具：可检索编号集合、全量注册表、doc_key 索引、evidence 校验、判分点匹配 |
| `run_eval.py` | 评测执行器：检索层（直连 rag-core MCP）+ 生成层（主项目 `/chat/stream`），产出 `results/` |
| `results/` | `report.md`、`metrics.json`、`retrieval_*.jsonl`、`generation.jsonl`、`tools_check.json`、`golden_validation.json` |
| `adversarial_cases.jsonl` / `run_adversarial.py` / `reports/` | 对抗性用例子任务（独立维护，勿与本目录其余文件混改） |

## Golden Set 字段

```json
{
  "id": "q001",
  "question": "CVE-2024-3094 的 CVSS 评分和严重级别是什么？",
  "ground_truth_answer": "CVE-2024-3094 的 CVSS 评分为 10.0，严重级别为 CRITICAL。",
  "expected_sources": ["nvd:CVE-2024-3094"],
  "question_type": "参数查询",
  "requires_multi_hop": false,
  "difficulty": "easy",
  "expected_tool": "get_cve",
  "key_facts": [{"fact": "cvss_score", "value": "10.0"}, {"fact": "severity", "value": "CRITICAL"}],
  "evidence": [
    {"file": "nvd_subset_30d.jsonl", "doc_key": "nvd:CVE-2024-3094:0", "field": "cvss_score", "value": 10.0}
  ]
}
```

- `expected_sources`：只能放**可检索语料**里的编号（`nvd_subset_30d` / `kev` / `cwe` / `capec` / `attack`）。
  合并时自动升级为 `source_type:ID`，按实体字段匹配：`nvd/kev/epss` 只认 `cve_id`，`cwe` 只认 `cwe_id`，
  `capec` 只认 `capec_id`，`attack` 只认 `attack_technique_id`。因此 `attack:T1078` 可命中
  `attack:attack-pattern--<uuid>` 的 chunk；`nvd:CWE-506` / `kev:CWE-78` 这类别名非法，清理后应改用
  对应的 `cwe:CWE-*` 或真实的 `nvd/kev:CVE-*` 期望源。
  问 KEV 修复截止日期就必须召回 kev chunk，只召回 nvd chunk 不算命中。
  EPSS 是零向量、检索侧已排除语义召回，不能作为语义检索题的期望目标。
- `expected_tool`：
  - `get_cve`：题干含唯一 CVE，且该 CVE **必须在 `nvd_subset_30d.jsonl` 里**（rag-core 已改为「只命中 KEV/EPSS 行时返回 `CVE_NOT_FOUND`」）
  - `get_cve_multi`：题干含 2 个及以上 CVE，用于 EPSS 这类只能靠 `get_cve` 标量回查的对比题（走 Agentic 多工具路径）
  - `search_vulns`：题干禁止含 CVE 编号
  - `correlate_chain`：题干含唯一 CVE，问攻击链与缓解
  - `prioritize` 不进 Golden Set（结果随时间窗口变化），改由 `run_eval.py --only-tools` 做连通性检查
- `key_facts`：判分点，`value` 必须字面出现在 `ground_truth_answer` 里；可选 `aliases` 给出可接受的中文译名。
- `evidence`：`field` 为 metadata 字段时 `value` 必须等于语料实际值；`field` 为 `page_content` 时 `value` 必须是正文子串。

## Golden Set v2（已冻结）

- 100 题、155 个 `expected_sources`；SHA256 见 `golden_set_manifest.json`。
- 旧版有 16 条不可能满足的 `nvd:CWE-*` / `kev:CWE-*` 期望源，已删除；题面和其余字段未改。
- 来源判分已改为实体字段匹配，旧版 `36/80` 因 ATT&CK `doc_key` 前缀匹配错误而失效。
- 回归测试：`.venv\Scripts\python.exe -m pytest eval\test_judge_integrity.py -q`。

## 用法

```powershell
$py = if ($env:SECPILOT_PY) { $env:SECPILOT_PY } else { Join-Path $PWD ".venv\Scripts\python.exe" }

# 0) 离线 smoke（不调用任何服务）
& $py scripts\smoke.py

# 1) 校验已冻结的 Golden Set v2（100 条 / 4 类各 25 / multi_hop >= 25）
#    不要直接重跑 merge_golden.py 覆盖 v2；只有重建数据集时才需要合并分片。
& $py eval\validate_golden.py

# 1a) 可选：只读审计期望源（指向真实 export；--apply 会写入清洗结果和 manifest）
& $py eval\audit_golden_sources.py --corpus-dir "D:\data\secpilot\export"

# 2) 只做 4 个 MCP 工具连通性检查
& $py eval\run_eval.py --only-tools

# 3) 冒烟（前 3 题，检索层 + 生成层）
& $py eval\run_eval.py --layer all --limit 3 --check-tools

# 4) 全量：检索层（含 naive_search 消融）+ 生成层
& $py eval\run_eval.py --layer all --config all --check-tools

# 5) 只重跑生成层（复用已有检索明细）
& $py eval\run_eval.py --layer all --config all --reuse-retrieval

# 6) 不调用任何服务，用当前 golden set 重新判分并重出报告
& $py eval\run_eval.py --rescore
```

## 指标口径

检索层（直连 MCP，绕过 LLM，可复现）：

- 语义题（`search_vulns`，top_k=10）：Recall@1/3/5/10、MRR@10、命中源全覆盖率 @5/@10
- `get_cve` 题：found 命中率 + `key_facts` 字段准确率（标量精确查询，不计 Recall）
- `correlate_chain` 题：`expected_sources` 在链路 `nodes`（`found=true`）中的覆盖率
- `--config naive_search`：所有题都只走 `search_vulns`（等价「不做工具路由」的朴素 RAG），
  用来量化工具路由带来的增益；不需要改任何业务代码

生成层（`/chat/stream`，真实 LLM + 真实语料）：

- 事实命中率 = `key_facts` 命中率（确定性判分，不依赖 LLM 裁判）
  - 严格：字面包含；宽松：忽略中英文分隔符差异 + 中文短语二元语法覆盖率 >= 0.6 + 判分点别名（英文术语的中文译名）
  - 否定语境不计命中：“CVSS 不是 9.8”不得给 9.8 送分；“不是 A 而是 B”中的 B 仍可命中
  - 多实体题要求正确实体与字段值同句共现，避免两个 CVE 的 CVSS 对调后双双命中
- 引用校验：`citation_valid_rate` 只以 `id_validation=checked` 的题目为分母，报告同时列出 checked / skipped / unavailable / skipped_web 四态
- 引用覆盖率：带来源的事实句数 / 事实句数，只统计不阻断
- 字段冲突：CVSS / EPSS / 发布日期 / 影响版本与上下文不一致时记为 `field_conflict`
- 编造编号率：用 `.id_index.json`（421,959 个编号）**独立复算**，与系统自报 `hallucinated_ids` 交叉验证；原始编造值保留在 `raw_hallucinated_ids`
- 路由准确率：实际 `tool_call` 是否命中 `expected_tool`（`get_cve_multi` 要求题干里每个 CVE 都被 `get_cve` 查过）
- 延迟：服务端 P50 / P95、客户端墙钟，以及 route / retrieve / generate / validate 等节点调用的 P50 / P95
- `metrics.json` 的 `paired_semantic`：current 与 naive_search 只取同一批 80 道语义题，消除分母差异

## 已知边界

- 方案文档里的 5 组实验（baseline / +hybrid / +rerank / +graph / +mcp_validate）需要切换业务代码内部开关，
  在「不改 `secpilot/` 与 `secpilot-rag-core/src/`」的约束下无法运行；当前只跑最终版 + `naive_search` 消融。
- 事实命中率不是 RAGAS Faithfulness；Answer Relevancy 未做 LLM 裁判。
- 生成层每题独立 `chat_id`，不覆盖多轮会话。
