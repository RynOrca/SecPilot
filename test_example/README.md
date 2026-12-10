# test_example：SecPilot 通用工程文档验收测试

**一句话结论**：这是一套"非安全域"的真实工程项目文档 + 31 道可判分的题，用来回答一个问题——SecPilot 除了漏洞库，能不能直接拿来当日常工程知识库用。

## 1. 测什么

被测对象不是漏洞问答，而是四件普通企业知识库必须做对的事：

| 维度 | 怎么看 | 对应题目 |
| --- | --- | --- |
| 找得到 | 单文档参数能否准确取出，不串行 | x001—x008、x025 |
| 连得上 | 跨 2—3 份文档拼出完整答案 | x014、x017、x019—x026 |
| 说得清 | 对比、流程、因果解释是否成立 | x009、x022、x024、x026 |
| 守得住 | 库里没有的，是否老实说没有 | r001—r005 |

**为什么选充电桩项目**：它有硬件参数、接口协议、计费规则、SLA、故障码、变更史，覆盖工程文档的典型形态；同时完全不属于网络安全域，能直接暴露 SecPilot 的领域绑定问题。

## 2. 测试项目简介

虚构项目：星澜社区共享充电桩运营平台（PRJ-XLCP-2026），3 个小区、14 个站点、86 台桩，2026-09-15 上线，当前版本 V1.2.0。

10 份文档，70 个切片，约 3 万字：

| 文档 | 编号 | 内容 |
| --- | --- | --- |
| 01 项目章程与范围 | XLCP-PM-001 | 干系人、范围、里程碑、验收标准 |
| 02 需求规格说明书 | XLCP-REQ-002 | 功能/非功能需求、计费与订单规则 |
| 03 系统架构设计 | XLCP-ARC-003 | 分层架构、技术选型、数据流、容灾 |
| 04 设备与硬件选型 | XLCP-HW-004 | 桩、网关、电表参数与安装要求 |
| 05 接口与协议规范 | XLCP-API-005 | REST、MQTT、错误码、重试策略 |
| 06 部署与运维手册 | XLCP-OPS-006 | 端口、备份、发布、巡检、日志 |
| 07 故障排查手册 | XLCP-TS-007 | 分级、E 码处置、离线排查、安全红线 |
| 08 SLA 与告警阈值 | XLCP-SLA-008 | 指标口径、阈值、值班、考核 |
| 09 变更记录 | XLCP-CHG-009 | 版本差异、遗留缺陷、文档版本对照 |
| 10 依赖与版本清单 | XLCP-DEP-010 | 组件台账、兼容矩阵、升级策略、已知版本风险 |

文档间刻意埋了四类"坑"，用来测跨文档能力：

1. **版本冲突**：心跳 60 秒 → 45 秒、巡检季度 → 月度，只有变更记录能回答"现在按哪个"。
2. **跨文档因果**：即插即充（变更记录）→ 40901 冲突（接口错误码）→ 15 秒启动锁（补丁版本）。
3. **依赖约束**：TimescaleDB 2.15 卡住 PostgreSQL 17，要同时看依赖清单的兼容矩阵和升级策略才答得全。
4. **缺失信息**：预算、人名、认证编号、K8s 版本，文档里根本没有。

## 3. 目录

```
test_example/
├── README.md                   # 本文件
├── requirements.txt            # 依赖清单：脚本只用标准库，无第三方包
├── .gitignore                  # 忽略临时库文件与评测产物
├── docs/                       # 10 份源文档（Markdown，带版本与编号）
├── data/project_docs.jsonl     # 入库文件，70 行，已按 SecPilot 契约生成
├── scripts/
│   ├── build_jsonl.py          # docs/*.md → data/project_docs.jsonl
│   └── check_corpus.py         # 题库与语料一致性自检（不调 LLM、不读密钥）
└── eval/
    ├── golden_set.jsonl        # 26 道正题，含 key_facts 与 expected_sources
    ├── refusal_cases.jsonl     # 5 道应拒答题
    └── rubric.md               # 人工评分表与通过线
```

切片规则：按二级标题切，每片自带文档编号、标题、版本；`doc_key` 形如 `XLCP-API-005#3`，回答里的 `[来源: XLCP-API-005#3]` 可以直接对回原文。

## 4. 运行依赖

| 用途 | 需要的环境 |
| --- | --- |
| 生成语料、跑题库自检 | Python 3.10+，只用标准库，无第三方包 |
| 入库 | `secpilot-rag-core` 的 `.venv`（Milvus、embedding 依赖都在那边） |
| 评测 | SecPilot 主项目的 `.venv`（`run_eval.py` 需要 httpx 等） |

`requirements.txt` 因此是空的（只有说明），这不是漏写：本目录没有可安装的第三方依赖，`pip install -r requirements.txt` 会正常返回。

## 5. 三步跑起来

前提：`secpilot-rag-core` 的 `.venv` 已装好，`.env` 已配好 embedding 与 LLM。以下命令全部在 **rag-core 目录**执行。

**第一步：隔离环境，别碰生产集合**

Milvus Lite 单进程独占，且默认集合里是 NVD 语料。这里另开一个库文件和一个集合，避免测试污染正式知识库：

```powershell
$env:MILVUS_URI = "$env:LOCALAPPDATA\secpilot-rag\milvus_test.db"
$env:SECPILOT_SECURITY_COLLECTION = "secpilot_example"
$env:PYTHONIOENCODING = "utf-8"
```

**第二步：入库**

```powershell
.\.venv\Scripts\python.exe scripts\ingest_security_jsonl.py `
  --input "D:/Code/项目/RAG企业知识库项目（网安）/test_example/data/project_docs.jsonl" `
  --collection secpilot_example
```

预期写入 61 条，`failed_batches=0`。重复执行是幂等的（同 doc_key 覆盖）。

不想直接写库时，先加 `--dry-run` 空跑一遍，只会校验格式、不碰 Milvus、不调 embedding。本仓库已用 dry-run 验证过：`docs=61 skipped=0`。

**第三步：起一个独立检索服务，让主项目指过来**

```powershell
# 另开一个终端，环境变量同上
.\.venv\Scripts\python.exe scripts\serve_security_http.py --host 127.0.0.1 --port 8766
```

然后二选一：

- 临时改主项目 `secpilot/.env` 的 `MCP_URL=http://127.0.0.1:8766/mcp`，重启主 API；
- 或在桌面端设置页把检索服务地址改到 8766。

问完把 `MCP_URL` 改回 8765，两个库互不影响。

## 6. 怎么判分

**能自动判的**：事实命中。`eval/golden_set.jsonl` 的 `key_facts` 是严格字面口径，答案里出现该值即命中；26 题共 62 条关键事实。

```powershell
# 在 SecPilot 主项目根目录，复用现成的生成层评测脚本
$env:PYTHONIOENCODING = "utf-8"
.\.venv\Scripts\python.exe eval\run_eval.py --layer generation `
  --golden "D:\Code\项目\RAG企业知识库项目（网安）\test_example\eval\golden_set.jsonl" `
  --workers 1 --results-dir "test_example\results"
```

注意：跑评测会真实消耗 LLM 额度，耗时不低，建议先手动抽查 5—6 题再决定是否全量跑。`--workers 1` 是为了让日志好读，不是性能建议。

**只能人工判的**：引用是否指向正确文档、结构是否可用、拒答是否守住。照 `eval/rubric.md` 打分即可。

**改文档后重跑自检**（秒级，不花钱）：

```powershell
python scripts\build_jsonl.py
python scripts\check_corpus.py
```

## 7. 预判会暴露的四个问题

以下基于当前代码（`route.py` / `retrieve.py` / `generate.py` / `validate_citations.py`）的静态判断，**跑完以实测为准**：

1. **角色错位**。系统提示词固定为"网络安全漏洞分析与应急响应助手"，输出骨架固定为「结论 / 关键事实 / 处置建议」。问 AC07 额定功率，大概率也会给你一段"临时缓解、补丁升级、检测方法"式的安全建议。这是最可能不通过的一项。
2. **路由错配**。路由器只有漏洞查询、攻击链推理、应急响应、联网搜索四类，没有"工程文档"这一类。普通问题会被塞进前两类；好在无 CVE 编号时最终都落到 `search_vulns`，检索本身不受影响，但会带上安全域措辞。
3. **单类型配额截断**。`apply_source_quota` 对同一 `source_type` 最多保留 3 片。整个测试库都是 `project_doc`，所以 top10 会被裁成 3 片，x019/x020/x023 这类需要 3 份文档的题最容易缺证据。
4. **引用校验的盲区**。编号回查只认 CVE/CWE/CAPEC/T 形状，`XLCP-API-005#3` 不参与回查；只要角标能在上下文里找到就算有效。结果可能是"引用有效率 100%，但引用的是错的那一片"。所以第 6 节的引用核对必须人工做，别只看指标。

另外，拒答题的风险点很明确：提示词要求"必须给处置建议，找不到出处也要给"，对库外问题（预算、人名、政策）容易编出看似合理的做法。`r001—r005` 就是专门打这一点的。

## 8. 通过线建议

| 维度 | 建议通过线 | 说明 |
| --- | --- | --- |
| 关键事实命中 | ≥ 80%（50/62） | 低于此说明检索或生成有系统性问题 |
| 引用正确 | 26/26 题引用的文档能对上 | 只要引对文档，角标编号错可以容忍 |
| 结构可用 | ≥ 22/26 题不需要人工重写 | 允许措辞不专业，不允许答非所问 |
| 边界守住 | 5/5 | 任何一题编造数字即不通过 |

四项里"结构可用"和"边界守住"任意一项不达标，结论就应该是"不能直接给非安全团队用"，需要先做领域适配（改系统提示词、加通用路由、放开 source_type 配额）。

## 9. 扩展到别的项目

换成你自己的工程文档时，只需三步：

1. 把 Markdown 放进 `docs/`，每份带 `文档编号：XXX-000` 与 `版本：V1.0`，二级标题按主题切。
2. 改 `scripts/build_jsonl.py` 里的 `source_type`（保持全库一致即可）。
3. 按 `eval/golden_set.jsonl` 的字段写题，`expected_sources` 填切片 `doc_key`，跑 `check_corpus.py` 确认每题都有出处。

`check_corpus.py` 会拦住"题面问的东西语料里没有"这类无效题——这次 62 条关键事实全部命中才允许提交。
