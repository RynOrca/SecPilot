# SecPilot

**面向安全运营（SecOps）的漏洞知识 RAG Agent**：把 NVD、CISA KEV、EPSS、ATT&CK、CWE、CAPEC 六类公开漏洞数据整理成一套可检索、可引用、可回溯的问答系统。答案逐句标注来源编号，编造的编号会被校验环节拦下。

<p>
<img alt="python" src="https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white">
<img alt="fastapi" src="https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white">
<img alt="milvus" src="https://img.shields.io/badge/Milvus-2.5-00A1EA">
<img alt="langgraph" src="https://img.shields.io/badge/LangGraph-0.3-1C3C3C">
<img alt="license" src="https://img.shields.io/badge/license-MIT-green">
</p>

## 效果

> 以下为 2026-12-09 的历史评测结果，早于本轮判分器与引用校验加固。新口径需要重新跑生成层评测，当前不把旧数字当作新版本指标。

100 题生成层评测（`eval/golden_set.jsonl`，2026-12-09，warm 缓存 + 4 并发）：

| 指标 | 结果 |
| --- | --- |
| 严格事实命中率 | **96.8%**（243 / 251 条关键事实） |
| 宽松事实命中率 | 97.6%（245 / 251） |
| 关键事实全覆盖题目 | 93 / 100 |
| 引用有效率 | 100% |
| 编造编号 | 0 |
| 端到端时延 | P50 34.6s / P95 101.6s |

按难度：easy 91.6%、medium 98.9%、hard 100%；按题型：原理解释 50/50、参数查询 31/32、对比分析 109/112、故障排查 53/57。

## 界面

首页：问知识与查中招两个入口，右侧是本次检索到的证据面板。

![首页](assets/screenshots/home.png)

一次真实问答（3 倍速）：输入问题 → 路由 / 检索 / 精排 / 生成流水线依次点亮 → 答案逐段流式输出，右侧同步出引用。

![演示](assets/screenshots/demo.gif)

一次完整的 CVE 参数查询：正文逐句带上标编号，右侧列出 NVD / EPSS / KEV 三类来源，顶部有时间轴和工具调用记录。

![问答](assets/screenshots/answer.png)

## 架构

```mermaid
flowchart LR
    UI["Electron 桌面端"] -->|"HTTP / SSE"| API["FastAPI + LangGraph"]
    API -->|"MCP Streamable HTTP"| CORE["rag-core 检索服务 :8765"]
    CORE --> V[("Milvus secpilot_docs<br/>dense + BM25")]
    CORE --> RR["bge-reranker-v2-m3 精排"]
    API --> LLM["LLM 网关（OpenAI 兼容）"]
    API --> CIT["引用校验 / 编号注册表"]
```

检索层被拆成独立的 MCP 服务（[secpilot-rag-core](https://github.com/RynOrca/SecPilot-RAG-Core)，独立仓库），主项目只做 MCP 客户端，两边可以分开部署和迭代。

## 核心特性

- **混合检索**：稠密向量（`bge-small-zh-v1.5`）+ BM25 稀疏检索，RRF 融合，Milvus 侧带 HNSW 与标量过滤。
- **两段式精排**：Cross-Encoder（`bge-reranker-v2-m3`）优先，模型不可用时自动降级为并发 LLM 打分，不阻塞主链路。
- **引用校验闭环**：编号注册表 + 逐句校验，命中不到合法编号触发重试（上限 2 次），最终仍不合格则降级说明而不是硬编。
- **Agentic 模式**：可多轮调用 `get_cve` / `search_kev` / `get_cwe` / `get_capec` 等工具补齐事实，轮数、工具数均有硬上限。
- **上下文预算与实体消歧**：按 token 预算裁剪证据，同名实体（多个 CVE 共用标题）用编号反向锚定。
- **六类数据同步**：`scripts/sync_*.py` 支持增量、限速、缓存，产物可导出 JSONL 交给检索侧入库。

## 快速开始

前置：Python 3.11+、Docker（Milvus）、Node 18+（桌面端可选）。

```powershell
# 1. 向量库
docker compose -f secpilot/docker-compose.yml up -d

# 2. 依赖
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 3. 配置（按需填 LLM / 数据源 Key）
Copy-Item secpilot\.env.example secpilot\.env

# 4. 启动检索服务（独立仓库，默认 127.0.0.1:8765）
#    详见 secpilot-rag-core 的 README

# 5. 启动主 API
$env:PYTHONPATH = "$PWD\secpilot"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# 6. 桌面端
cd frontend; npm install; npm start
```

Windows 一键启动脚本（`SecPilot.bat` / `SecPilot.vbs` / `start_services.ps1` / `stop_secpilot.ps1`）在 [Releases](https://github.com/RynOrca/SecPilot/releases) 里下载，放进项目根目录即可用。

健康检查：`GET http://127.0.0.1:8000/health`、检索侧 `POST http://127.0.0.1:8765/mcp`。

## 用户按需下载与构建数据

### 数据源与体积

| 数据源 | 条数 | 原始 JSONL |
| --- | ---: | ---: |
| NVD | 330,236 | 886 MB |
| CWE | 956 | 1.6 MB |
| CAPEC | 558 | 0.8 MB |
| ATT&CK | 1,675 | 4.9 MB |
| KEV | 1,814 | 2.7 MB |
| EPSS | 419,565 | 322 MB |
| **合计** | **754,804** | **约 1.2 GB** |

### 本地下载并构建

1. 同步公开语料：

```powershell
cd D:\Code\项目\RAG企业知识库项目（网安）\secpilot
$env:SECPILOT_EXPORT_DIR = "D:\data\secpilot\export"
..\.venv\Scripts\python.exe -m scripts.sync_all --full --refresh-cache
```

产物为 `nvd.jsonl`、`cwe.jsonl`、`capec.jsonl`、`attack.jsonl`、`kev.jsonl`、`epss.jsonl`。

2. 停掉 8765。Milvus Lite 同时只允许一个写进程。

3. 灌库：

```powershell
cd D:\Code\项目\secpilot-rag-core
$env:SECPILOT_MILVUS_URI = "$env:LOCALAPPDATA\secpilot-rag\milvus.db"
$env:SECPILOT_EMBEDDING_PROVIDER = "openai"
$env:SECPILOT_EMBEDDING_MODEL = "text-embedding-v4"
$env:SECPILOT_EMBEDDING_BATCH_SIZE = "10"
$env:DASHSCOPE_API_KEY = "<你的 DashScope Key>"
$py = ".\.venv\Scripts\python.exe"
$export = "D:\data\secpilot\export"

& $py scripts\ingest_security_jsonl.py --input "$export\nvd.jsonl" `
  --collection secpilot --batch-size 100 --embed-batch-size 10 `
  --embed-concurrency 4 --state-file data\nvd_full.state --stats-file data\nvd_full_stats.json

foreach ($s in @("cwe","capec","attack","kev")) {
  & $py scripts\ingest_security_jsonl.py --input "$export\$s.jsonl" `
    --collection secpilot --batch-size 100 --embed-batch-size 10 `
    --embed-concurrency 4 --state-file "data\${s}_full.state" --stats-file "data\${s}_full_stats.json"
}

& $py scripts\ingest_security_jsonl.py --input "$export\epss.jsonl" `
  --collection secpilot --batch-size 500 --zero-vector-source epss `
  --state-file data\epss_full.state --stats-file data\epss_full_stats.json
```

4. 校验：

```powershell
@'
from pymilvus import MilvusClient
c = MilvusClient(uri=r"C:\Users\<你>\AppData\Local\secpilot-rag\milvus.db")
print(c.get_collection_stats("secpilot"))
'@ | .\.venv\Scripts\python.exe -
```

期望 `row_count=754804`。

5. 重启 8765。

## 独立复现与 smoke

`rag-core.lock.json` 固定了兼容的检索服务提交。最小本地演示不需要下载完整语料：

```powershell
# 1) 固定版本的检索服务
$lock = Get-Content rag-core.lock.json | ConvertFrom-Json
git clone $lock.repository secpilot-rag-core
git -C secpilot-rag-core checkout $lock.commit
# 按 secpilot-rag-core/README.md 安装其依赖

# 2) 入库 200 条可分发小语料（先启动 Milvus）
.\.venv\Scripts\python.exe secpilot-rag-core\scripts\ingest_security_jsonl.py `
  --input data\smoke_corpus\nvd.jsonl

# 3) 启动检索服务（另一个终端）
.\.venv\Scripts\python.exe secpilot-rag-core\scripts\serve_security_http.py `
  --host 127.0.0.1 --port 8765

# 4) 离线 smoke：语料 schema + 图编译 + 引用校验
.\.venv\Scripts\python.exe scripts\smoke.py
# 服务启动后，再检查 8000/8765 端口
.\.venv\Scripts\python.exe scripts\smoke.py --live
```

小语料只用于 smoke 和最小演示；100 题评测仍需完整导出语料，并遵守生成层评测前的额度确认流程。

## 目录结构

```
secpilot/
├── app/            # FastAPI 入口、路由（chat / sessions / sync / ingest / assets / settings）
├── graph/          # LangGraph 工作流、状态、MCP 客户端与工具定义
├── core/           # 配置、LLM、嵌入、精排、切分、编号注册表
├── scripts/        # NVD / KEV / EPSS / ATT&CK / CWE / CAPEC 同步与语料导出
├── tests/          # pytest 用例
├── docker-compose.yml
└── .env.example
frontend/           # Electron 桌面端（main / preload / renderer）
eval/               # 评测脚本与 100 题黄金集
scripts/smoke.py    # 离线 smoke 与可选服务端口检查
data/smoke_corpus/  # 200 条可分发 NVD 小语料
.github/workflows/  # 离线测试 CI
assets/screenshots/ # README 截图
```

## 评测

```powershell
$env:PYTHONIOENCODING = 'utf-8'
.\.venv\Scripts\python.exe eval\run_eval.py --layer generation `
  --golden eval\golden_set.jsonl --workers 4 --results-dir eval\results_full
```

跑完在 `eval/results_full/` 得到 `generation.jsonl`（逐题明细）、`report.md`、`metrics.json`。判分对关键事实做覆盖率匹配，不改数据集、不放宽判分。

## 主要配置

配置全部走 `secpilot/.env`（pydantic-settings），常用项：

| 变量 | 说明 |
| --- | --- |
| `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL` | OpenAI 兼容网关，填到 `/v1` |
| `MILVUS_URI` / `COLLECTION_NAME` | 向量库地址与集合名 |
| `EMBEDDING_MODEL` / `DENSE_DIM` | 嵌入模型与维度，改维度必须重建集合 |
| `RETRIEVAL_TOP_K` / `RERANK_TOP_K` | 召回与精排保留条数 |
| `MCP_URL` | 检索服务地址，默认 `http://127.0.0.1:8765/mcp` |
| `CITATION_STRICT` / `MAX_HALLUCINATION_RETRIES` | 引用校验严格度与重试次数 |
| `AGENTIC_MAX_ROUNDS` | Agentic 模式最大轮数 |

## 已知限制

- 完整链路仍依赖配套的 `secpilot-rag-core` MCP 服务；仓库已提供固定 commit、200 条小语料和 smoke 脚本，可独立完成最小复现。
- 目前是单机部署，没有鉴权与多租户；`LLM_API_KEY` 等敏感项只放在 `.env`，不入库。
- 语料以英文安全公告为主、中文问句为主，跨语言召回靠嵌入模型，长尾 CPE 名称仍有漏召。
- 100 题集中存在同族近似行（多处 CVE 共用同一段描述），这类题目的期望行本身不唯一，指标会低估真实体验。

## License

MIT
