# SecPilot v0.2.0 开发待办

> 面向开发者，不是用户文档。用户安装/下载说明放根 README；本文件只记录版本范围、技术契约、验收标准和实施顺序。

- 版本目标：新用户不装 Docker、不手工改库，也能完成「首次启动 → 选数据 → 建索引 → 问问题」。
- 当前基线：rag-core 默认 Milvus Lite，安全语料 `secpilot` 已灌 **754,804 条**（NVD 330,236 + CWE 956 + CAPEC 558 + ATT&CK 1,675 + KEV 1,814 + EPSS 419,565），DashScope `text-embedding-v4` / 1024 维。
- 当前缺口：主项目文档 RAG 仍指向旧远程 `secpilot_docs`；前端没有「选择企业文档目录 → 新建/追加文档 RAG」；embedding 的 `base_url` 仍写死在 `config/settings.yaml`；BGE-M3 只有 600 条试验数据。

---

## P0-1 首次启动向导

### 目标

首次启动用一个向导完成运行模式、数据来源、embedding 配置，最后进入可用状态；异常时给可执行的修复提示，而不是只报错。

### 开发项

- [ ] 启动时检测 `ragmode.json` / `index_manifest.json` / `milvus.db` 是否存在，决定进入向导还是直接启动。
- [ ] 运行模式：`embedded`（Milvus Lite） / `remote`（远程 Milvus）。
- [ ] 数据来源：
  - [ ] 下载预构建库（固定 DashScope v4 / 1024 维）。
  - [ ] 本地下载公开语料并构建（进入 P1 的 fetch/build 流程）。
- [ ] embedding 表单：`provider`、`base_url`、`model`、`dimensions`、`api_key`；提供「测试连接」按钮。
- [ ] 磁盘检查：至少预留 5 GB；显示当前剩余空间。
- [ ] 构建/下载进度：当前阶段、已处理条数、失败条数、预计剩余时间；支持取消与续跑。
- [ ] 完成后写 `index_manifest.json`，并校验 `row_count`、模型、维度、collection 名。
- [ ] 启动前守卫：manifest 与当前配置不一致时拒绝查询，提示「重建索引」或「切换配置」。

### 技术契约

`index_manifest.json` 建议至少包含：

```json
{
  "schema_version": 1,
  "collection": "secpilot",
  "provider": "openai",
  "model": "text-embedding-v4",
  "dimensions": 1024,
  "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
  "corpus_version": "2026-12-10",
  "row_count": 754804,
  "built_at": "2026-12-10T20:00:00+08:00",
  "sha256": "<milvus.db 或导出包的校验和>"
}
```

### 验收

- [ ] 全新 Windows 用户，无 Docker、无现有 `milvus.db`，能按向导走到「服务已就绪」。
- [ ] 选择预构建库后能直接提问；选择本地构建时能看到进度并能中断/续跑。
- [ ] 故意把 `model` 改成另一个模型，启动时被拦截，不产生「查询向量和库向量不一致」的静默错误。
- [ ] API key 只存在本机配置/环境变量，不写入仓库、不写入日志。

### 主要落点

- `frontend/main.js`、`frontend/preload.js`、`frontend/renderer/index.html`（前端 agent 负责）
- `secpilot/core/rag_launcher.py`、`secpilot/core/config.py`
- `secpilot-rag-core/config/settings.yaml`、`src/libs/embedding/*`
- 新增：向导 API、manifest 读写、连接测试

---

## P0-2 企业文档目录 + 一键嵌入

### 目标

用户在桌面端选择一个企业文档目录，系统扫描、预览、切块、嵌入，写入独立的 `secpilot_docs` 集合；支持新建和追加。

### 开发项

- [ ] 目录选择：递归扫描，显示文件数、总大小、预计 chunk 数。
- [ ] 格式：至少 `md`、`txt`、`pdf`、`docx`；不支持的格式列出来并跳过。
- [ ] 排除规则：`node_modules`、`.git`、`.venv`、二进制文件、隐藏目录；允许用户追加排除 glob。
- [ ] 预览：列出前 N 个文件及解析状态，避免选错目录直接开跑。
- [ ] 目标集合：新建 `secpilot_docs` 或追加已有集合；集合名固定，不允许写进 `secpilot` 安全语料集合。
- [ ] 入库管线：解析 → 切 chunk → embedding → 写 Milvus；每阶段有独立进度。
- [ ] 任务状态：运行 / 成功 / 失败 / 已取消；失败文件可重试，不因单个坏文件中断整批。
- [ ] 增量更新：按文件内容 hash 记录；未变文件跳过；源文件删除时删除对应 chunk。
- [ ] 隐私边界：原始文件不上传；如果使用远程 embedding，切块文本会发送给 embedding 服务，界面必须明确提示，不能笼统写「全部本地」。
- [ ] 文档元数据：`source_path`、`file_hash`、`chunk_index`、`mtime`、`collection`，便于引用和增量删除。

### 技术契约

- 文档集合与安全语料集合分离：
  - 安全语料：`secpilot`
  - 企业文档：`secpilot_docs`
- 两边可以共用同一个 embedding 模型，但**不能共用同一个 collection**；维度不一致时拒绝写入。
- 文档 RAG 的检索接口与安全检索分开，避免「问 CVE 却召回员工手册」。
- 解析/切块可复用 rag-core 的 `src/ingestion/`；不要在主项目里再写一套 Milvus 写入。

### 验收

- [ ] 选一个含 10 个 md/pdf 的目录，能预览、建库、提问，并在答案里带文档来源。
- [ ] 再选同一目录，未修改文件全部跳过；改一个文件后只重嵌入该文件。
- [ ] 删除一个源文件后，对应 chunk 不再被召回。
- [ ] 选错目录/含大量二进制文件时，不崩溃、不把整库写坏。
- [ ] 使用 DashScope embedding 时，界面明确提示「切块文本会发给 embedding 服务」。

### 主要落点

- 前端：目录选择、预览、进度、错误列表（前端 agent 负责）
- 主项目：文档任务 API、任务状态持久化
- rag-core：文档解析/切块/写入 CLI 或内部 API
- 新增：`docs` 集合的 manifest 与增量状态文件

---

## P0-3 自定义 embedding 与漏洞库适配

### 目标

用户能填自己的 OpenAI-compatible embedding 服务；系统能识别「模型/维度/索引不匹配」，并给出重建路径，而不是静默换模型。

### 开发项

- [ ] `base_url` 支持环境变量覆盖：`SECPILOT_EMBEDDING_BASE_URL`。
- [ ] `dimensions` 支持环境变量覆盖：`SECPILOT_EMBEDDING_DIMENSIONS`。
- [ ] `api_key` 支持 `SECPILOT_EMBEDDING_API_KEY`，不落日志。
- [ ] 集合命名不再假设固定 1024：
  - 默认 DashScope v4：继续用 `secpilot`。
  - 自定义模型：`secpilot__<model_slug>_<dim>`；文档集合同理。
- [ ] 每个 collection 写一份 manifest：provider、model、dimensions、base_url、corpus_version、row_count。
- [ ] 查询前校验 manifest；不匹配直接返回明确错误码，例如 `EMBEDDING_MISMATCH`。
- [ ] 按 provider 适配批量、并发、限流、重试；DashScope 默认 10 条/请求，本地模型可调。
- [ ] 「测试连接」：发一条短文本，校验返回维度与配置一致。
- [ ] 预构建库只对固定的 DashScope v4 / 1024 维生效；自定义模型必须本地重建，UI 明确说明。

### 验收

- [ ] 用 DashScope v4 查询现有 `secpilot` 正常。
- [ ] 换一个 1536 维模型时，不往旧 collection 写入；引导新建 collection。
- [ ] 填错 `base_url` / `model` / key 时，测试连接给出可读错误，不泄露 key。
- [ ] 同一个问题在「索引模型」和「查询模型」不一致时被拦截。

### 主要落点

- `secpilot-rag-core/config/settings.yaml`
- `secpilot-rag-core/src/libs/embedding/factory.py`、`openai_embedding.py`、`local_embedding.py`
- `secpilot-rag-core/src/mcp_server/security_repository.py`
- 主项目 `secpilot/core/rag_launcher.py`

---

## P1-1 BGE-M3

### 目标

在不破坏 DashScope 主路径的前提下，支持本地 BGE-M3；CPU 能跑小规模验证，GPU 能跑全量。

### 开发项

- [ ] `local` provider 的模型下载、缓存、离线加载；避免每批重复加载（已有 `_MODEL_CACHE`）。
- [ ] 设备选择：`cpu` / `cuda`；GPU 不可用时回退 CPU 并显示速度警告。
- [ ] 独立库：`milvus_bgem3.db`，collection 与 DashScope 分开，不混向量。
- [ ] 速度预估：按当前吞吐估算 330k 条耗时；CPU 低于阈值时提示改用 GPU / ONNX / 量化。
- [ ] 可选：ONNX int8、batch size、线程数调优。
- [ ] 当前 600 条试验数据保留；后续可在 4060 Laptop 上续跑，不要求本机 CPU 跑全量。

### 验收

- [ ] 1,000 条样本能完成入库并在 BGE-M3 库中检索。
- [ ] 切到 BGE-M3 时不会误查 DashScope 的 `milvus.db`。
- [ ] CPU 模式下界面明确显示「预计 X 天」而不是只显示进度条。

### 主要落点

- `secpilot-rag-core/src/libs/embedding/local_embedding.py`
- `secpilot-rag-core/config/settings.yaml`
- `secpilot/core/rag_launcher.py`（`rag_embedded_milvus_uri_bgem3`）

---

## P1-2 数据分发与构建脚本

### 目标

GitHub 只放代码和构建命令；NVD/漏洞语料和 `milvus.db` 不进 Git。用户按需下载、按需构建。

### 开发项

- [ ] `scripts/fetch_corpus.py`：按源下载 NVD/CWE/CAPEC/ATT&CK/KEV/EPSS，支持 SHA256、断点续传、失败重试。
- [ ] `scripts/build_index.py`：封装现有 `sync_*` + `ingest_security_jsonl.py`，支持全量/增量、状态文件、失败批次重跑。
- [ ] `scripts/verify_index.py`：校验 row_count、`source_type` 分布、manifest、抽样 `get_cve` / `search_vulns`。
- [ ] Release/OSS 预构建库：固定 DashScope v4 / 1024 维，附 SHA256 和版本号。
- [ ] 用户文档放根 README；开发细节放本文件，不混在一起。
- [ ] 数据版本记录：`corpus_version`、各源条数、生成时间，写入 manifest。

### 验收

- [ ] 新机器按 README 的本地构建命令能产出 754,804 条，`failed_batches=0`。
- [ ] `verify_index.py` 能在条数不对、模型不匹配、collection 为空时失败退出。
- [ ] Release 包下载后校验和不匹配时拒绝使用。

---

## 建议实施顺序

1. **先做 embedding 配置 + manifest + 维度/集合守卫**：这是向导、文档 RAG、BGE-M3 的共同底座。
2. **再做首次启动向导**：把现有 `rag_launcher.py` 的 embedded/remote 选择产品化。
3. **再做企业文档目录**：独立 `secpilot_docs`，先跑通 md/txt，再补 pdf/docx。
4. **BGE-M3 并行推进**：本机只做小样本验收，全量留给 GPU 机器。
5. **最后补 fetch/build/verify 与 Release**：把开发者手工命令收敛成一键脚本。

## 全局完成标准

- [ ] 全新 Windows + 无 Docker + 无现有库，能完成首次启动并提问。
- [ ] 企业文档能选目录、建库、追加、增量更新，且不污染 `secpilot` 安全语料。
- [ ] 自定义 embedding 有 manifest 和查询守卫，不会静默混用向量。
- [ ] BGE-M3 至少有可复现的小样本路径和明确的性能边界。
- [ ] README 只保留用户安装/下载说明；开发待办只在本文件。
- [ ] 不把 API key、`.env`、`milvus.db`、完整语料提交进 Git。

## 非目标

- 不做 fine-tune，不把 NVD 当训练语料。
- 不做多租户、云端同步、团队权限。
- 不要求本机 CPU 全量跑 BGE-M3。
- 不在本版本重写检索算法；优先把配置、数据、文档链路做正确。
