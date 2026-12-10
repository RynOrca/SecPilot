/**
 * SecPilot 桌面端主进程。
 *
 * 职责：
 *  1. 启动 / 复用后端服务（rag-core MCP 8765 + 主项目 API 8000）
 *  2. 创建窗口，加载 renderer
 *  3. 通过 IPC 暴露受限能力（选文件、读文件、后端状态）
 *
 * 安全：contextIsolation = true、nodeIntegration = false、sandbox = true。
 * 渲染进程拿不到 Node API，只能调 preload 里显式暴露的方法。
 */

const { app, BrowserWindow, ipcMain, dialog, shell, session, screen, Menu } = require('electron');

// --------------------------------------------------------------------------- DPI
//
// 不干预系统缩放：实测本机 2880x1800 物理 @ 200% 缩放，Electron 原生给出
// workArea 1440x868（DIP）+ dpr=2，页面按 1440 CSS px 布局、正好铺满物理屏。
// 若在此类环境强行 force-device-scale-factor=1，界面会缩成一半大小、字太小。
// 需要 1:1 渲染时设环境变量 SECPILOT_DPI=one。
const { spawn, spawnSync } = require('child_process');
const http = require('http');
const net = require('net');
const fs = require('fs');
const path = require('path');

const PROJECT_ROOT = path.resolve(__dirname, '..');
const START_SCRIPT = path.join(PROJECT_ROOT, 'start_services.ps1');
const API_BASE = 'http://127.0.0.1:8000';
const CORE_BASE = 'http://127.0.0.1:8765';

const NO_SERVICES = process.argv.includes('--no-services');

// 日志目录：优先跟后端用同一个环境变量，兜底写死本机默认路径
const EXPORT_DIR = process.env.SECPILOT_EXPORT_DIR || 'D:\\data\\secpilot\\export';
const LOG_DIR = path.join(EXPORT_DIR, 'logs');

// 阶段预期耗时（秒），用于区分「冷启动慢」和「卡死」
const EXPECT = {
  launching: 25,      // 拉起 PowerShell 脚本 → Python 进程出现
  warming: 150,       // rag-core 预热 reranker（实测冷启动 60~100s）
  mainStarting: 40,   // 8765 通了之后主项目 8000 起来
};
const HARD_TIMEOUT_SEC = 300;

/** @type {BrowserWindow|null} */
let mainWindow = null;
/** @type {import('child_process').ChildProcess|null} */
let servicesProc = null;
/** 启动脚本的退出码；null = 还在跑 */
let servicesExit = null;
/** 启动脚本最近一段 stderr（诊断用） */
let servicesErrTail = '';
/** 启动脚本最近一段 stdout（诊断用） */
let servicesOutTail = '';

/**
 * 后端状态快照。
 *  state : ready | starting | stalled | failed | down   —— 前端徽标用
 *  phase : checking | launching | warming | main-starting | ready | stalled | failed | skipped
 *  detail: 技术细节（日志活跃度、进程数）
 *  hint  : 下一步建议
 */
let backendState = {
  state: 'down',
  phase: 'checking',
  api: false,
  core: false,
  starting: false,
  message: '正在检查后端…',
  detail: '',
  hint: '',
  elapsedSec: 0,
  progress: null,
  logDir: LOG_DIR,
};

// --------------------------------------------------------------------------- 探测


function portListening(port, host = '127.0.0.1', timeout = 800) {
  return new Promise((resolve) => {
    const socket = net.connect({ port, host });
    let settled = false;
    const done = (value) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(value);
    };
    socket.setTimeout(timeout);
    socket.on('connect', () => done(true));
    socket.on('error', () => done(false));
    socket.on('timeout', () => done(false));
  });
}


function httpGet(url, timeout = 1500) {
  return new Promise((resolve) => {
    const req = http.get(url, { timeout }, (res) => {
      let body = '';
      res.on('data', (chunk) => { body += chunk; });
      res.on('end', () => {
        let data = null;
        try { data = JSON.parse(body); } catch (_) { /* 非 JSON 忽略 */ }
        resolve({ ok: res.statusCode === 200, status: res.statusCode, data });
      });
    });
    req.on('error', () => resolve({ ok: false, status: 0, data: null }));
    req.on('timeout', () => { req.destroy(); resolve({ ok: false, status: 0, data: null }); });
  });
}


function broadcast() {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('backend-status', backendState);
  }
}


function setState(patch) {
  backendState = { ...backendState, ...patch };
  broadcast();
}


async function probe() {
  const [apiUp, coreUp] = await Promise.all([
    portListening(8000),
    portListening(8765),
  ]);
  return { api: apiUp, core: coreUp };
}


/** 当前 python.exe 进程数；-1 = 探测失败（不据此下判断） */
function countPython() {
  try {
    const r = spawnSync(
      'tasklist',
      ['/FI', 'IMAGENAME eq python.exe', '/FO', 'CSV', '/NH'],
      { windowsHide: true, timeout: 6000, encoding: 'utf8' }
    );
    if (r.status !== 0 || !r.stdout) return -1;
    return r.stdout.split(/\r?\n/).filter((l) => l.toLowerCase().includes('python.exe')).length;
  } catch (_) {
    return -1;
  }
}


/** 指定日志文件距上次写入多少秒；null = 文件不存在或本次启动后没写过 */
function logAgeSec(name, sinceMs) {
  try {
    const st = fs.statSync(path.join(LOG_DIR, name));
    // 启动前留下的旧日志不算数，否则一进预热就会被误判成「日志不动」
    if (sinceMs && st.mtimeMs < sinceMs) return null;
    return Math.round((Date.now() - st.mtimeMs) / 1000);
  } catch (_) {
    return null;
  }
}


/**
 * 本次启动后日志里最近一次写入距今多少秒（取最活跃的那个）。
 * 全部文件都没在本次启动后写过 → null。
 */
function latestLogAge(sinceMs) {
  const ages = [
    logAgeSec('ragcore_mcp.log', sinceMs),
    logAgeSec('ragcore_mcp.err.log', sinceMs),
    logAgeSec('main_app.log', sinceMs),
    logAgeSec('main_app.err.log', sinceMs),
  ].filter((a) => a !== null);
  return ages.length ? Math.min(...ages) : null;
}


// --------------------------------------------------------------------------- 服务启动


/**
 * 选 PowerShell 可执行文件。
 * 优先 pwsh（PowerShell 7，默认按 UTF-8 读脚本，中文不会乱码）；
 * 退而用 powershell（Windows PowerShell 5.1，按 ANSI 读无 BOM 的 UTF-8 脚本会语法报错）。
 */
let SHELL_BIN = null;
function resolveShell() {
  if (SHELL_BIN) return SHELL_BIN;
  for (const bin of ['pwsh', 'powershell']) {
    try {
      const r = spawnSync(bin, ['-NoProfile', '-Command', '$PSVersionTable.PSVersion.Major'], {
        windowsHide: true,
        timeout: 8000,
      });
      if (r.status === 0) {
        SHELL_BIN = bin;
        return bin;
      }
    } catch (_) { /* 试下一个 */ }
  }
  SHELL_BIN = 'powershell';
  return SHELL_BIN;
}


/**
 * 调主项目的 start_services.ps1（幂等：端口已在监听就跳过）。
 * 脚本内部用 Start-Process 拉 Python，所以本进程退出后服务仍存活，
 * 关闭桌面端不会连带杀掉用户命令行里正在用的服务。
 */
function spawnServices() {
  if (servicesProc) return true;
  if (!fs.existsSync(START_SCRIPT)) {
    setState({
      state: 'failed',
      phase: 'failed',
      starting: false,
      progress: null,
      message: '找不到启动脚本',
      detail: START_SCRIPT,
      hint: '确认项目根目录下 start_services.ps1 存在',
    });
    return false;
  }
  const bin = resolveShell();
  servicesExit = null;
  servicesErrTail = '';
  servicesOutTail = '';
  servicesProc = spawn(
    bin,
    ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', START_SCRIPT],
    { cwd: PROJECT_ROOT, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }
  );
  servicesProc.stdout.on('data', (buf) => {
    servicesOutTail = (servicesOutTail + buf.toString()).slice(-400);
  });
  servicesProc.stderr.on('data', (buf) => {
    servicesErrTail = (servicesErrTail + buf.toString()).slice(-600);
  });
  servicesProc.on('exit', (code) => {
    servicesProc = null;
    servicesExit = code === null ? -1 : code;
  });
  servicesProc.on('error', (err) => {
    servicesProc = null;
    servicesExit = -1;
    servicesErrTail = err.message;
  });
  return true;
}


/** 脚本已退出且没拉起任何东西 → 立刻判失败，不等超时 */
function scriptFailed() {
  if (servicesExit === null) return null;
  if (servicesExit === 0) return null;          // 正常跑完，由阶段逻辑继续判断
  const tail = (servicesErrTail || servicesOutTail || '').trim().split(/\r?\n/).pop() || '';
  return {
    state: 'failed',
    phase: 'failed',
    starting: false,
    message: '启动脚本报错退出',
    detail: `退出码 ${servicesExit}${tail ? ' · ' + tail.slice(0, 200) : ''}`,
    hint: '点「打开日志目录」看 main_app.err.log；脚本本身报错时看窗口里这段文字',
  };
}


/**
 * 轮询到两个端口都通为止，中途区分「冷启动慢」和「卡死」。
 *
 * 阶段划分：
 *   launching      脚本刚拉起，Python 进程还没出现（预期 25s 内）
 *   warming        rag-core 进程在跑、8765 未开，正在预热 reranker（预期 ≤150s）
 *   main-starting  8765 已通、8000 未通（预期 ≤40s）
 *
 * 卡死判据（任一命中即 stalled，不再空等）：
 *   - 脚本非零退出
 *   - 25s 后仍无 Python 进程
 *   - 预热阶段日志 90s 没新写入（进程活着但没在干活）
 *   - 预热超过 150s
 *   - 8765 通了之后 40s 主项目还没起
 */
async function waitForBackend() {
  const t0 = Date.now();
  const deadline = t0 + HARD_TIMEOUT_SEC * 1000;
  let coreUpAt = null;

  while (Date.now() < deadline) {
    const el = Math.round((Date.now() - t0) / 1000);
    const { api, core } = await probe();

    // ---- 就绪 ----
    if (api && core) {
      const health = await httpGet(`${API_BASE}/health`);
      setState({
        state: 'ready',
        phase: 'ready',
        api: true,
        core: true,
        starting: false,
        progress: 100,
        elapsedSec: el,
        message: health.ok ? '后端就绪' : '端口已开，但 /health 未响应',
        detail: health.ok ? '' : '8000 在监听但健康检查失败',
        hint: health.ok ? '' : '看 main_app.err.log',
        health: health.ok ? health.data : null,
      });
      return true;
    }

    // ---- 脚本自己挂了 ----
    const sf = scriptFailed();
    if (sf) {
      setState({ ...sf, api, core, elapsedSec: el, progress: null });
      return false;
    }

    const py = countPython();
    const logAge = latestLogAge(t0);
    if (core && coreUpAt === null) coreUpAt = Date.now();
    const sinceCore = coreUpAt === null ? null : Math.round((Date.now() - coreUpAt) / 1000);

    const logNote = logAge === null ? '本次启动后日志未写入' : `日志 ${logAge}s 前有写入`;
    const pyNote = py < 0 ? '进程数未知' : `Python 进程 ${py} 个`;

    // ---- 阶段判定 ----
    let phase;
    if (!core && !api) phase = py > 0 ? 'warming' : 'launching';
    else if (core && !api) phase = 'main-starting';
    else phase = 'core-down';           // 8000 通了、8765 没通

    // ---- 卡死判定 ----
    let stall = null;
    if (phase === 'launching' && el > EXPECT.launching && py <= 0) {
      stall = {
        message: '启动脚本没有拉起 Python 进程',
        detail: `已等 ${el}s，${pyNote}，${logNote}`,
        hint: '点「重新拉起」重试；仍失败则看日志目录里的 main_app.err.log',
      };
    } else if (phase === 'warming' && logAge !== null && logAge > 90 && el > 60) {
      stall = {
        message: 'rag-core 疑似卡死（进程活着但日志不动）',
        detail: `已等 ${el}s，${pyNote}，${logNote}`,
        hint: '点「重新拉起」；或先跑 stop_secpilot.ps1 -All 再启动',
      };
    } else if (phase === 'warming' && el > EXPECT.warming) {
      stall = {
        message: 'rag-core 预热超时',
        detail: `已等 ${el}s（预期 ≤${EXPECT.warming}s），${pyNote}，${logNote}`,
        hint: '首次冷启动要加载 reranker，超过 150s 就不正常了',
      };
    } else if (phase === 'main-starting' && sinceCore !== null && sinceCore > EXPECT.mainStarting) {
      stall = {
        message: '主项目 API 没有起来',
        detail: `rag-core 已就绪 ${sinceCore}s，8000 仍未监听，${logNote}`,
        hint: '看 main_app.err.log，多半是 .env 或端口占用',
      };
    } else if (phase === 'core-down') {
      stall = {
        message: 'rag-core（8765）不可用',
        detail: `主项目已通但检索层没响应，${logNote}`,
        hint: '看 ragcore_mcp.err.log',
      };
    }

    if (stall) {
      setState({
        state: 'stalled',
        phase: 'stalled',
        stallPhase: phase,          // 真正卡在哪一步，前端步骤条据此标红
        api,
        core,
        starting: false,
        elapsedSec: el,
        progress: null,
        ...stall,
      });
      return false;
    }

    // ---- 正常等待：给阶段、进度、预期 ----
    const expect = EXPECT[phase] || 60;
    const local = phase === 'main-starting' && sinceCore !== null ? sinceCore : el;
    const ratio = Math.min(local / expect, 1);
    const base = phase === 'launching' ? 0 : phase === 'warming' ? 10 : 85;
    const span = phase === 'launching' ? 10 : phase === 'warming' ? 75 : 15;

    const msgMap = {
      launching: '正在拉起后端进程',
      warming: 'rag-core 预热中（加载 reranker）',
      'main-starting': '主项目 API 启动中',
      'core-down': '等待 rag-core',
    };

    setState({
      state: 'starting',
      phase,
      api,
      core,
      starting: true,
      elapsedSec: el,
      progress: Math.round(base + span * ratio),
      message: msgMap[phase] || '正在启动后端服务',
      detail: `${pyNote} · ${logNote} · 已用 ${el}s`,
      hint: phase === 'warming' ? `首次冷启动约 1~2 分钟，预期 ≤${expect}s` : '',
    });

    await new Promise((r) => setTimeout(r, 2500));
  }

  // 兜底超时
  setState({
    state: 'stalled',
    phase: 'stalled',
    starting: false,
    progress: null,
    elapsedSec: HARD_TIMEOUT_SEC,
    message: '后端 5 分钟内没起来',
    detail: `超过硬超时 ${HARD_TIMEOUT_SEC}s`,
    hint: '点「重新拉起」；或打开日志目录排查',
  });
  return false;
}


async function ensureServices() {
  const { api, core } = await probe();
  if (api && core) {
    const health = await httpGet(`${API_BASE}/health`);
    setState({
      state: 'ready',
      phase: 'ready',
      api: true,
      core: true,
      starting: false,
      progress: 100,
      message: '后端就绪',
      detail: '',
      hint: '',
      health: health.ok ? health.data : null,
    });
    return;
  }
  // 远程模式：不在本机拉起 rag-core，缺服务就直说
  if (readRagMode() === 'remote') {
    setState({
      state: 'down',
      phase: 'skipped',
      api,
      core,
      starting: false,
      progress: null,
      message: '远程模式：本机不拉起 rag-core',
      detail: `8000 ${api ? '在监听' : '未监听'} · 8765 ${core ? '在监听' : '未监听'}`,
      hint: '主项目 API（8000）仍需在本机运行；检索层走设置页里配的远程 MCP 地址。',
    });
    return;
  }
  if (NO_SERVICES) {
    setState({
      state: 'down',
      phase: 'skipped',
      api,
      core,
      starting: false,
      progress: null,
      message: '已跳过自动启动',
      detail: '--no-services',
      hint: '需要手动跑 start_services.ps1',
    });
    return;
  }
  servicesOutTail = '';
  // 脚本不存在 / 起不来时直接停在失败态，别让 waitForBackend 把状态覆盖掉
  if (!spawnServices()) return;
  await waitForBackend();
}


// --------------------------------------------------------------------------- CORS


/**
 * 渲染进程跑在 file:// 下，origin 是 null，直接 fetch 127.0.0.1 会被后端 CORS 拦。
 * 这里在响应回来时补上放行头，让前端能直连后端（含 SSE 流式）。
 * 只对 127.0.0.1 生效，不影响其它请求。
 */
function installCorsShim() {
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    const url = details.url || '';
    if (!/^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//.test(url)) {
      callback({});
      return;
    }
    const headers = { ...(details.responseHeaders || {}) };
    headers['Access-Control-Allow-Origin'] = ['*'];
    headers['Access-Control-Allow-Methods'] = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'];
    headers['Access-Control-Allow-Headers'] = ['*'];
    delete headers['access-control-allow-origin'];
    callback({ responseHeaders: headers });
  });
}


// --------------------------------------------------------------------------- 窗口


function createWindow() {
  // 窗口尺寸按屏幕可用区自适应。系统 DPI 缩放（如 125%）时 DIP 与物理像素不一致，
  // 写死 1440x920 会超出屏幕，导致右侧的项目按钮 / 模式切换 / References 栏被裁掉。
  // 这里先按 workArea 给一个合理初值，就绪后直接最大化，由系统决定最终尺寸。
  const wa = screen.getPrimaryDisplay().workArea;
  const width = Math.max(1040, Math.min(1440, wa.width - 60));
  const height = Math.max(680, Math.min(920, wa.height - 60));

  mainWindow = new BrowserWindow({
    width,
    height,
    minWidth: 1040,
    minHeight: 680,
    show: false,
    backgroundColor: '#FFFFFF',
    title: 'SecPilot',
    icon: path.join(__dirname, 'assets', 'icon.png'),
    // 无系统标题栏 / 菜单栏：顶栏自绘最小化、最大化、关闭
    frame: false,
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });

  // 彻底去掉菜单栏（Alt 不会再弹出 File/Edit/View/Window/Help）
  Menu.setApplicationMenu(null);
  mainWindow.setMenu(null);

  // 最大化 / 还原状态同步给前端，用于切换按钮图标
  const syncMax = () => {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('win-maximized', mainWindow.isMaximized());
    }
  };
  mainWindow.on('maximize', syncMax);
  mainWindow.on('unmaximize', syncMax);

  // --mode=ask|match 可指定初始模式（集成与调试用）
  const modeArg = process.argv.find((a) => a.startsWith('--mode='));
  const hash = modeArg ? modeArg.split('=')[1] : '';
  mainWindow.loadFile(
    path.join(__dirname, 'renderer', 'index.html'),
    hash ? { hash } : undefined,
  );
  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
    mainWindow.maximize();
  });

  // 外部链接用系统浏览器打开，不在应用内导航
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith('file://')) {
      event.preventDefault();
      if (/^https?:\/\//.test(url)) shell.openExternal(url);
    }
  });

  mainWindow.on('closed', () => { mainWindow = null; });
}


// --------------------------------------------------------------------------- IPC


ipcMain.handle('backend-status', () => backendState);


ipcMain.handle('backend-restart', async () => {
  await ensureServices();
  return backendState;
});


/** 端口上是否有进程在监听（同步，用于强制重启时轮询释放） */
function portBusy(port) {
  const r = spawnSync(resolveShell(), ['-NoProfile', '-Command',
    `[bool](Get-NetTCPConnection -State Listen -LocalPort ${port} -ErrorAction SilentlyContinue)`,
  ], { windowsHide: true, timeout: 8000 });
  return (r.stdout || '').toString().trim() === 'True';
}


/**
 * 直接强杀监听这些端口的进程（含 Start-Process 拉起的独立 Python）。
 *
 * 为什么不能只靠 stop_secpilot.ps1：start_services.ps1 用 .NET Process.Start
 * 起的 python 不是 Electron 的子进程，停掉包装脚本不会带走它们。
 */
function killPortOwners(ports) {
  const list = ports.join(',');
  const script =
    `Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |` +
    ` Where-Object { $_.LocalPort -in ${list} } |` +
    ` Select-Object -ExpandProperty OwningProcess -Unique |` +
    ` ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }`;
  spawnSync(resolveShell(), ['-NoProfile', '-Command', script],
    { windowsHide: true, timeout: 15000 });
}


/** 强制重启：先停掉 8000 / 8765 上的旧进程，再从头拉起（卡死时用） */
ipcMain.handle('backend-force-restart', async () => {
  if (servicesProc) {
    try { servicesProc.kill(); } catch (_) { /* 已退出 */ }
    servicesProc = null;
  }
  servicesExit = null;
  servicesErrTail = '';
  servicesOutTail = '';
  setState({
    state: 'starting',
    phase: 'launching',
    starting: true,
    progress: 0,
    elapsedSec: 0,
    message: '正在停止旧进程',
    detail: '',
    hint: '',
  });

  // 关键：绝不能调裸的 stop_secpilot.ps1 -All。那个脚本第一步是
  // Get-Process electron | Stop-Process -Force，会把调用它的这个窗口一起杀掉，
  // 于是窗口闪退、后面的停端口根本没执行到，旧进程原地存活。
  const stopScript = path.join(PROJECT_ROOT, 'stop_secpilot.ps1');
  if (fs.existsSync(stopScript)) {
    await new Promise((resolve) => {
      const p = spawn(
        resolveShell(),
        ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', stopScript, '-All', '-SkipUi'],
        { cwd: PROJECT_ROOT, windowsHide: true, stdio: 'ignore' }
      );
      p.on('exit', resolve);
      p.on('error', resolve);
      setTimeout(resolve, 20000);
    });
  }

  // 兜底：脚本没停干净就直接强杀端口占用者
  const ports = [8000, 8765];
  if (ports.some(portBusy)) {
    killPortOwners(ports);
    for (let i = 0; i < 10 && ports.some(portBusy); i++) {
      await new Promise((r) => setTimeout(r, 500));
    }
  }

  await ensureServices();
  return backendState;
});


/** 用资源管理器打开日志目录 */
ipcMain.handle('open-log-dir', async () => {
  try {
    await shell.openPath(LOG_DIR);
    return { ok: true };
  } catch (e) {
    return { ok: false, error: String(e && e.message ? e.message : e) };
  }
});


/** 把当前状态拼成一段可复制的诊断文本 */
ipcMain.handle('copy-diagnostics', async () => {
  const lines = [
    `SecPilot 后端状态  ${new Date().toLocaleString('zh-CN')}`,
    `state   : ${backendState.state}`,
    `phase   : ${backendState.phase}`,
    `api 8000: ${backendState.api}`,
    `core8765: ${backendState.core}`,
    `已用时  : ${backendState.elapsedSec ?? '-'}s`,
    `python  : ${countPython()} 个`,
    `日志    : ${latestLogAge() === null ? '无' : latestLogAge() + 's 前写入（不限本次启动）'}`,
    `脚本退出: ${servicesExit === null ? '仍在运行' : servicesExit}`,
    `说明    : ${backendState.message || ''}`,
    `细节    : ${backendState.detail || ''}`,
    `建议    : ${backendState.hint || ''}`,
    `日志目录: ${LOG_DIR}`,
  ];
  if (servicesErrTail.trim()) lines.push(`脚本 stderr 尾部: ${servicesErrTail.trim().slice(-300)}`);
  return { text: lines.join('\n') };
});


ipcMain.handle('pick-file', async (_event, filters) => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: '选择依赖清单文件',
    properties: ['openFile'],
    filters: Array.isArray(filters) && filters.length
      ? filters
      : [
          { name: '依赖清单', extensions: ['json', 'xml', 'txt', 'mod', 'lock'] },
          { name: '所有文件', extensions: ['*'] },
        ],
  });
  if (result.canceled || !result.filePaths.length) return null;
  return result.filePaths[0];
});


// --------------------------------------------------------------------------- 依赖文件扫描
//
// 与后端 core/dep_parsers.py 的 detect() 保持一致：按文件名识别，
// 另外放行 requirements*.txt 变体（requirements-dev.txt 之类）。
const DEP_FILE_NAMES = [
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pom.xml',
  'requirements.txt',
  'go.mod',
  'composer.lock',
];

// 装出来的依赖 / 产物目录，里面不会有清单文件，扫进去只会拖慢扫描
const DEP_SKIP_DIRS = new Set([
  'node_modules', 'bower_components', 'vendor', 'target',
  'dist', 'build', 'out', 'coverage', '__pycache__', 'site-packages',
]);

const DEP_MAX_FILES = 200;        // 与后端 import-batch 的上限对齐
const DEP_MAX_DEPTH = 8;
const DEP_MAX_BYTES = 8 * 1024 * 1024;
const DEP_MAX_VISITED = 20000;    // 目录访问上限，防止误选磁盘根目录卡死

function isDepFileName(base, names) {
  const lower = String(base || '').toLowerCase();
  if (names.includes(lower)) return true;
  return lower.startsWith('requirements') && lower.endsWith('.txt');
}

ipcMain.handle('pick-folder', async () => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: '选择项目文件夹',
    properties: ['openDirectory'],
  });
  if (result.canceled || !result.filePaths.length) return null;
  return result.filePaths[0];
});

ipcMain.handle('pick-files', async (_event, filters) => {
  const result = await dialog.showOpenDialog(mainWindow, {
    title: '选择依赖清单文件（可多选）',
    properties: ['openFile', 'multiSelections'],
    filters: Array.isArray(filters) && filters.length
      ? filters
      : [
          { name: '依赖清单', extensions: ['json', 'xml', 'txt', 'mod', 'lock'] },
          { name: '所有文件', extensions: ['*'] },
        ],
  });
  if (result.canceled) return [];
  return result.filePaths;
});

ipcMain.handle('scan-dep-files', async (_event, dirPath, names) => {
  if (typeof dirPath !== 'string' || !dirPath) throw new Error('文件夹路径无效');
  const root = path.resolve(dirPath);
  let rootStat;
  try {
    rootStat = fs.statSync(root);
  } catch (e) {
    throw new Error('文件夹不存在：' + root);
  }
  if (!rootStat.isDirectory()) throw new Error('不是文件夹：' + root);

  const wanted = Array.isArray(names) && names.length
    ? names.map((n) => String(n).toLowerCase())
    : DEP_FILE_NAMES;

  const files = [];
  const skipped = [];
  let truncated = false;
  let visited = 0;
  const stack = [{ dir: root, depth: 0 }];

  while (stack.length) {
    const { dir, depth } = stack.pop();
    if (visited++ >= DEP_MAX_VISITED) {
      truncated = true;
      break;
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      continue;                       // 没权限的目录直接跳过
    }
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        // 符号链接目录不跟随（isDirectory() 对 symlink 为 false），避免成环
        if (ent.name.startsWith('.') || DEP_SKIP_DIRS.has(ent.name.toLowerCase())) continue;
        if (depth >= DEP_MAX_DEPTH) {
          truncated = true;
          continue;
        }
        stack.push({ dir: full, depth: depth + 1 });
        continue;
      }
      if (!ent.isFile() || !isDepFileName(ent.name, wanted)) continue;
      if (files.length >= DEP_MAX_FILES) {
        truncated = true;
        continue;
      }
      let size = 0;
      try {
        size = fs.statSync(full).size;
      } catch (e) {
        continue;
      }
      const rel = path.relative(root, full);
      if (size > DEP_MAX_BYTES) {
        skipped.push({ name: ent.name, rel, reason: '超过 8MB' });
        continue;
      }
      files.push({ name: ent.name, path: full, rel, size });
    }
  }

  files.sort((a, b) => a.rel.localeCompare(b.rel));
  return { root, files, skipped, truncated };
});


ipcMain.handle('read-file', async (_event, filePath) => {
  if (typeof filePath !== 'string' || !filePath) throw new Error('文件路径无效');
  const stat = fs.statSync(filePath);
  if (stat.size > 8 * 1024 * 1024) throw new Error('文件超过 8MB');
  const name = path.basename(filePath);
  const text = fs.readFileSync(filePath, 'utf8');
  return { name, path: filePath, size: stat.size, text };
});


ipcMain.handle('open-external', async (_event, url) => {
  if (typeof url === 'string' && /^https?:\/\//.test(url)) shell.openExternal(url);
  return true;
});


ipcMain.handle('app-info', () => ({
  version: app.getVersion(),
  apiBase: API_BASE,
  coreBase: CORE_BASE,
  projectRoot: PROJECT_ROOT,
}));

ipcMain.handle('api-base', () => API_BASE);


// --------------------------------------------------------------------------- RAG 模式
//
// 渲染进程把「嵌入式 / 远程」写进 userData/ragmode.json，主进程据此决定
// 本机要不要拉起 rag-core。远程模式下只探测端口，不 spawn。


function ragModeFile() {
  return path.join(app.getPath('userData'), 'ragmode.json');
}


function readRagMode() {
  try {
    const raw = fs.readFileSync(ragModeFile(), 'utf8');
    const m = JSON.parse(raw).mode;
    return m === 'remote' ? 'remote' : 'embedded';
  } catch (_) {
    return 'embedded';
  }
}


ipcMain.handle('rag-mode-get', () => readRagMode());


ipcMain.handle('rag-mode-set', (_event, mode) => {
  const m = mode === 'remote' ? 'remote' : 'embedded';
  try {
    fs.mkdirSync(app.getPath('userData'), { recursive: true });
    fs.writeFileSync(ragModeFile(), JSON.stringify({ mode: m }, null, 2), 'utf8');
  } catch (_) { /* 写不进去也不阻断，内存里仍然生效 */ }
  return m;
});


/** 测试远程 MCP 服务：发一次 JSON-RPC initialize。走主进程是为了绕开 CORS。 */
ipcMain.handle('mcp-test', async (_event, url) => {
  if (typeof url !== 'string' || !/^https?:\/\//i.test(url.trim())) {
    return { ok: false, error: '地址需以 http:// 或 https:// 开头' };
  }
  const t0 = Date.now();
  try {
    const res = await fetch(url.trim(), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'secpilot-desktop', version: app.getVersion() },
        },
      }),
      signal: AbortSignal.timeout(8000),
    });
    const ms = Date.now() - t0;
    const text = await res.text();
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}`, ms };
    // 兼容 SSE 传输：剥掉 data: 前缀再解析
    let data = null;
    try { data = JSON.parse(text.replace(/^data:\s*/gm, '')); } catch (_) { /* 非 JSON */ }
    if (data && data.error) return { ok: false, error: data.error.message || 'JSON-RPC 报错', ms };
    const r = (data && data.result) || {};
    return {
      ok: true,
      ms,
      server: r.serverInfo ? r.serverInfo.name : '',
      version: r.protocolVersion || '',
    };
  } catch (e) {
    return { ok: false, error: String(e && e.message ? e.message : e), ms: Date.now() - t0 };
  }
});


// ---- 窗口控制（无边框窗口自绘按钮用） ----
ipcMain.handle('win-minimize', () => {
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.minimize();
  return true;
});

ipcMain.handle('win-toggle-maximize', () => {
  if (!mainWindow || mainWindow.isDestroyed()) return false;
  if (mainWindow.isMaximized()) mainWindow.unmaximize();
  else mainWindow.maximize();
  return mainWindow.isMaximized();
});

ipcMain.handle('win-is-maximized', () => {
  return !!(mainWindow && !mainWindow.isDestroyed() && mainWindow.isMaximized());
});

ipcMain.handle('win-close', () => {
  if (mainWindow && !mainWindow.isDestroyed()) mainWindow.close();
  return true;
});


// --------------------------------------------------------------------------- 生命周期


app.whenReady().then(async () => {
  installCorsShim();
  createWindow();
  await ensureServices();
});


app.on('window-all-closed', () => {
  // 不杀后端：start_services.ps1 拉起的是独立 Python 进程，
  // 用户可能在命令行里继续用。servicesProc 只是 PowerShell 外壳。
  if (process.platform !== 'darwin') app.quit();
});


app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) createWindow();
});
