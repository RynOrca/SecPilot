/**
 * 预加载脚本：在渲染进程与主进程之间开一道受限的桥。
 *
 * 渲染进程只能用这里显式暴露的方法，拿不到 require / fs / child_process。
 */

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('secpilot', {
  /** 后端状态快照（state / phase / message / detail / hint / elapsedSec / progress） */
  getBackendStatus: () => ipcRenderer.invoke('backend-status'),

  /** 重新探测并按需拉起后端（幂等：端口已通就跳过） */
  restartBackend: () => ipcRenderer.invoke('backend-restart'),

  /** 强制重启：先停 8000 / 8765 旧进程再拉起（卡死时用） */
  forceRestartBackend: () => ipcRenderer.invoke('backend-force-restart'),

  /** 用资源管理器打开日志目录 */
  openLogDir: () => ipcRenderer.invoke('open-log-dir'),

  /** 拿一段可复制的诊断文本 */
  copyDiagnostics: () => ipcRenderer.invoke('copy-diagnostics'),

  /** 订阅后端状态变化，返回取消订阅函数 */
  onBackendStatus: (callback) => {
    if (typeof callback !== 'function') return () => {};
    const handler = (_event, state) => callback(state);
    ipcRenderer.on('backend-status', handler);
    return () => ipcRenderer.removeListener('backend-status', handler);
  },

  /** 弹系统文件选择框，返回绝对路径或 null */
  pickFile: (filters) => ipcRenderer.invoke('pick-file', filters),

  /** 弹系统文件选择框（可多选），返回绝对路径数组 */
  pickFiles: (filters) => ipcRenderer.invoke('pick-files', filters),

  /** 弹系统文件夹选择框，返回绝对路径或 null */
  pickFolder: () => ipcRenderer.invoke('pick-folder'),

  /**
   * 递归扫描文件夹，找出后端支持的依赖清单文件。
   * names 传后端 /assets/supported-files 的文件名列表，缺省用主进程内置清单。
   * 返回 { root, files: [{name, path, rel, size}], skipped: [{name, rel, reason}], truncated }
   */
  scanDepFiles: (dirPath, names) => ipcRenderer.invoke('scan-dep-files', dirPath, names),

  /** 读本地文件内容（主进程侧限制 8MB） */
  readFile: (filePath) => ipcRenderer.invoke('read-file', filePath),

  /** 用系统浏览器打开外部链接 */
  openExternal: (url) => ipcRenderer.invoke('open-external', url),

  /** 应用信息 */
  appInfo: () => ipcRenderer.invoke('app-info'),

  /** 后端 API 根地址（跟主进程一致，设置页改端口后不用改前端代码） */
  apiBase: () => ipcRenderer.invoke('api-base'),

  /** RAG 模式（embedded / remote）：主进程据此决定要不要在本机拉起 rag-core */
  ragModeGet: () => ipcRenderer.invoke('rag-mode-get'),
  ragModeSet: (mode) => ipcRenderer.invoke('rag-mode-set', mode),

  /** 测试远程 MCP 服务连通性（主进程发请求，绕开 CORS） */
  mcpTest: (url) => ipcRenderer.invoke('mcp-test', url),

  /** 窗口控制：无边框窗口的自绘按钮 */
  winMinimize: () => ipcRenderer.invoke('win-minimize'),
  winToggleMaximize: () => ipcRenderer.invoke('win-toggle-maximize'),
  winIsMaximized: () => ipcRenderer.invoke('win-is-maximized'),
  winClose: () => ipcRenderer.invoke('win-close'),

  /** 订阅最大化状态变化，返回取消订阅函数 */
  onWinMaximized: (callback) => {
    if (typeof callback !== 'function') return () => {};
    const handler = (_event, isMax) => callback(isMax);
    ipcRenderer.on('win-maximized', handler);
    return () => ipcRenderer.removeListener('win-maximized', handler);
  },
});
