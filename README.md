# OffTun — 免 TUN 模式进程级透明代理工具（Windows）

在不开启虚拟网卡（TUN 模式）、无需安装内核驱动、无需管理员权限的前提下，让 **Antigravity（反重力）**、`language_server.exe` 以及任意忽略 Windows 系统代理或代理环境变量的软件/进程，自动通过当前 Windows 系统代理（HTTP / SOCKS5）访问网络。

## 核心原理

1. **自动同步系统代理**：实时监听 Windows 注册表（`HKCU\...\Internet Settings`）中的 `ProxyEnable`、`ProxyServer`、`ProxyOverride`，当你在 Clash / v2rayN / sing-box 中开关或切换端口时自动热更新，也可在 `offtun.json` 中手动指定上游代理。
2. **原生 Winsock Hook（x64 + x86）**：
   - 拦截 `connect`、`WSAConnect`、`ConnectEx`（通过 `WSAIoctl` 捕获，完整兼容 **Go / Rust / Node.js / Electron** 异步 IOCP 网络栈！）、`WSAConnectByNameA/W`、`getpeername`、`closesocket`。
   - 拦截 `getaddrinfo` / `GetAddrInfoW` / `GetAddrInfoExW`，为非直连域名分配 `198.18.0.0/15`（IPv6 为 `fd00:0ff7::/32`）**Fake-IP**，从根源避免本地 DNS 污染与泄漏，并将真实域名透传给上游代理。
   - 默认屏蔽目标为非局域网的 **QUIC（UDP:443）**，促使 Electron / Chromium / gRPC 立即回退到 TCP HTTPS 并进入代理隧道。
   - 拦截 `CreateProcessW/A`，自动将 Hook 传递到子进程（例如 `Antigravity.exe` 启动的 `language_server.exe` 等）。
3. **本地高性能异步桥接**：Hook 将 TCP 连接透明重定向至 `127.0.0.1` / `[::1]` 本地异步桥接器，通过共享内存传递原始目标（域名/IP 与端口），再通过 HTTP `CONNECT` 或 SOCKS5 转发到上游代理。
4. **安全回退**：关闭 OffTun 或在托盘暂停时，已注入的进程会立即无感回退到直连模式，不会导致程序崩溃或断网。

---

## 快速开始

构建产物位于 `dist\` 目录：
- `offtun-tray.exe`：无黑框系统托盘版（推荐日常使用）
- `offtun.exe`：命令行 + 托盘一体版
- `offtun_hook64.dll` / `offtun_hook32.dll`：64 位 / 32 位原生 Winsock Hook DLL
- `offtun.json`：配置文件（首次运行自动生成）

### 方式一：可视化控制面板 + 系统托盘（推荐）

直接双击运行 `dist\offtun-tray.exe`（或命令行运行 `dist\offtun.exe`），即可打开 **OffTun 可视化控制台**（点击右上角关闭会最小化到系统托盘，双击托盘图标随时唤出）：

- **概览与启动**：
  - 一键总开关（开启 / 暂停透明代理接管），实时查看当前上游代理、桥接端口、连接数与 Fake-IP DNS 统计
  - 一键通过 OffTun 启动 **Antigravity** 或任意 `.exe` 程序
  - 内置 **测试上游代理连通性** 按钮与 **手动注入运行中进程** 弹窗
- **代理进程管理**：
  - 可视化增删 `WatchProcesses` 与 `IgnoreProcesses`，支持 **从当前运行中进程列表搜索勾选**、浏览 `.exe` 文件、或一键添加 **Antigravity / 常用开发 CLI** 预设，修改后自动保存并立即热生效
- **代理与分流设置**：
  - 自由切换「自动跟随 Windows 系统代理」或「手动指定 HTTP / SOCKS5 代理」
  - 一键配置 Fake-IP DNS、屏蔽 QUIC (UDP:443)、自动继承子进程、扫描间隔、开机静默自启动，以及可视化编辑直连域名与 CIDR 网段规则
- **实时连接日志**：
  - 实时展示被接管进程的代理连接记录（如 `[PROXY] language_server.exe(12345) -> ...:443`）与 Hook 状态

> 若希望开机或后台静默启动不弹窗，可使用 `dist\offtun-tray.exe tray --minimized`（在控制台勾选“开机自动启动”时已自动使用该参数）。

### 方式二：命令行使用

```powershell
# 查看当前系统代理与 OffTun 运行状态
.\dist\offtun.exe status

# 前台控制台模式运行（自动监听并接管 WatchProcesses 中的进程，按 Ctrl+C 退出）
.\dist\offtun.exe watch

# 通过 OffTun 启动任意程序（自动注入环境变量 + Winsock Hook + 子进程传播）
.\dist\offtun.exe run "%LOCALAPPDATA%\Programs\antigravity\Antigravity.exe"
.\dist\offtun.exe run curl.exe https://api.ipify.org

# 对已运行的进程按 PID 或进程名动态注入（需先启动 tray 或 watch）
.\dist\offtun.exe inject language_server.exe
```

---

## 配置说明（`dist\offtun.json`）

```json
{
  "Enabled": true,
  "HookDnsFakeIp": true,
  "BlockQuicUdp443": true,
  "HookChildProcesses": true,
  "FollowSystemProxy": true,
  "ManualProxy": "",
  "WatchIntervalMs": 1200,
  "AntigravityPath": "",
  "WatchProcesses": [
    "Antigravity.exe",
    "language_server.exe"
  ],
  "IgnoreProcesses": [
    "offtun.exe",
    "conhost.exe",
    "WerFault.exe"
  ],
  "BypassDomains": [
    "localhost",
    "*.local",
    "*.lan",
    "*.internal"
  ],
  "BypassCidrs": [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16"
  ]
}
```

- **添加其他需要走代理的软件**：只需将其可执行文件名加入 `WatchProcesses`（支持通配符如 `*python*.exe`、`git.exe`、`steam*.exe` 等），保存后在托盘点击 **重新加载配置** 即可生效。
- **手动指定上游代理**：将 `FollowSystemProxy` 设为 `false`，并填写 `ManualProxy`（例如 `"http://127.0.0.1:7890"` 或 `"socks5://127.0.0.1:10808"`）。

---

## 重新编译

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

## 注意事项

- **已有长连接**：如果目标程序在 OffTun 启动前已经建立了长连接，建议在托盘点击 **通过 OffTun 启动 Antigravity**（或重启该软件），以便从第一条连接开始就走代理。
- **权限匹配**：OffTun 以普通用户权限运行即可接管普通用户进程；若需要接管“以管理员身份运行”的程序，需以管理员身份运行 OffTun。
- **反作弊游戏**：请勿将带内核反作弊（如 ACE / EAC / BattlEye / Vanguard）的游戏加入 `WatchProcesses`，以免触发反作弊注入检测。
