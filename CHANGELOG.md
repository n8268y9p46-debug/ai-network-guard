# ai-network-guard 变更记录

> 从工作区根目录 `c:\AI A\AGENTS.md` 归档复制至本项目目录，后续变更请直接追加至本文件。

### 补充更新（2026-12-03 — AI 网络断网器）

- 新增 `C:\AI A\ai-network-guard`。Rust 本地 HTTPS CONNECT 代理校验出口 IPv4、地区及加密 DNS，拒绝中国大陆、香港、澳门及未知地区的出口。检测失败、结果失效或出口变化时吊销隧道，目标域名仅通过固定 IP 的 Cloudflare DoH 解析。支持本机 SOCKS5、显式系统路由及固定出口 IPv4。
- 新增 Codex CLI、独立 Edge/Chrome 配置及 Claude Code 和 Antigravity 启动入口。隔离的 Codex CLI 0.172.0 实测模型 CONNECT 到达代理。通过 4 项单元测试、Clippy 和本机 SOCKS 集成测试，模拟上游中断时已建隧道关闭，后续连接返回 503。Claude Code 和 Antigravity 桌面尚未实际接管验证。
- 用当前用户已信任的 Hull City CN 证书以 SHA-256 签署 Release EXE，复检 Authenticode 为 Valid。启动器仅作用于新进程，未启用系统范围拦截，也未接管现有任务。

### 补充更新（2026-12-03 — AI 网络断网器透明徽章图标）

- 在 `C:\AI A\ai-network-guard` 嵌入「赫尔城中文站 · 公益审计」徽章。复用与本轮附件图案匹配的 RGBA 底图，转换为 16–256 像素的 9 档透明 ICO，通过 Windows 资源构建嵌入 Release EXE。
- 逐档校验 EXE 内的图标数据与 ICO 一致。4 项测试通过，重新使用已信任的 Hull City CN 证书签署 EXE，Authenticode 校验为 Valid。

### 补充更新（2026-12-03 — AI 网络断网器 0.1.1 双击启动与手动断路）

- 双击 EXE 打开 Windows 控制窗口，可指定监听端口、本机 SOCKS5 和固定出口 IPv4，启动失败会显示原因。原有 CLI 参数保留。
- 手动断路立即拒绝新连接并断开在途隧道。手动锁按端口保存，同端口重启继续生效。手动恢复只清除手动锁并等待新的自动检查。
- 已实测双击等效的无参数启动、断开已有 CONNECT、重启后保持手动锁，以及固定出口不匹配时手动恢复后仍返回 503。5 项测试与 Clippy 通过，Release EXE 重新签名并验证为 Valid。

### 补充更新（2026-12-03 — AI 网络断网器 0.1.3 显示实际代理接入）

- 实测手动断路时本地代理返回 503，原有 Codex Desktop 后端仍直连公网 443。Windows Store 版包内 EXE 拒绝独立直接启动，未保留该启动入口，也未改动当前桌面会话、系统代理或防火墙。
- 控制窗口明确标示仅覆盖已接入的流量，显示 CONNECT 请求数和当前隧道数。健康检查不计入，Browser 启动入口默认在独立代理配置打开 ChatGPT。
- 8 项测试和 Clippy 通过，实测签名后的新 EXE 在手动锁定时对 ChatGPT 的代理 CONNECT 返回 503。单独构建至 `target\desktop-release\release\ai-network-guard.exe`，以现有个人证书签名并验证为 Valid。

### 补充更新（2026-12-03 — AI 网络断网器 0.2.0 自动出口扫描和 Windows 系统急停）

- 启动后周期扫描 IPv4/IPv6 默认路由、Windows 系统代理、常见代理监听、主流 AI 可执行文件及其 TCP 对端，探测默认路径和最多四个本机 SOCKS5 候选出口。新增只读的 `--network-status`。
- 新增管理员模式应用接管，使用 Windows 筛选平台限制已识别程序仅能连接断网器本机端口，检测或手动断路时关闭该例外。快捷键和「系统急停」共用持久的 IPv4/IPv6 双向包阻断和 IP 转发阻断规则，保留回环及独立的「恢复本机网络」按钮。
- 实测本机发现 WLAN、英国出口和 5 个 AI 程序路径。9 项测试及 Clippy 通过，Release 由原 Hull City CN 证书重签且校验 Valid。当前会话未提升权限，未安装系统级阻断规则，应用防火墙及全机急停实网验证仍待隔离的管理员环境。

### 补充更新（2026-12-03 — AI 网络断网器 0.2.1 托盘后台运行）

- 使用现有透明徽章添加 Windows 通知区域图标。关闭和最小化窗口时将窗口隐藏到托盘，已启动的代理、扫描和急停键继续工作。单击图标或再次双击 EXE 可打开原窗口，右键菜单提供显式退出。Explorer 重启时尝试重新注册图标。
- 独立实例实测托盘注册、关闭窗口后原进程仍监听且健康检查返回 200、重复启动退出并恢复原窗口。10 项测试和 Clippy 通过。Release 位于 `target\tray-release\release\ai-network-guard.exe`，已用原个人证书签名并校验为 Valid。

### 补充更新（2026-12-03 — AI 网络断网器 0.2.2 WSL 整体断路）

- 添加「断开 WSL 网络」「恢复 WSL 网络」和可选的「联动 WSL 断路」。通过当前 Windows 用户拥有的 WSL 实例，以 Linux root 安装专用 nftables 表，切断该网络命名空间的外部 IPv4/IPv6 和转发流量。保留回环，只删除工具自有规则。已锁定时须手动恢复，Windows 代理恢复不会自动解锁。
- 在 Kali WSL 的隔离网络命名空间实测，双向 IPv4/IPv6 均被切断，回环可用，删除规则后连通性恢复。新版 `--wsl-status` 在真实发行版确认 1 个运行中、0 个断网，反重力后端 PID 404 正常运行。现有 WSL 任务未被断开。
- 12 项测试及 Clippy 通过，Release 位于 `target\wsl-release\release\ai-network-guard.exe`，使用原证书签名并验证为 Valid。

### 补充更新（2026-12-03 — AI 网络断路器 Git 分发准备与非商业许可）

- 在 `C:\AI A\ai-network-guard` 新建本地 Git 仓库（`main`），新增双语 `LICENSE` 与 `COPYRIGHT.md`，许可允许非商业使用、修改及分发，要求保留版权和许可、披露修改并禁止商业用途；明确第三方组件仍适用上游许可。
- 更新 Cargo 清单声明许可文件和项目元数据，扩充 `.gitignore` 排除构建产物、凭据和临时文件；新增 Windows GitHub Actions 构建流程，打包 EXE、LICENSE、COPYRIGHT 和 README。
- 首次提交只包含断路器源码、资源、分发文件与工作流；未包含 `target/` 构建输出或签名私钥。尚未设置 Git 远端，未推送或公开。

### 0.2.3 · Windows 应用自动接管

- 以管理员身份点击「启动防护」时，先发现应用并安装 Windows 筛选平台规则，再启动代理。检查尚未通过或失败时封锁已识别应用；放行后只允许它们连接本机断路器。
- 普通权限和手动取消接管时显示「仅代理保护」，提示应用仍可直连。系统急停仍由用户触发。

### 0.2.4 · Windows 证书信任与管理员启动

- Windows HTTPS 探测改用 Schannel，遵循系统证书信任库并保留证书验证。受 Windows 信任的 Kaspersky HTTPS 扫描证书不再因缺少 Rustls 内置根证书而触发断路。
- Windows EXE 声明 requireAdministrator，双击时由系统按当前 UAC 策略执行，所有启动入口均检查管理员权限。

### Windows 应用接管保留本机通信

- 应用接管规则持续拦截已识别程序的非回环连接，保留 IPv4 和 IPv6 回环供本地语言服务及断路器使用。出口检查失败时，代理仍拒绝并关闭转发隧道。
- 接管不会为正在运行的窗口补配代理。需使用支持代理的启动方式；如果应用能通过其他本机代理转发，回环例外也可能成为旁路。

### Windows 一键启动应用

- 控制窗口增加反重力、Codex CLI、Claude Code 和专用浏览器入口。出口检查通过且系统急停解除后才可启动。
- 三个客户端启动前先锁定可执行文件的外网直连，并给新进程传入本地代理环境；正在运行的反重力会被保留。专用 Edge 或 Chrome 使用独立代理配置，避免接管日常浏览器。
- 启动的进程继承断网器的管理员权限；Codex 和 Claude 需要已安装原生 CLI。

### 0.2.5 · 启动按钮移至窗口上方

- 四个应用启动按钮移至「复核放行」下方、出口状态上方。窗口标题显示当前版本，便于辨别托盘中的旧实例。

### 0.2.6 · 专用浏览器启动

- 专用 Edge 或 Chrome 改由 Windows Shell 打开，保留独立配置目录和代理参数，避开此前直接创建浏览器进程返回错误 50 的启动路径。


### 0.2.7 · 跟随系统出口联动与防火墙容错修复（2026-12-06）

- 新增「跟随系统出口」模式与独立应用防火墙线程（`src/app_guard.rs`）：使用系统路由时，按出口探测状态通过 Windows 筛选平台动态放行或阻断已识别应用的出站 IPv4，持续拦截外部入站与 IPv6，保留 IPv4/IPv6 回环。
- 修复 `ApplicationBlock::sync` 遇到已失效或单个不可识别 exe 路径时阻断整体 WFP 规则同步的问题，改为自动清理不存在路径、优先提交全部有效应用的规则后再上报个别异常，并补全 `AppGuard` 初始化时的即时状态同步。
- 补齐 `discover-network.ps1` 对 `language_server_windows_x64.exe` 的静态预扫描，缩小启动 Antigravity 后的规则空窗期；完善「跟随系统出口」模式下取消应用接管时的直连风险提示与常量定义。
- 修复窗口模式调用 `FreeConsole()` 后未清零标准句柄导致一键启动 `codex.exe`、`Antigravity.exe` 等子进程报 `os error 50`（不支持该请求）的问题：释放控制台后立即调用 `SetStdHandle` 清零 `STD_INPUT_HANDLE` / `STD_OUTPUT_HANDLE` / `STD_ERROR_HANDLE`，并为 GUI 启动项显式设置 `Stdio::null()`。
- 控制窗口新增「ChatGPT」一键启动入口：在「跟随系统出口」且应用接管生效时，先将 Microsoft Store 版 ChatGPT（`OpenAI.Codex`）及其后台组件同步写入 WFP 规则，再经 `shell:AppsFolder\OpenAI.Codex_2p2nqsd0c76g0!App` 拉起桌面应用；未勾选「跟随系统出口」时提示切换模式或改用专用浏览器。
- 优化「反重力」一键启动检测：检测到 `Antigravity.exe` 或其后台语言服务仍有残留进程时，弹窗提供「是/否」选项（默认「否」），点击「是」可彻底结束所有反重力进程树并等待完全退出后自动重新启动。

### 补充更新（2026-12-06 — 反重力一键启动自动附带 CDP 参数）

- 在 `src/desktop.rs`（`LAUNCH_ANTIGRAVITY`）与 `Start-Guarded.ps1` 中为 Antigravity 启动命令自动追加 `--remote-debugging-port=0`（不依赖代理开关，直连/代理模式均生效），确保通过断网器一键启动反重力后 `agy-capsule` 等依赖本地 `DevToolsActivePort` 的插件底栏正常显示。
- 已完成 Release 编译（零警告）、12 项单元测试全通过，并复用 Hull City CN 代码签名证书（指纹 `CFC138F37DB44E90491F639726944466D6E539F3`，SHA-256）重签并复检 `Status=Valid`，已无损替换至 `target\release\ai-network-guard.exe`（重启断网器后生效）。

### 0.2.7 · GitHub 构建检查

- CI 测试阶段单独构建无需提升权限的测试程序，正式 EXE 仍嵌入管理员清单。本地按 CI 步骤验证，12 项测试通过，需管理员的隔离防火墙用例在常规 CI 中跳过。
