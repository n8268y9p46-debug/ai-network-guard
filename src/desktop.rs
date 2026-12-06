use crate::app_guard::AppGuard;
use crate::tray::{self, Tray, TrayAction, wide};
use crate::windows_network::{self, Emergency, Inventory};
use crate::wsl::{self, Mode as WslMode, Report as WslReport};
use crate::{
    GuardState, State, country,
    review::{Snapshot, Store},
    run_proxy, select_route,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeSet,
    env, fs, io,
    net::Ipv4Addr,
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    ptr::{null, null_mut},
    sync::{atomic::Ordering::Relaxed, mpsc},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::{COLOR_WINDOW, DEFAULT_GUI_FONT, GetStockObject},
    System::{
        Console::{
            FreeConsole, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
        },
        LibraryLoader::GetModuleHandleW,
        Threading::CREATE_NEW_CONSOLE,
    },
    UI::{
        Input::KeyboardAndMouse::{
            EnableWindow, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, RegisterHotKey,
            UnregisterHotKey, VK_F7, VK_F8, VK_F9, VK_F10, VK_F11,
        },
        Shell::ShellExecuteW,
        WindowsAndMessaging::*,
    },
};

const START: usize = 101;
const DISCONNECT: usize = 102;
const RESUME: usize = 103;
const REVIEW: usize = 104;
const EMERGENCY: i32 = 105;
const HARD_STOP: usize = 106;
const HARD_RESTORE: usize = 107;
const APP_ENFORCEMENT: usize = 108;
const WSL_STOP: usize = 109;
const WSL_RESTORE: usize = 110;
const WSL_LINK: usize = 111;
const LAUNCH_ANTIGRAVITY: usize = 112;
const LAUNCH_CODEX: usize = 113;
const LAUNCH_CLAUDE: usize = 114;
const LAUNCH_BROWSER: usize = 115;
const FOLLOW_SYSTEM: usize = 116;
const LAUNCH_CHATGPT: usize = 117;
const CHATGPT_STORE_APP: &str = r"shell:AppsFolder\OpenAI.Codex_2p2nqsd0c76g0!App";
const TITLE: &str = concat!("AI 网络断网器 v", env!("CARGO_PKG_VERSION"));

struct Session {
    follow_system: bool,
    port: u16,
    state: watch::Sender<GuardState>,
    job: JoinHandle<Result<()>>,
}

struct WslJob {
    mode: WslMode,
    receive: mpsc::Receiver<WslReport>,
    task: JoinHandle<()>,
}

struct Panel {
    follow_system: HWND,
    port: HWND,
    socks: HWND,
    expected: HWND,
    start: HWND,
    disconnect: HWND,
    resume: HWND,
    review: HWND,
    status: HWND,
    coverage: HWND,
    hard_restore: HWND,
    app_control: HWND,
    discovery_status: HWND,
    system_status: HWND,
    wsl_restore: HWND,
    wsl_link_button: HWND,
    wsl_status: HWND,
    shown: Option<Snapshot>,
    previous_status: String,
    previous_coverage: String,
    previous_machine: String,
    inventory_rx: mpsc::Receiver<Result<(Inventory, String)>>,
    discovered: BTreeSet<PathBuf>,
    inventory: String,
    emergency: Result<Emergency>,
    application_block: Option<AppGuard>,
    application_error: Option<String>,
    application_attempt: Instant,
    wsl_lock: bool,
    wsl_link: bool,
    wsl_mode: WslMode,
    wsl_job: Option<WslJob>,
    wsl_next: Instant,
    wsl_message: String,
    previous_wsl: String,
    session: Option<Session>,
    tray: Option<Tray>,
}

fn lock_path(port: u16) -> Result<PathBuf> {
    let root = std::env::var_os("LOCALAPPDATA").context("无法定位当前用户的本地数据目录")?;
    Ok(PathBuf::from(root)
        .join("AI-Network-Guard")
        .join(format!("manual-lock-{port}")))
}

pub(super) fn stored_lock(port: u16) -> Result<bool> {
    Ok(lock_path(port)?.try_exists()?)
}

fn persist_lock(port: u16, locked: bool) -> Result<()> {
    let path = lock_path(port)?;
    if locked {
        fs::create_dir_all(path.parent().context("无效的手动锁路径")?)?;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
    } else if let Err(error) = fs::remove_file(path)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error.into());
    }
    Ok(())
}

impl Panel {
    fn create(window: HWND, instance: HINSTANCE) -> Result<Self> {
        let add = |class: &str, value: &str, id, style, x, y, width, height| {
            let control = unsafe {
                CreateWindowExW(
                    if class == "EDIT" { WS_EX_CLIENTEDGE } else { 0 },
                    wide(class).as_ptr(),
                    wide(value).as_ptr(),
                    WS_CHILD | WS_VISIBLE | style,
                    x,
                    y,
                    width,
                    height,
                    window,
                    id as HMENU,
                    instance,
                    null(),
                )
            };
            ensure!(!control.is_null(), "创建控件失败");
            unsafe {
                SendMessageW(
                    control,
                    WM_SETFONT,
                    GetStockObject(DEFAULT_GUI_FONT) as usize,
                    1,
                )
            };
            Ok::<_, anyhow::Error>(control)
        };
        add("STATIC", "监听端口", 0, 0, 24, 26, 155, 24)?;
        let port = add(
            "EDIT",
            "18793",
            0,
            WS_TABSTOP | ES_NUMBER as u32,
            194,
            22,
            112,
            26,
        )?;
        add("STATIC", "本机 SOCKS5 地址", 0, 0, 24, 69, 165, 24)?;
        let follow_system = add(
            "BUTTON",
            "跟随系统出口",
            FOLLOW_SYSTEM,
            WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            319,
            22,
            157,
            26,
        )?;
        let socks = add(
            "EDIT",
            "",
            0,
            WS_TABSTOP | ES_AUTOHSCROLL as u32,
            194,
            65,
            282,
            26,
        )?;
        add(
            "STATIC",
            "例如 127.0.0.1:1080。留空使用系统路由（含 VPN/TUN）。",
            0,
            0,
            24,
            100,
            452,
            24,
        )?;
        add("STATIC", "固定出口 IPv4（可选）", 0, 0, 24, 141, 170, 24)?;
        let expected = add(
            "EDIT",
            "",
            0,
            WS_TABSTOP | ES_AUTOHSCROLL as u32,
            194,
            137,
            282,
            26,
        )?;
        let start = add("BUTTON", "启动防护", START, WS_TABSTOP, 24, 184, 138, 34)?;
        let disconnect = add(
            "BUTTON",
            "手动断路",
            DISCONNECT,
            WS_TABSTOP,
            181,
            184,
            138,
            34,
        )?;
        let resume = add("BUTTON", "手动恢复", RESUME, WS_TABSTOP, 338, 184, 138, 34)?;
        let review = add("BUTTON", "复核放行", REVIEW, WS_TABSTOP, 24, 236, 138, 34)?;
        let shortcut = register_emergency(window);
        let hotkey_text = shortcut.map_or_else(
            || "急停快捷键不可用 · 可点击「系统急停」".into(),
            |key| format!("系统急停键  Ctrl + Alt + Shift + {key}"),
        );
        add("STATIC", &hotkey_text, 0, 0, 181, 244, 295, 24)?;
        for (label, id, x) in [
            ("反重力", LAUNCH_ANTIGRAVITY, 24),
            ("ChatGPT", LAUNCH_CHATGPT, 116),
            ("Codex CLI", LAUNCH_CODEX, 208),
            ("Claude", LAUNCH_CLAUDE, 300),
            ("专用浏览器", LAUNCH_BROWSER, 392),
        ] {
            add("BUTTON", label, id, WS_TABSTOP, x, 276, 84, 34)?;
        }
        let status = add("STATIC", "", 0, 0, 24, 319, 452, 69)?;
        let coverage = add("STATIC", "", 0, 0, 24, 389, 452, 43)?;
        add(
            "BUTTON",
            "断开 WSL 网络",
            WSL_STOP,
            WS_TABSTOP,
            24,
            437,
            138,
            34,
        )?;
        let wsl_restore = add(
            "BUTTON",
            "恢复 WSL 网络",
            WSL_RESTORE,
            WS_TABSTOP,
            181,
            437,
            138,
            34,
        )?;
        let wsl_link_button = add(
            "BUTTON",
            "联动 WSL 断路",
            WSL_LINK,
            WS_TABSTOP,
            338,
            437,
            138,
            34,
        )?;
        add(
            "BUTTON",
            "系统急停",
            HARD_STOP,
            WS_TABSTOP,
            24,
            478,
            138,
            34,
        )?;
        let hard_restore = add(
            "BUTTON",
            "恢复本机网络",
            HARD_RESTORE,
            WS_TABSTOP,
            181,
            478,
            138,
            34,
        )?;
        let app_control = add(
            "BUTTON",
            "接管已识别应用",
            APP_ENFORCEMENT,
            WS_TABSTOP,
            338,
            478,
            138,
            34,
        )?;
        let system_status = add("STATIC", "", 0, 0, 24, 526, 452, 51)?;
        let discovery_status = add("STATIC", "", 0, 0, 24, 578, 452, 71)?;
        let wsl_status = add("STATIC", "", 0, 0, 24, 652, 452, 54)?;
        let (inventory_tx, inventory_rx) = mpsc::channel();
        tokio::spawn(async move {
            loop {
                let next = tokio::task::spawn_blocking(windows_network::discover)
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|result| result);
                let next = match next {
                    Ok(inventory) => {
                        let exits = inventory.probe_exits().await;
                        Ok((inventory, exits))
                    }
                    Err(error) => Err(error),
                };
                if inventory_tx.send(next).is_err() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(8)).await;
            }
        });
        let saved_wsl = wsl::wanted();
        let wsl_lock = saved_wsl.as_ref().is_ok_and(|locked| *locked);
        let wsl_message = match saved_wsl {
            Ok(_) => "正在检查运行中的 WSL。".into(),
            Err(error) => format!("无法读取 WSL 锁：{error:#}"),
        };
        let mut panel = Self {
            follow_system,
            port,
            socks,
            expected,
            start,
            disconnect,
            resume,
            review,
            status,
            coverage,
            hard_restore,
            app_control,
            discovery_status,
            system_status,
            wsl_restore,
            wsl_link_button,
            wsl_status,
            shown: None,
            previous_status: String::new(),
            previous_coverage: String::new(),
            previous_machine: String::new(),
            inventory_rx,
            discovered: BTreeSet::new(),
            inventory: "正在检测本机路由、代理监听和 AI 应用。".into(),
            emergency: Emergency::read(),
            application_block: None,
            application_error: None,
            application_attempt: Instant::now(),
            wsl_lock,
            wsl_link: false,
            wsl_mode: if wsl_lock {
                WslMode::Block
            } else {
                WslMode::Inspect
            },
            wsl_job: None,
            wsl_next: Instant::now(),
            wsl_message,
            previous_wsl: String::new(),
            session: None,
            tray: None,
        };
        panel.refresh();
        Ok(panel)
    }

    fn launch(&mut self) -> Result<()> {
        if self.session.is_some() {
            return Ok(());
        }
        let port: u16 = window_text(self.port)?
            .trim()
            .parse()
            .context("监听端口须为 1 到 65535")?;
        ensure!(port != 0, "监听端口须为 1 到 65535");
        let socks = window_text(self.socks)?;
        let socks = if socks.trim().is_empty() {
            None
        } else {
            Some(
                socks
                    .trim()
                    .parse()
                    .context("请输入 SOCKS5 地址，例如 127.0.0.1:1080")?,
            )
        };
        let expected = window_text(self.expected)?;
        let expected = if expected.trim().is_empty() {
            None
        } else {
            Some(expected.trim().parse().context("固定出口须为 IPv4 地址")?)
        };
        let follow_system = unsafe { SendMessageW(self.follow_system, BM_GETCHECK, 0, 0) } == 1;
        ensure!(
            !follow_system || socks.is_none(),
            "跟随系统出口仅适用于系统路由；请清空 SOCKS5 或取消勾选。"
        );
        let route = select_route(socks, port)?;
        let client = route.client()?;
        let locked = stored_lock(port).context("无法读取手动断路状态")?;
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .with_context(|| format!("无法监听 127.0.0.1:{port}"))?;
        listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(listener)?;
        let store = Store::for_port(port)?;
        let (state, rx) = watch::channel(GuardState {
            policy: store.load()?,
            ..GuardState::new(locked)
        });
        if windows_network::elevated() {
            self.discovered
                .extend(windows_network::discover()?.targets());
            let block = AppGuard::new(state.subscribe(), follow_system, &self.discovered)
                .context("无法安装应用断路规则，防护未启动")?;
            self.application_block = Some(block);
            self.application_error = None;
        }
        self.session = Some(Session {
            follow_system,
            port,
            state: state.clone(),
            job: tokio::spawn(async move {
                let result =
                    run_proxy(listener, client, route, expected, state.clone(), rx, store).await;
                state.send_modify(|state| state.automatic = State::Closed("代理监听已停止".into()));
                result
            }),
        });
        self.refresh();
        Ok(())
    }

    fn launch_application(&mut self, action: usize) -> Result<Option<usize>> {
        ensure!(self.gate_open(), "请先启动防护并等待出口检查通过");
        ensure!(
            matches!(Emergency::read()?, Emergency::Off),
            "请先解除系统急停"
        );
        let port = self.session.as_ref().context("请先启动防护")?.port;
        let local = PathBuf::from(env::var_os("LOCALAPPDATA").context("无法找到本地应用目录")?);
        let inventory = windows_network::discover()?;
        let installed = inventory.targets();
        let name = match action {
            LAUNCH_ANTIGRAVITY => "Antigravity.exe",
            LAUNCH_CHATGPT => "ChatGPT.exe",
            LAUNCH_CODEX => "codex.exe",
            LAUNCH_CLAUDE => "claude.exe",
            LAUNCH_BROWSER => "Edge / Chrome",
            _ => bail!("未知启动项"),
        };
        let browser = action == LAUNCH_BROWSER;
        let follow_system = self.session.as_ref().is_some_and(|s| s.follow_system);
        if action == LAUNCH_CHATGPT {
            ensure!(
                follow_system,
                "Microsoft Store 版 ChatGPT 无法单独注入本地代理。请先勾选「跟随系统出口」启动防护，或改用「专用浏览器」。"
            );
            let installed_chatgpt = installed.iter().any(|path| {
                path.file_name()
                    .is_some_and(|file| file.eq_ignore_ascii_case("ChatGPT.exe"))
            });
            ensure!(
                installed_chatgpt,
                "未找到 Microsoft Store 版 ChatGPT（OpenAI.Codex）"
            );
            let block = self
                .application_block
                .as_mut()
                .context("请先启用应用接管")?;
            self.discovered.extend(installed);
            block
                .sync(&self.discovered)
                .context("无法给 ChatGPT 安装断路规则，已取消启动")?;
            ensure!(self.gate_open(), "出口检查状态已变化，已取消启动");
            let result = unsafe {
                ShellExecuteW(
                    null_mut(),
                    wide("open").as_ptr(),
                    wide(CHATGPT_STORE_APP).as_ptr(),
                    null(),
                    null(),
                    SW_SHOWNORMAL,
                )
            } as isize;
            ensure!(
                result > 32,
                "Windows 无法打开 ChatGPT 桌面应用（ShellExecute {result}）"
            );
            return Ok(None);
        }
        let use_proxy = browser || !follow_system;
        let path = if browser {
            ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"]
                .into_iter()
                .filter_map(env::var_os)
                .flat_map(|root| {
                    let root = PathBuf::from(root);
                    [
                        root.join(r"Microsoft\Edge\Application\msedge.exe"),
                        root.join(r"Google\Chrome\Application\chrome.exe"),
                    ]
                })
                .find(|path| path.is_file())
        } else {
            if action == LAUNCH_ANTIGRAVITY {
                let running = inventory.antigravity_pids().len();
                if running > 0 {
                    return Ok(Some(running));
                }
            }
            env::var_os("PATH")
                .into_iter()
                .flat_map(|value| env::split_paths(&value).collect::<Vec<_>>())
                .map(|directory| directory.join(name))
                .chain(
                    installed
                        .iter()
                        .filter(|path| {
                            path.file_name()
                                .is_some_and(|file| file.eq_ignore_ascii_case(name))
                        })
                        .cloned(),
                )
                .find(|path| path.is_absolute() && path.is_file())
        }
        .with_context(|| format!("找不到 {name} 的原生可执行文件"))?;

        if !browser {
            let block = self
                .application_block
                .as_mut()
                .context("请先启用应用接管")?;
            self.discovered.extend(installed);
            self.discovered.insert(path.clone());
            block
                .sync(&self.discovered)
                .context("无法给应用安装断路规则，已取消启动")?;
        }
        ensure!(self.gate_open(), "出口检查状态已变化，已取消启动");
        let proxy = format!("http://127.0.0.1:{port}");
        let mut command = Command::new(path);
        if use_proxy {
            for key in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "WS_PROXY",
                "WSS_PROXY",
            ] {
                command.env(key, &proxy);
            }
            command.env("NO_PROXY", "localhost,127.0.0.1,::1");
        }
        if let Some(home) = env::var_os("USERPROFILE") {
            command.current_dir(home);
        }
        if matches!(action, LAUNCH_CODEX | LAUNCH_CLAUDE) {
            command.creation_flags(CREATE_NEW_CONSOLE);
        } else if !browser {
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        }
        if use_proxy && action == LAUNCH_CODEX {
            command.args([
                "--disable",
                "respect_system_proxy",
                "--disable",
                "system_proxy_fallback",
            ]);
        }
        if use_proxy && matches!(action, LAUNCH_ANTIGRAVITY | LAUNCH_BROWSER) {
            command
                .arg(format!("--proxy-server={proxy}"))
                .arg("--disable-quic");
        }
        if action == LAUNCH_ANTIGRAVITY {
            command.arg("--remote-debugging-port=0");
        }
        if browser {
            let profile = local
                .join("AI-Network-Guard")
                .join(format!("browser-{port}"));
            let mut profile_arg = std::ffi::OsString::from("--user-data-dir=");
            profile_arg.push(profile);
            command.arg(profile_arg).args([
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
                "https://chatgpt.com/",
            ]);
        }
        if browser {
            let parameters = command
                .get_args()
                .map(|arg| format!("\"{}\"", arg.to_string_lossy()))
                .collect::<Vec<_>>()
                .join(" ");
            let executable = wide(&command.get_program().to_string_lossy());
            let result = unsafe {
                ShellExecuteW(
                    null_mut(),
                    wide("open").as_ptr(),
                    executable.as_ptr(),
                    wide(&parameters).as_ptr(),
                    null(),
                    SW_SHOWNORMAL,
                )
            } as isize;
            ensure!(
                result > 32,
                "Windows 无法打开专用浏览器（ShellExecute {result}）"
            );
        } else {
            command
                .spawn()
                .with_context(|| format!("无法启动 {name}"))?;
        }
        Ok(None)
    }

    fn set_manual_lock(&self, locked: bool) -> Result<()> {
        let session = self.session.as_ref().context("请先启动防护")?;
        if locked {
            session
                .state
                .send_modify(|state| state.set_manual_lock(true));
            persist_lock(session.port, true).context("当前会话已断路，但断路状态写入失败")?;
        } else {
            persist_lock(session.port, false).context("无法清除手动断路记录，仍保持断路")?;
            session
                .state
                .send_modify(|state| state.set_manual_lock(false));
        }
        Ok(())
    }

    fn approve_review(&self) -> Result<()> {
        let session = self.session.as_ref().context("请先启动防护")?;
        let shown = self.shown.context("待复核的出口尚未通过自动检查")?;
        let store = Store::for_port(session.port)?;
        let mut result = Ok(());
        session.state.send_if_modified(|state| {
            result = state.approve(shown, &store);
            result.is_ok()
        });
        result
    }

    fn emergency_stop(&mut self) -> Result<()> {
        // Apply the OS stop even if the separate proxy latch fails to save.
        let result = Emergency::set(true);
        let proxy = if self.session.is_some() {
            self.set_manual_lock(true)
        } else {
            Ok(())
        };
        self.emergency = Emergency::read();
        let actual = result?;
        ensure!(actual == Emergency::On, "系统急停规则不完整，请重试");
        let wsl = self.block_wsl();
        proxy.and(wsl)
    }

    fn restore_machine(&mut self) -> Result<()> {
        let result = Emergency::set(false);
        self.emergency = Emergency::read();
        ensure!(result? == Emergency::Off, "仍有系统急停规则未解除");
        Ok(())
    }

    fn gate_open(&self) -> bool {
        self.session.as_ref().is_some_and(|session| {
            !session.job.is_finished() && session.state.borrow().active().is_some()
        })
    }

    fn block_wsl(&mut self) -> Result<()> {
        self.wsl_lock = true;
        self.wsl_mode = WslMode::Block;
        self.wsl_next = Instant::now();
        wsl::save_wanted(true).context("已请求 WSL 断网，但无法保存重连锁")
    }

    fn restore_wsl(&mut self) -> Result<()> {
        ensure!(
            !matches!(self.emergency, Ok(Emergency::On | Emergency::Partial)),
            "请先解除系统急停"
        );
        ensure!(
            !self.wsl_link || self.gate_open(),
            "联动开启时，必须先通过代理出口与 DNS 检查"
        );
        self.wsl_mode = WslMode::Restore;
        self.wsl_next = Instant::now();
        Ok(())
    }

    fn toggle_wsl_link(&mut self) -> Result<()> {
        if !self.wsl_link {
            ensure!(self.session.is_some(), "请先启动防护，再开启 WSL 联动");
        }
        self.wsl_link = !self.wsl_link;
        let label = if self.wsl_link {
            "取消 WSL 联动"
        } else {
            "联动 WSL 断路"
        };
        unsafe {
            SetWindowTextW(self.wsl_link_button, wide(label).as_ptr());
        }
        Ok(())
    }

    fn refresh_wsl(&mut self) {
        if self.wsl_link
            && !self.gate_open()
            && self.wsl_mode != WslMode::Block
            && let Err(error) = self.block_wsl()
        {
            self.wsl_message = format!("{error:#}");
        }
        if let Some(job) = &self.wsl_job
            && job.mode == WslMode::Inspect
            && self.wsl_mode != WslMode::Inspect
        {
            job.task.abort();
            self.wsl_job = None;
        }
        if let Some(job) = self.wsl_job.as_ref()
            && let Ok(report) = job.receive.try_recv()
        {
            let mode = job.mode;
            self.wsl_job = None;
            self.wsl_message = report.display();
            if mode == WslMode::Restore && self.wsl_mode == WslMode::Restore {
                if report.errors.is_empty() && report.locked == 0 {
                    match wsl::save_wanted(false) {
                        Ok(()) => self.wsl_lock = false,
                        Err(error) => {
                            self.wsl_message =
                                format!("恢复记录保存失败，继续保留断网锁：{error:#}")
                        }
                    }
                }
                self.wsl_mode = if self.wsl_lock {
                    WslMode::Block
                } else {
                    WslMode::Inspect
                };
            }
        }
        if self.wsl_job.is_none() && Instant::now() >= self.wsl_next {
            let mode = self.wsl_mode;
            let (tx, rx) = mpsc::channel();
            self.wsl_next = Instant::now() + Duration::from_secs(4);
            let task = tokio::spawn(async move {
                let _ = tx.send(wsl::inspect(mode).await);
            });
            self.wsl_job = Some(WslJob {
                mode,
                receive: rx,
                task,
            });
        }
        let text = match self.wsl_mode {
            WslMode::Block => format!(
                "WSL 断网锁已开启 · 点击「恢复 WSL 网络」解除\r\n{}",
                self.wsl_message
            ),
            WslMode::Restore => format!("正在恢复 WSL 网络\r\n{}", self.wsl_message),
            WslMode::Inspect => self.wsl_message.clone(),
        };
        if text != self.previous_wsl {
            unsafe {
                SetWindowTextW(self.wsl_status, wide(&text).as_ptr());
            }
            self.previous_wsl = text;
        }
        unsafe {
            EnableWindow(
                self.wsl_restore,
                i32::from(
                    self.wsl_mode != WslMode::Restore && (!self.wsl_link || self.gate_open()),
                ),
            );
        }
    }

    fn toggle_application_block(&mut self) -> Result<()> {
        if self.application_block.is_some() {
            self.application_block = None;
            self.application_error = None;
            return Ok(());
        }
        ensure!(
            windows_network::elevated(),
            "应用接管需要管理员权限。请以管理员身份打开断网器。"
        );
        let session = self.session.as_ref().context("请先启动防护")?;
        self.application_block = Some(AppGuard::new(
            session.state.subscribe(),
            session.follow_system,
            &self.discovered,
        )?);
        Ok(())
    }

    fn refresh_machine(&mut self) {
        while let Ok(result) = self.inventory_rx.try_recv() {
            self.inventory = match result {
                Ok((inventory, exits)) => {
                    self.discovered.retain(|path| path.is_file());
                    self.discovered.extend(inventory.targets());
                    inventory.summary(&exits)
                }
                Err(error) => format!("本机出口检测出错：{error:#}"),
            };
            unsafe {
                SetWindowTextW(self.discovery_status, wide(&self.inventory).as_ptr());
            }
        }
        if let Some(block) = &mut self.application_block
            && (self.application_error.is_none()
                || self.application_attempt.elapsed() >= Duration::from_secs(2))
        {
            self.application_attempt = Instant::now();
            self.application_error = block
                .sync(&self.discovered)
                .err()
                .map(|error| format!("{error:#}"));
        }
        let global = match self.emergency.as_ref() {
            Ok(Emergency::On) => "系统急停已锁定：本机 IPv4 / IPv6 网络已拦截。",
            Ok(Emergency::Partial) => "检测到部分系统急停规则，需重试急停或手动恢复。",
            Ok(Emergency::Off) if windows_network::elevated() => "系统急停待命（管理员）。",
            Ok(Emergency::Off) => "系统急停未授权：须以管理员身份运行。",
            Err(_) => "系统急停状态无法读取，请以管理员身份检查。",
        };
        let applied = self.application_block.as_ref().map(AppGuard::status);
        let app = match (&applied, &self.application_error) {
            (_, Some(error)) => format!("应用接管失败：{error}"),
            (Some(block), _) if block.error.is_some() => format!(
                "应用规则更新失败：{}",
                block.error.as_deref().unwrap_or_default()
            ),
            (Some(block), _) if block.paths == 0 => "应用接管待命 · 尚未识别到目标程序。".into(),
            (Some(block), _) if block.system_open => {
                format!("系统出口联动 · 已对 {} 个程序放行 IPv4", block.paths)
            }
            (Some(block), _) if self.session.as_ref().is_some_and(|s| s.follow_system) => {
                format!("系统出口联动 · 已封锁 {} 个程序的外部连接", block.paths)
            }
            (Some(block), _) => format!(
                "已限制 {} 个程序直连 · 保留本地服务；外网需通过代理",
                block.paths
            ),
            _ if self.session.as_ref().is_some_and(|s| s.follow_system) => {
                "应用接管已关闭 · 系统出口联动未生效，已识别应用当前可自由直连。".into()
            }
            _ => "应用接管已关闭 · 当前仅保护已接入本地代理的流量。".into(),
        };
        let machine = format!("{global}\r\n{app}");
        if self.previous_machine != machine {
            let button = if self.application_block.is_some() {
                "取消应用接管"
            } else {
                "接管已识别应用"
            };
            unsafe {
                SetWindowTextW(self.system_status, wide(&machine).as_ptr());
                SetWindowTextW(self.app_control, wide(button).as_ptr());
            }
            self.previous_machine = machine;
        }
        unsafe {
            EnableWindow(
                self.hard_restore,
                i32::from(!matches!(self.emergency, Ok(Emergency::Off))),
            );
        }
    }

    fn refresh(&mut self) {
        self.refresh_machine();
        self.refresh_wsl();
        let session = self.session.as_ref();
        let running = session.is_some();
        unsafe {
            EnableWindow(self.follow_system, i32::from(!running));
        }
        let mut locked = false;
        let mut review = None;
        let mut coverage = "范围：仅接入本地代理的流量。已运行的应用不会自动接入。".to_owned();
        let text = if let Some(session) = session {
            let state = session.state.borrow();
            locked = state.manual_lock;
            let requests = state.traffic.requests.load(Relaxed);
            let connections = state.traffic.tunnels.load(Relaxed);
            if session.follow_system && self.application_block.is_some() {
                coverage = format!(
                    "系统出口联动按探测结果放行 IPv4。应用使用自身 DNS 和路由。\r\n代理请求 {requests} 次 · 当前 {connections} 条代理隧道"
                );
            } else if session.follow_system {
                coverage = format!(
                    "警告：已取消应用接管，系统出口联动未生效，已识别应用当前完全直连。\r\n代理请求 {requests} 次 · 当前 {connections} 条代理隧道"
                );
            } else if requests != 0 {
                coverage = format!(
                    "仅保护已接入本地代理的流量。\r\n已收到 {requests} 个代理请求 · 当前 {connections} 条隧道"
                );
            } else {
                coverage =
                    "尚未收到受保护应用的连接。\r\n已有 Codex 或反重力窗口不会自动接入。".into();
            }
            let address = format!("本地代理  127.0.0.1:{}", session.port);
            if session.job.is_finished() {
                format!("代理已停止。请关闭窗口后重新启动。\r\n{address}")
            } else if locked {
                format!("手动断路。点击「手动恢复」后重新检查。\r\n{address}")
            } else if state.policy.pending {
                review = state.current_candidate();
                let previous = state.policy.baseline.map_or_else(String::new, |before| {
                    format!(
                        "原出口 {}（{}） · {}\r\n",
                        before.exit.ip,
                        country(before.exit),
                        before.purity.describe()
                    )
                });
                let current = if let Some(after) = review {
                    format!(
                        "当前 {}（{}） · {}",
                        after.exit.ip,
                        country(after.exit),
                        after.purity.describe()
                    )
                } else if let State::Closed(reason) = &state.automatic {
                    format!("当前出口不可放行 · {}", status_reason(reason))
                } else {
                    "正在刷新当前出口".into()
                };
                format!("出口变化 · 等待手动复核\r\n{previous}{current}\r\n{address}")
            } else if let Some(permit) = state.active() {
                let purity = state
                    .current_candidate()
                    .map_or_else(String::new, |now| now.purity.describe());
                format!(
                    "已放行 · 出口 {}（{}）\r\n{purity}\r\n{address}",
                    permit.exit.ip,
                    super::country(permit.exit)
                )
            } else if let State::Closed(reason) = &state.automatic {
                let reason = status_reason(reason);
                format!("自动断路 · {reason}\r\n{address}")
            } else {
                format!("自动断路 · 检查结果已过期\r\n{address}")
            }
        } else {
            "尚未启动。选择上游后点击「启动防护」。".into()
        };
        self.shown = review;
        if self.previous_status != text {
            unsafe { SetWindowTextW(self.status, wide(&text).as_ptr()) };
            self.previous_status = text;
        }
        if self.previous_coverage != coverage {
            unsafe { SetWindowTextW(self.coverage, wide(&coverage).as_ptr()) };
            self.previous_coverage = coverage;
        }
        if let Some(tray) = &mut self.tray {
            let tip = if matches!(self.emergency, Ok(Emergency::On | Emergency::Partial)) {
                "系统急停已锁定"
            } else if self.wsl_mode == WslMode::Block {
                "WSL 断网锁已开启"
            } else if let Some(session) = session {
                if session.job.is_finished() {
                    "代理已停止"
                } else {
                    let state = session.state.borrow();
                    if state.manual_lock {
                        "手动断路"
                    } else if state.policy.pending {
                        "等待出口复核"
                    } else if state.active().is_some() {
                        "防护运行中"
                    } else {
                        "正在检查或自动断路"
                    }
                }
            } else {
                "尚未启动防护"
            };
            tray.update(tip);
        }
        let interactive = session.is_some_and(|session| !session.job.is_finished());
        unsafe {
            for control in [self.port, self.socks, self.expected, self.start] {
                EnableWindow(control, i32::from(!running));
            }
            EnableWindow(self.disconnect, i32::from(interactive && !locked));
            EnableWindow(self.resume, i32::from(interactive && locked));
            EnableWindow(self.review, i32::from(interactive && review.is_some()));
        }
    }
}

fn status_reason(reason: &str) -> &str {
    match reason {
        "preflight pending" | "waiting for fresh preflight" => "正在检查出口和加密 DNS",
        "checking IP reputation" => "正在检查 IP 纯净度",
        "checking changed exit" | "exit changed during IP reputation check" => {
            "出口已变化，正在重新检查"
        }
        "exit is in a blocked region" => "出口位于拦截地区",
        "unexpected exit IP" => "出口与指定 IPv4 不符",
        other => other,
    }
}

fn register_emergency(window: HWND) -> Option<&'static str> {
    let modifiers = MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT;
    [
        (VK_F10, "F10"),
        (VK_F11, "F11"),
        (VK_F9, "F9"),
        (VK_F8, "F8"),
        (VK_F7, "F7"),
    ]
    .into_iter()
    .find_map(|(key, label)| {
        (unsafe { RegisterHotKey(window, EMERGENCY, modifiers, u32::from(key)) } != 0)
            .then_some(label)
    })
}

fn window_text(control: HWND) -> Result<String> {
    let length = unsafe { GetWindowTextLengthW(control) };
    ensure!(length <= 1024, "输入过长");
    let mut text = vec![0u16; (length + 1) as usize];
    let copied = unsafe { GetWindowTextW(control, text.as_mut_ptr(), length + 1) };
    Ok(String::from_utf16(&text[..copied as usize])?)
}

fn show_error(window: HWND, error: &anyhow::Error) {
    unsafe {
        MessageBoxW(
            window,
            wide(&format!("{error:#}")).as_ptr(),
            wide(TITLE).as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn confirm_kill_antigravity(window: HWND, count: usize) -> bool {
    let prompt = format!(
        "检测到反重力仍有 {count} 个进程正在运行（包括后台驻留或语言服务进程）。\r\n\r\n点击「是」将彻底结束所有反重力进程并立即重新启动；\r\n点击「否」取消。"
    );
    unsafe {
        MessageBoxW(
            window,
            wide(&prompt).as_ptr(),
            wide(TITLE).as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
        ) == IDYES
    }
}

fn kill_antigravity_processes() -> Result<()> {
    let root = env::var_os("SystemRoot").context("找不到 Windows 系统目录")?;
    let taskkill = PathBuf::from(root).join("System32").join("taskkill.exe");
    let run_kill = |args: &[String]| {
        let _ = Command::new(&taskkill)
            .args(args)
            .creation_flags(0x0800_0000)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    };
    let pids = windows_network::discover()?.antigravity_pids();
    if !pids.is_empty() {
        let mut args = vec!["/F".to_string(), "/T".to_string()];
        for pid in pids {
            args.push("/PID".to_string());
            args.push(pid.to_string());
        }
        run_kill(&args);
    }
    run_kill(&[
        "/F".to_string(),
        "/T".to_string(),
        "/IM".to_string(),
        "Antigravity.exe".to_string(),
    ]);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if windows_network::discover()?.antigravity_pids().is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("部分反重力进程未能完全退出，请稍后重试");
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

unsafe extern "system" fn process_message(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let data = unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } as *mut Panel;
    if message == WM_DESTROY {
        if let Some(panel) = unsafe { data.as_mut() } {
            drop(panel.tray.take());
        }
        unsafe {
            UnregisterHotKey(window, EMERGENCY);
            PostQuitMessage(0);
        }
        return 0;
    }
    if process_tray_message(window, data, message, wparam, lparam) {
        return 0;
    }
    if message != WM_TIMER
        && !(message == WM_HOTKEY && wparam == EMERGENCY as usize)
        && !(message == WM_COMMAND
            && (wparam >> 16) == 0
            && matches!(
                wparam & 0xffff,
                START
                    | DISCONNECT
                    | RESUME
                    | REVIEW
                    | HARD_STOP
                    | HARD_RESTORE
                    | APP_ENFORCEMENT
                    | WSL_STOP
                    | WSL_RESTORE
                    | WSL_LINK
                    | LAUNCH_ANTIGRAVITY
                    | LAUNCH_CHATGPT
                    | LAUNCH_CODEX
                    | LAUNCH_CLAUDE
                    | LAUNCH_BROWSER
            ))
    {
        return unsafe { DefWindowProcW(window, message, wparam, lparam) };
    }
    if let Some(panel) = unsafe { data.as_mut() } {
        if message == WM_TIMER {
            panel.refresh();
            return 0;
        }
        let mut confirm_antigravity = None;
        let result = if message == WM_HOTKEY {
            panel.emergency_stop()
        } else {
            match wparam & 0xffff {
                START => panel.launch(),
                DISCONNECT => panel.set_manual_lock(true),
                RESUME => panel.set_manual_lock(false),
                REVIEW => panel.approve_review(),
                HARD_STOP => panel.emergency_stop(),
                HARD_RESTORE => panel.restore_machine(),
                APP_ENFORCEMENT => panel.toggle_application_block(),
                WSL_STOP => panel.block_wsl(),
                WSL_RESTORE => panel.restore_wsl(),
                WSL_LINK => panel.toggle_wsl_link(),
                id @ (LAUNCH_ANTIGRAVITY | LAUNCH_CHATGPT | LAUNCH_CODEX | LAUNCH_CLAUDE
                | LAUNCH_BROWSER) => panel.launch_application(id).map(|pending| {
                    confirm_antigravity = pending;
                }),
                _ => return unsafe { DefWindowProcW(window, message, wparam, lparam) },
            }
        };
        panel.refresh();
        // Modal dialogs dispatch window messages, so release the panel borrow first.
        if let Err(error) = result {
            show_error(window, &error);
            return 0;
        }
        if let Some(count) = confirm_antigravity
            && confirm_kill_antigravity(window, count)
        {
            let relaunch = kill_antigravity_processes().and_then(|()| {
                let panel = unsafe { data.as_mut() }.context("控制面板已关闭")?;
                let outcome = panel.launch_application(LAUNCH_ANTIGRAVITY)?;
                panel.refresh();
                ensure!(outcome.is_none(), "反重力仍有进程未退出，请重试");
                Ok(())
            });
            if let Err(error) = relaunch {
                show_error(window, &error);
            }
        }
        return 0;
    }
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}

fn process_tray_message(
    window: HWND,
    data: *mut Panel,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> bool {
    if !matches!(message, WM_CLOSE | WM_SYSCOMMAND | tray::NOTIFICATION) && message < 0xc000 {
        return false;
    }
    let Some(tray) = (unsafe { data.as_mut() }).and_then(|panel| panel.tray.as_mut()) else {
        return false;
    };
    if message == tray.taskbar_created {
        tray.install();
        if !tray.visible {
            tray::show(window);
        }
        return true;
    }
    if message == tray.show_message {
        tray::show(window);
        return true;
    }
    if message == tray::NOTIFICATION {
        match tray.action(lparam) {
            TrayAction::Show => tray::show(window),
            TrayAction::Menu => tray::menu(window),
            TrayAction::Ignore => {}
        }
        return true;
    }
    if tray.visible
        && (message == WM_CLOSE
            || (message == WM_SYSCOMMAND && wparam & 0xfff0 == SC_MINIMIZE as usize))
    {
        unsafe { ShowWindow(window, SW_HIDE) };
        return true;
    }
    false
}

pub(super) fn run() -> Result<()> {
    unsafe {
        FreeConsole();
        SetStdHandle(STD_INPUT_HANDLE, null_mut());
        SetStdHandle(STD_OUTPUT_HANDLE, null_mut());
        SetStdHandle(STD_ERROR_HANDLE, null_mut());
    }
    let result = run_panel();
    if let Err(error) = &result {
        show_error(null_mut(), error);
    }
    result
}

fn run_panel() -> Result<()> {
    let show_message =
        unsafe { RegisterWindowMessageW(wide("HullCityCN.AiNetworkGuard.ShowPanel").as_ptr()) };
    ensure!(show_message != 0, "无法注册窗口激活通知");
    let Some(_instance_guard) = tray::Instance::acquire(show_message)? else {
        return Ok(());
    };
    let instance = unsafe { GetModuleHandleW(null()) };
    ensure!(!instance.is_null(), "无法读取程序资源");
    let class_name = wide(tray::CLASS_NAME);
    let icon = unsafe { LoadIconW(instance, std::ptr::without_provenance(1)) };
    let class = WNDCLASSW {
        lpfnWndProc: Some(process_message),
        hInstance: instance,
        hIcon: icon,
        hCursor: unsafe { LoadCursorW(null_mut(), IDC_ARROW) },
        hbrBackground: (COLOR_WINDOW as usize + 1) as _,
        lpszClassName: class_name.as_ptr(),
        ..Default::default()
    };
    ensure!(unsafe { RegisterClassW(&class) } != 0, "无法注册防护窗口");
    let window = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            wide(TITLE).as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            520,
            780,
            null_mut(),
            null_mut(),
            instance,
            null(),
        )
    };
    ensure!(!window.is_null(), "无法打开防护窗口");
    let mut panel = Panel::create(window, instance)?;
    panel.tray = Some(Tray::new(window, icon, show_message)?);
    unsafe {
        SetWindowLongPtrW(window, GWLP_USERDATA, (&mut panel as *mut Panel) as isize);
        SetTimer(window, 1, 250, None);
        ShowWindow(window, SW_SHOW);
    }
    let mut message = MSG::default();
    loop {
        match unsafe { GetMessageW(&mut message, null_mut(), 0, 0) } {
            -1 => bail!("无法读取防护窗口消息"),
            0 => return Ok(()),
            _ => unsafe {
                if IsDialogMessageW(window, &message) == 0 {
                    TranslateMessage(&message);
                    DispatchMessageW(&message);
                }
            },
        }
    }
}
