use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ffi::OsStr,
    net::{Ipv4Addr, SocketAddr},
    os::windows::{ffi::OsStrExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
    ptr::{null, null_mut},
    time::Duration,
};
use windows_sys::{
    Win32::{
        Foundation::{FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, HANDLE},
        NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
        UI::Shell::IsUserAnAdmin,
    },
    core::GUID,
};

const HARD_SUBLAYER: GUID = GUID::from_u128(0x882427e7_ec2a_49e8_893b_23caa41fb300);
// Use a separate dynamic sublayer for the isolated firewall regression process.
#[cfg(not(test))]
const APP_SUBLAYER: GUID = GUID::from_u128(0x882427e7_ec2a_49e8_893b_23caa41fb310);
#[cfg(test)]
const APP_SUBLAYER: GUID = GUID::from_u128(0xc2db1521_0acd_4c66_ad29_a7c45bf72972);
const HARD_BASE: u128 = 0x882427e7_ec2a_49e8_893b_23caa41fb320;
const HARD_LAYERS: [GUID; 6] = [
    FWPM_LAYER_OUTBOUND_IPPACKET_V4,
    FWPM_LAYER_OUTBOUND_IPPACKET_V6,
    FWPM_LAYER_INBOUND_IPPACKET_V4,
    FWPM_LAYER_INBOUND_IPPACKET_V6,
    FWPM_LAYER_IPFORWARD_V4,
    FWPM_LAYER_IPFORWARD_V6,
];
const APP_LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}

fn check(code: u32, operation: &str) -> Result<()> {
    if code != 0 {
        bail!("{operation}：Windows 0x{code:08X}");
    }
    Ok(())
}

pub(super) fn elevated() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

struct Engine(HANDLE);

impl Engine {
    fn open(dynamic: bool) -> Result<Self> {
        let mut handle = null_mut();
        let session = FWPM_SESSION0 {
            flags: if dynamic {
                FWPM_SESSION_FLAG_DYNAMIC
            } else {
                0
            },
            txnWaitTimeoutInMSec: 1_500,
            ..Default::default()
        };
        check(
            unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut handle) },
            "无法打开 Windows 筛选平台",
        )?;
        Ok(Self(handle))
    }

    fn transaction(&self, operation: impl FnOnce() -> Result<()>) -> Result<()> {
        check(
            unsafe { FwpmTransactionBegin0(self.0, 0) },
            "无法开始筛选事务",
        )?;
        let result = operation().and_then(|()| {
            check(
                unsafe { FwpmTransactionCommit0(self.0) },
                "无法提交筛选事务",
            )
        });
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        result
    }

    fn sublayer(&self, key: GUID, persistent: bool) -> Result<()> {
        let mut label = wide(OsStr::new("AI Network Guard"));
        let layer = FWPM_SUBLAYER0 {
            subLayerKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: label.as_mut_ptr(),
                description: null_mut(),
            },
            flags: if persistent {
                FWPM_SUBLAYER_FLAG_PERSISTENT
            } else {
                0
            },
            weight: u16::MAX,
            ..Default::default()
        };
        let code = unsafe { FwpmSubLayerAdd0(self.0, &layer, null_mut()) };
        if persistent && code == FWP_E_ALREADY_EXISTS as u32 {
            return Ok(());
        }
        check(code, "无法创建断网筛选层")
    }

    fn add(
        &self,
        key: GUID,
        layer: GUID,
        sublayer: GUID,
        condition: Option<&mut FWPM_FILTER_CONDITION0>,
        persistent: bool,
    ) -> Result<u64> {
        let conditions = condition.map_or(&mut [][..], std::slice::from_mut);
        self.add_conditions(key, layer, sublayer, conditions, persistent)
    }

    fn add_conditions(
        &self,
        key: GUID,
        layer: GUID,
        sublayer: GUID,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        persistent: bool,
    ) -> Result<u64> {
        let mut label = wide(OsStr::new(if persistent {
            "AI Network Guard — Emergency"
        } else {
            "AI Network Guard — Application"
        }));
        let mut max_weight = u64::MAX;
        let filter = FWPM_FILTER0 {
            filterKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: label.as_mut_ptr(),
                description: null_mut(),
            },
            flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
                | if persistent {
                    FWPM_FILTER_FLAG_PERSISTENT
                } else {
                    0
                },
            layerKey: layer,
            subLayerKey: sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut max_weight,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut id = 0;
        let code = unsafe { FwpmFilterAdd0(self.0, &filter, null_mut(), &mut id) };
        if persistent && code == FWP_E_ALREADY_EXISTS as u32 {
            return Ok(0);
        }
        check(code, "无法安装断路规则")?;
        Ok(id)
    }

    fn hard_count(&self) -> Result<usize> {
        let mut count = 0;
        for index in 0..HARD_LAYERS.len() {
            let mut filter = null_mut();
            let code = unsafe { FwpmFilterGetByKey0(self.0, &hard_key(index), &mut filter) };
            if code == FWP_E_FILTER_NOT_FOUND as u32 {
                continue;
            }
            check(code, "无法读取系统急停状态")?;
            free(filter);
            count += 1;
        }
        Ok(count)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn free<T>(pointer: *mut T) {
    let mut pointer = pointer.cast();
    unsafe { FwpmFreeMemory0(&mut pointer) };
}

fn hard_key(index: usize) -> GUID {
    GUID::from_u128(HARD_BASE + index as u128)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Emergency {
    Off,
    On,
    Partial,
}

impl Emergency {
    pub fn read() -> Result<Self> {
        Ok(match Engine::open(false)?.hard_count()? {
            0 => Self::Off,
            n if n == HARD_LAYERS.len() => Self::On,
            _ => Self::Partial,
        })
    }

    pub fn set(blocked: bool) -> Result<Self> {
        if !elevated() {
            bail!("系统急停需要管理员权限。请以管理员身份打开断网器。");
        }
        let engine = Engine::open(false)?;
        engine.transaction(|| {
            if blocked {
                engine.sublayer(HARD_SUBLAYER, true)?;
            }
            for (index, layer) in HARD_LAYERS.into_iter().enumerate() {
                let key = hard_key(index);
                if blocked {
                    let mut non_loopback = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_FLAGS,
                        matchType: FWP_MATCH_FLAGS_NONE_SET,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                            },
                        },
                    };
                    engine.add(
                        key,
                        layer,
                        HARD_SUBLAYER,
                        (index < 4).then_some(&mut non_loopback),
                        true,
                    )?;
                } else {
                    let code = unsafe { FwpmFilterDeleteByKey0(engine.0, &key) };
                    if code != FWP_E_FILTER_NOT_FOUND as u32 {
                        check(code, "无法撤销系统急停")?;
                    }
                }
            }
            Ok(())
        })?;
        Self::read()
    }
}

pub(super) struct ApplicationBlock {
    engine: Engine,
    ids: Vec<u64>,
    targets: BTreeSet<PathBuf>,
    app_ids: BTreeMap<PathBuf, Vec<u8>>,
    system_open: bool,
}

impl ApplicationBlock {
    pub fn new() -> Result<Self> {
        let engine = Engine::open(true)?;
        engine.sublayer(APP_SUBLAYER, false)?;
        Ok(Self {
            engine,
            ids: Vec::new(),
            targets: BTreeSet::new(),
            app_ids: BTreeMap::new(),
            system_open: false,
        })
    }

    pub fn active_count(&self) -> usize {
        self.targets.len()
    }

    pub fn sync(&mut self, targets: &BTreeSet<PathBuf>, system_open: bool) -> Result<()> {
        let mut effective = BTreeSet::new();
        let mut failures = Vec::new();
        for target in targets {
            if self.app_ids.contains_key(target) {
                if target.is_file() {
                    effective.insert(target.clone());
                }
                continue;
            }
            if !target.is_file() {
                continue;
            }
            let mut raw = null_mut();
            match check(
                unsafe { FwpmGetAppIdFromFileName0(wide(target.as_os_str()).as_ptr(), &mut raw) },
                &format!("无法识别应用 {}", target.display()),
            ) {
                Ok(()) => {
                    let bytes =
                        unsafe { std::slice::from_raw_parts((*raw).data, (*raw).size as usize) }
                            .to_vec();
                    free(raw);
                    self.app_ids.insert(target.clone(), bytes);
                    effective.insert(target.clone());
                }
                Err(error) => failures.push(format!("{error:#}")),
            }
        }
        if self.targets != effective || self.system_open != system_open {
            let mut ids = Vec::new();
            self.engine.transaction(|| {
                for id in &self.ids {
                    check(
                        unsafe { FwpmFilterDeleteById0(self.engine.0, *id) },
                        "无法更新旧的应用断路规则",
                    )?;
                }
                for target in &effective {
                    let bytes = &self.app_ids[target];
                    let mut app_id = FWP_BYTE_BLOB {
                        size: bytes.len() as u32,
                        data: bytes.as_ptr().cast_mut(),
                    };
                    let condition = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_ALE_APP_ID,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_BYTE_BLOB_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                byteBlob: &mut app_id,
                            },
                        },
                    };
                    let external = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_FLAGS,
                        matchType: FWP_MATCH_FLAGS_NONE_SET,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT32,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                            },
                        },
                    };
                    // Only outbound IPv4 uses the inspected system route. Keep
                    // external inbound and IPv6 restrictions even while open.
                    for &layer in &APP_LAYERS[usize::from(system_open)..] {
                        ids.push(self.engine.add_conditions(
                            GUID::from_u128(0),
                            layer,
                            APP_SUBLAYER,
                            &mut [condition, external],
                            false,
                        )?);
                    }
                }
                Ok(())
            })?;
            self.ids = ids;
            self.targets = effective;
            self.system_open = system_open;
        }
        if let Some(first) = failures.first() {
            bail!("{first}");
        }
        Ok(())
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Inventory {
    routes: Vec<String>,
    listeners: Vec<String>,
    processes: Vec<ProcessEntry>,
    streams: Vec<StreamEntry>,
    #[serde(rename = "windowsProxy")]
    windows_proxy: bool,
}

#[derive(Deserialize)]
struct ProcessEntry {
    pid: u32,
    name: String,
    path: Option<PathBuf>,
}

#[derive(Deserialize)]
struct StreamEntry {
    pid: u32,
    destination: String,
}

fn known_application(name: &str, path: &Path) -> bool {
    let path = path.to_string_lossy().to_ascii_lowercase();
    match name.to_ascii_lowercase().as_str() {
        "codex.exe"
        | "codex-code-mode-host.exe"
        | "antigravity.exe"
        | "claude.exe"
        | "gemini.exe" => true,
        "chatgpt.exe" => path.contains("openai.") || path.contains(r"\openai\"),
        "language_server.exe" | "language_server_windows_x64.exe" => path.contains("antigravity"),
        _ => false,
    }
}

impl Inventory {
    pub fn antigravity_pids(&self) -> Vec<u32> {
        let mut pids = BTreeSet::new();
        for entry in &self.processes {
            if entry.pid == 0 {
                continue;
            }
            let is_antigravity_ls = (entry.name.eq_ignore_ascii_case("language_server.exe")
                || entry
                    .name
                    .eq_ignore_ascii_case("language_server_windows_x64.exe"))
                && entry
                    .path
                    .as_ref()
                    .is_some_and(|path| known_application(&entry.name, path));
            if entry.name.eq_ignore_ascii_case("Antigravity.exe") || is_antigravity_ls {
                pids.insert(entry.pid);
            }
        }
        pids.into_iter().collect()
    }

    pub fn targets(&self) -> BTreeSet<PathBuf> {
        self.processes
            .iter()
            .filter_map(|entry| {
                entry
                    .path
                    .as_ref()
                    .filter(|path| known_application(&entry.name, path))
                    .cloned()
            })
            .collect()
    }

    pub fn summary(&self, exits: &str) -> String {
        let pids: HashSet<_> = self
            .processes
            .iter()
            .filter_map(|entry| {
                entry
                    .path
                    .as_ref()
                    .filter(|path| known_application(&entry.name, path))
                    .map(|_| entry.pid)
            })
            .collect();
        let connections: BTreeSet<_> = self
            .streams
            .iter()
            .filter(|stream| pids.contains(&stream.pid))
            .map(|stream| stream.destination.as_str())
            .collect();
        let routes = if self.routes.is_empty() {
            "无".into()
        } else {
            self.routes
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join("、")
        };
        let proxies = if self.listeners.is_empty() {
            "无".into()
        } else {
            self.listeners
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join("、")
        };
        format!(
            "默认路由：{routes}\r\n代理/VPN 监听：{proxies}\r\n系统代理：{} · 已识别 {} 个 AI 程序 · {} 个 TCP 对端\r\n{exits}",
            if self.windows_proxy {
                "已配置"
            } else {
                "未配置"
            },
            self.targets().len(),
            connections.len()
        )
    }

    pub async fn probe_exits(&self) -> String {
        let mut jobs = tokio::task::JoinSet::new();
        jobs.spawn(async { probe_exit("系统路由".into(), crate::Route::Direct).await });
        let ports: BTreeSet<u16> = self
            .listeners
            .iter()
            .filter_map(|listener| listener.rsplit_once(':')?.1.parse().ok())
            .collect();
        for port in ports.into_iter().take(4) {
            jobs.spawn(async move {
                let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
                probe_exit(format!(":{port}"), crate::Route::Socks5(endpoint)).await
            });
        }
        let mut labels = BTreeSet::new();
        while let Some(result) = jobs.join_next().await {
            if let Ok(Some(label)) = result {
                labels.insert(label);
            }
        }
        if labels.is_empty() {
            return "可验证出口：暂未通过探测。".into();
        }
        format!(
            "可验证出口：{}",
            labels.into_iter().collect::<Vec<_>>().join("、")
        )
    }
}

async fn probe_exit(label: String, route: crate::Route) -> Option<String> {
    let client = route.client().ok()?;
    let check = async {
        tokio::try_join!(
            crate::trace_exit(&client),
            crate::resolve(&client, "example.com")
        )
    };
    let (exit, _) = tokio::time::timeout(Duration::from_secs(3), check)
        .await
        .ok()?
        .ok()?;
    Some(format!("{label} {}（{}）", exit.ip, crate::country(exit)))
}

pub(super) fn discover() -> Result<Inventory> {
    let root = std::env::var_os("SystemRoot").context("找不到 Windows 系统目录")?;
    let powershell = PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
    let output = Command::new(powershell)
        .creation_flags(0x0800_0000)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("discover-network.ps1"),
        ])
        .output()
        .context("无法执行本机出口检测")?;
    if !output.status.success() {
        bail!("本机出口检测失败");
    }
    serde_json::from_slice(&output.stdout).context("无法读取本机出口检测结果")
}

pub(super) async fn print_status() -> Result<()> {
    let inventory = tokio::task::spawn_blocking(discover).await??;
    let exits = inventory.probe_exits().await;
    println!("{}", inventory.summary(&exits));
    println!("管理员：{}", if elevated() { "是" } else { "否" });
    println!(
        "系统急停：{}",
        match Emergency::read() {
            Ok(Emergency::Off) => "未启用",
            Ok(Emergency::On) => "已锁定",
            Ok(Emergency::Partial) => "规则不完整",
            Err(_) => "无法读取（需要权限或 Windows 筛选平台不可用）",
        }
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_does_not_capture_shared_browsers_or_tool_hosts() {
        let candidates = [
            (
                "ChatGPT.exe",
                r"C:/WindowsApps/OpenAI.Codex_1/app/ChatGPT.exe",
                true,
            ),
            (
                "codex.exe",
                r"C:/Users/m/AppData/Local/OpenAI/Codex/bin/codex.exe",
                true,
            ),
            (
                "language_server.exe",
                r"C:/Program Files/Antigravity/language_server.exe",
                true,
            ),
            (
                "language_server.exe",
                r"C:/OtherEditor/language_server.exe",
                false,
            ),
            ("node.exe", r"C:/Program Files/nodejs/node.exe", false),
            ("msedge.exe", r"C:/Program Files/Edge/msedge.exe", false),
        ];
        for (name, path, expected) in candidates {
            assert_eq!(known_application(name, Path::new(path)), expected, "{path}");
        }
    }
}
