use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{
    fs, io,
    path::PathBuf,
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

const TABLE: &str = "ai_network_guard_wsl_v1";
const OWNER: &str = "AI Network Guard WSL network lock v1";
const RULES: &str = include_str!("wsl-network.nft");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    Inspect,
    Block,
    Restore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Open,
    Locked,
}

pub(super) struct Report {
    pub running: usize,
    pub locked: usize,
    pub errors: Vec<String>,
}

impl Report {
    pub fn display(&self) -> String {
        let state = format!(
            "WSL：{} 个运行中，{} 个已断开外部网络",
            self.running, self.locked
        );
        match self.errors.first() {
            None => state,
            Some(error) => format!("{state}\r\n{error}"),
        }
    }
}

fn marker() -> Result<PathBuf> {
    let root = std::env::var_os("LOCALAPPDATA").context("无法定位当前用户的本地数据目录")?;
    Ok(PathBuf::from(root)
        .join("AI-Network-Guard")
        .join("wsl-network-lock"))
}

pub(super) fn wanted() -> Result<bool> {
    Ok(marker()?.try_exists()?)
}

pub(super) fn save_wanted(locked: bool) -> Result<()> {
    let marker = marker()?;
    if locked {
        fs::create_dir_all(marker.parent().context("无效的 WSL 锁路径")?)?;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(marker)?;
    } else if let Err(error) = fs::remove_file(marker)
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error.into());
    }
    Ok(())
}

fn decode_list(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xff, 0xfe]) || bytes.contains(&0) {
        let start = if bytes.starts_with(&[0xff, 0xfe]) {
            2
        } else {
            0
        };
        let (pairs, _) = bytes[start..].as_chunks::<2>();
        let units = pairs.iter().copied().map(u16::from_le_bytes);
        String::from_utf16_lossy(&units.collect::<Vec<_>>())
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

async fn run_wsl(args: &[&str], input: Option<&str>) -> Result<Output> {
    let root = std::env::var_os("SystemRoot").context("找不到 Windows 系统目录")?;
    let exe = PathBuf::from(root).join("System32").join("wsl.exe");
    let mut child = Command::new(exe)
        .args(args)
        .creation_flags(0x0800_0000)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("无法运行 WSL")?;
    timeout(Duration::from_secs(6), async move {
        if let Some(script) = input {
            let mut stdin = child.stdin.take().context("无法打开 WSL 命令输入")?;
            stdin.write_all(script.as_bytes()).await?;
        }
        Ok(child.wait_with_output().await?)
    })
    .await
    .context("WSL 命令超时")?
}

async fn running() -> Result<Vec<String>> {
    let output = run_wsl(&["--list", "--running", "--quiet"], None).await?;
    let all = run_wsl(&["--list", "--quiet"], None).await?;
    ensure!(all.status.success(), "无法枚举 WSL 发行版");
    if !output.status.success() {
        return Ok(Vec::new());
    }
    let registered = decode_list(&all.stdout);
    Ok(decode_list(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|name| !name.is_empty() && registered.lines().any(|known| known.trim() == *name))
        .map(str::to_owned)
        .collect())
}

async fn nft(distro: &str, arguments: &[&str], input: Option<&str>) -> Result<Vec<u8>> {
    let mut cmd = vec![
        "--distribution",
        distro,
        "--user",
        "root",
        "--exec",
        "/bin/sh",
        "-c",
        r#"PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH; exec nft "$@""#,
        "ai-network-guard",
    ];
    cmd.extend_from_slice(arguments);
    let output = run_wsl(&cmd, input).await?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        let detail = message.lines().next().unwrap_or_default();
        bail!("无法读取或应用 nftables：{detail}");
    }
    Ok(output.stdout)
}

fn objects<'a>(data: &'a Value, key: &'static str) -> impl Iterator<Item = &'a Value> {
    data.get("nftables")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(move |item| item.get(key))
}

fn table_owned(data: &Value) -> bool {
    objects(data, "table").any(|table| {
        table["family"] == "inet" && table["name"] == TABLE && table["comment"] == OWNER
    })
}

fn complete_policy(data: &Value) -> bool {
    [
        ("guard_input", "input", Some("iifname")),
        ("guard_output", "output", Some("oifname")),
        ("guard_forward", "forward", None),
    ]
    .into_iter()
    .all(|(chain, hook, interface)| {
        objects(data, "chain")
            .any(|item| item["name"] == chain && item["hook"] == hook && item["type"] == "filter"
                && item["prio"] == -310 && item["policy"] == "accept")
            && objects(data, "rule").any(|item| {
                item["chain"] == chain
                    && item["expr"].as_array().is_some_and(|expr| match interface {
                        Some(key) => matches!(expr.as_slice(), [predicate, counter, drop]
                            if predicate["match"]["op"] == "!=" && predicate["match"]["left"]["meta"]["key"] == key
                            && predicate["match"]["right"] == "lo" && counter.get("counter").is_some() && drop.get("drop").is_some()),
                        None => matches!(expr.as_slice(), [counter, drop] if counter.get("counter").is_some() && drop.get("drop").is_some()),
                    })
            })
    })
}

fn missing_table(data: &Value) -> bool {
    !objects(data, "table").any(|item| item["family"] == "inet" && item["name"] == TABLE)
}

async fn read_table(distro: &str) -> Result<Option<Value>> {
    let listed: Value =
        serde_json::from_slice(&nft(distro, &["-j", "list", "tables"], None).await?)?;
    if missing_table(&listed) {
        return Ok(None);
    }
    let data: Value =
        serde_json::from_slice(&nft(distro, &["-j", "list", "table", "inet", TABLE], None).await?)?;
    ensure!(
        table_owned(&data),
        "同名 nftables 表不属于断网器，请检查后重试"
    );
    Ok(Some(data))
}

async fn apply(distro: &str, mode: Mode) -> Result<Status> {
    let current = read_table(distro).await?;
    if mode == Mode::Block && !current.as_ref().is_some_and(complete_policy) {
        let rules = if current.is_some() {
            format!("delete table inet {TABLE}\n{RULES}")
        } else {
            RULES.to_owned()
        };
        nft(distro, &["-f", "-"], Some(&rules)).await?;
    } else if mode == Mode::Restore && current.is_some() {
        nft(distro, &["delete", "table", "inet", TABLE], None).await?;
    } else {
        return match current {
            Some(data) if complete_policy(&data) => Ok(Status::Locked),
            Some(_) => bail!("断网规则不完整，需要重新断开 WSL"),
            None => Ok(Status::Open),
        };
    }
    let checked = read_table(distro).await?;
    match (mode, checked) {
        (Mode::Block, Some(data)) if complete_policy(&data) => Ok(Status::Locked),
        (Mode::Restore, None) => Ok(Status::Open),
        _ => bail!("未能确认 WSL 规则状态"),
    }
}

pub(super) async fn inspect(mode: Mode) -> Report {
    let mut report = Report {
        running: 0,
        locked: 0,
        errors: Vec::new(),
    };
    let distros = match running().await {
        Ok(distros) => distros,
        Err(error) => {
            report.errors.push(format!("{error:#}"));
            return report;
        }
    };
    // WSL2 distros often share a network namespace, so apply serially. The
    // second distro can then see the table installed or removed by the first.
    report.running = distros.len();
    for distro in distros {
        match apply(&distro, mode).await {
            Ok(Status::Locked) => report.locked += 1,
            Ok(Status::Open) => {}
            Err(error) => report.errors.push(format!("{distro}：{error:#}")),
        }
    }
    report
}

pub(super) async fn print_status() -> Result<()> {
    let report = inspect(Mode::Inspect).await;
    println!("{}", report.display());
    if wanted()? {
        println!("已保存 WSL 断网锁");
    }
    ensure!(report.errors.is_empty(), "WSL 状态检查未全部完成");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decodes_utf16_distribution_listing() {
        let bytes: Vec<_> = "kali-linux\r\n测试\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(decode_list(&bytes), "kali-linux\r\n测试\r\n");
    }

    #[test]
    fn rejects_incomplete_rules_and_foreign_tables() {
        let mut entries = vec![json!({"table":{"name":TABLE,"family":"inet","comment":OWNER}})];
        for (chain, hook, key) in [
            ("guard_input", "input", Some("iifname")),
            ("guard_output", "output", Some("oifname")),
            ("guard_forward", "forward", None),
        ] {
            entries.push(json!({"chain":{"name":chain,"hook":hook,"type":"filter","prio":-310,"policy":"accept"}}));
            let mut expressions = vec![];
            if let Some(key) = key {
                expressions
                    .push(json!({"match":{"op":"!=","left":{"meta":{"key":key}},"right":"lo"}}));
            }
            expressions.extend([
                json!({"counter":{"packets":0,"bytes":0}}),
                json!({"drop":null}),
            ]);
            entries.push(json!({"rule":{"chain":chain,"expr":expressions}}));
        }
        let mut reply = json!({"nftables":entries});
        assert!(table_owned(&reply));
        assert!(complete_policy(&reply));
        reply["nftables"][0]["table"]["comment"] = json!("another program");
        assert!(!table_owned(&reply));
        reply["nftables"].as_array_mut().unwrap().pop();
        assert!(!complete_policy(&reply));
    }
}
