use crate::{Exit, PROBE_TIMEOUT, Route, resolve};
use anyhow::{Context, Result, ensure};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::{fs, io, net::Ipv4Addr, path::PathBuf, time::Duration};
use tokio::time::{Instant, timeout};

const HOST: &str = "api.ipquery.io";
const CACHE_TTL: Duration = Duration::from_secs(300);
const RETRY_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Purity {
    pub score: u8,
    #[serde(rename = "is_vpn")]
    pub vpn: bool,
    #[serde(rename = "is_proxy")]
    pub proxy: bool,
    #[serde(rename = "is_tor")]
    pub tor: bool,
    #[serde(rename = "is_datacenter")]
    pub datacenter: bool,
}

impl Purity {
    fn low(self) -> bool {
        self.score >= 25 || self.vpn || self.proxy || self.tor || self.datacenter
    }

    pub fn describe(self) -> String {
        let label = if self.low() { "低" } else { "高" };
        let tags = [
            (self.vpn, "VPN"),
            (self.proxy, "代理"),
            (self.tor, "Tor"),
            (self.datacenter, "机房"),
        ]
        .into_iter()
        .filter_map(|(present, tag)| present.then_some(tag))
        .collect::<Vec<_>>();
        let suffix = if tags.is_empty() {
            String::new()
        } else {
            format!(" · {}", tags.join("、"))
        };
        format!("纯净度{label} · 风险 {} / 100{suffix}", self.score)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Snapshot {
    pub exit: Exit,
    pub purity: Purity,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Policy {
    pub baseline: Option<Snapshot>,
    pub pending: bool,
}

impl Policy {
    pub fn observe_country(&mut self, exit: Exit) {
        self.pending |= self
            .baseline
            .is_some_and(|previous| previous.exit.country != exit.country);
    }

    pub fn observe(&mut self, current: Snapshot) {
        self.observe_country(current.exit);
        self.pending |= self
            .baseline
            .is_some_and(|previous| !previous.purity.low() && current.purity.low());
        if !self.pending {
            self.baseline = Some(current);
        }
    }

    pub fn approve(&mut self, current: Snapshot) {
        self.baseline = Some(current);
        self.pending = false;
    }
}

pub(super) struct Store(Option<PathBuf>);

impl Store {
    pub fn for_port(_port: u16) -> Result<Self> {
        #[cfg(windows)]
        {
            let root =
                std::env::var_os("LOCALAPPDATA").context("无法定位当前用户的本地数据目录")?;
            Ok(Self(Some(
                PathBuf::from(root)
                    .join("AI-Network-Guard")
                    .join(format!("exit-review-{_port}.json")),
            )))
        }
        #[cfg(not(windows))]
        Ok(Self(None))
    }

    pub fn load(&self) -> Result<Policy> {
        let Some(path) = &self.0 else {
            return Ok(Policy::default());
        };
        match fs::read(path) {
            Ok(content) => serde_json::from_slice(&content).context("无法读取出口复核记录"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Policy::default()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn save(&self, policy: Policy) -> Result<()> {
        if let Some(path) = &self.0 {
            let parent = path.parent().context("无效的出口复核记录路径")?;
            fs::create_dir_all(parent)?;
            let temporary = path.with_extension("tmp");
            fs::write(&temporary, serde_json::to_vec(&policy)?)?;
            fs::rename(temporary, path)?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct Reputation {
    ip: Ipv4Addr,
    risk: RiskFields,
}

#[derive(Deserialize)]
struct RiskFields {
    risk_score: u8,
    is_vpn: bool,
    is_proxy: bool,
    is_tor: bool,
    is_datacenter: bool,
}

pub(super) async fn lookup(dns: &Client, route: Route, ip: Ipv4Addr) -> Result<Purity> {
    timeout(PROBE_TIMEOUT * 2, async {
        let addresses = resolve(dns, HOST).await?;
        let client = route
            .client_builder(false)?
            .resolve_to_addrs(
                HOST,
                &addresses
                    .iter()
                    .map(|ip| (*ip, 443).into())
                    .collect::<Vec<_>>(),
            )
            .build()?;
        let data: Reputation = client
            .get(format!("https://{HOST}/{ip}?format=json"))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(
            data.ip == ip && data.risk.risk_score <= 100,
            "IP reputation response did not match"
        );
        Ok(Purity {
            score: data.risk.risk_score,
            vpn: data.risk.is_vpn,
            proxy: data.risk.is_proxy,
            tor: data.risk.is_tor,
            datacenter: data.risk.is_datacenter,
        })
    })
    .await
    .context("IP reputation lookup timed out")?
}

#[derive(Default)]
pub(super) struct Cache(Option<(Ipv4Addr, Instant, Result<Purity, String>)>);

impl Cache {
    pub fn get(&self, ip: Ipv4Addr) -> Option<Result<Purity, String>> {
        let (cached_ip, until, result) = self.0.as_ref()?;
        (*cached_ip == ip && *until > Instant::now()).then(|| result.clone())
    }

    pub fn put(&mut self, ip: Ipv4Addr, result: Result<Purity, String>) {
        let ttl = if result.is_ok() {
            CACHE_TTL
        } else {
            RETRY_INTERVAL
        };
        self.0 = Some((ip, Instant::now() + ttl, result));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(country: [u8; 2], vpn: bool) -> Snapshot {
        Snapshot {
            exit: Exit {
                ip: Ipv4Addr::new(8, 8, 8, 8),
                country,
            },
            purity: Purity {
                score: 0,
                vpn,
                proxy: false,
                tor: false,
                datacenter: false,
            },
        }
    }

    #[test]
    fn downgrade_latches_until_explicit_review_even_when_old_exit_returns() {
        let high = snapshot(*b"GB", false);
        let low = snapshot(*b"GB", true);
        let mut policy = Policy::default();
        policy.observe(high);
        policy.observe(low);
        assert!(policy.pending);
        policy.observe(high);
        assert!(policy.pending);
        policy.approve(low);
        policy.observe(low);
        assert!(!policy.pending);
    }

    #[test]
    fn country_change_latches_even_before_purity_is_known() {
        let mut policy = Policy::default();
        policy.observe(snapshot(*b"GB", true));
        policy.observe_country(snapshot(*b"CN", true).exit);
        assert!(policy.pending);
        policy.observe(snapshot(*b"GB", false));
        assert!(policy.pending);
    }
}
