use crate::{GuardState, windows_network::ApplicationBlock};
use anyhow::{Context, Result, anyhow};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};
use tokio::sync::watch;

type Targets = BTreeSet<PathBuf>;
type Outcome = Result<(), String>;
type Update = (Targets, mpsc::SyncSender<Outcome>);

#[derive(Clone, Default, PartialEq)]
pub(crate) struct Status {
    pub paths: usize,
    pub system_open: bool,
    pub error: Option<String>,
}

pub(crate) struct AppGuard {
    updates: Option<mpsc::Sender<Update>>,
    worker: Option<thread::JoinHandle<()>>,
    accepted: Targets,
    status: watch::Receiver<Status>,
}

impl AppGuard {
    pub fn new(
        gate: watch::Receiver<GuardState>,
        follow_system: bool,
        targets: &Targets,
    ) -> Result<Self> {
        let (updates, requests) = mpsc::channel();
        let (ready, init) = mpsc::sync_channel(1);
        let (report, status) = watch::channel(Status::default());
        let initial = targets.clone();
        let worker = thread::Builder::new()
            .name("application-firewall".into())
            .spawn(move || {
                let mut block = match ApplicationBlock::new().and_then(|mut block| {
                    block.sync(&initial, false)?;
                    Ok(block)
                }) {
                    Ok(block) => block,
                    Err(error) => {
                        let _ = ready.send(Err(format!("{error:#}")));
                        return;
                    }
                };
                let mut known = initial;
                let mut installed_open = false;
                let _ = report.send(Status {
                    paths: block.active_count(),
                    system_open: installed_open,
                    error: None,
                });
                if ready.send(Ok(())).is_err() {
                    return;
                }
                loop {
                    let update: Option<Update> =
                        match requests.recv_timeout(Duration::from_millis(50)) {
                            Ok(update) => Some(update),
                            Err(RecvTimeoutError::Timeout) => None,
                            Err(RecvTimeoutError::Disconnected) => break,
                        };
                    let open = follow_system
                        && gate.has_changed().is_ok()
                        && gate.borrow().active().is_some();
                    // Apply a revocation to known paths before looking up newly discovered files.
                    let result = block
                        .sync(&known, open)
                        .and_then(|()| {
                            installed_open = open;
                            if let Some((paths, _)) = &update {
                                block.sync(paths, open)?;
                                known.clone_from(paths);
                            }
                            Ok(())
                        })
                        .map_err(|error| format!("{error:#}"));
                    let next = Status {
                        paths: block.active_count(),
                        system_open: installed_open,
                        error: result.as_ref().err().cloned(),
                    };
                    report.send_if_modified(|current| {
                        if *current == next {
                            false
                        } else {
                            *current = next;
                            true
                        }
                    });
                    if let Some((_, ack)) = update {
                        let _ = ack.send(result);
                    }
                }
            })?;
        init.recv()
            .context("应用防火墙初始化中断")?
            .map_err(|e| anyhow!(e))?;
        Ok(Self {
            updates: Some(updates),
            worker: Some(worker),
            accepted: targets.clone(),
            status,
        })
    }

    pub fn sync(&mut self, targets: &Targets) -> Result<()> {
        if self.accepted != *targets {
            let (ack, result) = mpsc::sync_channel(1);
            self.updates
                .as_ref()
                .context("应用防火墙已关闭")?
                .send((targets.clone(), ack))
                .context("应用防火墙已停止")?;
            result
                .recv()
                .context("未收到防火墙确认")?
                .map_err(|e| anyhow!(e))?;
            self.accepted.clone_from(targets);
        }
        if let Some(error) = self.status().error {
            return Err(anyhow!(error));
        }
        Ok(())
    }

    pub fn status(&self) -> Status {
        let mut status = self.status.borrow().clone();
        if self.status.has_changed().is_err() {
            status.error = Some("应用防火墙线程已停止".into());
        }
        status
    }
}

impl Drop for AppGuard {
    fn drop(&mut self) {
        drop(self.updates.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Exit, Permit, State};
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use tokio::time::Instant;

    // Targets only this test executable. Requires WFP access and a reachable
    // numeric IPv4 endpoint so a DNS cache or proxy cannot satisfy the probe.
    #[test]
    #[ignore = "requires Windows administrator and network access"]
    fn only_test_process_follows_valid_system_exit() {
        let endpoint = SocketAddr::from(([1, 1, 1, 1], 443));
        let connect = || TcpStream::connect_timeout(&endpoint, Duration::from_secs(3));
        let blocked = || assert_eq!(connect().unwrap_err().raw_os_error(), Some(10013));
        let targets = Targets::from([std::env::current_exe().unwrap()]);
        let (state, rx) = watch::channel(GuardState::new(false));
        let permit = |lease| {
            State::Open(Permit {
                exit: Exit {
                    ip: Ipv4Addr::new(1, 1, 1, 1),
                    country: *b"GB",
                },
                generation: 1,
                expires: Instant::now() + lease,
            })
        };
        let await_rule = |guard: &AppGuard, open| {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let status = guard.status();
                assert!(status.error.is_none(), "{:?}", status.error);
                if status.paths == 1 && status.system_open == open {
                    break;
                }
                assert!(Instant::now() < deadline, "WFP did not transition");
                thread::sleep(Duration::from_millis(10));
            }
        };
        drop(connect().unwrap());
        let guard = AppGuard::new(rx.clone(), true, &targets).unwrap();
        blocked();
        state.send_modify(|s| s.automatic = permit(Duration::from_secs(20)));
        await_rule(&guard, true);
        drop(connect().unwrap());
        let mut existing = TcpStream::connect_timeout(
            &SocketAddr::from(([1, 1, 1, 1], 80)),
            Duration::from_secs(3),
        )
        .unwrap();
        existing
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        state.send_modify(|s| s.set_manual_lock(true));
        await_rule(&guard, false);
        blocked();
        if existing
            .write_all(b"HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
            .is_ok()
        {
            assert!(
                !matches!(existing.read(&mut [0; 16]), Ok(n) if n > 0),
                "existing connection still carries traffic"
            );
        }
        state.send_modify(|s| s.set_manual_lock(false));
        blocked();
        state.send_modify(|s| s.automatic = permit(Duration::from_millis(350)));
        await_rule(&guard, true);
        await_rule(&guard, false);
        blocked();
        state.send_modify(|s| {
            s.policy.pending = true;
            s.automatic = permit(Duration::from_secs(20));
        });
        blocked();
        drop(guard);
        state.send_modify(|s| s.policy.pending = false);
        let strict = AppGuard::new(rx, false, &targets).unwrap();
        await_rule(&strict, false);
        blocked();
        drop(strict);
        drop(connect().unwrap());
    }
}
