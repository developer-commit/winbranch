//! KDNET rendezvous relay.
//!
//! The target-facing socket is bound only to the VirtualBox host-only address.
//! The debugger-facing socket is connected to one configured peer. Datagrams
//! are forwarded opaquely; WinBranch never parses or logs KDNET payloads.

use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const MAX_DATAGRAM_BYTES: usize = 65_535;

#[derive(Debug, Clone)]
pub struct KdnetRelayConfig {
    pub target_bind: SocketAddrV4,
    pub lease_lower: Ipv4Addr,
    pub lease_upper: Ipv4Addr,
    pub uplink_bind_ip: Ipv4Addr,
    pub debugger_endpoint: SocketAddrV4,
    pub rebind_quiet: Duration,
    pub max_runtime: Option<Duration>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KdnetRelayStats {
    pub state: &'static str,
    pub target_bind: SocketAddrV4,
    pub debugger_endpoint: SocketAddrV4,
    pub uplink_endpoint: SocketAddr,
    pub target_endpoint: Option<SocketAddrV4>,
    pub target_to_debugger_packets: u64,
    pub debugger_to_target_packets: u64,
    pub target_to_debugger_bytes: u64,
    pub debugger_to_target_bytes: u64,
    pub dropped_packets: u64,
    pub target_rebinds: u64,
}

pub fn run_kdnet_relay(
    config: &KdnetRelayConfig,
    mut checkpoint: impl FnMut(&KdnetRelayStats) -> Result<()>,
) -> Result<KdnetRelayStats> {
    validate_config(config)?;
    let target = UdpSocket::bind(config.target_bind)
        .with_context(|| format!("failed to bind KDNET fixed point {}", config.target_bind))?;
    target.set_nonblocking(true)?;

    let debugger = UdpSocket::bind(SocketAddrV4::new(config.uplink_bind_ip, 0))
        .with_context(|| format!("failed to bind KDNET uplink {}", config.uplink_bind_ip))?;
    debugger
        .connect(config.debugger_endpoint)
        .with_context(|| format!("failed to pin debugger peer {}", config.debugger_endpoint))?;
    debugger.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_handler = Arc::clone(&stop);
    ctrlc::set_handler(move || stop_for_handler.store(true, Ordering::SeqCst))
        .context("failed to install KDNET relay Ctrl+C handler")?;

    let mut stats = KdnetRelayStats {
        state: "WAITING_FOR_TARGET",
        target_bind: config.target_bind,
        debugger_endpoint: config.debugger_endpoint,
        uplink_endpoint: debugger.local_addr()?,
        target_endpoint: None,
        target_to_debugger_packets: 0,
        debugger_to_target_packets: 0,
        target_to_debugger_bytes: 0,
        debugger_to_target_bytes: 0,
        dropped_packets: 0,
        target_rebinds: 0,
    };
    checkpoint(&stats)?;

    let started = Instant::now();
    let mut last_target_activity: Option<Instant> = None;
    let mut last_checkpoint = Instant::now();
    let mut target_buffer = [0u8; MAX_DATAGRAM_BYTES];
    let mut debugger_buffer = [0u8; MAX_DATAGRAM_BYTES];

    while !stop.load(Ordering::SeqCst)
        && config
            .max_runtime
            .is_none_or(|maximum| started.elapsed() < maximum)
    {
        let mut progressed = false;
        match target.recv_from(&mut target_buffer) {
            Ok((size, SocketAddr::V4(peer))) => {
                progressed = true;
                if !lease_contains(config, *peer.ip()) {
                    stats.dropped_packets = stats.dropped_packets.saturating_add(1);
                } else if accept_target_peer(
                    stats.target_endpoint,
                    peer,
                    last_target_activity,
                    config.rebind_quiet,
                ) {
                    if stats.target_endpoint.is_some_and(|old| old != peer) {
                        stats.target_rebinds = stats.target_rebinds.saturating_add(1);
                    }
                    stats.target_endpoint = Some(peer);
                    last_target_activity = Some(Instant::now());
                    match debugger.send(&target_buffer[..size]) {
                        Ok(sent) if sent == size => {
                            stats.target_to_debugger_packets =
                                stats.target_to_debugger_packets.saturating_add(1);
                            stats.target_to_debugger_bytes = stats
                                .target_to_debugger_bytes
                                .saturating_add(u64::try_from(size).unwrap_or(u64::MAX));
                            stats.state = "FORWARDING";
                        }
                        Ok(_) => {
                            stats.dropped_packets = stats.dropped_packets.saturating_add(1);
                        }
                        Err(error) if retryable_datagram_error(&error) => {
                            stats.dropped_packets = stats.dropped_packets.saturating_add(1);
                            stats.state = "WAITING_FOR_DEBUGGER";
                        }
                        Err(error) => {
                            return Err(error).with_context(|| {
                                format!(
                                    "failed forwarding target datagram to {}",
                                    config.debugger_endpoint
                                )
                            });
                        }
                    }
                } else {
                    stats.dropped_packets = stats.dropped_packets.saturating_add(1);
                }
            }
            Ok((_size, SocketAddr::V6(_))) => {
                progressed = true;
                stats.dropped_packets = stats.dropped_packets.saturating_add(1);
            }
            Err(error) if retryable_datagram_error(&error) => {}
            Err(error) => return Err(error).context("KDNET target-facing receive failed"),
        }

        match debugger.recv(&mut debugger_buffer) {
            Ok(size) => {
                progressed = true;
                if let Some(peer) = stats.target_endpoint {
                    match target.send_to(&debugger_buffer[..size], peer) {
                        Ok(sent) if sent == size => {
                            stats.debugger_to_target_packets =
                                stats.debugger_to_target_packets.saturating_add(1);
                            stats.debugger_to_target_bytes = stats
                                .debugger_to_target_bytes
                                .saturating_add(u64::try_from(size).unwrap_or(u64::MAX));
                        }
                        Ok(_) => {
                            stats.dropped_packets = stats.dropped_packets.saturating_add(1);
                        }
                        Err(error) if retryable_datagram_error(&error) => {
                            stats.dropped_packets = stats.dropped_packets.saturating_add(1);
                        }
                        Err(error) => {
                            return Err(error).with_context(|| {
                                format!("failed forwarding debugger datagram to {peer}")
                            });
                        }
                    }
                } else {
                    stats.dropped_packets = stats.dropped_packets.saturating_add(1);
                }
            }
            Err(error) if retryable_datagram_error(&error) => {}
            Err(error) => return Err(error).context("KDNET debugger-facing receive failed"),
        }

        if last_checkpoint.elapsed() >= Duration::from_secs(1) {
            checkpoint(&stats)?;
            last_checkpoint = Instant::now();
        }
        if !progressed {
            thread::sleep(Duration::from_millis(2));
        }
    }
    stats.state = "STOPPED";
    checkpoint(&stats)?;
    Ok(stats)
}

fn retryable_datagram_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::TimedOut
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
    )
}

fn validate_config(config: &KdnetRelayConfig) -> Result<()> {
    if !(49_152..=65_535).contains(&config.target_bind.port())
        || !(49_152..=65_535).contains(&config.debugger_endpoint.port())
    {
        bail!("KDNET ports must be in 49152..=65535");
    }
    if config.target_bind.ip().is_unspecified()
        || config.uplink_bind_ip.is_unspecified()
        || config.debugger_endpoint.ip().is_unspecified()
        || config.debugger_endpoint.ip().is_multicast()
        || config.lease_lower > config.lease_upper
    {
        bail!("KDNET relay endpoints or lease range are invalid");
    }
    if config.target_bind.ip() == &config.uplink_bind_ip {
        bail!("KDNET target and uplink sockets must use different host interfaces");
    }
    Ok(())
}

fn lease_contains(config: &KdnetRelayConfig, address: Ipv4Addr) -> bool {
    config.lease_lower <= address && address <= config.lease_upper
}

fn accept_target_peer(
    current: Option<SocketAddrV4>,
    candidate: SocketAddrV4,
    last_activity: Option<Instant>,
    rebind_quiet: Duration,
) -> bool {
    match current {
        None => true,
        Some(current) if current == candidate => true,
        Some(_) => last_activity.is_none_or(|last| last.elapsed() >= rebind_quiet),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_is_pinned_until_quiet_window_expires() {
        let first = "192.168.240.100:55000".parse().unwrap();
        let second = "192.168.240.101:55001".parse().unwrap();
        assert!(accept_target_peer(
            None,
            first,
            None,
            Duration::from_secs(5)
        ));
        assert!(accept_target_peer(
            Some(first),
            first,
            Some(Instant::now()),
            Duration::from_secs(5)
        ));
        assert!(!accept_target_peer(
            Some(first),
            second,
            Some(Instant::now()),
            Duration::from_secs(5)
        ));
        assert!(accept_target_peer(
            Some(first),
            second,
            Some(Instant::now() - Duration::from_secs(6)),
            Duration::from_secs(5)
        ));
    }

    #[test]
    fn config_rejects_wildcards_and_control_plane_overlap() {
        let mut config = KdnetRelayConfig {
            target_bind: "192.168.240.1:50000".parse().unwrap(),
            lease_lower: "192.168.240.100".parse().unwrap(),
            lease_upper: "192.168.240.199".parse().unwrap(),
            uplink_bind_ip: "172.30.1.82".parse().unwrap(),
            debugger_endpoint: "172.30.1.90:50000".parse().unwrap(),
            rebind_quiet: Duration::from_secs(5),
            max_runtime: Some(Duration::from_millis(10)),
        };
        assert!(validate_config(&config).is_ok());
        config.uplink_bind_ip = *config.target_bind.ip();
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn debugger_restart_network_errors_do_not_terminate_the_fixed_point() {
        for kind in [
            ErrorKind::WouldBlock,
            ErrorKind::Interrupted,
            ErrorKind::TimedOut,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionRefused,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
        ] {
            assert!(retryable_datagram_error(&std::io::Error::from(kind)));
        }
        assert!(!retryable_datagram_error(&std::io::Error::from(
            ErrorKind::InvalidInput
        )));
    }

    #[test]
    fn relay_is_a_bidirectional_fixed_point() {
        let reserve = UdpSocket::bind("127.0.0.2:0").unwrap();
        let target_port = reserve.local_addr().unwrap().port();
        drop(reserve);
        assert!((49_152..=65_535).contains(&target_port));

        let debugger = UdpSocket::bind("127.0.0.1:0").unwrap();
        debugger
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let debugger_endpoint = match debugger.local_addr().unwrap() {
            SocketAddr::V4(endpoint) => endpoint,
            SocketAddr::V6(_) => unreachable!(),
        };
        let config = KdnetRelayConfig {
            target_bind: SocketAddrV4::new("127.0.0.2".parse().unwrap(), target_port),
            lease_lower: "127.0.0.100".parse().unwrap(),
            lease_upper: "127.0.0.199".parse().unwrap(),
            uplink_bind_ip: "127.0.0.1".parse().unwrap(),
            debugger_endpoint,
            rebind_quiet: Duration::from_millis(50),
            max_runtime: Some(Duration::from_millis(500)),
        };
        let relay = thread::spawn(move || run_kdnet_relay(&config, |_| Ok(())).unwrap());
        thread::sleep(Duration::from_millis(50));

        let target = UdpSocket::bind("127.0.0.100:0").unwrap();
        target
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        target
            .send_to(
                b"target-packet",
                SocketAddrV4::new("127.0.0.2".parse().unwrap(), target_port),
            )
            .unwrap();
        let mut buffer = [0u8; 64];
        let (size, relay_uplink) = debugger.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..size], b"target-packet");
        debugger.send_to(b"debugger-packet", relay_uplink).unwrap();
        let (size, source) = target.recv_from(&mut buffer).unwrap();
        assert_eq!(source.ip(), "127.0.0.2".parse::<Ipv4Addr>().unwrap());
        assert_eq!(&buffer[..size], b"debugger-packet");

        let stats = relay.join().unwrap();
        assert_eq!(stats.target_to_debugger_packets, 1);
        assert_eq!(stats.debugger_to_target_packets, 1);
        assert_eq!(stats.dropped_packets, 0);
    }
}
