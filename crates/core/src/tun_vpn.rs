//! Pure-Rust userspace TUN VPN engine for Android (`VpnService`), Linux TUN, and iOS (`NEPacketTunnelProvider`).
//!
//! Shares one unified `netstack-smoltcp` + `byedpi-core` packet pipeline:
//! - TCP flows -> SmartAuto RFC-safe TLS/SNI split (zero CSS breakage, zero speed loss)
//! - UDP/53 DNS -> Built-in encrypted DoH (defeats carrier/ISP DNS poisoning)
//! - UDP/443 QUIC -> Clean fallback to TCP/TLS when enabled
//! - Other UDP -> Direct per-source NAT relay

#![cfg(unix)]

use crate::config::Config;
use crate::dns::DnsResolver;
use crate::proxy::ProxyServer;
use crate::stats::Stats;
use dashmap::DashMap;
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::StackBuilder;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

const TUN_MTU: usize = 1500;
const UDP_SESSION_TTL: Duration = Duration::from_secs(60);

/// Runs the TUN VPN engine directly over a Unix/Android TUN file descriptor (`tun_fd`).
/// Takes ownership of `tun_fd` (expects Android `VpnService.detachFd()`).
pub async fn run_tun_vpn(
    tun_fd: RawFd,
    config: Config,
    dns: Arc<DnsResolver>,
    proxy: Arc<ProxyServer>,
    stats: Arc<Stats>,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    set_nonblocking(tun_fd)?;
    let owned_fd = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    #[allow(deprecated)]
    let async_tun = Arc::new(AsyncFd::new(owned_fd)?);

    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(512);
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(512);

    // Task A: Read raw IP packets from TUN fd -> in_tx
    let tun_r = Arc::clone(&async_tun);
    let mut shut_r = shutdown.clone();
    let reader_task = tokio::spawn(async move {
        let mut buf = vec![0u8; TUN_MTU + 64];
        loop {
            tokio::select! {
                _ = shut_r.changed() => {
                    if *shut_r.borrow() { break; }
                }
                guard_res = tun_r.readable() => {
                    let mut guard = match guard_res {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    match guard.try_io(|inner| raw_read(inner.as_raw_fd(), &mut buf)) {
                        Ok(Ok(n)) if n > 0 => {
                            if in_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Ok(Ok(_)) => break,
                        Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Ok(Err(e)) => {
                            warn!(error = %e, "TUN read error");
                            break;
                        }
                        Err(_would_block) => continue,
                    }
                }
            }
        }
    });

    // Task B: Pull outgoing IP packets from out_rx -> write to TUN fd
    let tun_w = Arc::clone(&async_tun);
    let mut shut_w = shutdown.clone();
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shut_w.changed() => {
                    if *shut_w.borrow() { break; }
                }
                pkt_opt = out_rx.recv() => {
                    let Some(pkt) = pkt_opt else { break; };
                    if pkt.is_empty() { continue; }
                    loop {
                        let Ok(mut guard) = tun_w.writable().await else { return; };
                        match guard.try_io(|inner| raw_write(inner.as_raw_fd(), &pkt)) {
                            Ok(Ok(_)) => break,
                            Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => continue,
                            Ok(Err(_)) => return,
                            Err(_would_block) => continue,
                        }
                    }
                }
            }
        }
    });

    let res = run_packet_channel_vpn(
        in_rx,
        Arc::new(move |pkt: &[u8]| {
            let _ = out_tx.try_send(pkt.to_vec());
        }),
        config,
        dns,
        proxy,
        stats,
        shutdown,
        false,
    )
    .await;

    reader_task.abort();
    writer_task.abort();
    res
}

/// Runs the pure-Rust TUN VPN engine over an arbitrary packet channel + output callback.
/// Used directly by iOS `NEPacketTunnelProvider` (`packetFlow.readPackets` / `writePackets`)
/// with zero private APIs and strict low-memory sizing (`low_memory = true` stays well under
/// Apple's 50 MB NetworkExtension Jetsam ceiling).
#[allow(clippy::too_many_arguments)]
pub async fn run_packet_channel_vpn(
    mut incoming_rx: mpsc::Receiver<Vec<u8>>,
    on_outgoing: Arc<dyn Fn(&[u8]) + Send + Sync>,
    config: Config,
    dns: Arc<DnsResolver>,
    proxy: Arc<ProxyServer>,
    stats: Arc<Stats>,
    mut shutdown: watch::Receiver<bool>,
    low_memory: bool,
) -> io::Result<()> {
    let (q_size, tcp_win) = if low_memory {
        (256usize, 32 * 1024u32)
    } else {
        (1024usize, 64 * 1024u32)
    };

    let (stack, runner, udp_socket, tcp_listener) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .enable_icmp(true)
        .mtu(TUN_MTU)
        .stack_buffer_size(q_size)
        .tcp_buffer_size(q_size)
        .udp_buffer_size(q_size)
        .tcp_recv_buffer_size(tcp_win)
        .tcp_send_buffer_size(tcp_win)
        .build()?;

    if let Some(runner) = runner {
        tokio::spawn(async move {
            if let Err(e) = runner.await {
                debug!(error = %e, "smoltcp runner exited");
            }
        });
    }

    let (mut stack_sink, mut stack_stream) = stack.split();

    // Task 1: Feed incoming IP packets from OS tunnel -> smoltcp stack
    let mut shut_in = shutdown.clone();
    let in_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shut_in.changed() => {
                    if *shut_in.borrow() { break; }
                }
                pkt_opt = incoming_rx.recv() => {
                    let Some(pkt) = pkt_opt else { break; };
                    if pkt.is_empty() { continue; }
                    if stack_sink.send(pkt).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Task 2: Pull outgoing IP packets from smoltcp stack -> deliver to OS tunnel callback
    let mut shut_out = shutdown.clone();
    let out_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shut_out.changed() => {
                    if *shut_out.borrow() { break; }
                }
                pkt_opt = stack_stream.next() => {
                    let Some(Ok(pkt)) = pkt_opt else { break; };
                    if !pkt.is_empty() {
                        on_outgoing(&pkt);
                    }
                }
            }
        }
    });

    // Task 3: Accept every TCP stream -> SmartAuto RFC-safe DPI bypass engine
    let mut tcp_task = None;
    if let Some(mut listener) = tcp_listener {
        let proxy_tcp = Arc::clone(&proxy);
        let stats_tcp = Arc::clone(&stats);
        let mut shut_tcp = shutdown.clone();
        tcp_task = Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shut_tcp.changed() => {
                        if *shut_tcp.borrow() { break; }
                    }
                    accepted = listener.next() => {
                        let Some((stream, _local_addr, remote_addr)) = accepted else { break; };
                        let p = Arc::clone(&proxy_tcp);
                        let st = Arc::clone(&stats_tcp);
                        tokio::spawn(async move {
                            st.active_connections.fetch_add(1, Ordering::Relaxed);
                            st.total_connections.fetch_add(1, Ordering::Relaxed);
                            let res = p
                                .tunnel_with_smart_desync(
                                    stream,
                                    remote_addr.ip().to_string(),
                                    remote_addr.port(),
                                    vec![remote_addr.ip()],
                                    None,
                                )
                                .await;
                            if res.is_err() {
                                st.failed_connections.fetch_add(1, Ordering::Relaxed);
                            }
                            st.active_connections.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                }
            }
        }));
    }

    // Task 4: UDP (port 53 -> encrypted DoH, port 443 -> QUIC drop, other -> NAT relay)
    let mut udp_task = None;
    if let Some(udp_sock) = udp_socket {
        let (mut udp_rx, mut udp_tx) = udp_sock.split();
        let (reply_tx, mut reply_rx) = mpsc::channel::<(Vec<u8>, SocketAddr, SocketAddr)>(q_size);
        let mut shut_udp_out = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shut_udp_out.changed() => {
                        if *shut_udp_out.borrow() { break; }
                    }
                    msg = reply_rx.recv() => {
                        let Some(item) = msg else { break; };
                        if udp_tx.send(item).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let dns_udp = Arc::clone(&dns);
        let stats_udp = Arc::clone(&stats);
        let block_quic = config.block_quic;
        let mut shut_udp = shutdown.clone();
        let nat_table: Arc<DashMap<SocketAddr, Arc<UdpNatEntry>>> = Arc::new(DashMap::new());

        udp_task = Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shut_udp.changed() => {
                        if *shut_udp.borrow() { break; }
                    }
                    pkt = udp_rx.next() => {
                        let Some((payload, src_addr, dst_addr)) = pkt else { break; };

                        // 1. Intercept DNS (UDP/53) -> resolve cleanly via encrypted DoH
                        if dst_addr.port() == 53 {
                            let res = Arc::clone(&dns_udp);
                            let tx = reply_tx.clone();
                            tokio::spawn(async move {
                                if let Ok(ans) = res.exchange_raw_doh(&payload).await {
                                    let _ = tx.send((ans, dst_addr, src_addr)).await;
                                }
                            });
                            continue;
                        }

                        // 2. Drop QUIC (UDP/443) so apps fall back cleanly to TCP/TLS
                        if block_quic && dst_addr.port() == 443 {
                            stats_udp.quic_blocked.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        // 3. NAT-relay normal UDP (VoIP, games, Discord voice)
                        let entry = if let Some(e) = nat_table.get(&src_addr) {
                            Arc::clone(e.value())
                        } else {
                            let bind_addr = if dst_addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                            let Ok(sock) = TokioUdpSocket::bind(bind_addr).await else {
                                continue;
                            };
                            let sock = Arc::new(sock);
                            let entry = Arc::new(UdpNatEntry {
                                socket: Arc::clone(&sock),
                                last_active: std::sync::Mutex::new(Instant::now()),
                            });
                            nat_table.insert(src_addr, Arc::clone(&entry));

                            let table_c = Arc::clone(&nat_table);
                            let tx_c = reply_tx.clone();
                            let entry_c = Arc::clone(&entry);
                            let mut shut_c = shut_udp.clone();
                            tokio::spawn(async move {
                                let mut rbuf = vec![0u8; 4096];
                                loop {
                                    tokio::select! {
                                        _ = shut_c.changed() => {
                                            if *shut_c.borrow() { break; }
                                        }
                                        res = tokio::time::timeout(UDP_SESSION_TTL, entry_c.socket.recv_from(&mut rbuf)) => {
                                            match res {
                                                Ok(Ok((n, from))) if n > 0 => {
                                                    if let Ok(mut t) = entry_c.last_active.lock() {
                                                        *t = Instant::now();
                                                    }
                                                    if tx_c.send((rbuf[..n].to_vec(), from, src_addr)).await.is_err() {
                                                        break;
                                                    }
                                                }
                                                _ => break,
                                            }
                                        }
                                    }
                                }
                                table_c.remove(&src_addr);
                            });
                            entry
                        };

                        let _ = entry.socket.send_to(&payload, dst_addr).await;
                    }
                }
            }
        }));
    }

    loop {
        if *shutdown.borrow() {
            break;
        }
        if shutdown.changed().await.is_err() {
            break;
        }
    }

    in_task.abort();
    out_task.abort();
    if let Some(t) = tcp_task {
        t.abort();
    }
    if let Some(t) = udp_task {
        t.abort();
    }
    Ok(())
}

struct UdpNatEntry {
    socket: Arc<TokioUdpSocket>,
    last_active: std::sync::Mutex<Instant>,
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn raw_read(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn raw_write(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}
