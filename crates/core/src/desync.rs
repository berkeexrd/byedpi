//! RFC-safe, TCP-stream-safe DPI desynchronization writer.
//!
//! Operates ONLY on the initial client packet (TLS ClientHello or plain HTTP request).
//! Never mutates HTTP header spelling/casing and never injects corrupt TCP sequence data.

use crate::config::DesyncStrategy;
use crate::http_parser::parse_http_host;
use crate::tls::{compute_chunked_sni_splits, parse_client_hello, split_tls_records};
use socket2::SockRef;
use std::io;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::sleep;

/// Configures low-latency socket options (`TCP_NODELAY`, `SO_KEEPALIVE`) cross-platform.
pub fn tune_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);
    let _ = sock_ref.set_keepalive(true);
}

/// Sends the initial client payload (`first_packet`) over `stream` using the chosen `strategy`.
///
/// Once this function returns `Ok(())`, the caller immediately hands the stream over to
/// zero-overhead bidirectional streaming (`copy_bidirectional`) so download/upload speed
/// is completely unaffected.
pub async fn write_with_strategy(
    stream: &mut TcpStream,
    first_packet: &[u8],
    strategy: DesyncStrategy,
) -> io::Result<()> {
    tune_tcp_socket(stream);

    if first_packet.is_empty() {
        return Ok(());
    }

    match strategy {
        DesyncStrategy::Direct => {
            stream.write_all(first_packet).await?;
            stream.flush().await?;
        }
        DesyncStrategy::TlsRecordSplitSni => {
            write_tls_record_split_sni(stream, first_packet, Duration::from_millis(1)).await?;
        }
        DesyncStrategy::TlsHeadAndSniSplit => {
            write_tls_head_and_sni_split(stream, first_packet).await?;
        }
        DesyncStrategy::OobSni => {
            write_oob_sni(stream, first_packet).await?;
        }
        DesyncStrategy::TlsRecordOobSni => {
            write_tls_record_oob_sni(stream, first_packet).await?;
        }
        DesyncStrategy::TlsDualOobSni => {
            write_tls_dual_oob_sni(stream, first_packet).await?;
        }
        DesyncStrategy::TlsLegacyVerSplitSni => {
            write_tls_legacy_ver_split_sni(stream, first_packet).await?;
        }
        DesyncStrategy::OobPos1 => {
            write_oob_pos1(stream, first_packet).await?;
        }
        DesyncStrategy::TlsChunkedSni => {
            write_tls_chunked_sni(stream, first_packet).await?;
        }
        DesyncStrategy::TcpByteSplit => {
            write_tcp_byte_split(stream, first_packet).await?;
        }
        DesyncStrategy::TlsRecordPlusTcpSplit => {
            write_tls_record_plus_tcp_split(stream, first_packet).await?;
        }
        DesyncStrategy::HttpCleanSplit => {
            write_http_clean_split(stream, first_packet).await?;
        }
    }

    Ok(())
}

async fn write_tls_record_split_sni(
    stream: &mut TcpStream,
    buf: &[u8],
    pacing: Duration,
) -> io::Result<()> {
    if let Some(info) = parse_client_hello(buf) {
        let split_offset = if let Some((start, end)) = info.sni_range {
            start + (end - start) / 2
        } else {
            // Fallback: split right after the ClientHello random field if no SNI extension
            5 + (info.record_total_len.saturating_sub(5) / 2)
        };
        let records = split_tls_records(buf, &[split_offset]);
        write_chunks(stream, &records, pacing).await
    } else if let Some(http_info) = parse_http_host(buf) {
        write_http_split_at(stream, buf, http_info.host_value_range).await
    } else {
        stream.write_all(buf).await?;
        stream.flush().await
    }
}

/// Splits ClientHello into 3 RFC-compliant TLSPlaintext records:
/// [tiny 2-byte lead record] + [before SNI midpoint] + [SNI second half + rest].
/// Effective against Chrome's large (~1.8KB) ML-KEM-768 Post-Quantum ClientHello and
/// DPI appliances that inspect first-record headers or reassemble 2 records.
async fn write_tls_head_and_sni_split(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    if let Some(info) = parse_client_hello(buf) {
        let sni_mid = if let Some((start, end)) = info.sni_range {
            start + (end - start) / 2
        } else {
            5 + (info.record_total_len.saturating_sub(5) / 2)
        };
        let mut splits = vec![7usize, sni_mid];
        if let Some((start, _)) = info.sni_range {
            if start + 1 > 7 && start + 1 < sni_mid {
                splits.push(start + 1);
            }
        }
        let records = split_tls_records(buf, &splits);
        write_chunks(stream, &records, Duration::from_millis(2)).await
    } else if let Some(http_info) = parse_http_host(buf) {
        write_http_split_at(stream, buf, http_info.host_value_range).await
    } else {
        stream.write_all(buf).await?;
        stream.flush().await
    }
}

async fn write_tls_chunked_sni(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    if let Some(info) = parse_client_hello(buf) {
        let splits = compute_chunked_sni_splits(&info);
        let records = split_tls_records(buf, &splits);
        write_chunks(stream, &records, Duration::from_millis(1)).await
    } else if let Some(http_info) = parse_http_host(buf) {
        write_http_split_at(stream, buf, http_info.host_value_range).await
    } else {
        stream.write_all(buf).await?;
        stream.flush().await
    }
}

async fn write_tcp_byte_split(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    if buf.len() <= 2 {
        stream.write_all(buf).await?;
        return stream.flush().await;
    }

    let mut cuts = vec![1usize];
    if let Some(info) = parse_client_hello(buf) {
        if let Some((start, end)) = info.sni_range {
            if start + 1 < buf.len() {
                cuts.push(start + 1);
            }
            let mid = start + (end - start) / 2;
            if mid > start + 1 && mid < buf.len() {
                cuts.push(mid);
            }
        } else {
            cuts.push(buf.len() / 2);
        }
    } else if let Some(http_info) = parse_http_host(buf) {
        let (start, end) = http_info.host_value_range;
        let mid = start + (end - start) / 2;
        if mid > 1 && mid < buf.len() {
            cuts.push(mid);
        }
    } else {
        cuts.push(buf.len() / 2);
    }

    cuts.sort_unstable();
    cuts.dedup();

    let mut prev = 0usize;
    for (idx, cut) in cuts.into_iter().enumerate() {
        if cut > prev && cut < buf.len() {
            stream.write_all(&buf[prev..cut]).await?;
            stream.flush().await?;
            prev = cut;
            if idx < 3 {
                sleep(Duration::from_millis(2)).await;
            }
        }
    }
    if prev < buf.len() {
        stream.write_all(&buf[prev..]).await?;
        stream.flush().await?;
    }
    Ok(())
}

async fn write_tls_record_plus_tcp_split(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    if let Some(info) = parse_client_hello(buf) {
        let split_offset = if let Some((start, end)) = info.sni_range {
            start + (end - start) / 2
        } else {
            5 + (info.record_total_len.saturating_sub(5) / 2)
        };
        let records = split_tls_records(buf, &[split_offset]);
        if let Some((first, rest)) = records.split_first() {
            // Send byte 0 of the first TLS record in its own TCP segment, then the rest of record 1
            if first.len() > 2 {
                stream.write_all(&first[..1]).await?;
                stream.flush().await?;
                sleep(Duration::from_millis(2)).await;
                stream.write_all(&first[1..]).await?;
                stream.flush().await?;
            } else {
                stream.write_all(first).await?;
                stream.flush().await?;
            }
            for rec in rest {
                sleep(Duration::from_millis(3)).await;
                stream.write_all(rec).await?;
                stream.flush().await?;
            }
            return Ok(());
        }
    }
    write_tcp_byte_split(stream, buf).await
}

async fn write_http_clean_split(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    if let Some(info) = parse_http_host(buf) {
        write_http_split_at(stream, buf, info.host_value_range).await
    } else {
        stream.write_all(buf).await?;
        stream.flush().await
    }
}

async fn write_http_split_at(
    stream: &mut TcpStream,
    buf: &[u8],
    range: (usize, usize),
) -> io::Result<()> {
    let (start, end) = range;
    let mid = start + (end - start) / 2;
    if mid > 0 && mid < buf.len() {
        stream.write_all(&buf[..mid]).await?;
        stream.flush().await?;
        sleep(Duration::from_millis(2)).await;
        stream.write_all(&buf[mid..]).await?;
        stream.flush().await
    } else {
        stream.write_all(buf).await?;
        stream.flush().await
    }
}

async fn write_chunks(
    stream: &mut TcpStream,
    chunks: &[Vec<u8>],
    pacing: Duration,
) -> io::Result<()> {
    for (i, chunk) in chunks.iter().enumerate() {
        if i > 0 && !pacing.is_zero() {
            sleep(pacing).await;
        }
        stream.write_all(chunk).await?;
        stream.flush().await?;
    }
    Ok(())
}

// -----------------------------------------------------------------------------
// Cross-platform TCP Out-Of-Band (`MSG_OOB`) Desync — beats stateful Superonline DPI
// -----------------------------------------------------------------------------

/// Splits the ClientHello at the SNI midpoint and injects a 1-byte TCP Out-Of-Band (`MSG_OOB`)
/// urgent marker in between. Stateful DPI boxes that ignore the TCP URG pointer concatenate the
/// urgent byte into the SNI and fail to match; standard TLS servers (`SO_OOBINLINE = 0`) discard
/// the urgent byte and receive the intact ClientHello.
async fn write_oob_sni(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    let split = find_sni_or_host_split(buf, true);
    if split == 0 || split >= buf.len() {
        stream.write_all(buf).await?;
        return stream.flush().await;
    }

    // Send first half + 1 OOB byte as urgent data in its own segment, then second half
    let mut part1_with_oob = Vec::with_capacity(split + 1);
    part1_with_oob.extend_from_slice(&buf[..split]);
    part1_with_oob.push(b'a'); // Urgent byte (last byte of MSG_OOB send is the TCP URG byte)

    send_oob_chunk(stream, &part1_with_oob).await?;
    sleep(Duration::from_millis(2)).await;
    stream.write_all(&buf[split..]).await?;
    stream.flush().await
}

/// Combines RFC-compliant TLS record splitting at the SNI midpoint WITH a 1-byte TCP `MSG_OOB`
/// urgent marker on the end of TLS Record 1 (for aggressive Superonline/Huawei DPI nodes).
async fn write_tls_record_oob_sni(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    if let Some(info) = parse_client_hello(buf) {
        let split_offset = if let Some((start, end)) = info.sni_range {
            start + (end - start) / 2
        } else {
            5 + (info.record_total_len.saturating_sub(5) / 2)
        };
        let records = split_tls_records(buf, &[split_offset]);
        if let Some((first, rest)) = records.split_first() {
            let mut rec1_oob = Vec::with_capacity(first.len() + 1);
            rec1_oob.extend_from_slice(first);
            rec1_oob.push(b'a');
            send_oob_chunk(stream, &rec1_oob).await?;
            for rec in rest {
                sleep(Duration::from_millis(2)).await;
                stream.write_all(rec).await?;
                stream.flush().await?;
            }
            return Ok(());
        }
    }
    write_oob_sni(stream, buf).await
}

/// Combines a 3-part TLS record split (tiny 2-byte lead record + SNI split) WITH a 1-byte
/// TCP `MSG_OOB` urgent marker right on the SNI split boundary. Defeats DPI appliances that
/// inspect both Record #1 framing and TCP-reassembled streams (e.g. strict Superonline nodes).
async fn write_tls_dual_oob_sni(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    if let Some(info) = parse_client_hello(buf) {
        let sni_cut = if let Some((start, end)) = info.sni_range {
            if start + 1 < end {
                start + 1
            } else {
                start + (end - start) / 2
            }
        } else {
            5 + (info.record_total_len.saturating_sub(5) / 2)
        };
        let records = split_tls_records(buf, &[7, sni_cut]);
        if records.len() >= 3 {
            // Record 1: tiny 2-byte handshake header record
            stream.write_all(&records[0]).await?;
            stream.flush().await?;
            sleep(Duration::from_millis(1)).await;

            // Record 2 (ends inside SNI): append 1 TCP MSG_OOB urgent byte
            let mut rec2_oob = Vec::with_capacity(records[1].len() + 1);
            rec2_oob.extend_from_slice(&records[1]);
            rec2_oob.push(b'a');
            send_oob_chunk(stream, &rec2_oob).await?;

            // Record 3+: remaining SNI + extensions
            for rec in &records[2..] {
                sleep(Duration::from_millis(2)).await;
                stream.write_all(rec).await?;
                stream.flush().await?;
            }
            return Ok(());
        }
    }
    write_tls_record_oob_sni(stream, buf).await
}

/// Splits ClientHello into 2 RFC-compliant TLSPlaintext records right at SNI midpoint while
/// rewriting the TLSPlaintext legacy record version header to `0x03 0x00` (SSL 3.0 record header).
/// Per RFC 5246 §6.2.1 & RFC 8446 §5.1, the record-layer version is excluded from the TLS
/// handshake transcript hash and ignored by modern TLS 1.2/1.3 servers, while evading DPI
/// signatures that strictly match `16 03 01` / `16 03 03`.
async fn write_tls_legacy_ver_split_sni(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    if let Some(info) = parse_client_hello(buf) {
        let split_offset = if let Some((start, end)) = info.sni_range {
            start + (end - start) / 2
        } else {
            5 + (info.record_total_len.saturating_sub(5) / 2)
        };
        let mut records = split_tls_records(buf, &[split_offset]);
        for rec in &mut records {
            if rec.len() >= 5 && rec[0] == 0x16 && rec[1] == 0x03 {
                rec[2] = 0x00; // Legacy record version 0x03 0x00
            }
        }
        return write_chunks(stream, &records, Duration::from_millis(1)).await;
    }
    write_tls_record_split_sni(stream, buf, Duration::from_millis(1)).await
}

/// Sends byte 0 of ClientHello + 1 TCP `MSG_OOB` urgent byte (`ciadpi -o 1` equivalent),
/// then flushes the remainder of the ClientHello.
async fn write_oob_pos1(stream: &mut TcpStream, buf: &[u8]) -> io::Result<()> {
    if buf.len() <= 2 {
        stream.write_all(buf).await?;
        return stream.flush().await;
    }
    let head = [buf[0], b'a'];
    send_oob_chunk(stream, &head).await?;
    sleep(Duration::from_millis(2)).await;
    stream.write_all(&buf[1..]).await?;
    stream.flush().await
}

fn find_sni_or_host_split(buf: &[u8], prefer_start_plus_one: bool) -> usize {
    if let Some(info) = parse_client_hello(buf) {
        if let Some((start, end)) = info.sni_range {
            let target = if prefer_start_plus_one && start + 1 < end {
                start + 1
            } else {
                start + (end - start) / 2
            };
            return target;
        }
        return 5 + (info.record_total_len.saturating_sub(5) / 2);
    }
    if let Some(http_info) = parse_http_host(buf) {
        let (start, end) = http_info.host_value_range;
        return start + (end - start) / 2;
    }
    buf.len() / 2
}

/// Sends `chunk` with the OS `MSG_OOB` flag so the final byte of `chunk` is marked as TCP Urgent.
/// Uses `tokio::io::Interest::WRITABLE` cleanly without blocking the async runtime.
async fn send_oob_chunk(stream: &TcpStream, chunk: &[u8]) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < chunk.len() {
        stream.writable().await?;
        let slice = &chunk[offset..];
        let res = stream.try_io(tokio::io::Interest::WRITABLE, || raw_send_oob(stream, slice));
        match res {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "MSG_OOB send wrote 0 bytes",
                ));
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn raw_send_oob(stream: &TcpStream, data: &[u8]) -> io::Result<usize> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{send, MSG_OOB, SOCKET, SOCKET_ERROR};

    let sock = stream.as_raw_socket() as SOCKET;
    let n = unsafe { send(sock, data.as_ptr(), data.len() as i32, MSG_OOB) };
    if n == SOCKET_ERROR {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[cfg(unix)]
fn raw_send_oob(stream: &TcpStream, data: &[u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    let fd = stream.as_raw_fd();
    let n = unsafe {
        libc::send(
            fd,
            data.as_ptr() as *const libc::c_void,
            data.len(),
            libc::MSG_OOB,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}
