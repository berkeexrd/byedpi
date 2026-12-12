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
