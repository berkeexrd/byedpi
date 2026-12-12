//! Strict RFC-compliant TLS ClientHello parser and TLSPlaintext record splitter.
//!
//! Per RFC 5246 §6.2.1 and RFC 8446 §5.1, a TLS Handshake message (including `ClientHello`)
//! may be legally fragmented across multiple `TLSPlaintext` records. Because this is 100%
//! valid TLS, CDNs and web servers reassemble it transparently without breaking CSS, JS,
//! fonts, or APIs.

/// Parsed metadata from a TLS `ClientHello` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloInfo {
    /// Legacy TLS record version bytes (e.g. `[0x03, 0x01]` for TLS 1.0 record header).
    pub record_version: [u8; 2],
    /// Total length of the first TLS record including its 5-byte header.
    pub record_total_len: usize,
    /// Extracted SNI hostname (e.g. `"discord.com"`), if present.
    pub sni: Option<String>,
    /// Exact byte range `[start, end)` of the SNI hostname inside the raw input buffer.
    pub sni_range: Option<(usize, usize)>,
}

/// Checks if `buf` starts with a TLS Handshake `ClientHello` record (`0x16 0x03 0x00..=0x04`).
pub fn is_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 6
        && buf[0] == 0x16
        && buf[1] == 0x03
        && buf[2] <= 0x04
        && buf[5] == 0x01
}

/// Checks if a server's initial response bytes look like a legitimate TLS Handshake record
/// (`ServerHello` `0x16 0x03 0x00..=0x04 ...`).
pub fn is_tls_server_hello(buf: &[u8]) -> bool {
    if buf.len() >= 6 {
        buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 && buf[5] == 0x02
    } else if buf.len() >= 3 {
        // Rare 1-5 byte first TCP chunk of a TLS Handshake record
        buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04
    } else {
        false
    }
}

/// Returns the expected total length (header + payload) of the first TLS record if `buf`
/// starts with a valid 5-byte TLS Handshake record header.
pub fn expected_tls_record_len(buf: &[u8]) -> Option<usize> {
    if buf.len() >= 5 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04 {
        let payload_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        Some(5 + payload_len)
    } else {
        None
    }
}

/// Parses a TLS `ClientHello` record and locates the exact SNI extension offset.
pub fn parse_client_hello(buf: &[u8]) -> Option<ClientHelloInfo> {
    if !is_tls_client_hello(buf) {
        return None;
    }

    let record_version = [buf[1], buf[2]];
    let record_payload_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_total_len = 5 + record_payload_len;
    if buf.len() < record_total_len || record_payload_len < 42 {
        // Still return partial info if header is valid but truncated, without SNI
        if buf.len() < 43 {
            return None;
        }
    }

    let limit = buf.len().min(record_total_len);
    // Handshake header: type(1) + length(3) starts at offset 5
    let mut pos = 5 + 4;
    // Client version (2) + Random (32)
    pos += 2 + 32;
    if pos >= limit {
        return Some(ClientHelloInfo {
            record_version,
            record_total_len: limit,
            sni: None,
            sni_range: None,
        });
    }

    // Session ID: 1-byte length + bytes
    let session_id_len = buf[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > limit {
        return Some(ClientHelloInfo {
            record_version,
            record_total_len: limit,
            sni: None,
            sni_range: None,
        });
    }

    // Cipher Suites: 2-byte length + bytes
    let cipher_suites_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if pos + 1 > limit {
        return Some(ClientHelloInfo {
            record_version,
            record_total_len: limit,
            sni: None,
            sni_range: None,
        });
    }

    // Compression Methods: 1-byte length + bytes
    let comp_methods_len = buf[pos] as usize;
    pos += 1 + comp_methods_len;
    if pos + 2 > limit {
        return Some(ClientHelloInfo {
            record_version,
            record_total_len: limit,
            sni: None,
            sni_range: None,
        });
    }

    // Extensions total length (2 bytes)
    let extensions_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let extensions_end = (pos + extensions_len).min(limit);

    let mut sni: Option<String> = None;
    let mut sni_range: Option<(usize, usize)> = None;

    while pos + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > extensions_end {
            break;
        }

        // Extension 0x0000 = server_name (SNI)
        if ext_type == 0x0000 && ext_len >= 5 {
            let mut sni_pos = pos;
            let list_len = u16::from_be_bytes([buf[sni_pos], buf[sni_pos + 1]]) as usize;
            sni_pos += 2;
            let list_end = (sni_pos + list_len).min(pos + ext_len);

            while sni_pos + 3 <= list_end {
                let name_type = buf[sni_pos];
                let name_len = u16::from_be_bytes([buf[sni_pos + 1], buf[sni_pos + 2]]) as usize;
                sni_pos += 3;
                if sni_pos + name_len > list_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 {
                    if let Ok(hostname) = std::str::from_utf8(&buf[sni_pos..sni_pos + name_len]) {
                        sni = Some(hostname.to_ascii_lowercase());
                        sni_range = Some((sni_pos, sni_pos + name_len));
                        break;
                    }
                }
                sni_pos += name_len;
            }
            break;
        }

        pos += ext_len;
    }

    Some(ClientHelloInfo {
        record_version,
        record_total_len: limit,
        sni,
        sni_range,
    })
}

/// Splits the first TLS record in `buf` into multiple valid `TLSPlaintext` records at the
/// given buffer byte offsets (offsets are relative to the start of `buf`, i.e., `> 5` and
/// `< record_total_len`). Any trailing bytes after the first TLS record are appended as a
/// final untouched chunk.
///
/// Returns a `Vec<Vec<u8>>` where each element is an independent, RFC-valid TLS record
/// ready to be written and flushed separately over TCP.
pub fn split_tls_records(buf: &[u8], split_offsets: &[usize]) -> Vec<Vec<u8>> {
    if buf.len() < 6 || buf[0] != 0x16 {
        return vec![buf.to_vec()];
    }

    let ver_hi = buf[1];
    let ver_lo = buf[2];
    let payload_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_end = 5 + payload_len;
    if buf.len() < record_end || payload_len < 2 {
        // Record is incomplete in this buffer; fall back to untouched buffer.
        return vec![buf.to_vec()];
    }

    let payload = &buf[5..record_end];

    // Convert buffer offsets to sorted, deduplicated payload-relative split points in (0, payload_len).
    let mut payload_splits: Vec<usize> = split_offsets
        .iter()
        .filter_map(|&off| {
            if off > 5 && off < record_end {
                Some(off - 5)
            } else {
                None
            }
        })
        .collect();
    payload_splits.sort_unstable();
    payload_splits.dedup();

    if payload_splits.is_empty() {
        return vec![buf.to_vec()];
    }

    let mut records = Vec::with_capacity(payload_splits.len() + 2);
    let mut prev = 0usize;

    for cut in payload_splits {
        if cut > prev {
            records.push(wrap_tls_record(ver_hi, ver_lo, &payload[prev..cut]));
            prev = cut;
        }
    }
    if prev < payload.len() {
        records.push(wrap_tls_record(ver_hi, ver_lo, &payload[prev..]));
    }

    // Preserve any trailing TLS records (e.g. early data) intact.
    if record_end < buf.len() {
        records.push(buf[record_end..].to_vec());
    }

    records
}

#[inline]
fn wrap_tls_record(ver_hi: u8, ver_lo: u8, chunk: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + chunk.len());
    out.push(0x16); // ContentType::Handshake
    out.push(ver_hi);
    out.push(ver_lo);
    let len = chunk.len() as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk);
    out
}

/// Computes split points right through the SNI hostname for `TlsChunkedSni`.
/// Cuts the SNI into ~2-byte fragments so stateful DPIs cannot match the hostname
/// inside any single TLS record.
pub fn compute_chunked_sni_splits(info: &ClientHelloInfo) -> Vec<usize> {
    if let Some((start, end)) = info.sni_range {
        let len = end.saturating_sub(start);
        if len >= 4 {
            let mut cuts = Vec::new();
            // Cut right after SNI start + 1, then every 2 bytes up to max 5 cuts
            let step = (len / 4).clamp(2, 4);
            let mut p = start + 1;
            while p < end && cuts.len() < 5 {
                cuts.push(p);
                p += step;
            }
            if !cuts.is_empty() {
                return cuts;
            }
        }
    }
    // Fallback if no SNI found: split at header + middle of record
    let mid = 5 + (info.record_total_len.saturating_sub(5)) / 2;
    vec![7.min(mid), mid]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid TLS 1.2/1.3 ClientHello with a given SNI hostname.
    pub fn build_test_client_hello(sni: &str) -> Vec<u8> {
        let mut body = Vec::new();
        // Client version TLS 1.2
        body.extend_from_slice(&[0x03, 0x03]);
        // 32-byte random
        body.extend_from_slice(&[0xAA; 32]);
        // Session ID len = 0
        body.push(0x00);
        // Cipher suites: 1 suite (TLS_AES_128_GCM_SHA256)
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        // Compression methods: 1 (null)
        body.extend_from_slice(&[0x01, 0x00]);

        // Build SNI extension
        let name_bytes = sni.as_bytes();
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + name_bytes.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00); // host_name
        sni_ext_data.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(name_bytes);

        let mut extensions = Vec::new();
        // SNI ext type 0x0000
        extensions.extend_from_slice(&[0x00, 0x00]);
        extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_data);

        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        // Handshake header
        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let hlen = body.len();
        handshake.push(((hlen >> 16) & 0xff) as u8);
        handshake.push(((hlen >> 8) & 0xff) as u8);
        handshake.push((hlen & 0xff) as u8);
        handshake.extend_from_slice(&body);

        // TLS record header
        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn parses_sni_and_splits_losslessly() {
        let ch = build_test_client_hello("discord.com");
        let info = parse_client_hello(&ch).expect("should parse valid ClientHello");
        assert_eq!(info.sni.as_deref(), Some("discord.com"));
        let (start, end) = info.sni_range.expect("sni_range present");
        assert_eq!(&ch[start..end], b"discord.com");

        let mid = start + (end - start) / 2;
        let records = split_tls_records(&ch, &[mid]);
        assert_eq!(records.len(), 2);

        // Reassembling the payloads of the split records must reproduce the exact original handshake!
        let mut reassembled = Vec::new();
        for rec in &records {
            assert_eq!(rec[0], 0x16);
            assert_eq!(&rec[1..3], &[0x03, 0x01]);
            let rlen = u16::from_be_bytes([rec[3], rec[4]]) as usize;
            assert_eq!(rlen, rec.len() - 5);
            reassembled.extend_from_slice(&rec[5..]);
            // Neither single record should contain the full "discord.com" SNI string!
            assert!(
                !rec.windows(b"discord.com".len()).any(|w| w == b"discord.com"),
                "SNI should be split across records"
            );
        }
        assert_eq!(reassembled, &ch[5..]);
    }

    #[test]
    fn chunked_sni_splits_cleanly() {
        let ch = build_test_client_hello("gateway.discord.gg");
        let info = parse_client_hello(&ch).unwrap();
        let splits = compute_chunked_sni_splits(&info);
        let records = split_tls_records(&ch, &splits);
        assert!(records.len() >= 4);

        let mut reassembled = Vec::new();
        for rec in &records {
            let rlen = u16::from_be_bytes([rec[3], rec[4]]) as usize;
            assert_eq!(rlen, rec.len() - 5);
            reassembled.extend_from_slice(&rec[5..]);
        }
        assert_eq!(reassembled, &ch[5..]);
    }
}
