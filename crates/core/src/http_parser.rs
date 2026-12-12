//! Safe plain-HTTP inspection (no header corruption!) and ISP block-page detection.

/// Information extracted from a plain HTTP/1.x request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestInfo {
    pub host: String,
    /// Exact byte range `[start, end)` of the Host header value inside the raw buffer.
    pub host_value_range: (usize, usize),
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
];

/// Returns true if `buf` looks like a plain HTTP/1.x request (not CONNECT).
pub fn is_plain_http_request(buf: &[u8]) -> bool {
    HTTP_METHODS.iter().any(|m| buf.starts_with(m))
}

/// Locates the `Host:` header value inside a plain HTTP/1.x request without modifying it.
pub fn parse_http_host(buf: &[u8]) -> Option<HttpRequestInfo> {
    if !is_plain_http_request(buf) {
        return None;
    }

    let header_end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(buf.len());
    let headers = &buf[..header_end];

    let mut line_start = 0usize;
    while line_start < headers.len() {
        let line_end = headers[line_start..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|p| line_start + p)
            .unwrap_or(headers.len());

        let line = &headers[line_start..line_end];
        if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let mut val_start = line_start + 5;
            while val_start < line_end && (buf[val_start] == b' ' || buf[val_start] == b'\t') {
                val_start += 1;
            }
            let mut val_end = line_end;
            while val_end > val_start && (buf[val_end - 1] == b' ' || buf[val_end - 1] == b'\t') {
                val_end -= 1;
            }
            if val_end > val_start {
                if let Ok(raw_host) = std::str::from_utf8(&buf[val_start..val_end]) {
                    let host = raw_host
                        .split(':')
                        .next()
                        .unwrap_or(raw_host)
                        .to_ascii_lowercase();
                    return Some(HttpRequestInfo {
                        host,
                        host_value_range: (val_start, val_end),
                    });
                }
            }
        }

        if line_end == headers.len() {
            break;
        }
        line_start = line_end + 2;
    }

    None
}

/// Inspects an initial HTTP response from a server to detect Turkish ISP DPI block redirects
/// or injected HTML block pages (e.g. HTTP 200/302/307/403/451 from Türk Telekom, Superonline,
/// Vodafone, or BTK/TİB 5651 notices).
pub fn is_isp_block_response(resp: &[u8]) -> bool {
    if !resp.starts_with(b"HTTP/1.") {
        return false;
    }

    let sample = String::from_utf8_lossy(&resp[..resp.len().min(2048)]).to_ascii_lowercase();
    const ISP_SIGNATURES: &[&str] = &[
        "turktelekom",
        "ttnet",
        "superonline",
        "btk.gov.tr",
        "tib.gov.tr",
        "internetguvenligi",
        "guvenlinet",
        "5651",
        "engelli",
        "erisimengeli",
        "erişime engellenmiştir",
        "erisime engellenmistir",
        "mahkeme",
        "vodafone.com.tr/block",
        "blockpage",
        "access denied by",
    ];
    ISP_SIGNATURES.iter().any(|sig| sample.contains(sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_host_range_cleanly() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: example.com:80\r\nUser-Agent: test\r\n\r\n";
        let info = parse_http_host(req).expect("should parse Host header");
        assert_eq!(info.host, "example.com");
        assert_eq!(&req[info.host_value_range.0..info.host_value_range.1], b"example.com:80");
    }

    #[test]
    fn detects_turkish_isp_block_redirect() {
        let resp = b"HTTP/1.1 302 Found\r\nLocation: http://engelli.turktelekom.com.tr/block\r\n\r\n";
        assert!(is_isp_block_response(resp));

        let normal_302 = b"HTTP/1.1 302 Found\r\nLocation: https://www.example.com/login\r\n\r\n";
        assert!(!is_isp_block_response(normal_302));
    }
}
