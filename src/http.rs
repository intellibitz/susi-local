// SPDX-License-Identifier: Apache-2.0
//! Minimal pure-Rust HTTP/1.1 + HTTPS client backed by `rustls` and `graviola`.
//!
//! Plain `http://` is permitted strictly for loopback addresses (`127.0.0.1`,
//! `localhost`, `::1`). Remote endpoints require TLS verified against the OS
//! trust store, redirects are never followed, cloud metadata / link-local /
//! ULA / transition-tunnel hosts are blocked, line reads are strictly bounded,
//! and responses are capped at 4 MiB.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use serde_json::Value;

pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_HEAD_LINE_BYTES: usize = 16 * 1024;
const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
const MAX_TRAILERS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body)
            .map_err(|e| format!("response body is not valid JSON: {e}"))
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_unspecified()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || v4.is_link_local() // 169.254.0.0/16 AWS/Azure/GCP IMDS
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 incl. Alibaba metadata 100.100.100.200
        || v4.is_multicast()
        || v4.is_broadcast()
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    let s = v6.segments();
    // Deprecated IPv4-compatible IPv6 ::a.b.c.d (excluding :: and ::1 loopback).
    if s[0..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() && !v6.is_unspecified() {
        let compat = Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        );
        if is_blocked_ipv4(compat) {
            return true;
        }
    }
    v6.is_unspecified()
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA incl. AWS IPv6 IMDSv2 fd00:ec2::254
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || (s[0] & 0xff00) == 0xff00 // ff00::/8 multicast
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0]) // NAT64 64:ff9b::/96
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001) // NAT64 local 64:ff9b:1::/48
        || s[0] == 0x2002 // 6to4 2002::/16
        || (s[0] == 0x2001 && s[1] == 0x0000) // Teredo 2001:0000::/32
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty()
        || clean == "metadata.google.internal"
        || clean.ends_with(".metadata.google.internal")
        || clean == "metadata.goog"
        || clean.ends_with(".metadata.goog")
        || clean == "instance-data"
    {
        return true;
    }
    let ip_candidate = clean.split('%').next().unwrap_or(&clean);
    if let Ok(ip) = ip_candidate.parse::<IpAddr>() {
        return is_blocked_ip(ip);
    }
    false
}

/// Parses an `http://` or `https://` URL, enforcing loopback-only plaintext,
/// blocking CRLF/control-character smuggling, and blocking link-local / cloud
/// metadata / ULA / transition-tunnel / unspecified hosts.
pub fn parse_url(raw: &str) -> Result<ParsedUrl, String> {
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("URL contains disallowed control characters".to_owned());
    }
    let trimmed = raw.trim();
    let (tls, rest) = if let Some(after) = trimmed.strip_prefix("https://") {
        (true, after)
    } else if let Some(after) = trimmed.strip_prefix("http://") {
        (false, after)
    } else {
        return Err("URL must begin with https:// or http:// (loopback only)".to_owned());
    };
    let (authority, target) = match rest.find(['/', '?']) {
        Some(idx) => {
            let tail = &rest[idx..];
            if tail.starts_with('?') {
                (&rest[..idx], format!("/{tail}"))
            } else {
                (&rest[..idx], tail.to_owned())
            }
        }
        None => (rest, "/".to_owned()),
    };
    if target.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#') {
        return Err(
            "URL target contains disallowed whitespace, fragment, or control characters".to_owned(),
        );
    }
    if authority.contains('@') {
        return Err("URL userinfo is not supported".to_owned());
    }
    let (host, port_str) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = bracketed.split_once(']') else {
            return Err("unclosed IPv6 literal in URL".to_owned());
        };
        let p = if tail.is_empty() {
            None
        } else if let Some(port) = tail.strip_prefix(':') {
            Some(port)
        } else {
            return Err("invalid suffix after IPv6 literal in URL".to_owned());
        };
        (ipv6.to_owned(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_owned(), Some(p))
    } else {
        (authority.to_owned(), None)
    };
    if host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#') {
        return Err("URL host is empty or invalid".to_owned());
    }
    if is_blocked_host(&host) {
        return Err(format!("refusing blocked host `{host}`"));
    }
    if !tls && !is_loopback_host(&host) {
        return Err(format!(
            "refusing plaintext http:// to non-loopback host `{host}`; use https://"
        ));
    }
    let port = match port_str {
        Some(ps) => ps
            .parse::<u16>()
            .map_err(|_| format!("invalid port `{ps}` in URL"))?,
        None if tls => 443,
        None => 80,
    };
    Ok(ParsedUrl {
        tls,
        host,
        port,
        target,
    })
}

fn connect_tcp(host: &str, port: u16, tls: bool, timeout: Duration) -> Result<TcpStream, String> {
    let addr_text = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let addrs = addr_text
        .to_socket_addrs()
        .map_err(|e| format!("failed resolving `{host}:{port}`: {e}"))?;
    let mut last_err = String::from("no address resolved");
    for addr in addrs {
        if is_blocked_ip(addr.ip()) {
            return Err(format!("refusing resolved blocked address `{}`", addr.ip()));
        }
        if !tls && !addr.ip().is_loopback() {
            return Err(format!(
                "refusing plaintext http:// to resolved non-loopback address `{}`",
                addr.ip()
            ));
        }
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                return Ok(stream);
            }
            Err(err) => {
                last_err = err.to_string();
            }
        }
    }
    Err(format!("failed connecting to `{host}:{port}`: {last_err}"))
}

fn build_tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let loaded = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(loaded.certs);
    if roots.is_empty() {
        return Err("no trusted root certificates found on this system".to_owned());
    }
    let mut cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls_graviola::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("failed initializing TLS versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    label: &str,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1);
    let n = reader
        .by_ref()
        .take(limit)
        .read_until(b'\n', &mut buf)
        .map_err(|e| format!("failed reading {label}: {e}"))?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(format!("{label} exceeds {max_bytes} byte limit"));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| format!("{label} contains invalid UTF-8"))
}

fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(size_line) = read_bounded_line(reader, MAX_CHUNK_LINE_BYTES, "HTTP chunk size")?
        else {
            return Err("unexpected EOF inside chunked response".to_owned());
        };
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid chunk length `{hex_part}`"))?;
        if chunk_len == 0 {
            let mut trailer_count = 0usize;
            while let Some(trailer) =
                read_bounded_line(reader, MAX_CHUNK_LINE_BYTES, "HTTP chunk trailer")?
            {
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
                trailer_count = trailer_count.saturating_add(1);
                if trailer_count > MAX_TRAILERS {
                    return Err("too many HTTP chunk trailers".to_owned());
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_RESPONSE_BYTES {
            return Err(format!("response exceeds {MAX_RESPONSE_BYTES} byte limit"));
        }
        let mut chunk = vec![0u8; chunk_len];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| format!("failed reading chunk payload: {e}"))?;
        out.extend_from_slice(&chunk);
        let Some(crlf) = read_bounded_line(reader, 2, "HTTP chunk terminator")? else {
            return Err("unexpected EOF after chunk payload".to_owned());
        };
        if crlf != "\r\n" && crlf != "\n" {
            return Err("malformed HTTP chunk terminator".to_owned());
        }
    }
    Ok(out)
}

fn read_bounded_to_end<R: Read>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("failed reading HTTP body: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_RESPONSE_BYTES {
            return Err(format!("response exceeds {MAX_RESPONSE_BYTES} byte limit"));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn read_response<R: Read>(stream: R) -> Result<HttpResponse, String> {
    let mut reader = BufReader::new(stream);
    let Some(status_line) =
        read_bounded_line(&mut reader, MAX_HEAD_LINE_BYTES, "HTTP status line")?
    else {
        return Err("empty HTTP response".to_owned());
    };
    let mut head_bytes = status_line.len();
    let mut parts = status_line.split_whitespace();
    let _proto = parts
        .next()
        .ok_or_else(|| "malformed HTTP status line".to_owned())?;
    let status = parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_owned())?
        .parse::<u16>()
        .map_err(|_| "invalid HTTP status code".to_owned())?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut header_count = 0usize;
    loop {
        let remaining = MAX_HEAD_BYTES.saturating_sub(head_bytes);
        if remaining == 0 {
            return Err(format!(
                "HTTP response headers exceed {MAX_HEAD_BYTES} byte limit"
            ));
        }
        let line_cap = remaining.min(MAX_HEAD_LINE_BYTES);
        let Some(line) = read_bounded_line(&mut reader, line_cap, "HTTP response header")? else {
            break;
        };
        head_bytes = head_bytes.saturating_add(line.len());
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err("too many HTTP response headers".to_owned());
        }
        if let Some((name, val)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let v = val.trim();
            if lower == "content-length" {
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| "invalid Content-Length header".to_owned())?;
                if parsed > MAX_RESPONSE_BYTES {
                    return Err(format!("response exceeds {MAX_RESPONSE_BYTES} byte limit"));
                }
                content_length = Some(parsed);
            } else if lower == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    if (300..400).contains(&status) {
        return Err(format!(
            "refusing HTTP redirect ({status}); configure the final endpoint URL directly"
        ));
    }
    let body = if status == 204 || status == 304 {
        Vec::new()
    } else if chunked {
        read_chunked(&mut reader)?
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("failed reading HTTP response body: {e}"))?;
        buf
    } else {
        read_bounded_to_end(&mut reader)?
    };
    Ok(HttpResponse { status, body })
}

fn format_request(
    method: &str,
    parsed: &ParsedUrl,
    bearer_key: Option<&str>,
    body_bytes: &[u8],
) -> Result<String, String> {
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err("invalid HTTP request method".to_owned());
    }
    if parsed.target.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || parsed.host.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("HTTP request target or host contains disallowed characters".to_owned());
    }
    let host_header = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else if (parsed.tls && parsed.port == 443) || (!parsed.tls && parsed.port == 80) {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: susi-local/{}\r\nAccept: application/json\r\nConnection: close\r\n",
        parsed.target,
        env!("CARGO_PKG_VERSION")
    );
    if let Some(raw_token) = bearer_key {
        if raw_token.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("bearer key contains disallowed control characters".to_owned());
        }
        let token = raw_token.trim();
        if !token.is_empty() {
            req.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
    }
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");
    Ok(req)
}

/// Executes an HTTP/1.1 or HTTPS JSON request without following redirects or
/// printing credentials in error messages.
pub fn request_json(
    method: &str,
    url: &str,
    bearer_key: Option<&str>,
    body: Option<&Value>,
    timeout: Duration,
) -> Result<HttpResponse, String> {
    let parsed = parse_url(url)?;
    let body_bytes = match body {
        Some(val) => {
            serde_json::to_vec(val).map_err(|e| format!("failed serializing JSON body: {e}"))?
        }
        None => Vec::new(),
    };
    let head = format_request(method, &parsed, bearer_key, &body_bytes)?;
    let tcp = connect_tcp(&parsed.host, parsed.port, parsed.tls, timeout)?;

    if parsed.tls {
        let cfg = build_tls_config()?;
        let server_name = ServerName::try_from(parsed.host.clone())
            .map_err(|_| format!("invalid TLS server name `{}`", parsed.host))?;
        let conn = rustls::ClientConnection::new(cfg, server_name)
            .map_err(|e| format!("failed starting TLS handshake: {e}"))?;
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(head.as_bytes())
            .and_then(|()| tls.write_all(&body_bytes))
            .and_then(|()| tls.flush())
            .map_err(|e| format!("failed sending HTTPS request: {e}"))?;
        read_response(tls)
    } else {
        let mut plain = tcp;
        plain
            .write_all(head.as_bytes())
            .and_then(|()| plain.write_all(&body_bytes))
            .and_then(|()| plain.flush())
            .map_err(|e| format!("failed sending HTTP request: {e}"))?;
        read_response(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::{format_request, parse_url, read_response, MAX_HEAD_LINE_BYTES};

    #[test]
    fn r67_085_rejects_crlf_smuggling_in_url_and_bearer_key() -> Result<(), String> {
        for bad_url in [
            "https://api.openai.com/v1/models\r\nX-Injected: 1",
            "https://api.openai.com/v1/models HTTP/1.1\r\nHost: evil.example",
            "https://api.openai.com/v1/models#frag",
            "http://127.0.0.1:11434/api/chat\nEvil: true",
        ] {
            if parse_url(bad_url).is_ok() {
                return Err(format!("must reject smuggled URL `{bad_url:?}`"));
            }
        }
        let ok = parse_url("https://api.openai.com/v1/chat/completions")?;
        if format_request("POST", &ok, Some("tok\r\nX-Evil: 1"), b"{}").is_ok() {
            return Err("must reject CRLF inside bearer_key".to_owned());
        }
        if format_request("POST", &ok, Some("tok\nX-Evil: 1"), b"{}").is_ok() {
            return Err("must reject LF inside bearer_key".to_owned());
        }
        let formatted = format_request("POST", &ok, Some("valid-token"), b"{}")?;
        if !formatted.contains("Authorization: Bearer valid-token\r\n") {
            return Err(format!("missing valid bearer header: {formatted}"));
        }
        Ok(())
    }

    #[test]
    fn r67_085_blocks_trailing_dot_metadata_and_ipv6_ssrf_ranges() -> Result<(), String> {
        for blocked in [
            "https://metadata.google.internal./computeMetadata/v1/",
            "https://metadata.goog./computeMetadata/v1/",
            "https://instance-data./latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.100.100.200/latest/meta-data/",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://[fc00::1]/v1",
            "https://[fe80::1]/v1",
            "https://[64:ff9b::169.254.169.254]/latest/",
            "https://[2002:a9fe:a9fe::1]/latest/",
            "https://[::ffff:169.254.169.254]/latest/",
            "https://[2001:0::1]/v1",
        ] {
            if parse_url(blocked).is_ok() {
                return Err(format!("must block SSRF URL `{blocked}`"));
            }
        }
        let _ = parse_url("http://127.0.0.1:11434/api/chat")?;
        let _ = parse_url("http://[::1]:11434/api/chat")?;
        let _ = parse_url("https://api.openai.com/v1/models")?;
        Ok(())
    }

    #[test]
    fn r67_085_rejects_oversized_newline_free_response_and_chunk_lines() -> Result<(), String> {
        let huge_status = vec![b'A'; MAX_HEAD_LINE_BYTES + 128];
        let err = match read_response(std::io::Cursor::new(huge_status)) {
            Ok(_) => return Err("oversized status line must fail".to_owned()),
            Err(e) => e,
        };
        if !err.contains("byte limit") {
            return Err(format!("expected byte limit error, got: {err}"));
        }

        let mut huge_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        huge_chunk.extend(std::iter::repeat_n(b'0', 8192));
        let err_chunk = match read_response(std::io::Cursor::new(huge_chunk)) {
            Ok(_) => return Err("oversized chunk size line must fail".to_owned()),
            Err(e) => e,
        };
        if !err_chunk.contains("byte limit") {
            return Err(format!("expected chunk byte limit error, got: {err_chunk}"));
        }
        Ok(())
    }
}
