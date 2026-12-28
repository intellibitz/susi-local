// SPDX-License-Identifier: Apache-2.0
//! Minimal pure-Rust HTTP/1.1 + HTTPS client backed by `rustls` and `graviola`.
//!
//! Plain `http://` is permitted strictly for loopback addresses (`127.0.0.1`,
//! `localhost`, `::1`). Remote endpoints require TLS verified against the OS
//! trust store, redirects are never followed, cloud metadata / link-local hosts
//! are blocked, and responses are capped at 4 MiB.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use serde_json::Value;

pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADERS: usize = 128;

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

fn is_blocked_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower == "metadata.google.internal"
        || lower.ends_with(".metadata.google.internal")
        || lower == "metadata.goog"
    {
        return true;
    }
    if let Ok(ip) = lower.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_unspecified() || v4.is_link_local(),
            IpAddr::V6(v6) => {
                v6.is_unspecified()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|m| m.is_unspecified() || m.is_link_local())
            }
        };
    }
    false
}

/// Parses an `http://` or `https://` URL, enforcing loopback-only plaintext and
/// blocking link-local / cloud metadata / unspecified hosts.
pub fn parse_url(raw: &str) -> Result<ParsedUrl, String> {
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
    if host.is_empty() || host.chars().any(char::is_whitespace) {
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

fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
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
        if is_blocked_host(&addr.ip().to_string()) {
            return Err(format!("refusing resolved blocked address `{}`", addr.ip()));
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

fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("failed reading chunk size: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF inside chunked response".to_owned());
        }
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid chunk length `{hex_part}`"))?;
        if chunk_len == 0 {
            let mut trailer = String::new();
            let _ = reader.read_line(&mut trailer);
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
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf);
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
    let mut status_line = String::new();
    let first = reader
        .read_line(&mut status_line)
        .map_err(|e| format!("failed reading HTTP status line: {e}"))?;
    if first == 0 {
        return Err("empty HTTP response".to_owned());
    }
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
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("failed reading HTTP header: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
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
) -> String {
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
    if let Some(token) = bearer_key.map(str::trim).filter(|s| !s.is_empty()) {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req.push_str("\r\n");
    req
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
    let head = format_request(method, &parsed, bearer_key, &body_bytes);
    let tcp = connect_tcp(&parsed.host, parsed.port, timeout)?;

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
