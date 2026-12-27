//! The one HTTP request an adapter rung makes: plain `http://`, one POST.

use crate::error::{Error, Result};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

struct HttpEndpoint {
    authority: String,
    host_port: String,
    path: String,
}

fn parse_endpoint(endpoint: &str) -> Result<HttpEndpoint> {
    let rest = endpoint.strip_prefix("http://").ok_or_else(|| {
        Error::Adapter(format!(
            "only http:// endpoints are supported in this slice: {endpoint}"
        ))
    })?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::Adapter(format!(
            "invalid endpoint authority in {endpoint}"
        )));
    }
    let host_port = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Ok(HttpEndpoint {
        authority: authority.to_string(),
        host_port,
        path,
    })
}

pub fn http_post_json(
    endpoint: &str,
    body: &Value,
    timeout: Duration,
    require_loopback: bool,
) -> Result<Value> {
    let endpoint = parse_endpoint(endpoint)?;
    let address = endpoint
        .host_port
        .to_socket_addrs()
        .map_err(|error| Error::Adapter(format!("cannot resolve {}: {error}", endpoint.host_port)))?
        .next()
        .ok_or_else(|| Error::Adapter(format!("no address for {}", endpoint.host_port)))?;
    if require_loopback && !address.ip().is_loopback() {
        return Err(Error::Adapter(format!(
            "host egress requires a loopback endpoint, got {} ({})",
            endpoint.host_port, address
        )));
    }
    let timeout = timeout.max(Duration::from_millis(1));
    let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(|error| {
        Error::Adapter(format!("cannot connect to {}: {error}", endpoint.host_port))
    })?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| Error::Adapter(format!("cannot set read timeout: {error}")))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|error| Error::Adapter(format!("cannot set write timeout: {error}")))?;
    let body_bytes = serde_json::to_vec(body)?;
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.path,
        endpoint.authority,
        body_bytes.len()
    );
    stream
        .write_all(head.as_bytes())
        .map_err(|error| Error::Adapter(format!("cannot write request: {error}")))?;
    stream
        .write_all(&body_bytes)
        .map_err(|error| Error::Adapter(format!("cannot write body: {error}")))?;
    stream
        .flush()
        .map_err(|error| Error::Adapter(format!("cannot flush request: {error}")))?;
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .map_err(|error| Error::Adapter(format!("cannot read response: {error}")))?;
    let Some(header_end) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return Err(Error::Adapter(
            "adapter response has no HTTP header terminator".into(),
        ));
    };
    let head = String::from_utf8_lossy(&response[..header_end]);
    let status_line = head.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| Error::Adapter(format!("invalid HTTP status line: {status_line:?}")))?;
    let body = &response[header_end + 4..];
    if !(200..300).contains(&status) {
        let preview: String = String::from_utf8_lossy(body).chars().take(200).collect();
        return Err(Error::Adapter(format!(
            "adapter returned HTTP {status}: {preview}"
        )));
    }
    serde_json::from_slice(body)
        .map_err(|error| Error::Adapter(format!("adapter returned invalid JSON: {error}")))
}
