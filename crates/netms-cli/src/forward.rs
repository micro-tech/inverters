//! LAN-only forwarding from the ASUS collector to netms-server on
//! the R630. Plain HTTP/1.1 over a std TcpStream — no cloud client,
//! no TLS stack, no outbound internet. IP-literal targets must be
//! private/loopback/link-local; public IPs are refused outright
//! ("no calling China"). Hostnames are taken as LAN names
//! (e.g. `bot`, `r630.local`, `192.168.1.168`).

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardTarget {
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_target(url: &str) -> Result<ForwardTarget, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("--forward must be http:// LAN URL, got {url:?}"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/api/readings".to_string()),
    };
    if authority.contains('@') {
        return Err("--forward URL must not contain credentials".into());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| format!("bad port in --forward {url:?}"))?,
        ),
        None => (authority.to_string(), 8787),
    };
    if host.is_empty() {
        return Err("--forward URL has no host".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_lan_ip(ip) {
            return Err(format!(
                "refusing --forward to public IP {ip}: LAN only, no cloud"
            ));
        }
    }
    Ok(ForwardTarget { host, port, path })
}

pub fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

/// POST one JSON reading. Returns the HTTP status code.
pub fn post_reading(
    target: &ForwardTarget,
    token: Option<&str>,
    json: &str,
    timeout: Duration,
) -> Result<u16, String> {
    let addr = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|e| format!("resolving {}: {e}", target.host))?
        .next()
        .ok_or_else(|| format!("resolving {}: no address", target.host))?;
    // Re-check the resolved address too, so a LAN name cannot be
    // pointed at a public IP behind our back.
    if !is_lan_ip(addr.ip()) {
        return Err(format!(
            "refusing --forward: {} resolves to public IP {} (LAN only)",
            target.host,
            addr.ip()
        ));
    }
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connecting to {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let token_header = token
        .map(|t| format!("X-Netms-Token: {t}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n{token_header}Connection: close\r\n\r\n{json}",
        target.path,
        target.host,
        target.port,
        json.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("sending to {addr}: {e}"))?;
    let mut response = String::new();
    stream
        .take(4096)
        .read_to_string(&mut response)
        .map_err(|e| format!("reading reply from {addr}: {e}"))?;
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("bad HTTP reply from {addr}: {response:.80?}"))?;
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("server at {addr} replied HTTP {status}"))
    }
}

/// The JSON object stored by netms-server (flat, one line).
#[allow(clippy::too_many_arguments)]
pub fn reading_json(
    t: u64,
    inverter: u32,
    databox: u16,
    w: f32,
    vac: f32,
    aac: f32,
    vdc: f32,
    adc: f32,
    kwh: Option<f32>,
    track: f32,
    b25: u8,
    temp_raw: u8,
) -> String {
    let kwh = kwh.map(|v| format!("{v:.3}")).unwrap_or_else(|| "null".into());
    format!(
        "{{\"t\":{t},\"inverter\":\"{inverter:08X}\",\"databox\":{databox},\
         \"w\":{w:.1},\"vac\":{vac:.2},\"aac\":{aac:.2},\"vdc\":{vdc:.2},\
         \"adc\":{adc:.2},\"kwh\":{kwh},\"track\":{track:.2},\
         \"b25\":{b25},\"temp_raw\":{temp_raw}}}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn target_parsing_lan_only() {
        let t = parse_target("http://192.168.1.168:8787/api/readings").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.path.as_str()), ("192.168.1.168", 8787, "/api/readings"));
        assert_eq!(parse_target("http://bot").unwrap().port, 8787);
        assert!(parse_target("http://8.8.8.8:8787/api/readings").is_err());
        assert!(parse_target("https://192.168.1.168/api/readings").is_err());
        assert!(parse_target("http://user@192.168.1.168/").is_err());
    }

    #[test]
    fn reading_json_shape() {
        let j = reading_json(1797300000, 0x10203, 7, 180.0, 240.0, 0.75, 36.5, 5.25, Some(1.628), 60.0, 0, 45);
        assert!(j.contains("\"inverter\":\"00010203\""));
        assert!(j.contains("\"kwh\":1.628"));
        let j = reading_json(1, 0x10203, 7, 0.0, 0.0, 0.0, 0.0, 0.0, None, 0.0, 0, 0);
        assert!(j.contains("\"kwh\":null"));
    }

    #[test]
    fn post_to_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            stream
                .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"stored\":1}")
                .unwrap();
            req
        });
        let target = parse_target(&format!("http://127.0.0.1:{port}/api/readings")).unwrap();
        let json = reading_json(1, 0x10203, 7, 180.0, 240.0, 0.75, 36.5, 5.25, Some(1.628), 60.0, 0, 45);
        let status = post_reading(&target, Some("sekret"), &json, Duration::from_secs(2)).unwrap();
        assert_eq!(status, 201);
        let req = server.join().unwrap();
        assert!(req.starts_with("POST /api/readings HTTP/1.1"));
        assert!(req.contains("X-Netms-Token: sekret"));
        assert!(req.contains("\"inverter\":\"00010203\""));
    }
}
