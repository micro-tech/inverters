//! `netms-server` — local-only storage + API/UI for NETMS polls.
//!
//! Runs on the R630 on John's LAN. The ASUS collector
//! (`netms poll --forward http://<r630>:8787/api/readings`) POSTs
//! readings here over the LAN. Nothing in this binary makes an
//! outbound connection: no cloud, no telemetry, no calling China.
//! Storage is an append-only JSONL file; the UI is one embedded
//! HTML page served from the same origin.
//!
//! Usage: netms-server [--bind 0.0.0.0:8787] [--data readings.jsonl]
//!                     [--token <shared-secret>]
//! Bind defaults to 127.0.0.1:8787; pass 0.0.0.0:8787 to accept
//! the ASUS collector on the LAN. If --token (or NETMS_TOKEN) is
//! set, POSTs must carry `X-Netms-Token: <secret>`.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

const MAX_BODY: usize = 64 * 1024;
const DEFAULT_BIND: &str = "127.0.0.1:8787";

#[derive(Debug, Clone)]
struct Store {
    path: PathBuf,
    /// All readings, oldest first, raw JSON objects (validated).
    rows: Vec<String>,
}

impl Store {
    fn load(path: PathBuf) -> std::io::Result<Self> {
        let mut rows = Vec::new();
        if let Ok(file) = std::fs::File::open(&path) {
            for line in BufReader::new(file).lines() {
                let line = line?;
                let line = line.trim().to_string();
                if !line.is_empty() && parse_reading(&line).is_ok() {
                    rows.push(line);
                }
            }
        }
        Ok(Self { path, rows })
    }

    fn append(&mut self, raw: &str) -> Result<(), String> {
        parse_reading(raw)?; // validate before it touches disk
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| e.to_string())?;
        writeln!(f, "{raw}").map_err(|e| e.to_string())?;
        self.rows.push(raw.to_string());
        Ok(())
    }

    fn latest_per_inverter(&self) -> Vec<String> {
        let mut by_inv: BTreeMap<String, String> = BTreeMap::new();
        for row in &self.rows {
            if let Ok(fields) = parse_reading(row) {
                if let Some(inv) = fields.get("inverter") {
                    by_inv.insert(inv.clone(), row.clone());
                }
            }
        }
        by_inv.into_values().collect()
    }
}

/// Minimal validator/extractor for the flat reading object the
/// collector sends: string/number/null values only, must carry
/// `t` (unix secs) and `inverter` (8 hex digits). Returns the
/// fields as raw strings. Not a general JSON parser — deliberately,
/// so the server has zero dependencies.
fn parse_reading(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('{')
        .and_then(|x| x.strip_suffix('}'))
        .ok_or("reading is not a JSON object")?;
    let mut fields = BTreeMap::new();
    for part in split_top_level(inner) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key, value) = part.split_once(':').ok_or("bad field")?;
        let key = unquote(key.trim()).ok_or("bad key")?;
        let value = value.trim();
        let value = if let Some(v) = unquote(value) {
            v
        } else if value == "null" || value.parse::<f64>().is_ok() {
            value.to_string()
        } else {
            return Err(format!("unsupported value for {key}"));
        };
        fields.insert(key, value);
    }
    match fields.get("t") {
        Some(t) if t.parse::<u64>().is_ok() => {}
        _ => return Err("reading missing numeric t".into()),
    }
    match fields.get("inverter") {
        Some(inv)
            if inv.len() == 8 && inv.chars().all(|c| c.is_ascii_hexdigit()) => {}
        _ => return Err("reading missing 8-hex inverter".into()),
    }
    Ok(fields)
}

fn split_top_level(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut in_str, mut esc) = (Vec::new(), String::new(), false, false);
    for c in s.chars() {
        match c {
            _ if esc => {
                cur.push(c);
                esc = false;
            }
            '\\' if in_str => {
                cur.push(c);
                esc = true;
            }
            '"' => {
                cur.push(c);
                in_str = !in_str;
            }
            ',' if !in_str => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

fn unquote(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    Some(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
}

struct Config {
    bind: String,
    data: PathBuf,
    token: Option<String>,
}

fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut cfg = Config {
        bind: DEFAULT_BIND.into(),
        data: PathBuf::from("netms-readings.jsonl"),
        token: std::env::var("NETMS_TOKEN").ok().filter(|t| !t.is_empty()),
    };
    let mut i = 0;
    while i < args.len() {
        let value = |i: usize| -> Result<&String, String> {
            args.get(i + 1).ok_or_else(|| format!("{} needs a value", args[i]))
        };
        match args[i].as_str() {
            "--bind" => cfg.bind = value(i)?.clone(),
            "--data" => cfg.data = PathBuf::from(value(i)?),
            "--token" => cfg.token = Some(value(i)?.clone()),
            "-h" | "--help" => {
                return Err("usage: netms-server [--bind 0.0.0.0:8787] \
                            [--data readings.jsonl] [--token <secret>]"
                    .into())
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
        i += 2;
    }
    Ok(cfg)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let store = match Store::load(cfg.data.clone()) {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(e) => {
            eprintln!("loading {}: {e}", cfg.data.display());
            return ExitCode::FAILURE;
        }
    };
    let listener = match TcpListener::bind(&cfg.bind) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {}: {e}", cfg.bind);
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "netms-server listening on {} (data {}, {} readings, token {})",
        cfg.bind,
        cfg.data.display(),
        store.lock().unwrap().rows.len(),
        if cfg.token.is_some() { "on" } else { "off" }
    );
    let token = Arc::new(cfg.token);
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let (store, token) = (Arc::clone(&store), Arc::clone(&token));
                std::thread::spawn(move || handle(stream, store, token));
            }
            Err(e) => eprintln!("accept: {e}"),
        }
    }
    ExitCode::SUCCESS
}

fn handle(mut stream: TcpStream, store: Arc<Mutex<Store>>, token: Arc<Option<String>>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let mut parts = request_line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
    let (mut content_length, mut given_token) = (0usize, None::<String>);
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) if line == "\r\n" || line == "\n" => break,
            Ok(_) => {
                if let Some((k, v)) = line.split_once(':') {
                    match k.trim().to_ascii_lowercase().as_str() {
                        "content-length" => content_length = v.trim().parse().unwrap_or(0),
                        "x-netms-token" => given_token = Some(v.trim().to_string()),
                        _ => {}
                    }
                }
            }
        }
    }
    let (path_only, query) = match path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path, ""),
    };
    let (status, ctype, body) = match (method, path_only) {
        ("GET", "/") => (200, "text/html; charset=utf-8", UI_HTML.to_string()),
        ("GET", "/health") => (200, "application/json", "{\"ok\":true}".into()),
        ("GET", "/api/latest") => {
            let rows = store.lock().unwrap().latest_per_inverter();
            (200, "application/json", format!("[{}]", rows.join(",")))
        }
        ("GET", "/api/readings") => {
            let limit = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("limit="))
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(200)
                .min(5000);
            let store = store.lock().unwrap();
            let start = store.rows.len().saturating_sub(limit);
            (
                200,
                "application/json",
                format!("[{}]", store.rows[start..].join(",")),
            )
        }
        ("POST", "/api/readings") => {
            if let Some(expected) = token.as_ref() {
                if given_token.as_deref() != Some(expected.as_str()) {
                    respond(&mut stream, 401, "application/json", "{\"error\":\"bad token\"}");
                    return;
                }
            }
            if content_length == 0 || content_length > MAX_BODY {
                respond(&mut stream, 400, "application/json", "{\"error\":\"bad body size\"}");
                return;
            }
            let mut buf = vec![0u8; content_length];
            if reader.read_exact(&mut buf).is_err() {
                return;
            }
            let text = String::from_utf8_lossy(&buf);
            // Accept one object, or several JSONL lines in one POST.
            let mut stored = 0usize;
            let mut err: Option<String> = None;
            {
                let mut store = store.lock().unwrap();
                for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    match store.append(line) {
                        Ok(()) => stored += 1,
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    }
                }
            }
            match err {
                None => (
                    201,
                    "application/json",
                    format!("{{\"stored\":{stored}}}"),
                ),
                Some(e) => (
                    400,
                    "application/json",
                    format!("{{\"error\":{:?},\"stored\":{stored}}}", e),
                ),
            }
        }
        _ => (404, "application/json", "{\"error\":\"not found\"}".into()),
    };
    respond(&mut stream, status, ctype, &body);
}

fn respond(stream: &mut TcpStream, status: u16, ctype: &str, body: &str) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        _ => "Not Found",
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

const UI_HTML: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>NETMS local</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;background:#111;color:#eee}
table{border-collapse:collapse}td,th{border:1px solid #444;padding:.4rem .8rem;text-align:right}
th{background:#222}.note{color:#999}</style></head>
<body><h1>NETMS inverters (local)</h1>
<p class="note">Served by netms-server on your LAN. No cloud.</p>
<table><thead><tr><th>Inverter</th><th>W</th><th>VAC</th><th>AAC</th>
<th>VDC</th><th>ADC</th><th>kWh lifetime</th><th>track</th><th>temp raw</th><th>updated</th>
</tr></thead><tbody id="rows"></tbody></table>
<script>
async function refresh(){
  const r=await fetch('/api/latest'); const rows=await r.json();
  document.getElementById('rows').innerHTML=rows.map(x=>
   `<tr><td>${x.inverter}</td><td>${x.w}</td><td>${x.vac}</td><td>${x.aac}</td>`+
   `<td>${x.vdc}</td><td>${x.adc}</td><td>${x.kwh??'sentinel'}</td>`+
   `<td>${x.track}</td><td>${x.temp_raw}</td>`+
   `<td>${new Date(x.t*1000).toLocaleTimeString()}</td></tr>`).join('')
   || '<tr><td colspan="10">no readings yet</td></tr>';
}
refresh(); setInterval(refresh,15000);
</script></body></html>"#;

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"{"t":1797300000,"inverter":"00010203","databox":7,"w":180.0,"vac":240.0,"aac":0.75,"vdc":36.5,"adc":5.25,"kwh":1.628,"track":60.0,"b25":0,"temp_raw":45}"#;

    #[test]
    fn parse_good_reading() {
        let f = parse_reading(GOOD).unwrap();
        assert_eq!(f["inverter"], "00010203");
        assert_eq!(f["t"], "1797300000");
        // kwh null (sentinel) is accepted.
        assert!(parse_reading(&GOOD.replace("1.628", "null")).is_ok());
    }

    #[test]
    fn parse_rejects_junk() {
        assert!(parse_reading("hello").is_err());
        assert!(parse_reading("{}").is_err());
        assert!(parse_reading(r#"{"t":1,"inverter":"XYZ"}"#).is_err());
        assert!(parse_reading(r#"{"inverter":"00010203"}"#).is_err());
        assert!(parse_reading(r#"{"t":1,"inverter":"00010203","x":{"nested":1}}"#).is_err());
    }

    #[test]
    fn store_append_and_latest() {
        let path = std::env::temp_dir().join(format!("netms-test-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut store = Store::load(path.clone()).unwrap();
        store.append(GOOD).unwrap();
        store
            .append(&GOOD.replace("1797300000", "1797300300").replace("180.0", "200.0"))
            .unwrap();
        assert!(store.append("junk").is_err());
        assert_eq!(store.rows.len(), 2);
        let latest = store.latest_per_inverter();
        assert_eq!(latest.len(), 1);
        assert!(latest[0].contains("200.0"));
        // Reload from disk sees both rows.
        assert_eq!(Store::load(path.clone()).unwrap().rows.len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn args_parse() {
        let args: Vec<String> = ["--bind", "0.0.0.0:8787", "--data", "x.jsonl"]
            .iter().map(|s| s.to_string()).collect();
        let cfg = parse_args(&args).unwrap();
        assert_eq!(cfg.bind, "0.0.0.0:8787");
        assert_eq!(cfg.data, PathBuf::from("x.jsonl"));
    }
}
