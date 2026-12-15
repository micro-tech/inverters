//! `netms` — read-only NETMS/DataBox tool.
//!
//! Frame inspection (hello/status/parse-*) plus live read-only
//! serial polling (ports/probe/poll) over the DataBox PL2303
//! COM port at 9600 8N1. No control commands (C1 on/off/reboot,
//! C3 power grade) are wired up anywhere; the serial transport
//! allowlist refuses them before any byte is written.

mod forward;
mod serial;

use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serial::{list_ports, open_port, pick_port, Session, DEFAULT_INTERVAL, DEFAULT_SPACING, DEFAULT_TIMEOUT};

use netms_proto::{
    command_name, follow_up, get_dataplus, hello, parse_hex, parse_status, status_query,
    to_hex, Frame,
};

const USAGE: &str = "\
netms — NETMS/DataBox monitor (read-only serial polling; no control commands)

USAGE:
    netms hello
        Print the FC hello / get-DataBox-ID frame as hex.

    netms status <inverter-id-hex> [--databox <hex>] [--area <hex>]
        Print the C0 status-query frame for an inverter as hex.
        Inverter ID is up to 8 hex digits (e.g. 00010203).
        --databox / --area are u16 hex, default 0.
        (Use the DataBox ID learned from a hello reply once serial
        transport exists; 0 is a placeholder for inspection.)

    netms dataplus [--databox <hex>]
        Print the F9 get-DataPlus-ID frame as hex.

    netms follow-up <inverter-id-hex> [--databox <hex>] [--area <hex>]
        Print the C9 follow-up frame as hex.

    netms parse-frame <hex>
        Decode a 15-byte frame (spaced or unspaced hex) and print fields.

    netms parse-status <hex>
        Decode a 27-byte C0 status reply and print fields.

    netms ports
        List serial ports (COMx on Windows), marking the PL2303
        DataBox (VID 067B / PID 2303).

    netms probe [--port COMx] [--timeout-ms <n>]
        Open the port (auto-pick PL2303 if --port omitted), send the
        FC hello, print the DataBox ID from the reply. Read-only.

    netms poll --inverter <id-hex> [--inverter <id-hex> ...]
               [--port COMx] [--databox <hex>] [--area <hex>]
               [--interval-secs <n>] [--spacing-ms <n>]
               [--timeout-ms <n>] [--count <n>] [--once] [--follow-up]
               [--forward http://<r630-lan-ip>:8787/api/readings] [--token <secret>]
        Poll inverters with C0 status queries, one line per reading.
        Learns the DataBox ID via FC hello unless --databox is given.
        Defaults: interval 300s (original SCANINTERVAL 5 min),
        spacing 500ms between inverters (SCANWAITTIME), timeout 3s.
        Runs until Ctrl-C unless --count/--once. --follow-up sends
        C9 x3 when a reply energy field is the FFFFFFFF sentinel
        (original behaviour; reply shape unvalidated, off by default
        for the first hardware run). Read-only: only FC/C0/C9 sent.
        --forward POSTs each reading as JSON to netms-server on the
        R630 over the LAN (private/loopback IPs only; public targets
        are refused). Forward failures are logged, polling continues.

Control commands (C1 on/off/reboot, C3 power grade) exist in the
netms-proto library only and are deliberately not exposed here.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}\n\n{USAGE}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        println!("{USAGE}");
        return Ok(());
    };
    match sub.as_str() {
        "hello" => {
            no_extra(rest)?;
            println!("{}", to_hex(&hello().encode()));
        }
        "status" => {
            let (inverter, databox, area) = parse_target(rest)?;
            println!("{}", to_hex(&status_query(databox, area, inverter).encode()));
        }
        "follow-up" => {
            let (inverter, databox, area) = parse_target(rest)?;
            println!("{}", to_hex(&follow_up(databox, area, inverter).encode()));
        }
        "dataplus" => {
            let databox = parse_u16_flag(rest, "--databox")?;
            println!("{}", to_hex(&get_dataplus(databox).encode()));
        }
        "ports" => {
            no_extra(rest)?;
            cmd_ports()?;
        }
        "probe" => cmd_probe(rest)?,
        "poll" => cmd_poll(rest)?,
        "parse-frame" => {
            let hex = join_hex(rest)?;
            let bytes = parse_hex(&hex).map_err(|e| e.to_string())?;
            let frame = Frame::decode(&bytes).map_err(|e| e.to_string())?;
            print_frame(&frame);
        }
        "parse-status" => {
            let hex = join_hex(rest)?;
            let bytes = parse_hex(&hex).map_err(|e| e.to_string())?;
            let s = parse_status(&bytes).map_err(|e| e.to_string())?;
            print_status(&s);
        }
        "-h" | "--help" | "help" => println!("{USAGE}"),
        other => return Err(format!("unknown subcommand {other:?}")),
    }
    Ok(())
}

fn no_extra(rest: &[String]) -> Result<(), String> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(format!("unexpected arguments: {}", rest.join(" ")))
    }
}

/// Captured hex may arrive as one arg or several spaced byte args.
fn join_hex(rest: &[String]) -> Result<String, String> {
    if rest.is_empty() {
        return Err("missing hex argument".into());
    }
    Ok(rest.join(" "))
}

fn parse_hex_u32(s: &str, what: &str) -> Result<u32, String> {
    let t = s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")).unwrap_or(s.trim());
    u32::from_str_radix(t, 16).map_err(|_| format!("{what} {s:?} is not valid hex"))
}

fn parse_hex_u16(s: &str, what: &str) -> Result<u16, String> {
    let v = parse_hex_u32(s, what)?;
    u16::try_from(v).map_err(|_| format!("{what} {s:?} does not fit in u16"))
}

/// `<inverter-id-hex> [--databox <hex>] [--area <hex>]`
fn parse_target(rest: &[String]) -> Result<(u32, u16, u16), String> {
    let Some((first, mut tail)) = rest.split_first() else {
        return Err("missing inverter-id-hex".into());
    };
    let inverter = parse_hex_u32(first, "inverter id")?;
    let (mut databox, mut area) = (0u16, 0u16);
    while let Some((flag, after)) = tail.split_first() {
        let Some((value, rest2)) = after.split_first() else {
            return Err(format!("{flag} needs a hex value"));
        };
        match flag.as_str() {
            "--databox" => databox = parse_hex_u16(value, "databox id")?,
            "--area" => area = parse_hex_u16(value, "area id")?,
            other => return Err(format!("unknown flag {other:?}")),
        }
        tail = rest2;
    }
    Ok((inverter, databox, area))
}

fn parse_u16_flag(rest: &[String], flag: &str) -> Result<u16, String> {
    match rest {
        [] => Ok(0),
        [f, v] if f == flag => parse_hex_u16(v, flag),
        _ => Err(format!("expected [{flag} <hex>]")),
    }
}

fn print_frame(f: &Frame) {
    println!("cmd:      0x{:02X} ({})", f.cmd, command_name(f.cmd).unwrap_or("unknown"));
    println!("databox:  {} (0x{:04X})", f.databox, f.databox);
    println!("area:     {} (0x{:04X})", f.area, f.area);
    println!("inverter: {:08X}", f.inverter);
    println!("value:    {} (0x{:08X})", f.value, f.value);
    println!("checksum: ok");
}

fn print_status(s: &netms_proto::StatusReply) {
    println!("databox:       {} (0x{:04X})", s.databox, s.databox);
    println!("area:          {} (0x{:04X})", s.area, s.area);
    println!("inverter:      {:08X}", s.inverter);
    match s.lifetime_kwh {
        Some(kwh) => println!("lifetime:      {kwh:.3} kWh"),
        None => println!("lifetime:      <sentinel FFFFFFFF — C9 follow-up needed>"),
    }
    println!("VDC:           {:.2} V", s.vdc);
    println!("ADC:           {:.2} A", s.adc);
    println!("VAC:           {:.2} V", s.vac);
    println!("AAC:           {:.2} A", s.aac);
    println!("power:         {:.1} W (VAC x AAC)", s.power_w());
    println!(
        "track (23-24): raw {} / scaled {:.2} (meaning unvalidated)",
        s.track_raw, s.track_scaled
    );
    println!("byte 25:       0x{:02X} (unknown/status, unvalidated)", s.unknown_25);
    println!("temp byte 26:  {} raw (scaling unvalidated)", s.temp_raw);
    println!("checksum:      ok (first 15 bytes only, as in original app)");
}

// ---------------------------------------------------------------------------
// Live read-only serial commands (ports / probe / poll)
// ---------------------------------------------------------------------------

fn cmd_ports() -> Result<(), String> {
    let ports = list_ports().map_err(|e| e.to_string())?;
    if ports.is_empty() {
        println!("no serial ports found");
        return Ok(());
    }
    for p in &ports {
        let usb = match (p.vid, p.pid) {
            (Some(v), Some(pid)) => format!(" VID {v:04X} PID {pid:04X}"),
            _ => String::new(),
        };
        let desc = [p.manufacturer.as_deref(), p.product.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        let mark = if p.is_pl2303() { "  <-- PL2303 (DataBox?)" } else { "" };
        println!("{} [{}]{usb} {desc}{mark}", p.name, p.kind);
    }
    Ok(())
}

struct LiveOpts {
    port: Option<String>,
    timeout: Duration,
}

fn open_session(opts: &LiveOpts) -> Result<Session<Box<dyn serialport::SerialPort>>, String> {
    let ports = list_ports().map_err(|e| e.to_string())?;
    // An explicitly named port is opened even if enumeration missed
    // it (Windows sometimes hides busy COM ports from enumeration).
    let name = match pick_port(&ports, opts.port.as_deref()) {
        Ok(p) => p.name.clone(),
        Err(e) => match &opts.port {
            Some(name) => name.clone(),
            None => return Err(e.to_string()),
        },
    };
    eprintln!("opening {name} at 9600 8N1");
    let port = open_port(&name, opts.timeout).map_err(|e| e.to_string())?;
    Ok(Session::new(port, opts.timeout))
}

fn parse_live_opts(rest: &[String]) -> Result<(LiveOpts, Vec<String>), String> {
    let (mut port, mut timeout) = (None, DEFAULT_TIMEOUT);
    let mut leftover = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--port" => {
                port = Some(rest.get(i + 1).ok_or("--port needs a value (e.g. COM5)")?.clone());
                i += 2;
            }
            "--timeout-ms" => {
                let v = rest.get(i + 1).ok_or("--timeout-ms needs a value")?;
                timeout = Duration::from_millis(
                    v.parse().map_err(|_| format!("--timeout-ms {v:?} is not a number"))?,
                );
                i += 2;
            }
            other => {
                leftover.push(other.to_string());
                i += 1;
            }
        }
    }
    Ok((LiveOpts { port, timeout }, leftover))
}

fn cmd_probe(rest: &[String]) -> Result<(), String> {
    let (opts, leftover) = parse_live_opts(rest)?;
    no_extra(&leftover)?;
    let mut session = open_session(&opts)?;
    let reply = session.hello().map_err(|e| e.to_string())?;
    println!("DataBox ID: {} (0x{:04X})", reply.databox, reply.databox);
    println!("reply: {}", to_hex(&reply.encode()));
    Ok(())
}

struct PollOpts {
    live: LiveOpts,
    inverters: Vec<u32>,
    databox: Option<u16>,
    area: u16,
    interval: Duration,
    spacing: Duration,
    count: Option<u64>,
    follow_up: bool,
    forward: Option<forward::ForwardTarget>,
    token: Option<String>,
}

fn parse_poll_opts(rest: &[String]) -> Result<PollOpts, String> {
    // First pass: pull --port/--timeout-ms, keep the rest in order.
    let (live, rest) = parse_live_opts(rest)?;
    let (mut inverters, mut databox, mut area) = (Vec::new(), None, 0u16);
    let (mut interval, mut spacing, mut count, mut follow_up) =
        (DEFAULT_INTERVAL, DEFAULT_SPACING, None, false);
    let (mut forward, mut token) = (None, None);
    let mut i = 0;
    while i < rest.len() {
        let flag = rest[i].as_str();
        let value = |i: usize| -> Result<&String, String> {
            rest.get(i + 1).ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag {
            "--inverter" => {
                inverters.push(parse_hex_u32(value(i)?, "inverter id")?);
                i += 2;
            }
            "--databox" => {
                databox = Some(parse_hex_u16(value(i)?, "databox id")?);
                i += 2;
            }
            "--area" => {
                area = parse_hex_u16(value(i)?, "area id")?;
                i += 2;
            }
            "--interval-secs" => {
                let v = value(i)?;
                interval = Duration::from_secs(
                    v.parse().map_err(|_| format!("--interval-secs {v:?} is not a number"))?,
                );
                i += 2;
            }
            "--spacing-ms" => {
                let v = value(i)?;
                spacing = Duration::from_millis(
                    v.parse().map_err(|_| format!("--spacing-ms {v:?} is not a number"))?,
                );
                i += 2;
            }
            "--count" => {
                let v = value(i)?;
                count = Some(
                    v.parse().map_err(|_| format!("--count {v:?} is not a number"))?,
                );
                i += 2;
            }
            "--once" => {
                count = Some(1);
                i += 1;
            }
            "--follow-up" => {
                follow_up = true;
                i += 1;
            }
            "--forward" => {
                forward = Some(forward::parse_target(value(i)?)?);
                i += 2;
            }
            "--token" => {
                token = Some(value(i)?.clone());
                i += 2;
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
    }
    if inverters.is_empty() {
        return Err("poll needs at least one --inverter <id-hex>".into());
    }
    Ok(PollOpts { live, inverters, databox, area, interval, spacing, count, follow_up, forward, token })
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn cmd_poll(rest: &[String]) -> Result<(), String> {
    let opts = parse_poll_opts(rest)?;
    let mut session = open_session(&opts.live)?;
    let databox = match opts.databox {
        Some(id) => id,
        None => {
            let reply = session.hello().map_err(|e| format!("FC hello: {e}"))?;
            eprintln!("DataBox ID: {} (0x{:04X})", reply.databox, reply.databox);
            reply.databox
        }
    };
    let mut round: u64 = 0;
    loop {
        round += 1;
        for (idx, &inverter) in opts.inverters.iter().enumerate() {
            if idx > 0 {
                std::thread::sleep(opts.spacing);
            }
            match session.status(databox, opts.area, inverter) {
                Ok(s) => {
                    let kwh = s
                        .lifetime_kwh
                        .map(|v| format!("{v:.3}"))
                        .unwrap_or_else(|| "sentinel".into());
                    println!(
                        "t={} inverter={:08X} W={:.1} VAC={:.2} AAC={:.2} VDC={:.2} ADC={:.2} kWh={} track={:.2} b25=0x{:02X} temp_raw={}",
                        unix_now(),
                        s.inverter,
                        s.power_w(),
                        s.vac,
                        s.aac,
                        s.vdc,
                        s.adc,
                        kwh,
                        s.track_scaled,
                        s.unknown_25,
                        s.temp_raw
                    );
                    if let Some(target) = &opts.forward {
                        let json = forward::reading_json(
                            unix_now(), s.inverter, s.databox, s.power_w(), s.vac,
                            s.aac, s.vdc, s.adc, s.lifetime_kwh, s.track_scaled,
                            s.unknown_25, s.temp_raw,
                        );
                        if let Err(e) = forward::post_reading(
                            target,
                            opts.token.as_deref(),
                            &json,
                            Duration::from_secs(5),
                        ) {
                            eprintln!("forward to {}:{} failed: {e}", target.host, target.port);
                        }
                    }
                    if s.needs_follow_up() && opts.follow_up {
                        for n in 1..=3 {
                            match session.follow_up(databox, opts.area, inverter) {
                                Ok(raw) => println!(
                                    "t={} inverter={:08X} C9[{n}] reply: {}",
                                    unix_now(),
                                    inverter,
                                    to_hex(&raw)
                                ),
                                Err(e) => {
                                    eprintln!("C9[{n}] for {inverter:08X}: {e}");
                                    break;
                                }
                            }
                            std::thread::sleep(opts.spacing);
                        }
                    }
                }
                Err(e) => eprintln!("t={} inverter={inverter:08X} error: {e}", unix_now()),
            }
        }
        if opts.count.is_some_and(|c| round >= c) {
            break;
        }
        std::thread::sleep(opts.interval);
    }
    Ok(())
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    #[test]
    fn poll_opts_parse() {
        let args: Vec<String> = [
            "--port", "COM5", "--inverter", "00010203", "--inverter", "AABBCCDD",
            "--once", "--interval-secs", "60",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let o = parse_poll_opts(&args).unwrap();
        assert_eq!(o.live.port.as_deref(), Some("COM5"));
        assert_eq!(o.inverters, vec![0x0001_0203, 0xAABB_CCDD]);
        assert_eq!(o.count, Some(1));
        assert_eq!(o.interval, Duration::from_secs(60));
        assert_eq!(o.spacing, DEFAULT_SPACING);
        assert!(!o.follow_up);
    }

    #[test]
    fn poll_requires_inverter() {
        let args: Vec<String> = vec!["--once".into()];
        assert!(parse_poll_opts(&args).is_err());
    }
}
