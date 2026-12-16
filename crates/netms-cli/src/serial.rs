//! Read-only serial transport for the DataBox24G (PL2303, 9600 8N1).
//!
//! Safety: [`Session::send_frame`] has an allowlist — only the FC
//! hello (all-zero fields), C0 status query, and C9 follow-up can be
//! transmitted. Control commands (C1 on/off/reboot, C3 power grade)
//! and set-ID variants (FC/F9 with a nonzero ID) are rejected before
//! any byte is written. There is no CLI path that builds them.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use netms_proto::{
    cmd, follow_up, hello, is_control_command, parse_status, status_query, Frame, StatusReply,
    FRAME_LEN, HEADER, STATUS_LEN,
};

pub const BAUD: u32 = 9600;
pub const PL2303_VID: u16 = 0x067B;
pub const PL2303_PID: u16 = 0x2303;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(3000);
/// Original app SCANWAITTIME.
pub const DEFAULT_SPACING: Duration = Duration::from_millis(500);
/// Original app SCANINTERVAL default (minutes -> seconds).
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(300);

#[derive(Debug)]
pub enum SerialError {
    Io(io::Error),
    Timeout { waited: Duration },
    Proto(netms_proto::Error),
    RefusedControl(u8),
    NoPort(String),
}

impl std::fmt::Display for SerialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SerialError::Io(e) => write!(f, "serial I/O: {e}"),
            SerialError::Timeout { waited } => {
                write!(f, "no reply within {:.1}s", waited.as_secs_f64())
            }
            SerialError::Proto(e) => write!(f, "protocol: {e}"),
            SerialError::RefusedControl(c) => {
                write!(f, "refusing to send control/config command 0x{c:02X} (read-only)")
            }
            SerialError::NoPort(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SerialError {}
impl From<io::Error> for SerialError {
    fn from(e: io::Error) -> Self {
        SerialError::Io(e)
    }
}
impl From<netms_proto::Error> for SerialError {
    fn from(e: netms_proto::Error) -> Self {
        SerialError::Proto(e)
    }
}

pub type Result<T> = std::result::Result<T, SerialError>;

/// The only frames this transport will ever transmit.
pub fn is_allowed_outgoing(frame: &Frame) -> bool {
    if is_control_command(frame.cmd) {
        return false;
    }
    match frame.cmd {
        // FC hello only: all-zero fields. A nonzero databox/value
        // would be a set-ID (config change), so refuse it.
        cmd::GET_SET_BOX_ID => {
            frame.databox == 0 && frame.area == 0 && frame.inverter == 0 && frame.value == 0
        }
        cmd::STATUS | cmd::FOLLOW_UP => frame.value == 0,
        _ => false,
    }
}

/// One listed serial port, flattened for display / auto-detect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInfo {
    pub name: String,
    pub kind: String,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial_number: Option<String>,
}

impl PortInfo {
    pub fn is_pl2303(&self) -> bool {
        self.vid == Some(PL2303_VID) && matches!(self.pid, Some(PL2303_PID) | Some(0x2304))
    }
}

pub fn list_ports() -> Result<Vec<PortInfo>> {
    let ports = serialport::available_ports()
        .map_err(|e| SerialError::NoPort(format!("listing serial ports: {e}")))?;
    Ok(ports
        .into_iter()
        .map(|p| match p.port_type {
            serialport::SerialPortType::UsbPort(usb) => PortInfo {
                name: p.port_name,
                kind: "USB".into(),
                vid: Some(usb.vid),
                pid: Some(usb.pid),
                manufacturer: usb.manufacturer,
                product: usb.product,
                serial_number: usb.serial_number,
            },
            serialport::SerialPortType::PciPort => PortInfo {
                name: p.port_name,
                kind: "PCI".into(),
                vid: None,
                pid: None,
                manufacturer: None,
                product: None,
                serial_number: None,
            },
            serialport::SerialPortType::BluetoothPort => PortInfo {
                name: p.port_name,
                kind: "Bluetooth".into(),
                vid: None,
                pid: None,
                manufacturer: None,
                product: None,
                serial_number: None,
            },
            serialport::SerialPortType::Unknown => PortInfo {
                name: p.port_name,
                kind: "unknown".into(),
                vid: None,
                pid: None,
                manufacturer: None,
                product: None,
                serial_number: None,
            },
        })
        .collect())
}

/// Pick a port: explicit name wins; else the sole PL2303; else the
/// sole port of any kind; else an error naming what was found.
pub fn pick_port<'a>(ports: &'a [PortInfo], requested: Option<&str>) -> Result<&'a PortInfo> {
    if let Some(name) = requested {
        return ports
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                SerialError::NoPort(format!(
                    "port {name} not found (have: {})",
                    names(ports)
                ))
            });
    }
    let pl: Vec<_> = ports.iter().filter(|p| p.is_pl2303()).collect();
    if pl.len() == 1 {
        return Ok(pl[0]);
    }
    if ports.len() == 1 {
        return Ok(&ports[0]);
    }
    Err(SerialError::NoPort(format!(
        "cannot auto-pick a port ({} PL2303, {} total: {}); pass --port COMx",
        pl.len(),
        ports.len(),
        names(ports)
    )))
}

fn names(ports: &[PortInfo]) -> String {
    if ports.is_empty() {
        "none".into()
    } else {
        ports.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ")
    }
}

/// Open a real serial port at 9600 8N1, no flow control.
pub fn open_port(name: &str, timeout: Duration) -> Result<Box<dyn serialport::SerialPort>> {
    let mut port = serialport::new(name, BAUD)
        .data_bits(serialport::DataBits::Eight)
        .parity(serialport::Parity::None)
        .stop_bits(serialport::StopBits::One)
        .flow_control(serialport::FlowControl::None)
        // Short read timeout; Session enforces the overall deadline.
        .timeout(Duration::from_millis(200))
        .open()
        .map_err(|e| SerialError::NoPort(format!("opening {name}: {e}")))?;
    let _ = timeout; // overall deadline lives in Session
    // Drop DTR/RTS assertions some PL2303 adapters toggle on open;
    // harmless if unsupported.
    let _ = port.write_data_terminal_ready(false);
    let _ = port.write_request_to_send(false);
    let _ = port.clear(serialport::ClearBuffer::All);
    Ok(port)
}

/// A read-only session over any byte stream (real port or test mock).
pub struct Session<T: Read + Write> {
    io: T,
    timeout: Duration,
    buf: Vec<u8>,
}

impl<T: Read + Write> Session<T> {
    pub fn new(io: T, timeout: Duration) -> Self {
        Self { io, timeout, buf: Vec::new() }
    }

    pub fn send_frame(&mut self, frame: &Frame) -> Result<()> {
        if !is_allowed_outgoing(frame) {
            return Err(SerialError::RefusedControl(frame.cmd));
        }
        self.io.write_all(&frame.encode())?;
        self.io.flush()?;
        Ok(())
    }

    /// FC hello: returns the DataBox ID from the reply.
    pub fn hello(&mut self) -> Result<Frame> {
        self.send_frame(&hello())?;
        let raw = self.read_reply(cmd::GET_SET_BOX_ID)?;
        Ok(Frame::decode(&raw)?)
    }

    /// C0 status query for one inverter.
    pub fn status(&mut self, databox: u16, area: u16, inverter: u32) -> Result<StatusReply> {
        self.send_frame(&status_query(databox, area, inverter))?;
        let raw = self.read_reply(cmd::STATUS)?;
        if raw.len() != STATUS_LEN {
            return Err(netms_proto::Error::BadLength {
                expected: STATUS_LEN,
                got: raw.len(),
            }
            .into());
        }
        Ok(parse_status(&raw)?)
    }

    /// C9 follow-up (read-only query the original sends x3 when the
    /// C0 energy field is the FFFFFFFF sentinel). Returns the raw
    /// reply bytes; reply shape is not yet hardware-validated.
    pub fn follow_up(&mut self, databox: u16, area: u16, inverter: u32) -> Result<Vec<u8>> {
        self.send_frame(&follow_up(databox, area, inverter))?;
        self.read_reply(cmd::FOLLOW_UP)
    }

    /// Read one reply frame for `expected_cmd`, resynchronising past
    /// garbage bytes. C0 replies are 27 bytes, everything else 15.
    /// A candidate with a bad checksum is skipped byte-by-byte, so a
    /// stray 0x43 in noise cannot wedge the reader.
    pub fn read_reply(&mut self, expected_cmd: u8) -> Result<Vec<u8>> {
        let deadline = Instant::now() + self.timeout;
        loop {
            if let Some(frame) = self.try_extract(expected_cmd) {
                return Ok(frame);
            }
            if Instant::now() >= deadline {
                return Err(SerialError::Timeout { waited: self.timeout });
            }
            let mut chunk = [0u8; 64];
            match self.io.read(&mut chunk) {
                Ok(0) => std::thread::sleep(Duration::from_millis(10)),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn try_extract(&mut self, expected_cmd: u8) -> Option<Vec<u8>> {
        loop {
            // Resync to header.
            let pos = self.buf.iter().position(|&b| b == HEADER)?;
            if pos > 0 {
                self.buf.drain(..pos);
            }
            if self.buf.len() < 2 {
                return None;
            }
            let cmd_byte = self.buf[1];
            let want = if cmd_byte == cmd::STATUS { STATUS_LEN } else { FRAME_LEN };
            if self.buf.len() < want {
                return None;
            }
            let candidate: Vec<u8> = self.buf[..want].to_vec();
            let checksum_ok =
                netms_proto::checksum(&candidate[..14]) == candidate[14];
            if cmd_byte != expected_cmd || !checksum_ok {
                // Not our reply (echo, noise, stale frame): drop the
                // header byte and rescan.
                self.buf.drain(..1);
                continue;
            }
            self.buf.drain(..want);
            return Some(candidate);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netms_proto::{power_on, set_box_id, set_power_grade, to_hex};
    use std::collections::VecDeque;

    /// Scripted in-memory stream: reads pop queued chunks (empty
    /// queue = timeout error), writes are captured.
    struct Mock {
        incoming: VecDeque<Vec<u8>>,
        written: Vec<u8>,
    }
    impl Mock {
        fn new(chunks: Vec<Vec<u8>>) -> Self {
            Self { incoming: chunks.into(), written: Vec::new() }
        }
    }
    impl Read for Mock {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            match self.incoming.pop_front() {
                Some(chunk) => {
                    let n = chunk.len().min(out.len());
                    out[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.incoming.push_front(chunk[n..].to_vec());
                    }
                    Ok(n)
                }
                None => Err(io::Error::from(io::ErrorKind::TimedOut)),
            }
        }
    }
    impl Write for Mock {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn status_reply_bytes() -> Vec<u8> {
        let mut b = vec![0u8; STATUS_LEN];
        b[0] = HEADER;
        b[1] = cmd::STATUS;
        b[2..4].copy_from_slice(&7u16.to_be_bytes());
        b[6..10].copy_from_slice(&0x0001_0203u32.to_be_bytes());
        b[10..14].copy_from_slice(&[0x3F, 0xD0, 0x6B, 0x00]); // 1.628 kWh
        b[14] = netms_proto::checksum(&b[..14]);
        b[15..17].copy_from_slice(&3650u16.to_be_bytes());
        b[17..19].copy_from_slice(&525u16.to_be_bytes());
        b[19..21].copy_from_slice(&24000u16.to_be_bytes());
        b[21..23].copy_from_slice(&75u16.to_be_bytes());
        b[23..25].copy_from_slice(&6000u16.to_be_bytes());
        b[26] = 45;
        b
    }

    fn hello_reply(databox: u16) -> Vec<u8> {
        Frame::new(cmd::GET_SET_BOX_ID, databox, 0, 0, 0).encode().to_vec()
    }

    #[test]
    fn allowlist_refuses_controls_and_set_id() {
        assert!(is_allowed_outgoing(&hello()));
        assert!(is_allowed_outgoing(&status_query(7, 0, 0x10203)));
        assert!(is_allowed_outgoing(&follow_up(7, 0, 0x10203)));
        assert!(!is_allowed_outgoing(&power_on(7, 0, 0x10203)));
        assert!(!is_allowed_outgoing(&set_power_grade(7, 0, 0x10203, 50)));
        assert!(!is_allowed_outgoing(&set_box_id(9)));
        // And the session refuses before writing any byte.
        let mut s = Session::new(Mock::new(vec![]), Duration::from_millis(50));
        assert!(matches!(
            s.send_frame(&power_on(7, 0, 1)),
            Err(SerialError::RefusedControl(0xC1))
        ));
        assert!(s.io.written.is_empty());
    }

    #[test]
    fn hello_roundtrip_split_reads() {
        let reply = hello_reply(0x1234);
        let mock = Mock::new(vec![reply[..5].to_vec(), reply[5..].to_vec()]);
        let mut s = Session::new(mock, Duration::from_secs(1));
        let f = s.hello().unwrap();
        assert_eq!(f.databox, 0x1234);
        assert_eq!(
            to_hex(&s.io.written),
            "43 FC 00 00 00 00 00 00 00 00 00 00 00 00 3F"
        );
    }

    #[test]
    fn status_roundtrip_with_garbage_prefix() {
        let mut wire = vec![0x00, 0xFF, 0x43, 0x99]; // noise incl. stray header
        wire.extend(status_reply_bytes());
        let mut s = Session::new(Mock::new(vec![wire]), Duration::from_secs(1));
        let st = s.status(7, 0, 0x0001_0203).unwrap();
        assert_eq!(st.databox, 7);
        assert_eq!(st.inverter, 0x0001_0203);
        assert_eq!(st.power_w(), 180.0);
        assert!((st.lifetime_kwh.unwrap() - 1.628).abs() < 0.001);
    }

    #[test]
    fn bad_checksum_frame_skipped_then_good() {
        let mut bad = status_reply_bytes();
        bad[10] ^= 0xFF; // breaks first-15 checksum
        let mut wire = bad;
        wire.extend(status_reply_bytes());
        let mut s = Session::new(Mock::new(vec![wire]), Duration::from_secs(1));
        let st = s.status(7, 0, 0x0001_0203).unwrap();
        assert_eq!(st.vac, 240.0);
    }

    #[test]
    fn timeout_when_silent() {
        let mut s = Session::new(Mock::new(vec![]), Duration::from_millis(60));
        assert!(matches!(s.hello(), Err(SerialError::Timeout { .. })));
    }

    #[test]
    fn pick_port_rules() {
        let pl = PortInfo {
            name: "COM5".into(),
            kind: "USB".into(),
            vid: Some(PL2303_VID),
            pid: Some(PL2303_PID),
            manufacturer: Some("Prolific".into()),
            product: None,
            serial_number: None,
        };
        let other = PortInfo { name: "COM1".into(), vid: None, pid: None, ..pl.clone() };
        let ports = vec![other.clone(), pl.clone()];
        assert_eq!(pick_port(&ports, None).unwrap().name, "COM5");
        assert_eq!(pick_port(&ports, Some("com1")).unwrap().name, "COM1");
        assert!(pick_port(&ports, Some("COM9")).is_err());
        assert!(pick_port(&[], None).is_err());
        assert_eq!(pick_port(&[other], None).unwrap().name, "COM1");
    }
}
