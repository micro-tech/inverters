//! NETMS / DataBox24G wire protocol.
//!
//! Reverse-engineered from NETMS6.2 (see `netms-analysis/REPORT.md`).
//! Nothing here talks to hardware; this crate only encodes and decodes
//! bytes. Serial transport (9600 8N1 over the DataBox's PL2303
//! USB-serial chip, VID 067B / PID 2303) is a later step.
//!
//! # 15-byte frame
//!
//! ```text
//! offset  field
//! 0       header, always 0x43
//! 1       command (see [`cmd`])
//! 2..4    DataBox ID, u16 big-endian
//! 4..6    Area / DataPlus ID, u16 big-endian (0 = none)
//! 6..10   Inverter ID, u32 big-endian (8 hex digits)
//! 10..14  Value, u32 big-endian
//! 14      checksum: sum of bytes 0..14, mod 256
//! ```
//!
//! # C0 status reply (27 bytes)
//!
//! ```text
//! offset  field
//! 0       header 0x43
//! 1       command (C0)
//! 2..4    DataBox ID, u16 BE
//! 4..6    Area / DataPlus ID, u16 BE
//! 6..10   Inverter ID, u32 BE
//! 10..14  lifetime energy, IEEE-754 float32 BE, kWh
//!         (0xFFFFFFFF = sentinel; original app then sends C9 follow-ups)
//! 14      checksum over bytes 0..14 — see note below
//! 15..17  VDC, u16 BE / 100
//! 17..19  ADC, u16 BE / 100
//! 19..21  VAC, u16 BE / 100
//! 21..23  AAC, u16 BE / 100
//! 23..25  power-track / frequency field, u16 BE / 100 (meaning unvalidated)
//! 25      unknown / status byte (unvalidated)
//! 26      temperature, raw byte (scaling unvalidated)
//! ```
//!
//! Power in watts is computed as `VAC * AAC`, as the original app does.
//!
//! ## Checksum quirk
//!
//! The original app validates the checksum **only over the first 15
//! bytes** of the 27-byte status reply. Bytes 15..27 (all the
//! electrical readings) are not covered by any checksum. This crate
//! reproduces that behavior by default ([`parse_status`]) rather than
//! silently inventing a stricter scheme that real hardware would fail.
//! [`parse_status_unchecked`] skips even that check, for inspecting
//! captured frames that may be truncated or corrupted.

use std::fmt;

/// Frame header byte.
pub const HEADER: u8 = 0x43;
/// Length of a normal command/reply frame.
pub const FRAME_LEN: usize = 15;
/// Length of a C0 status reply.
pub const STATUS_LEN: usize = 27;
/// Energy-field sentinel meaning "no reading; send C9 follow-ups".
pub const ENERGY_SENTINEL: u32 = 0xFFFF_FFFF;

/// Command codes seen in NETMS6.2.
pub mod cmd {
    /// Get/set DataBox ID. Value 0 = get ("hello"); reply carries the ID.
    pub const GET_SET_BOX_ID: u8 = 0xFC;
    /// Get/set DataPlus (area relay) ID.
    pub const GET_SET_DATAPLUS: u8 = 0xF9;
    /// Inverter status query. Reply is 27 bytes ([`crate::StatusReply`]).
    pub const STATUS: u8 = 0xC0;
    /// CONTROL: on/off/reboot. Value 1 = on, 2 = off, anything else = reboot.
    pub const POWER_CONTROL: u8 = 0xC1;
    /// CONTROL: set power grade. Value = grade (valid range unvalidated).
    pub const SET_POWER_GRADE: u8 = 0xC3;
    /// Follow-up query, sent (x3 by the original) when a C0 reply's
    /// energy field is `0xFFFFFFFF`.
    pub const FOLLOW_UP: u8 = 0xC9;
}

/// Human-readable name for a command code, if known.
pub fn command_name(cmd: u8) -> Option<&'static str> {
    Some(match cmd {
        cmd::GET_SET_BOX_ID => "FC get/set DataBox ID",
        cmd::GET_SET_DATAPLUS => "F9 get/set DataPlus ID",
        cmd::STATUS => "C0 status query",
        cmd::POWER_CONTROL => "C1 on/off/reboot (CONTROL)",
        cmd::SET_POWER_GRADE => "C3 set power grade (CONTROL)",
        cmd::FOLLOW_UP => "C9 follow-up query",
        _ => return None,
    })
}

/// True for commands that change inverter/box state. The CLI does not
/// expose these; they exist in the library for later, gated use.
pub fn is_control_command(cmd: u8) -> bool {
    matches!(cmd, cmd::POWER_CONTROL | cmd::SET_POWER_GRADE)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    BadLength { expected: usize, got: usize },
    BadHeader(u8),
    BadChecksum { expected: u8, got: u8 },
    BadHex(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadLength { expected, got } => {
                write!(f, "bad length: expected {expected} bytes, got {got}")
            }
            Error::BadHeader(b) => write!(f, "bad header: expected 0x43, got 0x{b:02X}"),
            Error::BadChecksum { expected, got } => {
                write!(f, "bad checksum: expected 0x{expected:02X}, got 0x{got:02X}")
            }
            Error::BadHex(s) => write!(f, "bad hex: {s}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Checksum: sum of `bytes` mod 256.
pub fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

/// A decoded 15-byte frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    pub cmd: u8,
    pub databox: u16,
    pub area: u16,
    pub inverter: u32,
    pub value: u32,
}

impl Frame {
    pub fn new(cmd: u8, databox: u16, area: u16, inverter: u32, value: u32) -> Self {
        Self { cmd, databox, area, inverter, value }
    }

    /// Encode to the 15-byte wire form, checksum included.
    pub fn encode(&self) -> [u8; FRAME_LEN] {
        let mut b = [0u8; FRAME_LEN];
        b[0] = HEADER;
        b[1] = self.cmd;
        b[2..4].copy_from_slice(&self.databox.to_be_bytes());
        b[4..6].copy_from_slice(&self.area.to_be_bytes());
        b[6..10].copy_from_slice(&self.inverter.to_be_bytes());
        b[10..14].copy_from_slice(&self.value.to_be_bytes());
        b[14] = checksum(&b[..14]);
        b
    }

    /// Decode a 15-byte frame, validating length, header, and checksum.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != FRAME_LEN {
            return Err(Error::BadLength { expected: FRAME_LEN, got: bytes.len() });
        }
        if bytes[0] != HEADER {
            return Err(Error::BadHeader(bytes[0]));
        }
        let expected = checksum(&bytes[..14]);
        if bytes[14] != expected {
            return Err(Error::BadChecksum { expected, got: bytes[14] });
        }
        Ok(Self::decode_unchecked(bytes))
    }

    /// Decode without validating header/checksum. Caller guarantees
    /// `bytes.len() == 15`. For inspecting captures only.
    pub fn decode_unchecked(bytes: &[u8]) -> Self {
        debug_assert_eq!(bytes.len(), FRAME_LEN);
        Self {
            cmd: bytes[1],
            databox: u16::from_be_bytes([bytes[2], bytes[3]]),
            area: u16::from_be_bytes([bytes[4], bytes[5]]),
            inverter: u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]),
            value: u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]),
        }
    }
}

// ---------------------------------------------------------------------------
// Command builders — read-only queries
// ---------------------------------------------------------------------------

/// FC "hello": ask the DataBox for its ID. All other fields zero.
/// Wire form: `43 FC 00 00 00 00 00 00 00 00 00 00 00 00 3F`.
pub fn hello() -> Frame {
    Frame::new(cmd::GET_SET_BOX_ID, 0, 0, 0, 0)
}

/// Same frame as [`hello`]; named for call sites that mean "get box ID".
pub fn get_box_id() -> Frame {
    hello()
}

/// F9: ask for the DataPlus (area relay) ID on `databox`.
pub fn get_dataplus(databox: u16) -> Frame {
    Frame::new(cmd::GET_SET_DATAPLUS, databox, 0, 0, 0)
}

/// C0: status query for one inverter. Reply is a 27-byte
/// [`StatusReply`]. `area` is the DataPlus ID, 0 if none.
pub fn status_query(databox: u16, area: u16, inverter: u32) -> Frame {
    Frame::new(cmd::STATUS, databox, area, inverter, 0)
}

/// C9: follow-up query, sent when a C0 reply's energy field is the
/// `0xFFFFFFFF` sentinel (the original sends it three times).
pub fn follow_up(databox: u16, area: u16, inverter: u32) -> Frame {
    Frame::new(cmd::FOLLOW_UP, databox, area, inverter, 0)
}

// ---------------------------------------------------------------------------
// Command builders — CONTROL / config. These change device state.
// They are NOT wired into the CLI. Do not send until validated against
// real hardware with a serial capture, behind an explicit confirm.
// ---------------------------------------------------------------------------

/// CONTROL (config): set the DataBox ID. Per the decompile, the new ID
/// goes in the DataBox field (value left 0). Unvalidated on hardware.
pub fn set_box_id(new_id: u16) -> Frame {
    Frame::new(cmd::GET_SET_BOX_ID, new_id, 0, 0, 0)
}

/// CONTROL (config): set the DataPlus ID. Field placement follows the
/// FC pattern (new ID in the area field, value 0) and is unvalidated
/// on hardware.
pub fn set_dataplus(databox: u16, new_area_id: u16) -> Frame {
    Frame::new(cmd::GET_SET_DATAPLUS, databox, new_area_id, 0, 0)
}

/// CONTROL: turn an inverter on (C1, value 1).
pub fn power_on(databox: u16, area: u16, inverter: u32) -> Frame {
    Frame::new(cmd::POWER_CONTROL, databox, area, inverter, 1)
}

/// CONTROL: turn an inverter off (C1, value 2).
pub fn power_off(databox: u16, area: u16, inverter: u32) -> Frame {
    Frame::new(cmd::POWER_CONTROL, databox, area, inverter, 2)
}

/// CONTROL: reboot an inverter (C1, value other than 1/2; 0 used here).
/// The exact value the original sends for reboot still needs hardware
/// confirmation before this is ever transmitted.
pub fn reboot(databox: u16, area: u16, inverter: u32) -> Frame {
    Frame::new(cmd::POWER_CONTROL, databox, area, inverter, 0)
}

/// CONTROL: set power grade (C3, value = grade). Valid grade range is
/// unvalidated — an open question from the analysis report.
pub fn set_power_grade(databox: u16, area: u16, inverter: u32, grade: u32) -> Frame {
    Frame::new(cmd::SET_POWER_GRADE, databox, area, inverter, grade)
}

// ---------------------------------------------------------------------------
// C0 status reply
// ---------------------------------------------------------------------------

/// Decoded 27-byte C0 status reply.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StatusReply {
    pub databox: u16,
    pub area: u16,
    pub inverter: u32,
    /// Raw energy field bits, before float interpretation.
    pub lifetime_kwh_raw: u32,
    /// Lifetime energy in kWh. `None` when the field is the
    /// `0xFFFFFFFF` sentinel (original app then sends C9 follow-ups).
    pub lifetime_kwh: Option<f32>,
    /// DC voltage (bytes 15..17, u16 BE / 100).
    pub vdc: f32,
    /// DC current (bytes 17..19, u16 BE / 100).
    pub adc: f32,
    /// AC voltage (bytes 19..21, u16 BE / 100).
    pub vac: f32,
    /// AC current (bytes 21..23, u16 BE / 100).
    pub aac: f32,
    /// Bytes 23..25 raw: power-track / frequency field, meaning
    /// unvalidated.
    pub track_raw: u16,
    /// `track_raw / 100`, matching the original's scaling of the five
    /// u16 fields. What the number means is still an open question.
    pub track_scaled: f32,
    /// Byte 25: unknown / status. Unvalidated.
    pub unknown_25: u8,
    /// Byte 26: temperature, raw. Scaling unvalidated — do not present
    /// as degrees until confirmed against hardware.
    pub temp_raw: u8,
}

impl StatusReply {
    /// Output power in watts, computed as VAC x AAC (as the original does).
    pub fn power_w(&self) -> f32 {
        self.vac * self.aac
    }

    /// True when the energy field was the `0xFFFFFFFF` sentinel and a
    /// C9 follow-up is called for.
    pub fn needs_follow_up(&self) -> bool {
        self.lifetime_kwh_raw == ENERGY_SENTINEL
    }
}

fn u16_be(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn scaled100(bytes: &[u8], at: usize) -> f32 {
    u16_be(bytes, at) as f32 / 100.0
}

/// Parse a 27-byte C0 status reply, validating length, header, and —
/// matching the original app — the checksum over the **first 15 bytes
/// only**. Bytes 15..27 carry no checksum coverage; a corrupted V/A
/// reading will not be caught here, same as in NETMS itself.
pub fn parse_status(bytes: &[u8]) -> Result<StatusReply> {
    if bytes.len() != STATUS_LEN {
        return Err(Error::BadLength { expected: STATUS_LEN, got: bytes.len() });
    }
    if bytes[0] != HEADER {
        return Err(Error::BadHeader(bytes[0]));
    }
    let expected = checksum(&bytes[..14]);
    if bytes[14] != expected {
        return Err(Error::BadChecksum { expected, got: bytes[14] });
    }
    Ok(parse_status_unchecked(bytes))
}

/// Parse a 27-byte status reply with no header/checksum validation.
/// Length is still checked. For inspecting captures only.
pub fn parse_status_unchecked(bytes: &[u8]) -> StatusReply {
    debug_assert_eq!(bytes.len(), STATUS_LEN);
    let lifetime_kwh_raw =
        u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
    StatusReply {
        databox: u16_be(bytes, 2),
        area: u16_be(bytes, 4),
        inverter: u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]),
        lifetime_kwh_raw,
        lifetime_kwh: if lifetime_kwh_raw == ENERGY_SENTINEL {
            None
        } else {
            Some(f32::from_bits(lifetime_kwh_raw))
        },
        vdc: scaled100(bytes, 15),
        adc: scaled100(bytes, 17),
        vac: scaled100(bytes, 19),
        aac: scaled100(bytes, 21),
        track_raw: u16_be(bytes, 23),
        track_scaled: scaled100(bytes, 23),
        unknown_25: bytes[25],
        temp_raw: bytes[26],
    }
}

// ---------------------------------------------------------------------------
// Hex helpers (the original app handles frames as spaced ASCII hex)
// ---------------------------------------------------------------------------

/// Format bytes as spaced uppercase hex: `43 FC 00 ... 3F`.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parse hex with optional spaces and an optional `0x` prefix.
/// Odd digit counts and non-hex characters are errors.
pub fn parse_hex(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim())
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if cleaned.len() % 2 != 0 {
        return Err(Error::BadHex(format!("odd number of hex digits in {s:?}")));
    }
    (0..cleaned.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&cleaned[i..i + 2], 16)
                .map_err(|_| Error::BadHex(format!("invalid hex byte {:?} in {s:?}", &cleaned[i..i + 2])))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_frame_is_exact() {
        let bytes = hello().encode();
        assert_eq!(
            bytes,
            [0x43, 0xFC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x3F]
        );
        assert_eq!(to_hex(&bytes), "43 FC 00 00 00 00 00 00 00 00 00 00 00 00 3F");
        assert_eq!(get_box_id(), hello());
    }

    #[test]
    fn checksum_roundtrip() {
        let frame = status_query(0x1234, 0x0005, 0xDEAD_BEEF);
        let bytes = frame.encode();
        assert_eq!(bytes[14], checksum(&bytes[..14]));
        assert_eq!(Frame::decode(&bytes).unwrap(), frame);
    }

    #[test]
    fn c0_frame_roundtrip() {
        let frame = status_query(1, 0, 0x0001_0203);
        assert_eq!(frame.cmd, cmd::STATUS);
        let decoded = Frame::decode(&frame.encode()).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(decoded.databox, 1);
        assert_eq!(decoded.area, 0);
        assert_eq!(decoded.inverter, 0x0001_0203);
        assert_eq!(decoded.value, 0);
    }

    #[test]
    fn bad_checksum_rejected() {
        let mut bytes = hello().encode();
        bytes[14] ^= 0xFF;
        assert!(matches!(
            Frame::decode(&bytes),
            Err(Error::BadChecksum { expected: 0x3F, .. })
        ));
    }

    #[test]
    fn bad_length_and_header_rejected() {
        assert!(matches!(
            Frame::decode(&[0x43, 0xFC]),
            Err(Error::BadLength { expected: 15, got: 2 })
        ));
        let mut bytes = hello().encode();
        bytes[0] = 0x44;
        bytes[14] = checksum(&bytes[..14]); // isolate the header error
        assert!(matches!(Frame::decode(&bytes), Err(Error::BadHeader(0x44))));
    }

    #[test]
    fn query_builders() {
        assert_eq!(get_dataplus(7).cmd, cmd::GET_SET_DATAPLUS);
        assert_eq!(get_dataplus(7).databox, 7);
        let f = follow_up(7, 2, 0xABCD);
        assert_eq!((f.cmd, f.databox, f.area, f.inverter), (cmd::FOLLOW_UP, 7, 2, 0xABCD));
        assert!(!is_control_command(cmd::STATUS));
        assert!(!is_control_command(cmd::GET_SET_BOX_ID));
    }

    #[test]
    fn control_builders_are_marked() {
        assert_eq!(power_on(1, 0, 9).value, 1);
        assert_eq!(power_off(1, 0, 9).value, 2);
        assert!(!matches!(reboot(1, 0, 9).value, 1 | 2));
        assert_eq!(set_power_grade(1, 0, 9, 50).value, 50);
        assert!(is_control_command(power_on(1, 0, 9).cmd));
        assert!(is_control_command(set_power_grade(1, 0, 9, 50).cmd));
    }

    /// Build a synthetic 27-byte status reply from known values.
    /// Energy bits 3FD06B00 = 1.628 kWh (example from the report).
    fn synthetic_status() -> [u8; STATUS_LEN] {
        let mut b = [0u8; STATUS_LEN];
        b[0] = HEADER;
        b[1] = cmd::STATUS;
        b[2..4].copy_from_slice(&1u16.to_be_bytes()); // databox
        b[4..6].copy_from_slice(&0u16.to_be_bytes()); // area
        b[6..10].copy_from_slice(&0x0001_0203u32.to_be_bytes()); // inverter
        b[10..14].copy_from_slice(&[0x3F, 0xD0, 0x6B, 0x00]); // 1.628 kWh
        b[14] = checksum(&b[..14]);
        b[15..17].copy_from_slice(&3650u16.to_be_bytes()); // VDC 36.50
        b[17..19].copy_from_slice(&525u16.to_be_bytes()); // ADC 5.25
        b[19..21].copy_from_slice(&24000u16.to_be_bytes()); // VAC 240.00
        b[21..23].copy_from_slice(&75u16.to_be_bytes()); // AAC 0.75
        b[23..25].copy_from_slice(&6000u16.to_be_bytes()); // track 60.00
        b[25] = 0x00; // unknown
        b[26] = 45; // temp raw
        b
    }

    #[test]
    fn status_parse_known_values() {
        let s = parse_status(&synthetic_status()).unwrap();
        assert_eq!(s.databox, 1);
        assert_eq!(s.area, 0);
        assert_eq!(s.inverter, 0x0001_0203);
        let kwh = s.lifetime_kwh.expect("energy present");
        assert!((kwh - 1.628).abs() < 0.001, "kwh={kwh}");
        assert!(!s.needs_follow_up());
        assert_eq!(s.vdc, 36.50);
        assert_eq!(s.adc, 5.25);
        assert_eq!(s.vac, 240.00);
        assert_eq!(s.aac, 0.75);
        assert_eq!(s.track_raw, 6000);
        assert_eq!(s.track_scaled, 60.00);
        assert_eq!(s.unknown_25, 0);
        assert_eq!(s.temp_raw, 45);
        assert_eq!(s.power_w(), 180.0);
    }

    #[test]
    fn status_checksum_covers_first_15_bytes_only() {
        // Matches the original app: corrupting a byte past offset 14
        // (here the temperature) is NOT caught...
        let mut b = synthetic_status();
        b[26] ^= 0xFF;
        assert!(parse_status(&b).is_ok());
        // ...but corrupting a covered byte (energy) is.
        let mut b = synthetic_status();
        b[10] ^= 0xFF;
        assert!(matches!(parse_status(&b), Err(Error::BadChecksum { .. })));
        // Unchecked parse accepts either, for capture inspection.
        assert_eq!(parse_status_unchecked(&b).inverter, 0x0001_0203);
    }

    #[test]
    fn status_energy_sentinel() {
        let mut b = synthetic_status();
        b[10..14].copy_from_slice(&ENERGY_SENTINEL.to_be_bytes());
        b[14] = checksum(&b[..14]);
        let s = parse_status(&b).unwrap();
        assert_eq!(s.lifetime_kwh, None);
        assert!(s.needs_follow_up());
    }

    #[test]
    fn status_bad_length_rejected() {
        assert!(matches!(
            parse_status(&[0x43; 15]),
            Err(Error::BadLength { expected: 27, got: 15 })
        ));
    }

    #[test]
    fn hex_roundtrip_and_errors() {
        let bytes = hello().encode();
        assert_eq!(parse_hex(&to_hex(&bytes)).unwrap(), bytes);
        assert_eq!(parse_hex(&format!("43fc{}3f", "00".repeat(12))).unwrap(), bytes);
        assert_eq!(parse_hex("0x43FC").unwrap(), vec![0x43, 0xFC]);
        assert!(parse_hex("43F").is_err());
        assert!(parse_hex("ZZ").is_err());
    }
}
