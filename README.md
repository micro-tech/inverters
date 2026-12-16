# netms-rust

Rust rebuild of NETMS, the monitoring app for NETek SG-series
microinverters talking through a DataBox24G USB collector. Based on
the static analysis in `~/workspace/netms-analysis/REPORT.md`
(NETMS6.2 installer + Ghidra decompile; original binaries never run).

Protocol layer, read-only serial polling from the ASUS (DataBox on
a Windows COM port), and a local server for the R630 that stores
polls and serves a LAN API/UI. **No control commands wired up** —
the serial transport allowlist only ever sends FC hello / C0 status
/ C9 follow-up, and refuses C1/C3/set-ID before writing any byte.
**No cloud**: the collector forwards readings to the R630 over the
LAN only (public-IP targets are refused); the server makes no
outbound connections at all.

## Layout

- `crates/netms-proto` — library: 15-byte frame encode/decode,
  command builders, 27-byte C0 status-reply parser, hex helpers.
- `crates/netms-cli` — binary `netms`: frame inspector plus live
  read-only serial polling (`ports` / `probe` / `poll`) with
  optional LAN forwarding to the server. Read-only by design.
- `crates/netms-server` — binary `netms-server` for the R630:
  append-only JSONL storage, `POST /api/readings`,
  `GET /api/latest`, `GET /api/readings?limit=n`, `GET /health`,
  and a one-page UI at `/`. Zero dependencies (std-only HTTP).

## Protocol summary

Serial side of the DataBox is a Prolific PL2303 USB-serial chip
(VID `067B`, PID `2303`), **9600 8N1, no flow control**. No kernel
driver work needed: Linux `pl2303` module gives `/dev/ttyUSB*`,
Windows gives a COM port.

Frame = 15 bytes:

```
43 CMD DBhi DBlo AREAhi AREAlo INV0 INV1 INV2 INV3 VAL0 VAL1 VAL2 VAL3 CHK
```

- `0x43` header, command byte, DataBox ID (u16 BE), Area/DataPlus ID
  (u16 BE, 0 = none), Inverter ID (u32 BE, 8 hex digits), Value
  (u32 BE), checksum = sum of all previous bytes mod 256.
- Commands: `FC` get/set DataBox ID (value 0 = get / "hello"),
  `F9` get/set DataPlus ID, `C0` status query, `C9` follow-up query
  (sent x3 when a C0 reply's energy field is `FFFFFFFF`),
  `C1` on/off/reboot (**control**: value 1 = on, 2 = off, other =
  reboot), `C3` set power grade (**control**: value = grade).
  C1/C3 builders exist in `netms-proto`, clearly marked, and are
  not exposed by the CLI.

C0 status reply = 27 bytes:

| Bytes | Field |
|---|---|
| 0 | header `0x43` |
| 1 | command `C0` |
| 2–3 | DataBox ID, u16 BE |
| 4–5 | Area/DataPlus ID, u16 BE |
| 6–9 | Inverter ID, u32 BE |
| 10–13 | lifetime energy, float32 BE, kWh (`FFFFFFFF` = sentinel) |
| 14 | checksum over bytes 0–13 |
| 15–16 | VDC, u16 BE / 100 |
| 17–18 | ADC, u16 BE / 100 |
| 19–20 | VAC, u16 BE / 100 |
| 21–22 | AAC, u16 BE / 100 |
| 23–24 | power-track / frequency, u16 BE / 100 (meaning unvalidated) |
| 25 | unknown / status (unvalidated) |
| 26 | temperature, raw byte (scaling unvalidated) |

Power (W) = VAC × AAC, as the original computes it.

**Checksum quirk:** the original app validates the checksum only
over the first 15 bytes of the status reply. The electrical readings
in bytes 15–26 have no checksum coverage. `parse_status` reproduces
that behavior instead of inventing a stricter scheme real hardware
would fail; `parse_status_unchecked` skips validation entirely for
inspecting captures.

## Build and run

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cd ~/workspace/netms-rust
cargo test
cargo build

./target/debug/netms hello
# 43 FC 00 00 00 00 00 00 00 00 00 00 00 00 3F

./target/debug/netms status 00010203
# 43 C0 00 00 00 00 00 01 02 03 00 00 00 00 09

./target/debug/netms parse-frame "43 FC 00 00 00 00 00 00 00 00 00 00 00 00 3F"
./target/debug/netms parse-status "<27-byte reply as hex>"
./target/debug/netms --help
```

`status` and `follow-up` accept `--databox <hex>` and `--area <hex>`
(u16, default 0).

## Live polling (ASUS, DataBox on COM port)

```bat
netms ports
netms probe --port COM5
netms poll --port COM5 --inverter 00010203 --once
netms poll --port COM5 --inverter 00010203 --inverter AABBCCDD ^
  --forward http://192.168.1.168:8787/api/readings
```

`--port` may be omitted when exactly one PL2303 (VID 067B/PID 2303)
is present. `probe` sends the FC hello and prints the DataBox ID.
`poll` learns the DataBox ID by hello (or `--databox`), then C0-polls
each inverter: 500 ms spacing, 300 s interval by default (original
SCANWAITTIME/SCANINTERVAL), `--once`/`--count` to bound it, Ctrl-C
to stop. One line per reading; errors logged, loop continues.
`--follow-up` adds the original C9 x3 on the energy sentinel (off by
default until the reply shape is seen on real hardware).

## Local server (R630)

```sh
cargo build --release -p netms-server
./target/release/netms-server --bind 0.0.0.0:8787 --data ~/netms-readings.jsonl
# UI: http://<r630-lan-ip>:8787/   API: /api/latest /api/readings
```

Bind defaults to 127.0.0.1; `0.0.0.0` accepts the ASUS collector on
the LAN. Optional shared secret: `--token <secret>` (or
`NETMS_TOKEN`) on the server and `--token <secret>` on the
collector; POSTs without it get 401. Storage is append-only JSONL,
reloaded on restart. The server never dials out.

## What's next

1. **Hardware validation** — first real run: `netms ports`,
   `netms probe`, `netms poll --once` on the ASUS; confirm the FC
   reply shape, C0 field scalings, and the unknown bytes below.
2. **Energy accounting** — day/month/year deltas from lifetime kWh
   in the server (JSONL is the raw store; SQLite only if needed).
3. **Charts** — in the server UI from `/api/readings`.
4. **TCP/UDP DataBox variants** — same frames, if ever needed.
5. **Control commands last** — C1/C3 behind an explicit confirm,
   only after validation against the real DataBox with a serial
   capture. Read-only stays the default.

## Open hardware-validation questions

From the analysis report; need the real DataBox + inverters to answer:

- Bytes 23–24: power-track or grid frequency? (60.00-ish would say
  frequency on a US install.)
- Byte 25: status flags? Which bits mean what?
- Byte 26 temperature: raw degrees C, offset, or scaled?
- C3 power grade: valid value range and units (percent? watts?).
- C1 reboot: exact value the original sends (anything ≠ 1/2 reboots
  per decompile; this crate uses 0, unconfirmed).
- FC/F9 set-ID field placement, and the other F-codes
  (F2/F5/F7/F8/FA/FB/FE) seen in strings — sibling firmware variants,
  unclear which this hardware answers.
- PL2303 chip revision in the DataBox: HXA/XA are EOL and fail on
  Win8+ (Code 10). Check chip version before blaming software.
