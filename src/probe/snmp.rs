//! Reads what a device tells about itself over SNMP: battery state of a UPS, the
//! ports of a switch, toner. It needs the access code ("community") of the device,
//! which only the user can give. Nothing is guessed and nothing is changed.

use crate::model::{NetPort, SnmpInfo, Supply, UpsInfo};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_millis(1500);
/// Longest time for one device, however slowly it answers.
const PATIENCE: Duration = Duration::from_secs(25);
/// Enough for a stack of switches. A device cannot keep the app busy for ever.
const MAX_ROWS: usize = 600;
const SHOWN_TEXT: usize = 300;

type Oid = Vec<u32>;

#[derive(Clone, Debug, PartialEq)]
enum Value {
    Number(i64),
    Text(Vec<u8>),
    Oid(Oid),
    /// The device does not know this one.
    Missing,
}

impl Value {
    fn number(&self) -> Option<i64> {
        if let Value::Number(n) = self { Some(*n) } else { None }
    }

    fn text(&self) -> String {
        let Value::Text(bytes) = self else { return String::new() };
        let text = String::from_utf8_lossy(bytes);
        let clean: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        clean.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(SHOWN_TEXT).collect()
    }
}

/// Asks the device. The code is sent as it is, because these versions of SNMP
/// have no encryption.
pub fn read(device: SocketAddr, code: &str, cancel: &AtomicBool) -> Result<SnmpInfo, String> {
    let mut session = Session::open(device, code, cancel).map_err(|e| e.to_string())?;
    // Newer first. Old network cards of UPSes know only version 1.
    let system = [1, 0].into_iter().find_map(|version| {
        session.version = version;
        session.get("1.3.6.1.2.1.1.1.0")
    });
    let Some(system) = system else {
        return Err("No answer. The code may be wrong, SNMP may be off, or the device does not allow this computer to ask.".into());
    };
    let mut info = SnmpInfo { description: system.text(), ..Default::default() };
    let text = |s: &mut Session, oid: &str| s.get(oid).map(|v| v.text()).unwrap_or_default();
    info.name = text(&mut session, "1.3.6.1.2.1.1.5.0");
    info.contact = text(&mut session, "1.3.6.1.2.1.1.4.0");
    info.location = text(&mut session, "1.3.6.1.2.1.1.6.0");
    // Hundredths of a second.
    info.uptime = session.number("1.3.6.1.2.1.1.3.0").and_then(|n| u64::try_from(n / 100).ok());
    info.ups = ups(&mut session);
    info.supplies = supplies(&mut session);
    info.ports = ports(&mut session);
    info.common_code = matches!(code.to_lowercase().as_str(), "public" | "private");
    info.unfinished = session.out_of_time();
    Ok(info)
}

fn percent(n: i64) -> Option<u8> {
    u8::try_from(n).ok().filter(|n| *n <= 100)
}

fn ups(s: &mut Session) -> Option<UpsInfo> {
    // The standard list, which most makers support.
    let mut ups = UpsInfo {
        model: s.get("1.3.6.1.2.1.33.1.1.2.0").map(|v| v.text()).unwrap_or_default(),
        charge: s.number("1.3.6.1.2.1.33.1.2.4.0").and_then(percent),
        minutes: s.number("1.3.6.1.2.1.33.1.2.3.0").and_then(|n| u32::try_from(n).ok()),
        temperature: s.number("1.3.6.1.2.1.33.1.2.7.0").and_then(|n| i32::try_from(n).ok()),
        low: matches!(s.number("1.3.6.1.2.1.33.1.2.1.0"), Some(3 | 4)),
        on_battery: s.number("1.3.6.1.2.1.33.1.4.1.0") == Some(5),
        load: s.walk("1.3.6.1.2.1.33.1.4.4.1.5").iter().filter_map(|(_, v)| percent(v.number()?)).max(),
        replace: false,
    };
    // APC has its own list. Only this one tells when a battery is worn out.
    let apc = |oid: &str| format!("1.3.6.1.4.1.318.1.1.1.{oid}.0");
    if let Some(charge) = s.number(&apc("2.2.1")) {
        ups.charge = ups.charge.or(percent(charge));
        if ups.model.is_empty() {
            ups.model = s.get(&apc("1.1.1")).map(|v| v.text()).unwrap_or_default();
        }
        ups.temperature = ups.temperature.or(s.number(&apc("2.2.2")).and_then(|n| i32::try_from(n).ok()));
        // Hundredths of a second again.
        ups.minutes = ups.minutes.or(s.number(&apc("2.2.3")).and_then(|n| u32::try_from(n / 6000).ok()));
        ups.replace = s.number(&apc("2.2.4")) == Some(2);
        ups.low |= matches!(s.number(&apc("2.1.1")), Some(3 | 4));
        ups.on_battery |= s.number(&apc("4.1.1")) == Some(3);
        ups.load = ups.load.or(s.number(&apc("4.2.3")).and_then(percent));
    }
    (ups.charge.is_some() || ups.minutes.is_some()).then_some(ups)
}

fn supplies(s: &mut Session) -> Vec<Supply> {
    const TABLE: &str = "1.3.6.1.2.1.43.11.1.1";
    let names = s.walk(&format!("{TABLE}.6"));
    if names.is_empty() {
        return Vec::new();
    }
    let (full, left) = (s.walk(&format!("{TABLE}.8")), s.walk(&format!("{TABLE}.9")));
    names
        .iter()
        .map(|(row, name)| {
            // Negative numbers stand for "unknown" and "some is left".
            let number = |list: &[(Oid, Value)]| find(list, row).and_then(Value::number).filter(|n| *n >= 0);
            let level = number(&left).zip(number(&full).filter(|n| *n > 0));
            Supply {
                name: name.text(),
                percent: level.and_then(|(left, full)| percent(left.saturating_mul(100) / full)),
            }
        })
        .filter(|s| !s.name.is_empty())
        .collect()
}

fn find<'a>(list: &'a [(Oid, Value)], row: &Oid) -> Option<&'a Value> {
    list.iter().find(|(r, _)| r == row).map(|(_, v)| v)
}

fn ports(s: &mut Session) -> Vec<NetPort> {
    let types = s.walk("1.3.6.1.2.1.2.2.1.3");
    // Ethernet in its old and new spellings. Everything else, such as VLANs and
    // tunnels, is not a socket that someone can plug a cable into.
    let real: Vec<&Oid> = types
        .iter()
        .filter(|(_, v)| matches!(v.number(), Some(6 | 62 | 69 | 117)))
        .map(|(row, _)| row)
        .collect();
    if real.is_empty() {
        return Vec::new();
    }
    let long = s.walk("1.3.6.1.2.1.2.2.1.2");
    let short = s.walk("1.3.6.1.2.1.31.1.1.1.1");
    let notes = s.walk("1.3.6.1.2.1.31.1.1.1.18");
    let state = s.walk("1.3.6.1.2.1.2.2.1.8");
    let speed = s.walk("1.3.6.1.2.1.31.1.1.1.15");
    let text = |list: &[(Oid, Value)], row: &Oid| find(list, row).map(Value::text).unwrap_or_default();
    real.into_iter()
        .map(|row| {
            let name = Some(text(&short, row)).filter(|n| !n.is_empty()).unwrap_or_else(|| text(&long, row));
            NetPort {
                name,
                note: text(&notes, row),
                up: find(&state, row).and_then(Value::number) == Some(1),
                megabits: find(&speed, row)
                    .and_then(Value::number)
                    .and_then(|n| u32::try_from(n).ok())
                    .unwrap_or(0),
            }
        })
        // Virtual cables of containers and virtual machines also call themselves Ethernet.
        .filter(|p| {
            !["veth", "docker", "br-", "virbr", "tap", "vnet", "bond", "vlan"]
                .iter()
                .any(|v| p.name.to_lowercase().starts_with(v))
        })
        .collect()
}

struct Session<'a> {
    socket: UdpSocket,
    code: Vec<u8>,
    /// As it is written in the packet: 0 is version 1, and 1 is version 2c.
    version: u8,
    request: u32,
    started: Instant,
    cancel: &'a AtomicBool,
}

impl<'a> Session<'a> {
    fn open(device: SocketAddr, code: &str, cancel: &'a AtomicBool) -> std::io::Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        // Only answers from this device are received.
        socket.connect(device)?;
        socket.set_read_timeout(Some(WAIT))?;
        let code = code.as_bytes().to_vec();
        Ok(Self { socket, code, version: 1, request: 0x4E4C_0000, started: Instant::now(), cancel })
    }

    fn out_of_time(&self) -> bool {
        self.started.elapsed() > PATIENCE || self.cancel.load(Ordering::Relaxed)
    }

    fn number(&mut self, oid: &str) -> Option<i64> {
        self.get(oid)?.number()
    }

    fn get(&mut self, oid: &str) -> Option<Value> {
        let oid = parse_oid(oid);
        let answer = self.ask(GET, &oid)?;
        let (name, value) = answer.into_iter().next()?;
        (name == oid && value != Value::Missing).then_some(value)
    }

    /// Everything below `base`, with the rest of the name as the row.
    fn walk(&mut self, base: &str) -> Vec<(Oid, Value)> {
        let base = parse_oid(base);
        let mut rows: Vec<(Oid, Value)> = Vec::new();
        let mut last = base.clone();
        let kind = if self.version == 0 { GET_NEXT } else { GET_BULK };
        while rows.len() < MAX_ROWS {
            let Some(answer) = self.ask(kind, &last).filter(|a| !a.is_empty()) else { break };
            for (name, value) in answer {
                // A broken device could go round in circles.
                if !name.starts_with(&base) || name <= last || value == Value::Missing {
                    return rows;
                }
                rows.push((name[base.len()..].to_vec(), value));
                last = name;
            }
        }
        rows
    }

    fn ask(&mut self, kind: u8, oid: &Oid) -> Option<Vec<(Oid, Value)>> {
        for _ in 0..2 {
            if self.out_of_time() {
                return None;
            }
            self.request += 1;
            let packet = question(self.version, &self.code, kind, self.request, oid);
            self.socket.send(&packet).ok()?;
            let sent = Instant::now();
            let mut buffer = [0u8; 65_535];
            while sent.elapsed() < WAIT {
                let Ok(size) = self.socket.recv(&mut buffer) else { break };
                // A late answer to an earlier question is not the one to use.
                if let Some(answer) = answer(&buffer[..size], self.request) {
                    return Some(answer);
                }
            }
        }
        None
    }
}

// ---- The packet format (BER) ----

const INTEGER: u8 = 0x02;
const TEXT: u8 = 0x04;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;
const LIST: u8 = 0x30;
const GET: u8 = 0xA0;
const GET_NEXT: u8 = 0xA1;
const ANSWER: u8 = 0xA2;
const GET_BULK: u8 = 0xA5;
/// Rows per question with version 2c. More could be too large for one packet.
const BULK_ROWS: u32 = 20;

fn parse_oid(text: &str) -> Oid {
    text.split('.').filter_map(|n| n.parse().ok()).collect()
}

fn block(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n @ 0..=127 => out.push(n as u8),
        n => {
            out.push(0x82);
            out.extend((n as u16).to_be_bytes());
        }
    }
    out.extend(content);
    out
}

fn integer(n: u32) -> Vec<u8> {
    // A leading zero keeps large numbers positive.
    let bytes = u64::from(n).to_be_bytes();
    let start = (0..7).find(|&i| bytes[i] != 0 || bytes[i + 1] & 0x80 != 0).unwrap_or(7);
    block(INTEGER, &bytes[start..])
}

fn encode_oid(oid: &[u32]) -> Vec<u8> {
    let mut out = vec![(oid[0] * 40 + oid[1]) as u8];
    for &part in &oid[2..] {
        let digits = (1..5).take_while(|i| part >> (7 * i) != 0).count();
        for i in (0..=digits).rev() {
            let more = if i > 0 { 0x80 } else { 0 };
            out.push((part >> (7 * i)) as u8 & 0x7F | more);
        }
    }
    block(OID, &out)
}

fn question(version: u8, code: &[u8], kind: u8, request: u32, oid: &Oid) -> Vec<u8> {
    let names = block(LIST, &block(LIST, &[encode_oid(oid), vec![NULL, 0]].concat()));
    let rows = if kind == GET_BULK { BULK_ROWS } else { 0 };
    let body = [integer(request), integer(0), integer(rows), names].concat();
    block(LIST, &[integer(version.into()), block(TEXT, code), block(kind, &body)].concat())
}

/// Splits the first block off `data`: its tag, its content and what follows.
fn take(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (size, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let digits = usize::from(first & 0x7F);
        if digits == 0 || digits > 4 {
            return None;
        }
        let (digits, rest) = rest.split_at_checked(digits)?;
        (digits.iter().fold(0, |n, d| n << 8 | usize::from(*d)), rest)
    };
    let (content, rest) = rest.split_at_checked(size)?;
    Some((tag, content, rest))
}

fn expect(tag: u8, data: &[u8]) -> Option<(&[u8], &[u8])> {
    take(data).filter(|t| t.0 == tag).map(|(_, content, rest)| (content, rest))
}

fn signed(bytes: &[u8]) -> Option<i64> {
    let first = *bytes.first().filter(|_| bytes.len() <= 8)?;
    let start = if first & 0x80 != 0 { -1 } else { 0 };
    Some(bytes.iter().fold(start, |n, b| n << 8 | i64::from(*b)))
}

fn unsigned(bytes: &[u8]) -> Option<i64> {
    let bytes = bytes.strip_prefix(&[0]).unwrap_or(bytes);
    if bytes.len() > 8 {
        return None;
    }
    i64::try_from(bytes.iter().fold(0u64, |n, b| n << 8 | u64::from(*b))).ok()
}

fn decode_oid(bytes: &[u8]) -> Option<Oid> {
    let (&first, rest) = bytes.split_first()?;
    let top = u32::from(first / 40).min(2);
    let mut oid = vec![top, u32::from(first) - top * 40];
    let mut part: u32 = 0;
    for b in rest {
        part = part.checked_mul(128)? | u32::from(b & 0x7F);
        if b & 0x80 == 0 {
            oid.push(std::mem::take(&mut part));
        }
    }
    Some(oid)
}

fn answer(packet: &[u8], request: u32) -> Option<Vec<(Oid, Value)>> {
    let (message, _) = expect(LIST, packet)?;
    let (_, rest) = expect(INTEGER, message)?;
    let (_, rest) = expect(TEXT, rest)?;
    let (body, _) = expect(ANSWER, rest)?;
    let (id, rest) = expect(INTEGER, body)?;
    if signed(id) != Some(i64::from(request)) {
        return None;
    }
    let (error, rest) = expect(INTEGER, rest)?;
    let (_, rest) = expect(INTEGER, rest)?;
    let (mut names, _) = expect(LIST, rest)?;
    // Version 1 says "no such name" this way.
    if signed(error) != Some(0) {
        return Some(Vec::new());
    }
    let mut list = Vec::new();
    while !names.is_empty() {
        let (pair, others) = expect(LIST, names)?;
        names = others;
        let (oid, value) = expect(OID, pair)?;
        let (tag, content, _) = take(value)?;
        let value = match tag {
            INTEGER => signed(content).map(Value::Number),
            // Counter, gauge, time and 64-bit counter
            0x41 | 0x42 | 0x43 | 0x46 => unsigned(content).map(Value::Number),
            TEXT => Some(Value::Text(content.to_vec())),
            OID => decode_oid(content).map(Value::Oid),
            _ => None,
        };
        list.push((decode_oid(oid)?, value.unwrap_or(Value::Missing)));
    }
    Some(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_a_question_as_the_standard_says() {
        // The usual example: version 2c, "public", sysDescr.0.
        let packet = question(1, b"public", GET, 1, &parse_oid("1.3.6.1.2.1.1.1.0"));
        let expected = [
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xA0, 0x19, 0x02,
            0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x08, 0x2B, 0x06,
            0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        ];
        assert_eq!(packet, expected);
    }

    #[test]
    fn numbers_and_names_survive_the_round_trip() {
        for n in [0, 1, 127, 128, 255, 256, 0x7FFF, 0x8000, 0x4E4C_0001, u32::MAX] {
            let bytes = integer(n);
            assert_eq!(signed(expect(INTEGER, &bytes).unwrap().0), Some(i64::from(n)));
        }
        let oid = parse_oid("1.3.6.1.4.1.318.16384.2097152.4294967295");
        assert_eq!(decode_oid(expect(OID, &encode_oid(&oid)).unwrap().0), Some(oid));
        assert_eq!(signed(&[0xFE]), Some(-2));
        assert_eq!(unsigned(&[0, 0xFF, 0xFF, 0xFF, 0xFF]), Some(0xFFFF_FFFF));
    }

    #[test]
    fn broken_answers_are_refused_without_harm() {
        let mut packet = question(1, b"x", ANSWER, 7, &parse_oid("1.3.6.1"));
        assert_eq!(answer(&packet, 7), Some(vec![(vec![1, 3, 6, 1], Value::Missing)]));
        assert_eq!(answer(&packet, 8), None);
        for end in 0..packet.len() {
            assert_eq!(answer(&packet[..end], 7), None);
        }
        for at in 0..packet.len() {
            for value in [0, 0x7F, 0x80, 0x84, 0xFF] {
                let old = std::mem::replace(&mut packet[at], value);
                let _ = answer(&packet, 7);
                packet[at] = old;
            }
        }
    }

    #[test]
    fn text_is_made_safe_to_show() {
        let text = Value::Text(b" Switch\r\n  model\x00 5\xFF".to_vec()).text();
        assert_eq!(text, "Switch model 5\u{FFFD}");
        assert_eq!(Value::Text(vec![b'a'; 5000]).text().len(), SHOWN_TEXT);
    }

    /// A device that knows one value, answers only version 1 and only the right code.
    #[test]
    fn reads_an_old_device() {
        let device = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = device.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 2000];
            while let Ok((size, from)) = device.recv_from(&mut buffer) {
                let (message, _) = expect(LIST, &buffer[..size]).unwrap();
                let (version, rest) = expect(INTEGER, message).unwrap();
                let (code, rest) = expect(TEXT, rest).unwrap();
                if version != [0] || code != b"right" {
                    continue;
                }
                let (_, body, _) = take(rest).unwrap();
                let (id, rest) = expect(INTEGER, body).unwrap();
                let (_, rest) = expect(INTEGER, expect(INTEGER, rest).unwrap().1).unwrap();
                let known = encode_oid(&parse_oid("1.3.6.1.2.1.1.1.0"));
                let asked = rest.windows(known.len()).any(|w| w == known);
                let pair = [known, block(TEXT, b"Old UPS card")].concat();
                let (error, pairs) = if asked { (0, block(LIST, &pair)) } else { (2, Vec::new()) };
                let body = [block(INTEGER, id), integer(error), integer(0), block(LIST, &pairs)].concat();
                let parts = [integer(0), block(TEXT, code), block(ANSWER, &body)].concat();
                device.send_to(&block(LIST, &parts), from).unwrap();
            }
        });
        let info = read(address, "right", &AtomicBool::new(false)).unwrap();
        assert_eq!(info.description, "Old UPS card");
        assert!(info.ups.is_none() && info.ports.is_empty() && !info.common_code);
        assert!(read(address, "wrong", &AtomicBool::new(true)).is_err());
    }
}
