//! Asks a printer about itself with the standard Internet Printing Protocol.
//! This only reads attributes; it never prints anything.

use super::http;
use crate::model::{PrinterInfo, Supply};
use std::collections::HashMap;
use std::net::Ipv4Addr;

const WANTED: &[&str] = &[
    "printer-make-and-model",
    "printer-name",
    "printer-info",
    "printer-location",
    "printer-state",
    "printer-state-reasons",
    "color-supported",
    "sides-supported",
    "media-ready",
    "marker-names",
    "marker-levels",
];

pub fn query(ip: Ipv4Addr) -> Option<PrinterInfo> {
    ["/ipp/print", "/ipp/printer", "/"].iter().find_map(|path| {
        let body = http::request(ip, 631, "POST", path, "application/ipp", &message(ip, path))?;
        interpret(&parse(&body)?)
    })
}

fn message(ip: Ipv4Addr, path: &str) -> Vec<u8> {
    let mut m = vec![1, 1, 0, 0x0B, 0, 0, 0, 1, 1];
    let mut attribute = |tag: u8, name: &str, value: &str| {
        m.push(tag);
        m.extend((name.len() as u16).to_be_bytes());
        m.extend(name.as_bytes());
        m.extend((value.len() as u16).to_be_bytes());
        m.extend(value.as_bytes());
    };
    attribute(0x47, "attributes-charset", "utf-8");
    attribute(0x48, "attributes-natural-language", "en");
    attribute(0x45, "printer-uri", &format!("ipp://{ip}{path}"));
    for (i, name) in WANTED.iter().enumerate() {
        attribute(0x44, if i == 0 { "requested-attributes" } else { "" }, name);
    }
    m.push(3);
    m
}

#[derive(Clone, Debug, PartialEq)]
enum Value {
    Number(i32),
    Flag(bool),
    Text(String),
}

fn parse(body: &[u8]) -> Option<HashMap<String, Vec<Value>>> {
    // Status codes below 0x0100 mean success.
    if *body.get(2)? != 0 {
        return None;
    }
    let mut at = 8;
    let mut current = String::new();
    let mut found: HashMap<String, Vec<Value>> = HashMap::new();
    let sized = |at: usize| -> Option<(&[u8], usize)> {
        let len = u16::from_be_bytes(body.get(at..at + 2)?.try_into().ok()?) as usize;
        Some((body.get(at + 2..at + 2 + len)?, at + 2 + len))
    };
    while let Some(&tag) = body.get(at) {
        at += 1;
        if tag == 3 {
            break;
        }
        if tag < 0x10 {
            continue;
        }
        let Some((name, next)) = sized(at) else { break };
        let Some((value, next)) = sized(next) else { break };
        at = next;
        if !name.is_empty() {
            current = String::from_utf8_lossy(name).into_owned();
        }
        let value = match (tag, value) {
            (0x21 | 0x23, &[a, b, c, d]) => Value::Number(i32::from_be_bytes([a, b, c, d])),
            (0x22, &[flag]) => Value::Flag(flag != 0),
            // Text with a language: language length, language, text length, text.
            (0x35 | 0x36, v) => {
                let skip = v.get(1).map_or(0, |&n| n as usize + 4);
                Value::Text(String::from_utf8_lossy(v.get(skip..).unwrap_or_default()).into_owned())
            }
            (0x41..=0x4F, v) => Value::Text(String::from_utf8_lossy(v).into_owned()),
            _ => continue,
        };
        found.entry(current.clone()).or_default().push(value);
    }
    Some(found)
}

fn interpret(attributes: &HashMap<String, Vec<Value>>) -> Option<PrinterInfo> {
    let texts = |name: &str| -> Vec<String> {
        attributes
            .get(name)
            .into_iter()
            .flatten()
            .filter_map(|v| match v {
                Value::Text(t) if !t.trim().is_empty() => Some(t.trim().to_owned()),
                _ => None,
            })
            .collect()
    };
    let text = |name: &str| texts(name).into_iter().next().unwrap_or_default();
    let numbers: Vec<i32> = attributes
        .get("marker-levels")
        .into_iter()
        .flatten()
        .filter_map(|v| if let Value::Number(n) = v { Some(*n) } else { None })
        .collect();
    let state = match attributes.get("printer-state").and_then(|v| v.first()) {
        Some(Value::Number(3)) => "Ready",
        Some(Value::Number(4)) => "Printing",
        Some(Value::Number(5)) => "Stopped",
        _ => "",
    };
    let info = PrinterInfo {
        model: text("printer-make-and-model"),
        name: Some(text("printer-info")).filter(|s| !s.is_empty()).unwrap_or(text("printer-name")),
        location: text("printer-location"),
        state: state.to_owned(),
        reasons: texts("printer-state-reasons")
            .into_iter()
            .filter(|r| r != "none")
            .map(|r| humanize(&r))
            .collect(),
        color: match attributes.get("color-supported").and_then(|v| v.first()) {
            Some(Value::Flag(flag)) => Some(*flag),
            _ => None,
        },
        duplex: attributes
            .contains_key("sides-supported")
            .then(|| texts("sides-supported").iter().any(|s| s.starts_with("two-sided"))),
        paper: texts("media-ready").iter().map(|m| paper_name(m)).collect(),
        supplies: texts("marker-names")
            .into_iter()
            .enumerate()
            .map(|(i, name)| Supply {
                name,
                percent: numbers.get(i).and_then(|n| u8::try_from(*n).ok()).filter(|n| *n <= 100),
            })
            .collect(),
    };
    (!info.model.is_empty() || !info.state.is_empty()).then_some(info)
}

/// Turns `media-empty-warning` into `Media empty`.
fn humanize(reason: &str) -> String {
    let reason = ["-warning", "-error", "-report"]
        .iter()
        .fold(reason, |r, suffix| r.trim_end_matches(suffix))
        .replace('-', " ");
    let mut chars = reason.chars();
    chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default()
}

/// Turns `iso_a4_210x297mm` into `A4 (210x297mm)`.
fn paper_name(media: &str) -> String {
    match media.split('_').collect::<Vec<_>>()[..] {
        [_, name, size] => format!("{} ({size})", name.replace('-', " ").to_uppercase()),
        _ => media.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(tag: u8, name: &str, value: &[u8]) -> Vec<u8> {
        let mut a = vec![tag];
        a.extend((name.len() as u16).to_be_bytes());
        a.extend(name.as_bytes());
        a.extend((value.len() as u16).to_be_bytes());
        a.extend(value);
        a
    }

    #[test]
    fn reads_state_and_ink() {
        let mut body = vec![1, 1, 0, 0, 0, 0, 0, 1, 4];
        body.extend(attribute(0x41, "printer-make-and-model", b"Example Jet 100"));
        body.extend(attribute(0x23, "printer-state", &3i32.to_be_bytes()));
        body.extend(attribute(0x44, "printer-state-reasons", b"marker-supply-low-warning"));
        body.extend(attribute(0x22, "color-supported", &[1]));
        body.extend(attribute(0x42, "marker-names", b"Black"));
        body.extend(attribute(0x42, "", b"Cyan"));
        body.extend(attribute(0x21, "marker-levels", &80i32.to_be_bytes()));
        body.extend(attribute(0x21, "", &(-2i32).to_be_bytes()));
        body.extend(attribute(0x44, "media-ready", b"iso_a4_210x297mm"));
        body.push(3);
        let info = interpret(&parse(&body).unwrap()).unwrap();
        assert_eq!(info.model, "Example Jet 100");
        assert_eq!(info.state, "Ready");
        assert_eq!(info.reasons, ["Marker supply low"]);
        assert_eq!(info.color, Some(true));
        assert_eq!(info.supplies[0].percent, Some(80));
        assert_eq!(info.supplies[1].percent, None);
        assert_eq!(info.paper, ["A4 (210x297mm)"]);
    }

    #[test]
    fn truncated_answers_do_not_panic() {
        let full = [vec![1, 1, 0, 0, 0, 0, 0, 1, 4], attribute(0x41, "printer-name", b"abc")].concat();
        for n in 0..full.len() {
            let _ = parse(&full[..n]).map(|a| interpret(&a));
        }
    }
}
