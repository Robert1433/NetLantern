//! mDNS / Bonjour discovery: which services devices announce, and their details.

use crate::model::MdnsService;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

const SERVICES: &[&str] = &[
    "_ipp._tcp",
    "_ipps._tcp",
    "_printer._tcp",
    "_pdl-datastream._tcp",
    "_scanner._tcp",
    "_uscan._tcp",
    "_airplay._tcp",
    "_raop._tcp",
    "_googlecast._tcp",
    "_androidtvremote2._tcp",
    "_amzn-wplay._tcp",
    "_viziocast._tcp",
    "_mediaremotetv._tcp",
    "_spotify-connect._tcp",
    "_sonos._tcp",
    "_hap._tcp",
    "_hue._tcp",
    "_matter._tcp",
    "_matterc._udp",
    "_shelly._tcp",
    "_esphomelib._tcp",
    "_home-assistant._tcp",
    "_companion-link._tcp",
    "_apple-mobdev2._tcp",
    "_device-info._tcp",
    "_workstation._tcp",
    "_smb._tcp",
    "_afpovertcp._tcp",
    "_ssh._tcp",
    "_rfb._tcp",
    "_nvstream._tcp",
    "_http._tcp",
    "_adb._tcp",
    "_axis-video._tcp",
];

const A: u16 = 1;
const PTR: u16 = 12;
const TXT: u16 = 16;

#[derive(Clone, Debug, Default)]
pub struct Found {
    pub host: String,
    pub services: Vec<MdnsService>,
}

pub fn discover(source: Ipv4Addr) -> HashMap<Ipv4Addr, Found> {
    collect(source).unwrap_or_default()
}

fn collect(source: Ipv4Addr) -> std::io::Result<HashMap<Ipv4Addr, Found>> {
    let socket = UdpSocket::bind((source, 0))?;
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut found: HashMap<Ipv4Addr, Found> = HashMap::new();
    let mut asked: BTreeSet<String> = SERVICES.iter().map(|s| (*s).to_owned()).collect();
    let mut buffer = [0u8; 9000];
    let started = Instant::now();
    let mut round = 0;
    while started.elapsed() < Duration::from_millis(4500) {
        // Ask twice, because multicast over Wi-Fi often gets lost.
        if round < 2 && started.elapsed() >= Duration::from_millis(1500 * round) {
            let names: Vec<String> = asked.iter().map(|s| format!("{s}.local")).collect();
            for group in names.chunks(12) {
                socket.send_to(&question(group), ("224.0.0.251", 5353))?;
            }
            socket.send_to(&question(&["_services._dns-sd._udp.local".into()]), ("224.0.0.251", 5353))?;
            round += 1;
        }
        let Ok((n, from)) = socket.recv_from(&mut buffer) else { continue };
        let IpAddr::V4(ip) = from.ip() else { continue };
        let Some(records) = parse(&buffer[..n]) else { continue };
        for (_, data) in &records {
            // Devices also list service types that are not in the table above.
            if let Data::Ptr(target) = data
                && let Some(service) = target.strip_suffix(".local")
                && service.starts_with('_')
                && service.split('.').count() == 2
                && asked.len() < 80
                && asked.insert(service.to_owned())
            {
                socket.send_to(&question(std::slice::from_ref(target)), ("224.0.0.251", 5353))?;
            }
        }
        merge(found.entry(ip).or_default(), ip, records);
    }
    found.retain(|_, f| !f.host.is_empty() || !f.services.is_empty());
    Ok(found)
}

fn merge(found: &mut Found, ip: Ipv4Addr, records: Vec<(String, Data)>) {
    for (name, data) in records {
        match data {
            Data::Address(address) if address == ip => {
                found.host = name.trim_end_matches(".local").to_owned();
            }
            Data::Ptr(target) => {
                if let Some((instance, service)) = split_instance(&target) {
                    entry(found, instance, service);
                }
            }
            Data::Txt(txt) => {
                if let Some((instance, service)) = split_instance(&name) {
                    entry(found, instance, service).txt = txt;
                }
            }
            _ => {}
        }
    }
}

fn entry<'a>(found: &'a mut Found, instance: &str, service: &str) -> &'a mut MdnsService {
    let position =
        found.services.iter().position(|s| s.instance == instance && s.service == service).unwrap_or_else(
            || {
                found.services.push(MdnsService {
                    service: service.to_owned(),
                    instance: instance.to_owned(),
                    txt: Vec::new(),
                });
                found.services.len() - 1
            },
        );
    &mut found.services[position]
}

/// Splits `Office printer._ipp._tcp.local` into its name and service.
fn split_instance(name: &str) -> Option<(&str, &str)> {
    let name = name.strip_suffix(".local")?;
    let at = name.find("._")?;
    let service = &name[at + 1..];
    (service.ends_with("._tcp") || service.ends_with("._udp")).then_some((&name[..at], service))
}

fn question(names: &[String]) -> Vec<u8> {
    let mut packet = vec![0, 0, 0, 0, 0, names.len() as u8, 0, 0, 0, 0, 0, 0];
    for name in names {
        for label in name.split('.') {
            let label = &label.as_bytes()[..label.len().min(63)];
            packet.push(label.len() as u8);
            packet.extend_from_slice(label);
        }
        packet.push(0);
        // Class IN, with the "please answer me directly" bit.
        packet.extend_from_slice(&[0, PTR as u8, 0x80, 1]);
    }
    packet
}

#[derive(Debug, PartialEq)]
enum Data {
    Address(Ipv4Addr),
    Ptr(String),
    Txt(Vec<(String, String)>),
}

fn u16_at(packet: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(packet.get(at..at + 2)?.try_into().ok()?))
}

/// Reads a possibly compressed name; returns it with the position after it.
fn read_name(packet: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut after = None;
    for _ in 0..64 {
        let len = *packet.get(at)? as usize;
        match len {
            0 => return Some((labels.join("."), after.unwrap_or(at + 1))),
            1..=63 => {
                labels.push(String::from_utf8_lossy(packet.get(at + 1..at + 1 + len)?).into_owned());
                at += 1 + len;
            }
            192.. => {
                after.get_or_insert(at + 2);
                at = (u16_at(packet, at)? & 0x3FFF) as usize;
            }
            _ => return None,
        }
    }
    None
}

fn parse(packet: &[u8]) -> Option<Vec<(String, Data)>> {
    let questions = u16_at(packet, 4)?;
    let answers = u16_at(packet, 6)? as usize + u16_at(packet, 8)? as usize + u16_at(packet, 10)? as usize;
    let mut at = 12;
    for _ in 0..questions {
        at = read_name(packet, at)?.1 + 4;
    }
    let mut records = Vec::new();
    for _ in 0..answers {
        let Some((name, next)) = read_name(packet, at) else { break };
        let (Some(kind), Some(len)) = (u16_at(packet, next), u16_at(packet, next + 8)) else { break };
        let start = next + 10;
        let Some(data) = packet.get(start..start + len as usize) else { break };
        at = start + len as usize;
        match kind {
            A if data.len() == 4 => {
                records.push((name, Data::Address(Ipv4Addr::new(data[0], data[1], data[2], data[3]))));
            }
            PTR => {
                if let Some((target, _)) = read_name(packet, start) {
                    records.push((name, Data::Ptr(target)));
                }
            }
            TXT => records.push((name, Data::Txt(read_txt(data)))),
            _ => {}
        }
    }
    Some(records)
}

fn read_txt(mut data: &[u8]) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    while let Some((&len, rest)) = data.split_first() {
        let len = (len as usize).min(rest.len());
        let text = String::from_utf8_lossy(&rest[..len]);
        if let Some((key, value)) = text.split_once('=') {
            pairs.push((key.to_owned(), value.to_owned()));
        }
        data = &rest[len..];
    }
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_compressed_answers() {
        let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 1];
        // _ipp._tcp.local PTR Office._ipp._tcp.local (compressed)
        packet.extend(b"\x04_ipp\x04_tcp\x05local\x00");
        packet.extend([0, 12, 0, 1, 0, 0, 0, 9, 0, 9]);
        let target = packet.len();
        packet.extend(b"\x06Office\xC0\x0C");
        // TXT record that points at the name above
        packet.extend([0xC0, target as u8, 0, 16, 0, 1, 0, 0, 0, 9, 0, 8]);
        packet.extend(b"\x07ty=Demo");
        let mut found = Found::default();
        merge(&mut found, Ipv4Addr::LOCALHOST, parse(&packet).unwrap());
        assert_eq!(found.services.len(), 1);
        assert_eq!(found.services[0].instance, "Office");
        assert_eq!(found.services[0].service, "_ipp._tcp");
        assert_eq!(found.services[0].get("TY"), Some("Demo"));
    }

    #[test]
    fn endless_name_loops_are_rejected() {
        let packet = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C];
        assert!(parse(&packet).is_none());
        assert!(parse(&[1, 2, 3]).is_none());
    }
}
