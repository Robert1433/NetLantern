//! NetBIOS name lookup: Windows PCs, NAS boxes and some printers answer with
//! their computer name and workgroup.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

pub fn lookup(source: Ipv4Addr, ip: Ipv4Addr) -> Option<(String, String)> {
    let socket = UdpSocket::bind((source, 0)).ok()?;
    socket.set_read_timeout(Some(Duration::from_millis(1200))).ok()?;
    let mut query = vec![0x4E, 0x4C, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20];
    // The wildcard name "*", padded with zeros, in NetBIOS half-byte encoding.
    query.extend(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    query.extend([0, 0, 0x21, 0, 1]);
    socket.send_to(&query, (ip, 137)).ok()?;
    let mut buffer = [0u8; 1500];
    let (n, from) = socket.recv_from(&mut buffer).ok()?;
    (from.ip() == ip).then(|| parse(&buffer[..n])).flatten()
}

fn parse(packet: &[u8]) -> Option<(String, String)> {
    let count = *packet.get(56)? as usize;
    let (mut name, mut group) = (String::new(), String::new());
    for entry in packet.get(57..)?.as_chunks::<18>().0.iter().take(count) {
        let text = String::from_utf8_lossy(&entry[..15]).trim().to_owned();
        let is_group = entry[16] & 0x80 != 0;
        if entry[15] == 0 && is_group && group.is_empty() {
            group = text;
        } else if entry[15] == 0 && !is_group && name.is_empty() {
            name = text;
        }
    }
    (!name.is_empty()).then_some((name, group))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_name_and_workgroup() {
        let mut packet = vec![0u8; 56];
        packet.push(2);
        packet.extend(b"DEMO-PC        \x00\x04\x00");
        packet.extend(b"WORKGROUP      \x00\x84\x00");
        assert_eq!(parse(&packet), Some(("DEMO-PC".into(), "WORKGROUP".into())));
        assert_eq!(parse(&packet[..40]), None);
    }
}
