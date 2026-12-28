//! The network to scan, and Wake-on-LAN.

use crate::model::Mac;
use crate::os;
use std::net::{Ipv4Addr, UdpSocket};

/// The largest range that is scanned: 1024 addresses.
const LARGEST: u8 = 22;

#[derive(Clone, Debug, PartialEq)]
pub struct Network {
    pub adapter: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    /// The name servers this network uses, wherever they are.
    pub dns: Vec<Ipv4Addr>,
    /// The user typed this range. It is behind a router, for example another VLAN, so
    /// this computer has no address in it and `ip` is only the first of the range.
    pub routed: bool,
}

impl Network {
    /// A range that the user typed, such as `10.0.20.0/24`.
    pub fn parse(text: &str, dns: &[Ipv4Addr]) -> Result<Self, String> {
        let example = "Type a range such as 10.0.20.0/24.";
        let (ip, prefix) = text.trim().split_once('/').ok_or(example)?;
        let ip: Ipv4Addr = ip.trim().parse().map_err(|_| example)?;
        let prefix: u8 = prefix.trim().parse().ok().filter(|p| *p <= 32).ok_or(example)?;
        if prefix < LARGEST {
            return Err(format!("This range is too large. Use /{LARGEST} or a higher number."));
        }
        let mut network = Self {
            adapter: "Added range".into(),
            ip,
            prefix,
            gateway: None,
            dns: dns.to_vec(),
            routed: true,
        };
        network.ip = network.base();
        // A private range cannot end outside the private addresses, because it is small.
        if !network.ip.is_private() {
            return Err("Only private ranges can be added (10.x, 172.16-31.x and 192.168.x).".into());
        }
        Ok(network)
    }

    /// The address to ask from.
    pub fn source(&self) -> Ipv4Addr {
        if self.routed { Ipv4Addr::UNSPECIFIED } else { self.ip }
    }

    pub fn overlaps(&self, other: &Network) -> bool {
        self.contains(other.base()) || other.contains(self.base())
    }

    /// The range to scan. Anything larger than a /22 is narrowed to the /24
    /// around this computer, so a scan never covers thousands of addresses.
    pub fn scan_prefix(&self) -> u8 {
        if self.prefix < LARGEST { 24 } else { self.prefix }
    }

    pub fn base(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.ip) & mask(self.scan_prefix()))
    }

    pub fn cidr(&self) -> String {
        format!("{}/{}", self.base(), self.scan_prefix())
    }

    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let prefix = self.scan_prefix();
        let base = u32::from(self.base());
        let size = 1u64 << (32 - prefix);
        if size <= 2 {
            return (0..size).map(|i| Ipv4Addr::from(base + i as u32)).collect();
        }
        (1..size - 1).map(|i| Ipv4Addr::from(base + i as u32)).collect()
    }

    /// Name servers inside a private network. Asking any other one for the names of
    /// devices would tell a company on the internet which addresses are in use here.
    pub fn local_dns(&self) -> Vec<Ipv4Addr> {
        self.dns.iter().copied().filter(Ipv4Addr::is_private).collect()
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.scan_prefix()) == u32::from(self.base())
    }
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32)) }
}

/// Sends the "magic packet" that switches on devices with Wake-on-LAN enabled.
pub fn wake(mac: &Mac) -> std::io::Result<()> {
    let mut packet = vec![0xFF; 6];
    for _ in 0..16 {
        packet.extend_from_slice(mac);
    }
    let mut sent = false;
    let mut last_error = None;
    for network in os::networks() {
        let result = UdpSocket::bind((network.ip, 0)).and_then(|socket| {
            socket.set_broadcast(true)?;
            socket.send_to(&packet, (Ipv4Addr::BROADCAST, 9))
        });
        match result {
            Ok(_) => sent = true,
            Err(e) => last_error = Some(e),
        }
    }
    match last_error {
        Some(e) if !sent => Err(e),
        _ if sent => Ok(()),
        _ => Err(std::io::Error::other("no network connection")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(ip: [u8; 4], prefix: u8) -> Network {
        Network {
            adapter: "test".into(),
            ip: ip.into(),
            prefix,
            gateway: None,
            dns: Vec::new(),
            routed: false,
        }
    }

    #[test]
    fn a_24_has_254_hosts() {
        let n = network([10, 0, 0, 7], 24);
        assert_eq!(n.cidr(), "10.0.0.0/24");
        let hosts = n.hosts();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(hosts[253], Ipv4Addr::new(10, 0, 0, 254));
    }

    #[test]
    fn typed_ranges_are_checked() {
        let range = |text| Network::parse(text, &[]);
        assert_eq!(range(" 10.0.20.7/24 ").unwrap().cidr(), "10.0.20.0/24");
        assert_eq!(range("10.0.0.5/32").unwrap().hosts(), [Ipv4Addr::new(10, 0, 0, 5)]);
        for wrong in ["", "10.0.0.0", "10.0.0/24", "10.0.0.0/33", "10.0.0.0/x", "10.0.0.0/8", "8.8.8.0/24"] {
            assert!(range(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn overlapping_ranges_are_noticed() {
        let (a, b) = (network([10, 0, 0, 7], 24), Network::parse("10.0.0.128/25", &[]).unwrap());
        assert!(a.overlaps(&b) && b.overlaps(&a) && a.overlaps(&a));
        assert!(!a.overlaps(&Network::parse("10.0.1.0/24", &[]).unwrap()));
    }

    #[test]
    fn only_private_name_servers_are_asked() {
        let mut n = network([10, 0, 0, 7], 24);
        n.dns = vec![[8, 8, 8, 8].into(), [10, 0, 0, 1].into(), [127, 0, 0, 53].into(), [1, 1, 1, 1].into()];
        assert_eq!(n.local_dns(), [Ipv4Addr::new(10, 0, 0, 1)]);
    }

    #[test]
    fn large_networks_are_narrowed_around_this_computer() {
        let n = network([10, 20, 30, 40], 8);
        assert_eq!(n.cidr(), "10.20.30.0/24");
        assert!(n.contains(Ipv4Addr::new(10, 20, 30, 1)));
        assert!(!n.contains(Ipv4Addr::new(10, 20, 31, 1)));
    }
}
