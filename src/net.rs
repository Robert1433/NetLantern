//! The network to scan, and Wake-on-LAN.

use crate::model::Mac;
use crate::os;
use std::net::{Ipv4Addr, UdpSocket};
#[derive(Clone, Debug, PartialEq)]
pub struct Network {
    pub adapter: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    /// The name servers this network uses, wherever they are.
    pub dns: Vec<Ipv4Addr>,
}

impl Network {
    /// The range to scan. Anything larger than a /22 is narrowed to the /24
    /// around this computer, so a scan never covers thousands of addresses.
    pub fn scan_prefix(&self) -> u8 {
        if self.prefix < 22 { 24 } else { self.prefix }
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
        Network { adapter: "test".into(), ip: ip.into(), prefix, gateway: None, dns: Vec::new() }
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
