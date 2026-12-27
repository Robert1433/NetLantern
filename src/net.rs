//! Local network adapters, ARP and Wake-on-LAN.

use crate::model::Mac;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH, SendARP,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN, SOCKET_ADDRESS};

const IF_TYPE_LOOPBACK: u32 = 24;
const OPER_STATUS_UP: i32 = 1;

#[derive(Clone, Debug, PartialEq)]
pub struct Network {
    pub adapter: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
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

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.scan_prefix()) == u32::from(self.base())
    }
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32)) }
}

unsafe fn wide(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let len = (0..).take_while(|&i| *ptr.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

unsafe fn ipv4(address: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
    unsafe {
        let sockaddr = address.lpSockaddr;
        if sockaddr.is_null() || (*sockaddr).sa_family != AF_INET {
            return None;
        }
        let v4 = sockaddr as *const SOCKADDR_IN;
        Some(Ipv4Addr::from(u32::from_be((*v4).sin_addr.S_un.S_addr)))
    }
}

/// Connected IPv4 networks; the ones that lead to the internet come first.
pub fn networks() -> Vec<Network> {
    let mut size = 32 * 1024u32;
    let mut buffer: Vec<u64> = Vec::new();
    let mut status = 111;
    // The needed size can grow between two calls, so try a few times.
    for _ in 0..4 {
        buffer.resize(size as usize / 8 + 1, 0);
        status = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                std::ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != 111 {
            break;
        }
    }
    let mut found: Vec<(u32, Network)> = Vec::new();
    if status != 0 {
        return Vec::new();
    }
    unsafe {
        let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            let a = &*adapter;
            adapter = a.Next;
            if a.IfType == IF_TYPE_LOOPBACK || a.OperStatus != OPER_STATUS_UP {
                continue;
            }
            let mut gateway = None;
            let mut g = a.FirstGatewayAddress;
            while !g.is_null() && gateway.is_none() {
                gateway = ipv4(&(*g).Address);
                g = (*g).Next;
            }
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                let prefix = (*u).OnLinkPrefixLength;
                if let Some(ip) = ipv4(&(*u).Address)
                    && !ip.is_link_local()
                    && ip.is_private()
                    && prefix < 31
                {
                    found
                        .push((a.Ipv4Metric, Network { adapter: wide(a.FriendlyName), ip, prefix, gateway }));
                }
                u = (*u).Next;
            }
        }
    }
    found.sort_by_key(|(metric, n)| (n.gateway.is_none(), *metric));
    found.into_iter().map(|(_, n)| n).collect()
}

fn arp(ip: Ipv4Addr, source: Ipv4Addr) -> Option<Mac> {
    let mut mac = [0u8; 8];
    let mut len = mac.len() as u32;
    let status = unsafe {
        SendARP(u32::from(ip).to_be(), u32::from(source).to_be(), mac.as_mut_ptr().cast(), &mut len)
    };
    let mac: Mac = mac[..6].try_into().ok()?;
    (status == 0 && len == 6 && mac != [0; 6]).then_some(mac)
}

/// Asks every address for its MAC. Needs no driver and no admin rights, and it
/// also finds devices whose firewall ignores everything else.
pub fn arp_sweep(source: Ipv4Addr, hosts: &[Ipv4Addr], cancel: &AtomicBool) -> BTreeMap<Ipv4Addr, Mac> {
    let next = AtomicUsize::new(0);
    let found = Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for _ in 0..128.min(hosts.len()) {
            scope.spawn(|| {
                while !cancel.load(Ordering::Relaxed) {
                    let Some(&ip) = hosts.get(next.fetch_add(1, Ordering::Relaxed)) else {
                        break;
                    };
                    if let Some(mac) = arp(ip, source) {
                        found.lock().unwrap().insert(ip, mac);
                    }
                }
            });
        }
    });
    found.into_inner().unwrap()
}

/// Sends the "magic packet" that switches on devices with Wake-on-LAN enabled.
pub fn wake(mac: &Mac) -> std::io::Result<()> {
    let mut packet = vec![0xFF; 6];
    for _ in 0..16 {
        packet.extend_from_slice(mac);
    }
    let mut sent = false;
    let mut last_error = None;
    for network in networks() {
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
        Network { adapter: "test".into(), ip: ip.into(), prefix, gateway: None }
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
    fn large_networks_are_narrowed_around_this_computer() {
        let n = network([10, 20, 30, 40], 8);
        assert_eq!(n.cidr(), "10.20.30.0/24");
        assert!(n.contains(Ipv4Addr::new(10, 20, 30, 1)));
        assert!(!n.contains(Ipv4Addr::new(10, 20, 31, 1)));
    }
}
