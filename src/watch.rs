//! Looks at the network again and again, and tells when an unknown device appears.
//!
//! It runs on its own thread and shows the notification itself, because a minimised
//! window does nothing until it is opened again.

use crate::history::Identity;
use crate::model::{Device, Mac};
use crate::net::Network;
use crate::nmap::Nmap;
use crate::{os, scan};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;

/// One look at all networks.
pub struct Check {
    /// Seconds since 1970.
    pub time: u64,
    pub devices: usize,
    pub newcomers: Vec<Device>,
    pub problem: Option<String>,
}

/// The devices that need no alert.
#[derive(Default)]
pub struct Known {
    devices: Vec<Key>,
    /// The ranges where these devices are. The first look at any other range only
    /// learns, or else every device there would be an alert.
    ranges: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Key {
    Same(Identity),
    /// All that is known about a device behind a router.
    Address(Ipv4Addr),
}

fn key(device: &Device) -> Key {
    Identity::of(&device.evidence).map_or(Key::Address(device.ip), Key::Same)
}

impl Known {
    pub fn add<'a>(&mut self, ranges: impl IntoIterator<Item = &'a str>, devices: &[Device]) {
        self.ranges.extend(ranges.into_iter().map(str::to_owned));
        for device in devices {
            let key = key(device);
            if !self.devices.contains(&key) {
                self.devices.push(key);
            }
        }
    }

    /// The devices that were never seen before. From now on they are known.
    fn newcomers(&mut self, range: &str, found: &[Device]) -> Vec<Device> {
        let new: Vec<Device> = found
            .iter()
            .filter(|d| !d.evidence.is_self && !self.devices.contains(&key(d)))
            .cloned()
            .collect();
        let learning = !self.ranges.iter().any(|r| r == range);
        self.add([range], &new);
        if learning { Vec::new() } else { new }
    }
}

/// Runs until it is dropped.
pub struct Watch {
    pub checks: Receiver<Check>,
    /// Closed when this is dropped, which wakes up the thread.
    _stop: Sender<()>,
    cancel: Arc<AtomicBool>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

pub fn start(
    networks: Vec<Network>,
    every: Duration,
    mut known: Known,
    mut nmap: Option<Nmap>,
    notify: Arc<dyn Fn() + Send + Sync>,
) -> Watch {
    let (send, checks) = channel();
    let (stop, stopped) = channel::<()>();
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    std::thread::spawn(move || {
        let place = Place::all().next();
        loop {
            if nmap.is_none() {
                nmap = Nmap::prepare().ok();
            }
            let check = look(&networks, place.as_ref(), &mut known, nmap.as_ref(), &flag);
            if flag.load(Ordering::Relaxed) {
                return;
            }
            if let Some(text) = alert(&check.newcomers) {
                os::notify("Unknown device on your network", &text);
            }
            if send.send(check).is_err() {
                return;
            }
            notify();
            if stopped.recv_timeout(every) != Err(RecvTimeoutError::Timeout) {
                return;
            }
        }
    });
    Watch { checks, _stop: stop, cancel }
}

fn look(
    networks: &[Network],
    place: Option<&Place>,
    known: &mut Known,
    nmap: Option<&Nmap>,
    cancel: &AtomicBool,
) -> Check {
    let mut check = Check { time: os::now(), devices: 0, newcomers: Vec::new(), problem: None };
    // A laptop may be somewhere else by now, where nobody allowed a scan.
    if !Place::all().any(|p| Some(&p) == place) {
        check.problem = Some("This computer is on another network now, so nothing was checked.".into());
        return check;
    }
    let current = os::networks();
    for network in networks {
        // The address of this computer can change while it is watching.
        let now = if network.routed {
            Some(network)
        } else {
            current.iter().find(|n| n.adapter == network.adapter && n.cidr() == network.cidr())
        };
        let Some(now) = now else {
            check.problem = Some(format!("Not connected to {}.", network.cidr()));
            continue;
        };
        let (mut found, problem) = scan::look(now, nmap, cancel);
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        check.problem = check.problem.or(problem);
        // A computer with two connections also meets itself.
        found.retain(|d| !current.iter().any(|n| n.ip == d.ip && n.ip != now.ip));
        check.devices += found.len();
        check.newcomers.extend(known.newcomers(&network.cidr(), &found));
    }
    check
}

/// Where this computer is, recognised by the router it uses.
#[derive(Debug, PartialEq)]
enum Place {
    Router(Mac),
    Range(String),
}

impl Place {
    /// One for every connection, because a VPN adds another one without moving the
    /// computer. The main connection comes first.
    fn all() -> impl Iterator<Item = Self> {
        let never = AtomicBool::new(false);
        os::networks().into_iter().map(move |network| {
            let mac = network.gateway.and_then(|gateway| {
                // One lost answer must not look like another place.
                (0..3).find_map(|_| os::arp_sweep(network.ip, &[gateway], &never).remove(&gateway))
            });
            mac.map_or_else(|| Self::Range(network.cidr()), Self::Router)
        })
    }
}

fn alert(newcomers: &[Device]) -> Option<String> {
    let first = newcomers.first()?;
    let name = format!("{} ({})", first.report.name, first.ip);
    Some(match newcomers.len() {
        1 => name,
        n => format!("{name} and {} more", n - 1),
    })
}

/// Phones and new PCs make up an address for every network, and may change it.
pub fn has_made_up_mac(device: &Device) -> bool {
    device.evidence.mac.is_some_and(|mac| mac[0] & 0x02 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Evidence, Stage};

    fn device(host: u8, mac: Option<u8>) -> Device {
        let mac = mac.map(|m| [0x00, 0x00, 0x5E, 0x00, 0x53, m]);
        Device::new([10, 0, 0, host].into(), Evidence { mac, ..Default::default() }, Stage::Waiting)
    }

    fn hosts(devices: &[Device]) -> Vec<u8> {
        devices.iter().map(|d| d.ip.octets()[3]).collect()
    }

    #[test]
    fn a_new_device_is_reported_once() {
        let mut known = Known::default();
        known.add(["10.0.0.0/24"], &[device(1, Some(1)), device(2, None)]);
        // A known device with another address is still known.
        let found = [device(9, Some(1)), device(2, None), device(3, Some(3)), device(4, None)];
        let new = known.newcomers("10.0.0.0/24", &found);
        assert_eq!(hosts(&new), [3, 4]);
        assert!(known.newcomers("10.0.0.0/24", &found).is_empty());
        assert_eq!(alert(&new).unwrap(), format!("{} (10.0.0.3) and 1 more", new[0].report.name));
    }

    #[test]
    fn the_first_look_at_an_unknown_range_only_learns() {
        let mut known = Known::default();
        known.add(["10.0.9.0/24"], &[device(1, Some(1))]);
        assert!(known.newcomers("10.0.0.0/24", &[device(2, Some(2))]).is_empty());
        assert_eq!(hosts(&known.newcomers("10.0.0.0/24", &[device(2, Some(2)), device(3, Some(3))])), [3]);
    }

    #[test]
    fn this_computer_is_never_new() {
        let mut own = device(7, Some(7));
        own.evidence.is_self = true;
        let mut known = Known::default();
        known.add(["10.0.0.0/24"], &[]);
        assert!(known.newcomers("10.0.0.0/24", &[own]).is_empty());
    }
}
