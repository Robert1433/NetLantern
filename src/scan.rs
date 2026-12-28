//! Runs a scan in the background and reports results as they come in.

use crate::model::{Device, Evidence, SnmpInfo, Stage};
use crate::net::Network;
use crate::nmap::{self, Nmap};
use crate::os;
use crate::probe::{http, ipp, mdns, netbios, snmp, ssdp, tv};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};

/// Nmap processes that run at the same time.
const PARALLEL: usize = 6;

// Few events exist at a time, so their size does not matter.
#[allow(clippy::large_enum_variant)]
pub enum Event {
    NmapReady(Result<Nmap, String>),
    Discovering,
    /// The devices of one network.
    Found(Vec<Device>),
    Updated(Device),
    Problem(String),
    /// The answer to `snmp`.
    Snmp(Result<SnmpInfo, String>),
    Finished,
}

/// A running scan. Dropping it stops the scan.
pub struct Scan {
    pub events: Receiver<Event>,
    cancel: Arc<AtomicBool>,
}

impl Drop for Scan {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

type Notify = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone)]
struct Reporter {
    sender: Sender<Event>,
    notify: Notify,
}

impl Reporter {
    fn send(&self, event: Event) {
        let _ = self.sender.send(event);
        (self.notify)();
    }
}

fn start(notify: Notify, work: impl FnOnce(&Reporter, &AtomicBool) + Send + 'static) -> Scan {
    let (sender, events) = channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    std::thread::spawn(move || {
        let reporter = Reporter { sender, notify };
        work(&reporter, &flag);
        reporter.send(Event::Finished);
    });
    Scan { events, cancel }
}

/// Only finds the devices, without asking them what they are. Also returns what went
/// wrong, because some ways of finding devices can still work then.
pub fn look(network: &Network, nmap: Option<&Nmap>, cancel: &AtomicBool) -> (Vec<Device>, Option<String>) {
    let (sender, events) = channel();
    let reporter = Reporter { sender, notify: Arc::new(|| {}) };
    let found = discover(network, nmap, &reporter, cancel);
    let problem = events.try_iter().find_map(|e| if let Event::Problem(p) = e { Some(p) } else { None });
    (found.into_iter().map(|(ip, e)| Device::new(ip, e, Stage::Waiting)).collect(), problem)
}

/// Scans whole networks, one after another. `nmap` is prepared first when it is not
/// ready yet.
pub fn networks(networks: Vec<Network>, nmap: Option<Nmap>, notify: Notify) -> Scan {
    start(notify, move |reporter, cancel| {
        let nmap = nmap.or_else(|| {
            let result = Nmap::prepare();
            let ready = result.as_ref().ok().cloned();
            reporter.send(Event::NmapReady(result));
            ready
        });
        let mut all = Vec::new();
        for network in networks {
            reporter.send(Event::Discovering);
            let found = discover(&network, nmap.as_ref(), reporter, cancel);
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            let list = found.iter().map(|(ip, e)| Device::new(*ip, e.clone(), Stage::Waiting)).collect();
            reporter.send(Event::Found(list));
            all.push((network, found));
        }
        for (network, found) in all {
            identify_all(&network, found, nmap.as_ref(), reporter, cancel);
        }
    })
}

/// Looks closer at a single device.
pub fn deep(device: &Device, nmap: Nmap, notify: Notify) -> Scan {
    let (ip, mut evidence) = (device.ip, device.evidence.clone());
    start(notify, move |reporter, cancel| {
        reporter.send(Event::Updated(Device::new(ip, evidence.clone(), Stage::Scanning)));
        match nmap.deep_scan(ip, cancel) {
            Ok(result) => {
                evidence.deep |= !result.unfinished;
                merge_scan(&mut evidence, result);
            }
            Err(e) => reporter.send(Event::Problem(format!("Deep scan of {ip}: {e}"))),
        }
        reporter.send(Event::Updated(Device::new(ip, evidence, Stage::Done)));
    })
}

/// Asks one device over SNMP, with the access code from the user.
pub fn snmp(ip: Ipv4Addr, code: String, notify: Notify) -> Scan {
    start(notify, move |reporter, cancel| {
        reporter.send(Event::Snmp(snmp::read((ip, 161).into(), &code, cancel)));
    })
}

fn discover(
    network: &Network,
    nmap: Option<&Nmap>,
    reporter: &Reporter,
    cancel: &AtomicBool,
) -> BTreeMap<Ipv4Addr, Evidence> {
    let source = network.ip;
    // Four independent ways of finding devices; each one catches some that others miss.
    let (hosts, macs, upnp, bonjour) = std::thread::scope(|scope| {
        let hosts = scope.spawn(|| nmap.map(|n| n.discover(network, cancel)));
        // These do not cross a router.
        let near = !network.routed;
        let sweep =
            move || if near { os::arp_sweep(source, &network.hosts(), cancel) } else { BTreeMap::new() };
        let macs = scope.spawn(sweep);
        let upnp = scope.spawn(move || if near { ssdp::discover(source) } else { Default::default() });
        let bonjour = scope.spawn(move || if near { mdns::discover(source) } else { Default::default() });
        (hosts.join(), macs.join(), upnp.join(), bonjour.join())
    });

    let mut found: BTreeMap<Ipv4Addr, Evidence> = BTreeMap::new();
    match hosts {
        Ok(Some(Ok(hosts))) => found.extend(hosts),
        Ok(Some(Err(e))) if !cancel.load(Ordering::Relaxed) => {
            reporter.send(Event::Problem(format!("Nmap discovery: {e}")));
        }
        _ => {}
    }
    for (ip, mac) in macs.unwrap_or_default() {
        found.entry(ip).or_default().mac = Some(mac);
    }
    for (ip, info) in upnp.unwrap_or_default() {
        if network.contains(ip) {
            found.entry(ip).or_default().upnp = info;
        }
    }
    for (ip, info) in bonjour.unwrap_or_default() {
        if network.contains(ip) {
            let evidence = found.entry(ip).or_default();
            evidence.mdns_host = info.host;
            evidence.mdns = info.services;
        }
    }
    if !network.routed {
        let own = found.entry(network.ip).or_default();
        own.is_self = true;
        own.netbios_name = os::host_name();
    }
    for (ip, evidence) in &mut found {
        evidence.unfinished = true;
        evidence.is_gateway = network.gateway == Some(*ip);
        if let (Some(mac), Some(nmap)) = (evidence.mac, nmap) {
            evidence.vendor = nmap.vendor(&mac).unwrap_or_default().to_owned();
        }
    }
    found
}

fn identify_all(
    network: &Network,
    found: BTreeMap<Ipv4Addr, Evidence>,
    nmap: Option<&Nmap>,
    reporter: &Reporter,
    cancel: &AtomicBool,
) {
    let missing: Vec<Ipv4Addr> = if network.routed {
        Vec::new()
    } else {
        network.hosts().into_iter().filter(|ip| !found.contains_key(ip)).collect()
    };
    let queue: Mutex<Vec<(Ipv4Addr, Evidence)>> = Mutex::new(found.into_iter().rev().collect());
    let still_looking = AtomicBool::new(true);
    let failures = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        // Phones that sleep often miss the first question, so ask the silent
        // addresses once more while the known devices are being identified.
        scope.spawn(|| {
            for (ip, mac) in os::arp_sweep(network.ip, &missing, cancel) {
                let vendor = nmap.and_then(|n| n.vendor(&mac)).unwrap_or_default().to_owned();
                let evidence = Evidence { mac: Some(mac), vendor, unfinished: true, ..Default::default() };
                reporter.send(Event::Updated(Device::new(ip, evidence.clone(), Stage::Waiting)));
                queue.lock().unwrap().push((ip, evidence));
            }
            still_looking.store(false, Ordering::Release);
        });
        for _ in 0..PARALLEL {
            scope.spawn(|| {
                while !cancel.load(Ordering::Relaxed) {
                    // Read the flag first: once it is down, nothing is added any more.
                    let more_may_come = still_looking.load(Ordering::Acquire);
                    let next = queue.lock().unwrap().pop();
                    let Some((ip, mut evidence)) = next else {
                        if !more_may_come {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        continue;
                    };
                    reporter.send(Event::Updated(Device::new(ip, evidence.clone(), Stage::Scanning)));
                    if let Some((name, group)) = netbios::lookup(network.source(), ip)
                        && !evidence.is_self
                    {
                        evidence.netbios_name = name;
                        evidence.netbios_group = group;
                    }
                    match nmap.map(|n| n.identify(ip, cancel)) {
                        Some(Ok(result)) => merge_scan(&mut evidence, result),
                        Some(Err(e)) if !cancel.load(Ordering::Relaxed) => {
                            // One message is enough when Nmap fails for every device.
                            if failures.fetch_add(1, Ordering::Relaxed) == 0 {
                                reporter.send(Event::Problem(format!("Nmap on {ip}: {e}")));
                            }
                        }
                        _ => {}
                    }
                    confirm_web_pages(ip, &mut evidence);
                    if evidence.has_port(631) {
                        evidence.printer = ipp::query(ip);
                    }
                    evidence.tv = tv::query(ip, &evidence);
                    reporter.send(Event::Updated(Device::new(ip, evidence, Stage::Done)));
                }
            });
        }
    });
}

/// Some small web servers confuse Nmap, so ask them for their page directly.
fn confirm_web_pages(ip: Ipv4Addr, evidence: &mut Evidence) {
    for port in &mut evidence.ports {
        if port.confirmed || !port.service.starts_with("http") || port.number == 443 {
            continue;
        }
        if let Some(page) = http::get(ip, port.number, "/") {
            port.confirmed = true;
            if let (Some(title), None) = (http::title(&page), port.script("http-title")) {
                port.scripts.push(("http-title".into(), title));
            }
        }
    }
}

/// Adds new scan results without losing what earlier steps found.
fn merge_scan(evidence: &mut Evidence, scan: Evidence) {
    evidence.unfinished = scan.unfinished;
    evidence.coverage = nmap::COVERAGE;
    for port in scan.ports {
        match evidence.ports.iter_mut().find(|p| p.number == port.number) {
            Some(known) => {
                let mut scripts = port.scripts.clone();
                scripts.extend(known.scripts.iter().filter(|(id, _)| port.script(id).is_none()).cloned());
                if !port.product.is_empty() || known.product.is_empty() {
                    *known = port;
                }
                known.scripts = scripts;
            }
            None => evidence.ports.push(port),
        }
    }
    evidence.ports.sort_by_key(|p| p.number);
    for script in scan.host_scripts {
        evidence.host_scripts.retain(|(id, _)| *id != script.0);
        evidence.host_scripts.push(script);
    }
    if !scan.os_guess.is_empty() {
        evidence.os_guess = scan.os_guess;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Port;

    #[test]
    fn merging_keeps_earlier_findings() {
        let port = |number, product: &str| Port { number, product: product.into(), ..Default::default() };
        let mut known = port(80, "Example httpd");
        known.scripts.push(("http-title".into(), "Hello".into()));
        let mut evidence = Evidence { ports: vec![known], ..Default::default() };
        let scan = Evidence { ports: vec![port(80, ""), port(22, "OpenSSH")], ..Default::default() };
        merge_scan(&mut evidence, scan);
        assert_eq!(evidence.ports.len(), 2);
        assert_eq!(evidence.ports[1].product, "Example httpd");
        assert_eq!(evidence.ports[1].script("http-title"), Some("Hello"));
    }
}
