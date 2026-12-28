//! What changed between two audits.

use crate::history::{Annotation, Audit, Identity};
use crate::model::{Device, Kind, Severity, Warning};
use crate::nmap;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

/// One device, as the comparison shows it.
#[derive(Debug)]
pub struct Entry {
    pub ip: Ipv4Addr,
    pub name: String,
    pub kind: Kind,
}

#[derive(Debug, PartialEq)]
pub struct Change {
    pub text: String,
    /// A new security problem.
    pub alert: bool,
}

#[derive(Debug, Default)]
pub struct Comparison {
    pub added: Vec<Entry>,
    pub removed: Vec<Entry>,
    pub changed: Vec<(Entry, Vec<Change>)>,
    pub same: usize,
    /// One of the audits covers addresses that the other does not.
    pub other_network: bool,
}

pub fn compare(old: &Audit, new: &Audit) -> Comparison {
    let (before, after) = (old.devices(), new.devices());
    let pairs = pair(&before, &after);
    let mut result = Comparison { other_network: ranges(old) != ranges(new), ..Default::default() };
    for (i, device) in before.iter().enumerate() {
        if !pairs.iter().any(|p| p.0 == i) {
            result.removed.push(entry(device, old));
        }
    }
    for (i, device) in after.iter().enumerate() {
        match pairs.iter().find(|p| p.1 == i) {
            None => result.added.push(entry(device, new)),
            Some((earlier, _)) => match changes(&before[*earlier], device) {
                list if list.is_empty() => result.same += 1,
                list => result.changed.push((entry(device, new), list)),
            },
        }
    }
    result.added.sort_by_key(|e| e.ip);
    result.removed.sort_by_key(|e| e.ip);
    result.changed.sort_by_key(|(e, _)| e.ip);
    result
}

/// The ranges of an audit, without the name of the network adapter.
pub fn ranges(audit: &Audit) -> BTreeSet<&str> {
    audit.network.rsplit('·').next().unwrap_or_default().split(',').map(str::trim).collect()
}

fn entry(device: &Device, audit: &Audit) -> Entry {
    let note = audit.annotations.get(&device.ip);
    Entry { ip: device.ip, name: display_name(device, note).to_owned(), kind: device.report.kind }
}

/// The name to show for a device: the user's own, if there is one.
pub fn display_name<'a>(device: &'a Device, note: Option<&'a Annotation>) -> &'a str {
    note.map(|n| n.name.trim()).filter(|n| !n.is_empty()).unwrap_or(&device.report.name)
}

/// Finds the same device in both lists, as positions in them.
fn pair(before: &[Device], after: &[Device]) -> Vec<(usize, usize)> {
    // An audit from a backup knows this PC only by its MAC address.
    let has_self = |list: &[Device]| list.iter().any(|d| d.evidence.is_self);
    let both_self = has_self(before) && has_self(after);
    let ids = |list: &[Device]| {
        let id = |d: &Device| match d.evidence.mac {
            Some(mac) if d.evidence.is_self && !both_self => Some(Identity::Mac(mac)),
            _ => Identity::of(&d.evidence),
        };
        list.iter().map(id).collect::<Vec<_>>()
    };
    let (old_ids, new_ids) = (ids(before), ids(after));
    let count = |list: &[Option<Identity>], id| list.iter().filter(|i| **i == id).count();
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (j, id) in new_ids.iter().enumerate().filter(|(_, id)| id.is_some()) {
        // Several addresses can belong to one network card. Then the address decides.
        let shared = count(&old_ids, *id) > 1 || count(&new_ids, *id) > 1;
        let found =
            (0..before.len()).find(|&i| old_ids[i] == *id && (!shared || before[i].ip == after[j].ip));
        pairs.extend(found.map(|i| (i, j)));
    }
    // Without a MAC address on one side, the IP address is the best clue there is.
    for (j, device) in after.iter().enumerate() {
        let Some(i) = before.iter().position(|d| d.ip == device.ip) else { continue };
        let (a, b) = (before[i].evidence.mac, device.evidence.mac);
        let may_match = a.is_none() || b.is_none() || a == b;
        if may_match && !pairs.iter().any(|p| p.0 == i || p.1 == j) {
            pairs.push((i, j));
        }
    }
    pairs
}

fn changes(old: &Device, new: &Device) -> Vec<Change> {
    // A deeper scan looks at more. Only what both scans checked can be compared.
    let both_deep = old.evidence.deep && new.evidence.deep;
    let coverage = old.evidence.coverage.min(new.evidence.coverage);
    let both_snmp = old.evidence.snmp.is_some() && new.evidence.snmp.is_some();
    let usual = |device: &Device| {
        let mut device = usual_part(device, both_deep, coverage);
        if !both_snmp && device.evidence.snmp.take().is_some() {
            let chosen = device.chosen;
            device = Device::new(device.ip, device.evidence, device.stage);
            device.choose(chosen);
        }
        device
    };
    let shown = (old.report.score, new.report.score);
    let (old, new) = (&usual(old), &usual(new));
    let mut list = Vec::new();
    let mut add = |text: String, alert| list.push(Change { text, alert });
    let (a, b) = (&old.evidence, &new.evidence);
    let checked = !a.unfinished && !b.unfinished;
    if checked {
        if let (Ok(then), Ok(now)) = (old.report.score, new.report.score)
            && then != now
        {
            // The scans can differ in depth, and then the scores on the pages do too.
            let part = shown != (old.report.score, new.report.score);
            let part = if part { ", counting only what both scans checked" } else { "" };
            add(format!("Network score: {} (was {}){part}", now.value, then.value), now.value < then.value);
        }
        let texts = |d| findings(d).map(|w| w.text.as_str()).collect::<Vec<_>>();
        let (then, now) = (texts(old), texts(new));
        now.iter().filter(|w| !then.contains(w)).for_each(|w| add(format!("New: {w}"), true));
        then.iter().filter(|w| !now.contains(w)).for_each(|w| add(format!("No longer: {w}"), false));
    }
    if old.ip != new.ip {
        add(format!("Its address is now {} (was {})", new.ip, old.ip), false);
    }
    if !checked {
        add("One of the scans did not finish checking it, so its ports are not compared".into(), false);
        return list;
    }
    if old.report.kind != new.report.kind {
        add(format!("Category: {} (was {})", new.report.kind.label(), old.report.kind.label()), false);
    }
    for port in &b.ports {
        let label = |p: &crate::model::Port| {
            let name = if p.describe().is_empty() { p.service.clone() } else { p.describe() };
            if name.is_empty() { String::new() } else { format!(" ({name})") }
        };
        match a.port(port.number) {
            None => add(format!("Port {} opened{}", port.number, label(port)), false),
            Some(p) if !p.describe().is_empty() && !port.describe().is_empty() => {
                if p.describe() != port.describe() {
                    let text = format!("Port {}: {} (was {})", port.number, port.describe(), p.describe());
                    add(text, false);
                }
            }
            Some(_) => {}
        }
    }
    for port in a.ports.iter().filter(|p| !b.has_port(p.number)) {
        add(format!("Port {} closed", port.number), false);
    }
    list
}

/// The device as a normal scan sees it, or everything if both scans were deep.
fn usual_part(device: &Device, deep: bool, coverage: u8) -> Device {
    let mut e = device.evidence.clone();
    let script = |id: &str| {
        // A deep scan runs these extra ones in every version.
        nmap::is_usual_script(id, coverage) || deep && !nmap::is_usual_script(id, nmap::COVERAGE)
    };
    e.ports.iter_mut().for_each(|p| p.scripts.retain(|(id, _)| script(id)));
    e.host_scripts.retain(|(id, _)| script(id));
    if !deep {
        e.ports.retain(|p| nmap::is_usual_port(p.number, coverage));
        e.os_guess.clear();
    }
    let mut part = Device::new(device.ip, e, device.stage);
    part.choose(device.chosen);
    part
}

/// What was found on a device. Ink levels change all the time and say nothing here.
pub fn findings(device: &Device) -> impl Iterator<Item = &Warning> {
    device.report.warnings.iter().filter(|w| w.severity != Severity::Supplies)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Evidence, Port, Stage};

    fn port(number: u16, product: &str) -> Port {
        Port { number, service: "x".into(), product: product.into(), confirmed: true, ..Default::default() }
    }

    fn device(host: u8, mac: Option<u8>, ports: Vec<Port>) -> Device {
        let mac = mac.map(|m| [0x00, 0x00, 0x5E, 0x00, 0x53, m]);
        Device::new([192, 0, 2, host].into(), Evidence { mac, ports, ..Default::default() }, Stage::Done)
    }

    fn audit(devices: &[Device]) -> Audit {
        let mut audit = Audit::new("Wi-Fi  ·  192.0.2.0/24".into());
        audit.set_devices(devices);
        audit
    }

    fn texts(c: &Comparison) -> Vec<&str> {
        c.changed.iter().flat_map(|(_, l)| l.iter().map(|c| c.text.as_str())).collect()
    }

    #[test]
    fn finds_new_missing_and_changed_devices() {
        let old = audit(&[
            device(5, Some(1), vec![port(22, "OpenSSH 8")]),
            device(6, Some(2), vec![]),
            device(7, Some(3), vec![port(80, "")]),
        ]);
        let new = audit(&[
            device(9, Some(1), vec![port(22, "OpenSSH 9"), port(23, "")]),
            device(6, Some(4), vec![]),
            device(7, Some(3), vec![port(80, "")]),
        ]);
        let c = compare(&old, &new);
        // Another device took over address 6.
        assert_eq!((c.added.len(), c.removed.len(), c.same), (1, 1, 1));
        assert_eq!(c.changed.len(), 1);
        assert!(c.changed[0].1[..2].iter().all(|c| c.alert));
        assert_eq!(texts(&c)[0], "Network score: 75 (was 100)");
        assert!(texts(&c)[1].starts_with("New: Telnet is on"));
        assert_eq!(
            texts(&c)[2..],
            [
                "Its address is now 192.0.2.9 (was 192.0.2.5)",
                "Port 22: OpenSSH 9 (was OpenSSH 8)",
                "Port 23 opened (x)"
            ]
        );
        assert!(!c.other_network);
    }

    #[test]
    fn the_order_of_networks_does_not_matter() {
        let other = |a: &str, b: &str| compare(&Audit::new(a.into()), &Audit::new(b.into())).other_network;
        assert!(!other("Wi-Fi  ·  192.0.2.0/24", "Ethernet  ·  192.0.2.0/24"));
        assert!(!other("192.0.2.0/24, 10.0.9.0/24", "10.0.9.0/24, 192.0.2.0/24"));
        assert!(other("Wi-Fi  ·  192.0.2.0/24", "192.0.2.0/24, 10.0.9.0/24"));
    }

    #[test]
    fn devices_without_a_mac_are_matched_by_address() {
        let c = compare(&audit(&[device(5, None, vec![])]), &audit(&[device(5, Some(1), vec![])]));
        assert_eq!((c.added.len(), c.removed.len(), c.same), (0, 0, 1));
    }

    #[test]
    fn a_shared_network_card_does_not_mix_up_devices() {
        let two = [device(5, Some(1), vec![]), device(6, Some(1), vec![port(80, "")])];
        let c = compare(&audit(&two), &audit(&[two[1].clone(), two[0].clone()]));
        assert_eq!((c.same, c.changed.len()), (2, 0));
        let c = compare(&audit(&two), &audit(&two[1..]));
        assert_eq!((c.removed.len(), c.same), (1, 1));
    }

    #[test]
    fn checks_that_an_older_version_lacked_are_not_changes() {
        let old = device(5, Some(1), vec![port(445, "")]);
        let mut new = device(5, Some(1), vec![port(445, ""), port(1433, "")]);
        new.evidence.coverage = 1;
        let signing = "Message signing enabled but not required";
        new.evidence.host_scripts = vec![("smb2-security-mode".into(), signing.into())];
        assert_eq!(compare(&audit(std::slice::from_ref(&old)), &audit(std::slice::from_ref(&new))).same, 1);
        let mut later = old;
        later.evidence.coverage = 1;
        assert_eq!(compare(&audit(&[later]), &audit(&[new])).changed.len(), 1);
    }

    #[test]
    fn scores_are_compared_on_what_both_scans_checked() {
        let old = device(5, Some(1), vec![port(80, ""), port(23, "")]);
        let mut e = Evidence { mac: old.evidence.mac, deep: true, ..Default::default() };
        e.ports = vec![port(80, ""), Port { service: "redis".into(), ..port(7777, "") }];
        let deep = Device::new(old.ip, e, Stage::Done);
        assert_eq!(deep.report.score.unwrap().value, 75);
        let c = compare(&audit(&[old]), &audit(&[deep]));
        assert_eq!(texts(&c)[0], "Network score: 100 (was 75), counting only what both scans checked");
        assert!(!c.changed[0].1[0].alert);
    }

    #[test]
    fn a_deeper_or_interrupted_scan_is_not_a_change() {
        let plain = device(5, Some(1), vec![port(80, "")]);
        let mut deep = device(5, Some(1), vec![port(80, ""), port(1234, "")]);
        deep.evidence.deep = true;
        assert_eq!(
            compare(&audit(std::slice::from_ref(&plain)), &audit(std::slice::from_ref(&deep))).same,
            1
        );
        assert_eq!(compare(&audit(&[deep]), &audit(std::slice::from_ref(&plain))).same, 1);
        let mut stopped = device(5, Some(1), vec![]);
        stopped.evidence.unfinished = true;
        let c = compare(&audit(&[plain]), &audit(&[stopped]));
        assert!(texts(&c)[0].contains("did not finish") && texts(&c).len() == 1);
    }
}
