//! Made-up devices for screenshots and for trying the app without a scan.
//! All addresses come from the ranges reserved for documentation.

use crate::history::{Annotation, Audit, Login, Status};
use crate::model::*;
use std::net::Ipv4Addr;

fn port(number: u16, service: &str, product: &str) -> Port {
    Port { number, service: service.into(), product: product.into(), confirmed: true, ..Default::default() }
}

fn titled(number: u16, title: &str) -> Port {
    Port { scripts: vec![("http-title".into(), title.into())], ..port(number, "http", "") }
}

fn mdns(service: &str, instance: &str, txt: &[(&str, &str)]) -> MdnsService {
    MdnsService {
        service: service.into(),
        instance: instance.into(),
        txt: txt.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect(),
    }
}

pub fn devices() -> Vec<Device> {
    let mut windows = port(135, "msrpc", "Microsoft Windows RPC");
    windows.os_type = "Windows".into();
    let supply = |name: &str, percent| Supply { name: name.into(), percent: Some(percent) };
    let certificate = "Subject: commonName=camera\nIssuer: commonName=camera\nPublic Key type: rsa\nPublic Key bits: 1024\nNot valid after:  2021-05-01T00:00:00";
    let mut old_certificate = port(443, "https", "");
    old_certificate.scripts.push(("ssl-cert".into(), certificate.into()));
    let list: Vec<(u8, &str, Evidence)> = vec![
        (
            1,
            "Example Networks",
            Evidence {
                is_gateway: true,
                ports: vec![port(53, "domain", "dnsmasq"), titled(80, "Router login")],
                ..Default::default()
            },
        ),
        (
            3,
            "Cisco Systems",
            Evidence {
                dns_name: "switch-1.example".into(),
                ports: vec![port(22, "ssh", "Cisco SSH"), titled(80, "Switch")],
                snmp: Some(SnmpInfo {
                    location: "Server room".into(),
                    uptime: Some(41 * 86_400),
                    ports: (1..=8)
                        .map(|n| NetPort {
                            name: format!("Gi0/{n}"),
                            note: match n {
                                1 => "To the router".into(),
                                2 => "Server".into(),
                                _ => String::new(),
                            },
                            up: n <= 5,
                            megabits: if n <= 2 { 1000 } else { 100 },
                        })
                        .collect(),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            4,
            "American Power Conversion",
            Evidence {
                dns_name: "server-room-ups.example".into(),
                ports: vec![titled(80, "APC | Log On")],
                snmp: Some(SnmpInfo {
                    ups: Some(UpsInfo {
                        model: "Smart-UPS 1500".into(),
                        charge: Some(100),
                        minutes: Some(42),
                        load: Some(31),
                        temperature: Some(27),
                        replace: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ),
        (
            10,
            "",
            Evidence {
                is_self: true,
                netbios_name: "MY-PC".into(),
                ports: vec![windows.clone(), port(445, "microsoft-ds", "")],
                ..Default::default()
            },
        ),
        (
            14,
            "Dell",
            Evidence {
                netbios_name: "OFFICE-PC".into(),
                netbios_group: "WORKGROUP".into(),
                ports: vec![
                    windows,
                    port(445, "microsoft-ds", ""),
                    port(3389, "ms-wbt-server", "Microsoft Terminal Services"),
                ],
                ..Default::default()
            },
        ),
        (
            20,
            "HP",
            Evidence {
                ports: vec![
                    titled(80, "HP Color LaserJet MFP"),
                    port(631, "ipp", ""),
                    port(9100, "jetdirect", ""),
                ],
                mdns: vec![
                    mdns("_ipp._tcp", "Office printer", &[]),
                    mdns("_uscan._tcp", "Office printer", &[]),
                ],
                printer: Some(PrinterInfo {
                    model: "HP Color LaserJet MFP M283fdw".into(),
                    name: "Office printer".into(),
                    location: "Second floor".into(),
                    state: "Ready".into(),
                    reasons: vec!["Marker supply low".into()],
                    color: Some(true),
                    duplex: Some(true),
                    paper: vec!["A4 (210x297mm)".into()],
                    supplies: vec![
                        supply("Black", 72),
                        supply("Cyan", 45),
                        supply("Magenta", 8),
                        supply("Yellow", 63),
                    ],
                }),
                ..Default::default()
            },
        ),
        (
            30,
            "Samsung Electronics",
            Evidence {
                ports: vec![
                    port(8001, "http", ""),
                    port(8002, "https", ""),
                    port(9197, "upnp", "Samsung AllShare"),
                ],
                mdns: vec![mdns("_airplay._tcp", "Living room TV", &[])],
                tv: Some(TvInfo {
                    platform: Some(TvPlatform::Samsung),
                    name: "Living room TV".into(),
                    model: "QE55Q80".into(),
                    os: "Tizen".into(),
                }),
                ..Default::default()
            },
        ),
        (
            31,
            "Google",
            Evidence {
                ports: vec![port(8008, "http", ""), port(8009, "castv2", "")],
                mdns: vec![mdns(
                    "_googlecast._tcp",
                    "cast",
                    &[("fn", "Bedroom Chromecast"), ("md", "Chromecast")],
                )],
                ..Default::default()
            },
        ),
        (
            40,
            "Synology",
            Evidence {
                netbios_name: "DISKSTATION".into(),
                ports: vec![
                    port(22, "ssh", "OpenSSH"),
                    port(445, "microsoft-ds", "Samba"),
                    titled(5000, "Synology DiskStation"),
                ],
                host_scripts: vec![
                    ("smb-protocols".into(), "\n  dialects: \n    NT LM 0.12 (SMBv1) [dangerous]".into()),
                    ("smb2-security-mode".into(), "Message signing enabled but not required".into()),
                ],
                ..Default::default()
            },
        ),
        (51, "", Evidence { ports: vec![port(62078, "tcpwrapped", "")], ..Default::default() }),
        (
            60,
            "Reolink",
            Evidence {
                ports: vec![
                    titled(80, "IP camera"),
                    port(554, "rtsp", ""),
                    port(21, "ftp", "vsftpd"),
                    port(23, "telnet", "BusyBox telnetd"),
                    old_certificate,
                ],
                ..Default::default()
            },
        ),
        (
            70,
            "Espressif",
            Evidence {
                ports: vec![titled(80, "Kitchen plug")],
                mdns: vec![mdns("_shelly._tcp", "kitchen-plug", &[])],
                mdns_host: "kitchen-plug".into(),
                ..Default::default()
            },
        ),
    ];
    list.into_iter()
        .map(|(host, vendor, mut evidence)| {
            evidence.vendor = vendor.into();
            evidence.coverage = crate::nmap::COVERAGE;
            evidence.mac = Some([0x00, 0x00, 0x5E, 0x00, 0x53, host]);
            Device::new(Ipv4Addr::new(192, 0, 2, host), evidence, Stage::Done)
        })
        .collect()
}

/// An audit with example notes for the office PC.
pub fn audit() -> Audit {
    let mut audit = Audit::new("Wi-Fi  ·  192.0.2.0/24".into());
    audit.name = "Example office".into();
    let login = Login {
        purpose: "Remote Desktop".into(),
        username: "example".into(),
        password: "not-a-real-one".into(),
    };
    audit.annotations.insert(
        Ipv4Addr::new(192, 0, 2, 14),
        Annotation {
            name: "Front desk PC".into(),
            kind: None,
            status: Status::Problem,
            notes: "Reception, ground floor. Remote Desktop should be limited to the office network.".into(),
            logins: vec![login],
            snmp_code: String::new(),
            edited: 0,
        },
    );
    for host in [1, 20, 40] {
        let checked = Annotation { status: Status::Checked, ..Default::default() };
        audit.annotations.insert(Ipv4Addr::new(192, 0, 2, host), checked);
    }
    audit.set_devices(&devices());
    audit
}

/// The same office a few months earlier, to show what a comparison finds.
pub fn earlier_audit() -> Audit {
    let mut list = devices();
    list.retain(|d| !matches!(d.ip.octets()[3], 31 | 60));
    for device in &mut list {
        let mut evidence = device.evidence.clone();
        match device.ip.octets()[3] {
            14 => evidence.ports.retain(|p| p.number != 3389),
            40 => evidence.ports.push(port(23, "telnet", "")),
            _ => continue,
        }
        *device = Device::new(device.ip, evidence, Stage::Done);
    }
    let evidence = Evidence {
        mac: Some([0x00, 0x00, 0x5E, 0x00, 0x53, 45]),
        netbios_name: "OLD-LAPTOP".into(),
        ports: vec![port(445, "microsoft-ds", "")],
        ..Default::default()
    };
    list.push(Device::new(Ipv4Addr::new(192, 0, 2, 45), evidence, Stage::Done));
    let mut audit = Audit::new("Wi-Fi  ·  192.0.2.0/24".into());
    audit.name = "Example office, spring".into();
    audit.scanned -= 100 * 24 * 3600;
    audit.set_devices(&list);
    audit
}
