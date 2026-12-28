//! Turns raw evidence into something a person can use: what the device is,
//! what can be done with it, and what deserves attention.

use crate::model::*;
use crate::{os, score};
use std::net::Ipv4Addr;

/// Advice differs between the systems this app runs on.
const WINDOWS: bool = cfg!(windows);

/// `chosen` is the user's own category, which also decides what is offered.
pub fn interpret(ip: Ipv4Addr, e: &Evidence, chosen: Option<Kind>) -> Report {
    let (guess, reasons) = classify(e);
    let kind = chosen.unwrap_or(guess);
    let platform = tv_platform(e);
    let warnings = warnings(e);
    Report {
        kind,
        guess,
        reasons,
        name: name(e, kind),
        model: model(e),
        remote: remote(ip, e, kind, platform),
        capabilities: capabilities(ip, e, kind, platform),
        facts: facts(ip, e),
        score: score::rate(e, &warnings),
        warnings,
    }
}

/// Collects votes for each category; the category with most points wins.
#[derive(Default)]
struct Votes(Vec<(Kind, i32, String)>);

impl Votes {
    fn add(&mut self, kind: Kind, points: i32, reason: impl Into<String>) {
        self.0.push((kind, points, reason.into()));
    }

    fn total(&self, kind: Kind) -> i32 {
        self.0.iter().filter(|v| v.0 == kind).map(|v| v.1).sum()
    }

    fn winner(self) -> (Kind, Vec<String>) {
        let best = Kind::ALL.into_iter().rev().max_by_key(|k| self.total(*k)).unwrap_or(Kind::Unknown);
        if self.total(best) < 20 {
            return (Kind::Unknown, Vec::new());
        }
        let mut votes: Vec<_> = self.0.into_iter().filter(|v| v.0 == best).collect();
        votes.sort_by_key(|v| -v.1);
        // Different clues can say the same thing.
        let mut reasons: Vec<String> = Vec::new();
        for (_, _, reason) in votes {
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
        (best, reasons)
    }
}

fn classify(e: &Evidence) -> (Kind, Vec<String>) {
    let mut v = Votes::default();
    if e.is_self {
        v.add(Kind::Computer, 1000, "This is the computer you are using");
    }
    if e.is_gateway {
        v.add(Kind::Router, 500, "Your internet traffic goes through it");
    }
    by_mdns(e, &mut v);
    by_upnp(e, &mut v);
    by_ports(e, &mut v);
    by_words(e, &mut v);
    if e.printer.is_some() {
        v.add(Kind::Printer, 100, "Answers printer status questions");
    }
    if let Some(s) = &e.snmp {
        if s.ups.is_some() {
            v.add(Kind::Ups, 150, "Tells the state of its battery");
        }
        if !s.supplies.is_empty() {
            v.add(Kind::Printer, 100, "Tells how much ink or toner is left");
        }
        if s.ports.len() >= 5 {
            v.add(Kind::Switch, 60, format!("Has {} network ports", s.ports.len()));
        }
        if s.description.contains("Windows") {
            v.add(Kind::Computer, 40, "Runs Windows");
        }
    }
    if let Some(p) = tv_platform(e) {
        let streamer =
            matches!(p, TvPlatform::Chromecast | TvPlatform::Roku | TvPlatform::AppleTv | TvPlatform::FireTv);
        let kind = if streamer { Kind::Streamer } else { Kind::Tv };
        v.add(kind, 60, format!("Runs {}", platform_name(p)));
    }
    if e.mac.is_some_and(|m| is_random_mac(&m)) && !e.is_self {
        v.add(Kind::Phone, 25, "Uses a private (random) network address, as phones do");
    }
    // The exact kind of network equipment, when it is clear, gets the general clues too.
    // A firewall can also be the gateway of a network.
    let exact = [Kind::Firewall, Kind::Switch, Kind::AccessPoint]
        .into_iter()
        .rev()
        .max_by_key(|k| v.total(*k))
        .filter(|k| v.total(*k) >= 35);
    if let Some(exact) = exact {
        for vote in &mut v.0 {
            if vote.0 == Kind::Network || (vote.0 == Kind::Router && exact == Kind::Firewall) {
                vote.0 = exact;
            }
        }
    }
    v.winner()
}

fn by_mdns(e: &Evidence, v: &mut Votes) {
    for s in &e.mdns {
        let (kind, points, reason) = match s.service.as_str() {
            "_ipp._tcp" | "_ipps._tcp" | "_printer._tcp" | "_pdl-datastream._tcp" => {
                (Kind::Printer, 60, "Announces itself as a printer")
            }
            "_androidtvremote2._tcp" => (Kind::Tv, 70, "Announces the Android TV remote service"),
            "_viziocast._tcp" => (Kind::Tv, 80, "Announces itself as a Vizio TV"),
            "_sonos._tcp" => (Kind::Speaker, 90, "Announces itself as a Sonos speaker"),
            "_raop._tcp" => (Kind::Speaker, 15, "Plays AirPlay audio"),
            "_spotify-connect._tcp" => (Kind::Speaker, 15, "Plays Spotify Connect audio"),
            "_hue._tcp" => (Kind::SmartHome, 90, "Announces itself as a Hue bridge"),
            "_hap._tcp" => (Kind::SmartHome, 50, "Announces HomeKit support"),
            "_matter._tcp" | "_matterc._udp" => (Kind::SmartHome, 50, "Announces Matter support"),
            "_shelly._tcp" => (Kind::SmartHome, 90, "Announces itself as a Shelly device"),
            "_esphomelib._tcp" => (Kind::SmartHome, 90, "Announces ESPHome"),
            "_home-assistant._tcp" => (Kind::Server, 80, "Runs Home Assistant"),
            "_apple-mobdev2._tcp" => (Kind::Phone, 60, "Announces iPhone or iPad sync"),
            "_axis-video._tcp" => (Kind::Camera, 90, "Announces itself as an Axis camera"),
            "_workstation._tcp" => (Kind::Computer, 25, "Announces itself as a Linux computer"),
            _ => continue,
        };
        v.add(kind, points, reason);
    }
}

fn by_upnp(e: &Evidence, v: &mut Votes) {
    for u in &e.upnp {
        let t = u.device_type.as_str();
        if t.contains("WLANAccessPoint") {
            v.add(Kind::AccessPoint, 60, "Describes itself as an access point");
        } else if t.contains("InternetGatewayDevice") {
            v.add(Kind::Network, 60, "Describes itself as a router");
        } else if t.contains("MediaRenderer") {
            v.add(Kind::Speaker, 10, "Can play media sent over the network");
        } else if t.contains("Printer") {
            v.add(Kind::Printer, 60, "Describes itself as a printer");
        } else if t.contains("ZonePlayer") {
            v.add(Kind::Speaker, 90, "Describes itself as a Sonos speaker");
        } else if t.contains("DigitalSecurityCamera") {
            v.add(Kind::Camera, 90, "Describes itself as a camera");
        } else if t.contains("MediaServer") {
            v.add(Kind::Server, 15, "Shares media over the network");
        }
    }
}

fn by_ports(e: &Evidence, v: &mut Votes) {
    for p in &e.ports {
        let (kind, points, reason) = match p.number {
            9100 | 515 => (Kind::Printer, 40, "Listens for print jobs"),
            631 => (Kind::Printer, 25, "Speaks the internet printing protocol"),
            554 | 8554 => (Kind::Camera, 35, "Offers a live video stream"),
            34567 | 37777 => (Kind::Camera, 60, "Uses a port typical of security cameras"),
            3389 => (Kind::Computer, 50, "Has Remote Desktop switched on"),
            135 => (Kind::Computer, 45, "Runs Windows services"),
            445 | 139 => (Kind::Computer, 15, "Shares files the Windows way"),
            62078 => (Kind::Phone, 80, "Listens for iPhone or iPad sync"),
            9295 => (Kind::Console, 70, "Offers PlayStation Remote Play"),
            1400 => (Kind::Speaker, 60, "Uses the Sonos control port"),
            6053 => (Kind::SmartHome, 60, "Runs ESPHome"),
            6668 => (Kind::SmartHome, 50, "Uses the Tuya smart home port"),
            8123 => (Kind::Server, 60, "Runs Home Assistant"),
            32400 | 8096 => (Kind::Server, 50, "Runs a media server"),
            8006 => (Kind::Server, 60, "Runs Proxmox"),
            8291 | 8728 => (Kind::Network, 70, "Runs MikroTik RouterOS"),
            2049 | 873 => (Kind::Server, 30, "Shares files with Linux and Unix"),
            1883 | 8883 => (Kind::SmartHome, 15, "Speaks MQTT"),
            // Servers for other phones listen here too, so this alone does not outweigh SSH.
            5060 => (Kind::IpPhone, 20, "Takes calls over the network (SIP)"),
            // Often it is a server that watches over a UPS.
            3493 => (Kind::Ups, 20, "Shares the state of a UPS"),
            22 => (Kind::Server, 20, "Accepts SSH logins"),
            _ => continue,
        };
        v.add(kind, points, reason);
    }
    if e.ports.iter().any(|p| p.os_type.contains("Windows")) {
        v.add(Kind::Computer, 40, "Runs Windows");
    }
}

/// Words in names, makers and models. Each category counts once per rule. A word
/// that starts with `=` has to stand alone: "ups" is also a part of "groups".
fn by_words(e: &Evidence, v: &mut Votes) {
    let names = [e.dns_name.as_str(), &e.netbios_name, &e.mdns_host]
        .into_iter()
        .map(str::to_owned)
        .chain(
            e.upnp
                .iter()
                .flat_map(|u| [u.friendly_name.clone(), u.model_name.clone(), u.manufacturer.clone()]),
        )
        .chain(e.mdns.iter().filter_map(|s| s.get("md").map(str::to_owned)))
        .chain(e.snmp.iter().flat_map(|s| [s.name.clone(), s.description.clone()]))
        .chain(e.ports.iter().flat_map(|p| {
            [Some(p.product.as_str()), p.script("http-title")]
                .into_iter()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        }))
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let vendor = e.vendor.to_lowercase();
    let alone: Vec<&str> = names.split(|c: char| !c.is_alphanumeric()).collect();
    let found = |word: &str| match word.strip_prefix('=') {
        Some(word) => alone.contains(&word),
        None => names.contains(word),
    };
    // (words in names, points), (words in the maker of the network chip, points)
    type Rule = (Kind, &'static [&'static str], i32, &'static [&'static str], i32);
    const RULES: &[Rule] = &[
        (
            Kind::Printer,
            &[
                "laserjet",
                "officejet",
                "deskjet",
                "envy photo",
                "smart tank",
                "ecotank",
                "workforce",
                "pixma",
                "imageclass",
                "brother hl",
                "brother mfc",
                "brother dcp",
                "printer",
            ],
            45,
            &["seiko epson", "brother industries", "lexmark", "kyocera", "xerox", "canon", "ricoh"],
            40,
        ),
        (
            Kind::Tv,
            &[
                "smart tv", "[tv]", "bravia", "webos", "qled", "oled", " tv", "tizen", "hisense", "viera",
                "vidaa",
            ],
            45,
            &["lg innotek", "tcl", "hisense", "vizio", "tp vision", "vestel"],
            25,
        ),
        (
            Kind::Streamer,
            &["chromecast", "apple tv", "appletv", "fire tv", "firetv", "roku", "mi box", "shield"],
            65,
            &["roku"],
            60,
        ),
        (
            Kind::Speaker,
            &[
                "sonos",
                "soundbar",
                "homepod",
                "nest mini",
                "google home",
                "echo dot",
                "bose",
                "denon",
                "soundtouch",
            ],
            65,
            &["sonos", "bose", "harman", "denon"],
            60,
        ),
        (
            Kind::Phone,
            &["iphone", "ipad", "galaxy", "android", "pixel", "redmi", "oneplus", "huawei-p", "xiaomi-1"],
            45,
            &["oneplus", "oppo", "vivo mobile", "xiaomi", "motorola mobility"],
            25,
        ),
        (
            Kind::Camera,
            &[
                "ipcam",
                "ip camera",
                "camera",
                "webcam",
                "hikvision",
                "dahua",
                "reolink",
                "foscam",
                "nvr",
                "dvr",
            ],
            55,
            &["hikvision", "dahua", "reolink", "axis comm", "amcrest"],
            60,
        ),
        (
            Kind::Console,
            &["playstation", "xbox", "nintendo", "ps4", "ps5"],
            70,
            &["nintendo", "sony interactive"],
            65,
        ),
        (
            Kind::SmartHome,
            &[
                "philips hue",
                "tasmota",
                "shelly",
                "esphome",
                "tuya",
                "smart plug",
                "thermostat",
                "airpurifier",
                "vacuum",
                "roborock",
            ],
            60,
            &[
                "espressif",
                "tuya",
                "midea",
                "shelly",
                "signify",
                "philips lighting",
                "ring llc",
                "ecobee",
                "itead",
                "gree electric",
                "daikin",
                "irobot",
                "roborock",
                "nest labs",
                "air-condition",
                "aircondition",
            ],
            45,
        ),
        (
            Kind::Server,
            &[
                "synology",
                "diskstation",
                "qnap",
                "truenas",
                "openmediavault",
                "unraid",
                "raspberrypi",
                "proxmox",
                "home assistant",
                "homeassistant",
            ],
            65,
            &["synology", "qnap", "raspberry pi", "super micro"],
            55,
        ),
        (
            Kind::Network,
            &["openwrt", "unifi", "mikrotik", "routeros", "archer", "edgerouter"],
            50,
            &[
                "ubiquiti",
                "routerboard",
                "cisco",
                "tp-link",
                "d-link",
                "netgear",
                "aruba",
                "zyxel",
                "mikrotik",
                "juniper",
                "extreme networks",
            ],
            30,
        ),
        (
            Kind::Firewall,
            &[
                "firewall",
                "fortigate",
                "sonicwall",
                "watchguard",
                "firebox",
                "pfsense",
                "opnsense",
                "ipfire",
                "sophos",
                "palo alto networks",
                "pan-os",
                "check point",
                "firepower",
                "zywall",
            ],
            60,
            &[
                "fortinet",
                "sonicwall",
                "watchguard",
                "palo alto networks",
                "sophos",
                "check point",
                "netgate",
            ],
            50,
        ),
        (
            Kind::Switch,
            &[
                "managed switch",
                "smart switch",
                "gigabit switch",
                "poe switch",
                "ethernet switch",
                "fortiswitch",
                "procurve",
                "catalyst",
                "powerconnect",
                "jetstream",
                "prosafe",
                "=usw",
                "=gs108e",
                "=gs308e",
                "=gs724t",
                "=sg300",
                "=sg350",
            ],
            60,
            &[],
            0,
        ),
        // A light switch or a Nintendo Switch has more clues of its own.
        (Kind::Switch, &["=switch"], 35, &[], 0),
        (
            Kind::AccessPoint,
            &[
                "access point",
                "accesspoint",
                "fortiap",
                "aironet",
                "wi-fi extender",
                "wifi extender",
                "range extender",
                "repeater",
                "=uap",
                "=eap225",
                "=eap245",
                "=eap610",
                "=eap650",
            ],
            60,
            &["ruckus"],
            40,
        ),
        (Kind::AccessPoint, &["=ap", "=ap1", "=ap2", "=ap3"], 35, &[], 0),
        (
            Kind::IpPhone,
            &[
                "ip phone",
                "ip-phone",
                "voip phone",
                "deskphone",
                "yealink",
                "polycom",
                "grandstream",
                "fanvil",
                "=snom",
                "=mitel",
                "=gigaset",
            ],
            60,
            &["yealink", "polycom", "grandstream", "fanvil", "snom", "mitel", "aastra", "avaya", "gigaset"],
            55,
        ),
        (
            Kind::Ups,
            &[
                "=ups",
                "smart-ups",
                "back-ups",
                "uninterruptible",
                "powerware",
                "network management card",
                "powerchute",
            ],
            60,
            &["american power conversion", "cyberpower", "cyber power", "riello", "liebert", "socomec"],
            55,
        ),
        // They also make other electrical equipment.
        (Kind::Ups, &[], 0, &["eaton", "vertiv", "schneider electric"], 25),
        (
            Kind::Computer,
            &["desktop-", "laptop", "macbook", "imac", "macmini", "thinkpad", "-pc"],
            50,
            &["micro-star", "asrock", "gigabyte", "dell", "vmware", "pcs systemtechnik", "elitegroup"],
            25,
        ),
    ];
    for (kind, words, points, makers, maker_points) in RULES {
        if words.iter().any(|w| found(w)) {
            v.add(*kind, *points, format!("Its name or model suggests {}", with_article(*kind)));
        }
        if makers.iter().any(|m| vendor.contains(m)) {
            v.add(*kind, *maker_points, format!("Made by {}", e.vendor));
        }
    }
}

fn with_article(kind: Kind) -> String {
    let label = lower_label(kind);
    match kind {
        Kind::Network => label,
        Kind::AccessPoint | Kind::IpPhone => format!("an {label}"),
        _ => format!("a {label}"),
    }
}

fn lower_label(kind: Kind) -> String {
    match kind {
        Kind::Tv | Kind::Ups => kind.label().into(),
        Kind::IpPhone => "IP phone".into(),
        _ => kind.label().to_lowercase().replace("nas", "NAS"),
    }
}

fn tv_platform(e: &Evidence) -> Option<TvPlatform> {
    if let Some(platform) = e.tv.as_ref().and_then(|t| t.platform)
        && platform != TvPlatform::Chromecast
    {
        return Some(platform);
    }
    let maker = e
        .upnp
        .iter()
        .map(|u| format!("{} {} {} {}", u.manufacturer, u.model_name, u.friendly_name, u.server))
        .chain(e.mdns.iter().map(|s| {
            format!("{} {} {}", s.instance, s.get("md").unwrap_or(""), s.get("manufacturer").unwrap_or(""))
        }))
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let airplay_model = e.mdns_service("_airplay._tcp").and_then(|s| s.get("model")).unwrap_or_default();
    let cast_model =
        e.mdns_service("_googlecast._tcp").and_then(|s| s.get("md")).unwrap_or_default().to_lowercase();
    if airplay_model.starts_with("AppleTV") {
        Some(TvPlatform::AppleTv)
    } else if e.mdns_service("_amzn-wplay._tcp").is_some() || maker.contains("fire tv") {
        Some(TvPlatform::FireTv)
    } else if maker.contains("webos") || (maker.contains("lg electronics") && e.has_port(3000)) {
        Some(TvPlatform::LgWebOs)
    } else if maker.contains("samsung") && (e.has_port(8001) || e.has_port(8002) || maker.contains(" tv")) {
        Some(TvPlatform::Samsung)
    } else if maker.contains("bravia") {
        Some(TvPlatform::Sony)
    } else if e.mdns_service("_androidtvremote2._tcp").is_some() || (e.has_port(6466) && e.has_port(6467)) {
        Some(TvPlatform::AndroidTv)
    } else if cast_model.contains("chromecast") || e.tv.is_some() && !cast_model.contains("home") {
        Some(TvPlatform::Chromecast)
    } else {
        None
    }
}

fn platform_name(p: TvPlatform) -> &'static str {
    match p {
        TvPlatform::Samsung => "Samsung Smart TV",
        TvPlatform::LgWebOs => "LG webOS",
        TvPlatform::Roku => "Roku",
        TvPlatform::AndroidTv => "Android TV / Google TV",
        TvPlatform::Chromecast => "Google Cast",
        TvPlatform::AppleTv => "Apple tvOS",
        TvPlatform::FireTv => "Amazon Fire TV",
        TvPlatform::Philips => "Philips Smart TV",
        TvPlatform::Sony => "Sony Bravia",
    }
}

fn first<'a>(candidates: impl IntoIterator<Item = &'a str>) -> String {
    candidates.into_iter().map(str::trim).find(|s| !s.is_empty()).unwrap_or_default().to_owned()
}

/// The first DNS label, unless the name is only the address written out.
fn short_dns(name: &str) -> &str {
    let label = name.split('.').next().unwrap_or_default();
    if label.chars().all(|c| c.is_ascii_digit() || c == '-') { "" } else { label }
}

fn name(e: &Evidence, kind: Kind) -> String {
    let mdns = |service: &str, key: &str| e.mdns_service(service).and_then(|s| s.get(key)).unwrap_or("");
    let instance = |service: &str| e.mdns_service(service).map_or("", |s| s.instance.as_str());
    let rdp_name = script_value(e, "rdp-ntlm-info", "NetBIOS_Computer_Name");
    if e.is_self && !e.netbios_name.is_empty() {
        return e.netbios_name.clone();
    }
    let known = first(
        [
            e.tv.as_ref().map_or("", |t| t.name.as_str()),
            mdns("_googlecast._tcp", "fn"),
            instance("_airplay._tcp"),
            e.printer.as_ref().map_or("", |p| p.name.as_str()),
            instance("_ipp._tcp"),
        ]
        .into_iter()
        .chain(e.upnp.iter().map(|u| u.friendly_name.as_str()))
        .chain([
            e.netbios_name.as_str(),
            e.snmp.as_ref().map_or("", |s| s.name.as_str()),
            rdp_name.as_str(),
            e.mdns_host.as_str(),
            short_dns(&e.dns_name),
        ]),
    );
    if !known.is_empty() {
        return known.trim_start_matches("[TV] ").to_owned();
    }
    if e.has_port(62078) {
        return "iPhone or iPad".into();
    }
    let maker = short_vendor(&e.vendor);
    match (kind, maker.is_empty()) {
        (Kind::Unknown, true) => "Unknown device".into(),
        (Kind::Unknown, false) => format!("{maker} device"),
        (_, true) => kind.label().into(),
        (_, false) => format!("{maker} {}", lower_label(kind)),
    }
}

fn short_vendor(vendor: &str) -> String {
    const NOISE: &[&str] = &[
        "technologies",
        "technology",
        "electronics",
        "co",
        "ltd",
        "inc",
        "corp",
        "corporation",
        "limited",
        "equipment",
        "gd",
        "air-conditioning",
    ];
    let words: Vec<&str> = vendor
        .split([' ', ','])
        .filter(|w| !w.is_empty() && !NOISE.contains(&w.trim_end_matches('.').to_lowercase().as_str()))
        .collect();
    words.into_iter().take(2).collect::<Vec<_>>().join(" ")
}

fn model(e: &Evidence) -> String {
    let mdns = |service: &str, key: &str| e.mdns_service(service).and_then(|s| s.get(key)).unwrap_or("");
    let upnp: Vec<String> = e
        .upnp
        .iter()
        .map(|u| {
            let maker = u.manufacturer.split([',', ' ']).next().unwrap_or_default();
            if u.model_name.is_empty() || u.model_name.to_lowercase().contains(&maker.to_lowercase()) {
                u.model_name.clone()
            } else {
                format!("{maker} {}", u.model_name)
            }
        })
        .collect();
    first(
        [
            e.printer.as_ref().map_or("", |p| p.model.as_str()),
            mdns("_ipp._tcp", "ty"),
            e.tv.as_ref().map_or("", |t| t.model.as_str()),
            mdns("_googlecast._tcp", "md"),
        ]
        .into_iter()
        .chain(upnp.iter().map(String::as_str))
        .chain([
            mdns("_airplay._tcp", "model"),
            mdns("_hap._tcp", "md"),
            mdns("_device-info._tcp", "model"),
            e.snmp.as_ref().and_then(|s| s.ups.as_ref()).map_or("", |u| u.model.as_str()),
        ]),
    )
}

/// A server that answers with an error has no page to show.
fn is_error_page(title: &str) -> bool {
    let title = title.to_lowercase();
    ["400", "403", "404", "500", "501", "503"].iter().any(|code| title.starts_with(code))
        || title.contains("not found")
        || title.contains("bad request")
}

fn web_pages(ip: Ipv4Addr, e: &Evidence) -> Vec<(String, String)> {
    // Ports that answer HTTP but have nothing for people to look at.
    const NOT_FOR_PEOPLE: &[u16] = &[
        631, 1400, 3000, 3001, 5357, 5985, 7000, 7100, 7547, 8001, 8002, 8008, 8009, 8060, 9080, 9197, 1925,
        1926, 47989,
    ];
    let is_tv = tv_platform(e).is_some();
    e.ports
        .iter()
        .filter(|p| (p.confirmed || p.number == 443) && p.service.starts_with("http"))
        .filter(|p| {
            !NOT_FOR_PEOPLE.contains(&p.number) || (matches!(p.number, 3000 | 3001 | 8001 | 8002) && !is_tv)
        })
        .map(|p| {
            // Some routers accept both kinds on port 80; plain HTTP is what people expect there.
            let secure =
                p.number != 80 && (p.tls || p.service == "https" || p.number == 443 || p.number == 8443);
            let url = match (secure, p.number) {
                (true, 443) => format!("https://{ip}/"),
                (true, n) => format!("https://{ip}:{n}/"),
                (false, 80) => format!("http://{ip}/"),
                (false, n) => format!("http://{ip}:{n}/"),
            };
            let title = p.script("http-title").unwrap_or_default().lines().next().unwrap_or_default();
            let title = if title.starts_with("Site doesn't") || title.starts_with("Did not follow") {
                ""
            } else {
                title
            };
            (url, title.trim().to_owned())
        })
        // TVs answer on several internal ports; only a titled page is worth opening.
        .filter(|(_, title)| (!is_tv || !title.is_empty()) && !is_error_page(title))
        .collect()
}

fn vnc_port(e: &Evidence) -> Option<u16> {
    e.ports.iter().find(|p| p.service.contains("vnc") || matches!(p.number, 5900 | 5901)).map(|p| p.number)
}

fn remote(ip: Ipv4Addr, e: &Evidence, kind: Kind, platform: Option<TvPlatform>) -> (Readiness, String) {
    use Readiness::*;
    let verdict = |r: Readiness, s: &str| (r, s.to_owned());
    if e.is_self {
        return if e.has_port(3389) {
            verdict(Ready, "Yes, other devices can reach this PC with Remote Desktop.")
        } else if e.has_port(22) {
            verdict(Ready, "Yes, other devices can open a text terminal on this PC (SSH).")
        } else {
            verdict(No, "This is your PC. Remote Desktop is off, so others cannot control it.")
        };
    }
    if let Some(p) = platform {
        return match p {
            TvPlatform::AppleTv => verdict(
                NeedsSetup,
                "Yes, from an iPhone, iPad or Mac. The TV shows a pairing code the first time.",
            ),
            TvPlatform::Chromecast => verdict(
                Ready,
                "Yes, you can send video to it and control playback from your phone or Chrome.",
            ),
            _ => verdict(
                NeedsSetup,
                "Yes, over Wi-Fi. The TV asks you to approve the connection the first time.",
            ),
        };
    }
    if e.has_port(3389) {
        return verdict(Ready, "Yes, with Remote Desktop. You need an account on that computer.");
    }
    if vnc_port(e).is_some() {
        return verdict(Ready, "Yes, with a VNC viewer.");
    }
    if e.has_port(22) {
        return verdict(Ready, "Yes, with a text terminal (SSH). You need a username and password.");
    }
    match kind {
        Kind::Computer => {
            verdict(No, "Not right now. Remote Desktop, VNC and SSH are all off on that computer.")
        }
        Kind::Phone => verdict(No, "No. Phones do not accept remote control over the local network."),
        Kind::Tv | Kind::Streamer => {
            verdict(No, "It offers no remote control service right now. Check that it is switched on.")
        }
        Kind::Console if e.has_port(9295) => {
            verdict(NeedsSetup, "Yes, with the PS Remote Play app, after you sign in.")
        }
        _ if !web_pages(ip, e).is_empty() => verdict(NeedsSetup, "Only its settings, through its web page."),
        Kind::SmartHome => verdict(NeedsSetup, "Only through the maker's app or a smart home hub."),
        _ => verdict(No, "It offers no remote access service."),
    }
}

fn capabilities(ip: Ipv4Addr, e: &Evidence, kind: Kind, platform: Option<TvPlatform>) -> Vec<Capability> {
    use Readiness::*;
    let mut list = Vec::new();
    let mut add = |readiness, title: &str, detail: String, action: Option<(&str, Action)>| {
        list.push(Capability {
            title: title.into(),
            detail,
            readiness,
            action: action.map(|(label, a)| (label.to_owned(), a)),
        });
    };

    if let Some(p) = platform {
        let (app, how) = match p {
            TvPlatform::Samsung => (
                "SmartThings",
                "Install SmartThings on your phone, add the TV and choose Allow when the TV asks.",
            ),
            TvPlatform::LgWebOs => (
                "LG ThinQ",
                "Install LG ThinQ on your phone, add the TV and accept the request on its screen.",
            ),
            TvPlatform::Roku => (
                "The Roku App",
                "Open the Roku app on your phone. If it is refused, allow control by mobile apps in the Roku settings.",
            ),
            TvPlatform::AndroidTv => (
                "Google TV or Google Home",
                "Open the remote in the Google TV app and type the code shown on the TV.",
            ),
            TvPlatform::Chromecast => {
                ("Google Home", "Open Google Home on your phone to control playback and volume.")
            }
            TvPlatform::AppleTv => {
                ("Control Centre", "Open the Apple TV Remote in Control Centre on an iPhone or iPad.")
            }
            TvPlatform::FireTv => {
                ("Amazon Fire TV", "Install the Amazon Fire TV app and type the code shown on the TV.")
            }
            TvPlatform::Philips => {
                ("Philips TV Remote", "Install the Philips TV Remote app and type the code shown on the TV.")
            }
            TvPlatform::Sony => (
                "Google TV or Google Home",
                "Open the remote in the Google TV app and type the code shown on the TV.",
            ),
        };
        add(NeedsSetup, "Use your phone as the remote", format!("App: {app}. {how}"), None);
    }
    let cast = e.mdns_service("_googlecast._tcp").is_some() || e.has_port(8009);
    if cast {
        add(
            Ready,
            "Cast from Chrome or your phone",
            "Use the Cast button in Chrome, YouTube, Netflix and other apps.".into(),
            None,
        );
    }
    if e.mdns_service("_airplay._tcp").is_some() && kind != Kind::Computer {
        add(Ready, "Send media with AirPlay", "Works from iPhone, iPad and Mac.".into(), None);
    }
    let miracast = platform.is_some_and(|p| {
        matches!(
            p,
            TvPlatform::Samsung
                | TvPlatform::LgWebOs
                | TvPlatform::Roku
                | TvPlatform::FireTv
                | TvPlatform::Philips
                | TvPlatform::Sony
        )
    });
    // Linux has no common way to do this.
    if miracast && WINDOWS {
        add(
            NeedsSetup,
            "Show this PC's screen on it",
            "Works if the TV supports Miracast. Turn on screen sharing on the TV first.".into(),
            Some(("Open Cast settings", Action::CastSettings)),
        );
    }

    let can_print = e.printer.is_some()
        || e.has_port(9100)
        || e.has_port(515)
        || (e.has_port(631) && kind == Kind::Printer);
    if can_print {
        let driverless = e.has_port(631);
        let place = if WINDOWS { "Windows" } else { "your printer settings" };
        let driver = if driverless {
            "It supports driverless printing, so no download is needed."
        } else {
            "You may need the maker's driver."
        };
        let detail = format!("Add it in {place}. {driver}");
        add(Ready, "Print from this PC", detail, Some(("Add printer", Action::PrinterSettings)));
    }
    if e.mdns_service("_uscan._tcp").is_some() || e.mdns_service("_scanner._tcp").is_some() {
        let app = if WINDOWS {
            "Use the Windows Scan app after adding the printer."
        } else {
            "Use a scanning app such as Document Scanner or Skanpage."
        };
        add(Ready, "Scan documents", format!("It has a network scanner. {app}"), None);
    }

    for (url, title) in web_pages(ip, e).into_iter().take(4) {
        let what = match kind {
            Kind::Router | Kind::Network => {
                "Change network settings, Wi-Fi name and password. Asks for its admin password."
            }
            Kind::AccessPoint => "Change the Wi-Fi name, password and channel. Asks for its admin password.",
            Kind::Switch => "See and change its ports and VLANs. Asks for its admin password.",
            Kind::Firewall => "See and change its rules. Asks for its admin password.",
            Kind::Ups => "See battery, load and power cuts. Asks for its password.",
            Kind::IpPhone => "Change the phone's account and buttons. Asks for its admin password.",
            Kind::Printer => "See ink, paper and printer settings.",
            Kind::Camera => "Watch live and change settings. Asks for the camera's password.",
            _ => "Open it in your browser.",
        };
        let detail =
            if title.is_empty() { format!("{what} ({url})") } else { format!("“{title}” · {what}") };
        add(Ready, "Open its web page", detail, Some(("Open", Action::OpenUrl(url))));
    }

    if !e.is_self {
        if e.has_port(3389) {
            add(
                Ready,
                "Control its desktop",
                "Remote Desktop is on. Sign in with an account from that computer.".into(),
                Some(("Connect", Action::RemoteDesktop(ip))),
            );
        } else if kind == Kind::Computer && e.ports.iter().any(|p| p.os_type.contains("Windows")) {
            add(
                No,
                "Control its desktop",
                "Remote Desktop is off. On that PC: Settings > System > Remote Desktop (Windows Pro only)."
                    .into(),
                None,
            );
        }
        if let Some(port) = vnc_port(e) {
            add(
                Ready,
                "Control its screen with VNC",
                "Paste the address into a VNC viewer such as TigerVNC.".into(),
                Some(("Copy address", Action::Copy(format!("{ip}:{port}")))),
            );
        }
        if e.has_port(22) {
            add(
                Ready,
                "Open a terminal on it",
                "SSH is on. Type your username for that device when asked.".into(),
                Some(("Open SSH", Action::Ssh(ip))),
            );
        }
    }
    if e.has_port(445) || e.has_port(139) {
        let (title, detail) = if e.is_self {
            ("See what this PC shares", "Shows the folders other devices on this network can find.")
        } else {
            ("Browse shared folders", "File sharing is on. It may ask for a username and password.")
        };
        add(Ready, title, detail.into(), Some(("Open", Action::OpenShare(ip))));
    }
    if let Some(p) = e.ports.iter().find(|p| p.service == "rtsp" || matches!(p.number, 554 | 8554))
        && kind == Kind::Camera
    {
        add(NeedsSetup, "Watch the live stream", "Paste the address into VLC (Media > Open Network Stream). It usually needs a password and a path from the manual.".into(),
                Some(("Copy address", Action::Copy(format!("rtsp://{ip}:{}/", p.number)))));
    }
    if e.has_port(9295) {
        add(
            NeedsSetup,
            "Play on this PC",
            if WINDOWS {
                "Install PS Remote Play and sign in with the same PlayStation account."
            } else {
                "PS Remote Play is not made for Linux. Chiaki is a free app that can do the same."
            }
            .into(),
            None,
        );
    }
    if e.mdns_service("_nvstream._tcp").is_some() || (e.has_port(47984) && e.has_port(47989)) {
        add(
            NeedsSetup,
            "Stream games from it",
            "It runs Sunshine or GameStream. Pair it with the Moonlight app.".into(),
            None,
        );
    }
    if e.mdns_service("_spotify-connect._tcp").is_some() {
        add(Ready, "Play Spotify on it", "Pick it from the device list in Spotify.".into(), None);
    }
    if e.mdns_service("_sonos._tcp").is_some() || e.has_port(1400) {
        add(Ready, "Play music on it", "Use the Sonos app.".into(), None);
    }
    if kind == Kind::SmartHome {
        let detail = if e.mdns_service("_hap._tcp").is_some() || e.mdns_service("_matter._tcp").is_some() {
            "It supports HomeKit or Matter, so Apple Home, Google Home or Home Assistant can control it."
        } else {
            "Use the maker's app. Home Assistant can often control it too."
        };
        add(NeedsSetup, "Control it from an app", detail.into(), None);
    }
    if kind == Kind::Phone {
        let how = if !WINDOWS {
            "Install KDE Connect or LocalSend on both devices."
        } else if e.has_port(62078) || e.vendor.contains("Apple") {
            "It is an Apple device: use iCloud for Windows, or the Phone Link app for calls and messages."
        } else {
            "On Android, use Quick Share for Windows or the Phone Link app. On iPhone, use iCloud for Windows."
        };
        add(NeedsSetup, "Share files with it", how.into(), None);
    }
    if let Some(mac) = e.mac
        && matches!(kind, Kind::Computer | Kind::Server | Kind::Tv)
        && !e.is_self
    {
        add(
            NeedsSetup,
            "Switch it on from here",
            "Sends a Wake-on-LAN signal while it is off. The device must have this option enabled.".into(),
            Some(("Wake", Action::WakeOnLan(mac))),
        );
    }
    list.sort_by_key(|c| match c.readiness {
        Ready => 0,
        NeedsSetup => 1,
        No => 2,
    });
    list
}

/// Finds `key: value` in the output of a script on any port.
fn script_value(e: &Evidence, script: &str, key: &str) -> String {
    e.ports
        .iter()
        .filter_map(|p| p.script(script))
        .chain(e.host_scripts.iter().filter(|(id, _)| id == script).map(|(_, v)| v.as_str()))
        .flat_map(str::lines)
        .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix(':').map(|v| v.trim().to_owned()))
        .unwrap_or_default()
}

fn facts(ip: Ipv4Addr, e: &Evidence) -> Vec<(String, String)> {
    let mut facts: Vec<(String, String)> = Vec::new();
    let mut add = |key: &str, value: String| {
        if !value.trim().is_empty() {
            facts.push((key.to_owned(), value));
        }
    };
    if let Some(p) = &e.printer {
        add(
            "Status",
            if p.reasons.is_empty() {
                p.state.clone()
            } else {
                format!("{} ({})", p.state, p.reasons.join(", "))
            },
        );
        let yes_no = |b: Option<bool>, yes: &str, no: &str| {
            b.map(|b| if b { yes } else { no }.to_owned()).unwrap_or_default()
        };
        add("Colour", yes_no(p.color, "Prints in colour", "Black and white only"));
        add("Two-sided", yes_no(p.duplex, "Prints on both sides", "One side only"));
        add("Paper loaded", p.paper.join(", "));
        add("Location", p.location.clone());
    }
    if let Some(s) = &e.snmp {
        if let Some(u) = &s.ups {
            let state = if u.on_battery { "Running on battery" } else { "Running on mains power" };
            add("Power", state.to_owned());
            add("Battery charge", u.charge.map(|n| format!("{n}%")).unwrap_or_default());
            add("Battery lasts", u.minutes.map(minutes).unwrap_or_default());
            add("Load", u.load.map(|n| format!("{n}%")).unwrap_or_default());
            add("Temperature", u.temperature.map(|n| format!("{n} °C")).unwrap_or_default());
        }
        add("Description", s.description.clone());
        add("Location", s.location.clone());
        add("Contact", s.contact.clone());
        add(
            "Running for",
            s.uptime.map(|n| minutes(u32::try_from(n / 60).unwrap_or(u32::MAX))).unwrap_or_default(),
        );
        if !s.ports.is_empty() {
            let used = s.ports.iter().filter(|p| p.up).count();
            add("Network ports", format!("{used} of {} in use", s.ports.len()));
        }
    }
    if let Some(tv) = &e.tv {
        add("TV system", tv.os.clone());
    }
    add("IP address", ip.to_string());
    if let Some(mac) = e.mac {
        let note = if is_random_mac(&mac) { " (private, random)" } else { "" };
        add("MAC address", format!("{}{note}", format_mac(&mac)));
    }
    add("Network chip by", e.vendor.clone());
    add(if e.is_self { "Computer name" } else { "Windows name" }, e.netbios_name.clone());
    add("Workgroup", e.netbios_group.clone());
    add("Network name", if e.dns_name.is_empty() { e.mdns_host.clone() } else { e.dns_name.clone() });
    add("Windows version", windows_version(&script_value(e, "rdp-ntlm-info", "Product_Version")));
    add("Operating system", e.os_guess.clone());
    if let Some(u) = e.upnp.iter().find(|u| !u.manufacturer.is_empty()) {
        add("Manufacturer", u.manufacturer.clone());
        // Many devices put a meaningless "1.0" here.
        if u.model_number.chars().any(char::is_alphabetic) {
            add("Model number", u.model_number.clone());
        }
    }
    facts
}

fn minutes(n: u32) -> String {
    let with = |n: u32, unit: &str| format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
    match n {
        0..60 => with(n, "minute"),
        60..1440 if n.is_multiple_of(60) => with(n / 60, "hour"),
        60..1440 => format!("{}, {}", with(n / 60, "hour"), with(n % 60, "minute")),
        _ => with(n / 1440, "day"),
    }
}

fn windows_version(version: &str) -> String {
    let build = version.split('.').nth(2).and_then(|b| b.parse::<u32>().ok());
    match build {
        Some(b) if b >= 22000 => format!("Windows 11 or Server 2025 (build {b})"),
        Some(b) if version.starts_with("10.") => format!("Windows 10 or Server (build {b})"),
        _ => version.to_owned(),
    }
}

/// Collects warnings together with how much each one matters.
#[derive(Default)]
struct Warnings(Vec<Warning>);

impl Warnings {
    fn push(&mut self, severity: Severity, text: impl Into<String>) {
        self.0.push(Warning::new(severity, text));
    }
}

fn warnings(e: &Evidence) -> Vec<Warning> {
    let mut w = Warnings::default();
    if e.has_port(23) || e.has_port(2323) {
        w.push(
            Severity::High,
            "Telnet is on. It sends passwords unencrypted; switch it off if you do not use it.",
        );
    }
    if e.has_port(5555) {
        w.push(
            Severity::High,
            "Android debugging (ADB) may be open to the network. Switch it off in the developer options.",
        );
    }
    if e.host_scripts.iter().any(|(id, out)| id == "smb-protocols" && out.contains("SMBv1")) {
        w.push(
            Severity::High,
            "It still accepts SMBv1, an old and unsafe file sharing version. Switch it off.",
        );
    }
    if e.ports
        .iter()
        .filter_map(|p| p.script("vnc-info"))
        .any(|out| out.lines().any(|l| l.trim().starts_with("None")))
    {
        w.push(
            Severity::Critical,
            "VNC accepts connections without a password. Anyone on this network can control it.",
        );
    }
    if e.has_port(21) {
        w.push(Severity::Medium, "FTP is on. It sends passwords unencrypted; use SFTP if you can.");
    }
    w.0.extend(encryption_warnings(e, os::now()));
    w.0.extend(open_service_warnings(e));
    if !e.is_self && e.has_port(7547) && e.is_gateway {
        w.push(Severity::Low, "The router's remote management port (TR-069) is open. Providers use it; it should not be reachable from the internet.");
    }
    if let Some(u) = e.snmp.as_ref().and_then(|s| s.ups.as_ref()) {
        if u.replace {
            w.push(Severity::Upkeep, "The UPS asks for a new battery.");
        }
        if u.low {
            w.push(Severity::Upkeep, "The battery of the UPS is almost empty or has a fault.");
        }
        if u.on_battery {
            w.push(Severity::Upkeep, "The UPS was running on battery when it was checked.");
        }
    }
    if e.snmp.as_ref().is_some_and(|s| s.common_code) {
        w.push(Severity::High, "Its SNMP access code is one that everyone tries first. Choose another one, or switch SNMP off if nobody uses it.");
    }
    for s in e.supplies().iter().filter(|s| s.percent.is_some_and(|n| n <= 10)) {
        w.push(Severity::Supplies, format!("{} is low ({}%).", s.name, s.percent.unwrap_or(0)));
    }
    w.0
}

/// How long before its end a certificate is worth a warning.
const CERTIFICATE_NOTICE: u64 = 30 * 24 * 3600;

fn encryption_warnings(e: &Evidence, now: u64) -> Vec<Warning> {
    let mut w = Warnings::default();
    // Many devices use one certificate on several ports.
    let is_tv = tv_platform(e).is_some();
    let mut expired: Vec<(&str, Vec<u16>)> = Vec::new();
    let mut weak: Vec<(String, Vec<u16>)> = Vec::new();
    for p in &e.ports {
        // TVs and Cast devices talk to their own apps this way. Their certificates are
        // short-lived or old by design, and nobody can change them.
        if is_tv || matches!(p.number, 8009 | 1926) {
            continue;
        }
        let Some(text) = p.script("ssl-cert") else { continue };
        if let Some(end) = field(text, "Not valid after")
            && seconds(end).is_some_and(|s| s < now + CERTIFICATE_NOTICE)
        {
            group(&mut expired, end, p.number);
        }
        let bits = field(text, "Public Key bits").and_then(|b| b.parse::<u32>().ok());
        let rsa = field(text, "Public Key type").is_some_and(|t| t == "rsa");
        let signature = field(text, "Signature Algorithm").unwrap_or_default().to_lowercase();
        if let Some(bits) = bits.filter(|b| rsa && *b < 2048) {
            group(&mut weak, format!("a short {bits}-bit key"), p.number);
        }
        // Nobody relies on the signature of a certificate that a device made for itself.
        let own = field(text, "Issuer") == field(text, "Subject");
        if let Some(old) = ["md5", "sha1"].into_iter().find(|s| !own && signature.contains(s)) {
            group(&mut weak, format!("an outdated {} signature", old.to_uppercase()), p.number);
        }
    }
    for (end, ports) in expired {
        let day = end.split('T').next().unwrap_or(end);
        let over = seconds(end).is_some_and(|s| s < now);
        let (verb, severity) = if over { ("expired", Severity::Medium) } else { ("expires", Severity::Low) };
        w.push(
            severity,
            format!("The security certificate on {} {verb} on {day}. Renew it.", port_list(&ports)),
        );
    }
    for (problem, ports) in weak {
        w.push(
            Severity::Medium,
            format!("The security certificate on {} has {problem}. Replace it.", port_list(&ports)),
        );
    }
    let with = |id: &str, text: &str| -> Vec<u16> {
        e.ports.iter().filter(|p| p.script(id).is_some_and(|o| o.contains(text))).map(|p| p.number).collect()
    };
    let sslv2 = with("sslv2", "SSLv2 supported");
    if !sslv2.is_empty() {
        w.push(
            Severity::High,
            format!(
                "SSLv2 is accepted on {}. This old encryption can be broken; switch it off.",
                port_list(&sslv2)
            ),
        );
    }
    let sshv1 = with("sshv1", "supports SSHv1");
    if !sshv1.is_empty() {
        w.push(
            Severity::High,
            format!("SSH version 1 is accepted on {}. Allow only version 2.", port_list(&sshv1)),
        );
    }
    if e.host_scripts.iter().any(|(id, out)| id == "smb2-security-mode" && out.contains("not required")) {
        w.push(Severity::Low,
            "File sharing does not insist on signed messages (SMB signing). Companies should require it, because it stops attackers from posing as a user.");
    }
    w.0
}

/// Services that rarely should be open to a whole network.
fn open_service_warnings(e: &Evidence) -> Vec<Warning> {
    let mut w = Warnings::default();
    for p in e.ports.iter().filter(|p| p.confirmed) {
        let database = match (p.service.as_str(), p.number) {
            ("mysql", _) => "MySQL or MariaDB",
            ("postgresql", _) => "PostgreSQL",
            ("ms-sql-s", _) => "Microsoft SQL Server",
            ("mongodb", _) => "MongoDB",
            ("redis", _) => "Redis",
            ("docker", 2375) => {
                w.push(Severity::Critical, "Docker can be controlled over the network without encryption (port 2375). Anyone who reaches it may take over this computer.");
                continue;
            }
            _ => continue,
        };
        w.push(Severity::High, format!(
            "A database ({database}) accepts connections from the network on port {}. Limit it to the computers that need it.",
            p.number
        ));
    }
    w.0
}

/// Finds `name: value` in the output of a script.
fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.trim().strip_prefix(name)?.strip_prefix(':')).map(str::trim)
}

fn group<K: PartialEq>(list: &mut Vec<(K, Vec<u16>)>, key: K, port: u16) {
    match list.iter_mut().find(|(k, _)| *k == key) {
        Some((_, ports)) => ports.push(port),
        None => list.push((key, vec![port])),
    }
}

fn port_list(ports: &[u16]) -> String {
    let numbers: Vec<String> = ports.iter().map(u16::to_string).collect();
    format!("{} {}", if ports.len() == 1 { "port" } else { "ports" }, numbers.join(", "))
}

/// Seconds since 1970 for a UTC time such as `2030-01-31T14:05:00`.
fn seconds(time: &str) -> Option<u64> {
    let (date, clock) = time.split_once('T')?;
    let numbers = |text: &str, by: char| -> Option<[i64; 3]> {
        text.split(by).map(|n| n.parse().ok()).collect::<Option<Vec<i64>>>()?.try_into().ok()
    };
    let ([year, month, day], [h, m, s]) = (numbers(date, '-')?, numbers(clock, ':')?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Counting years from March puts the leap day at the end.
    let (year, month) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = year * 365 + year.div_euclid(4) - year.div_euclid(100)
        + year.div_euclid(400)
        + (month * 153 + 2) / 5
        + day
        - 1
        - 719_468;
    // Some devices have certificates from before 1970. Those have expired too.
    Some(u64::try_from(days * 86_400 + h * 3600 + m * 60 + s).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_dates() {
        assert_eq!(seconds("1970-01-02T00:00:01"), Some(86_401));
        assert_eq!(seconds("2030-03-17T17:46:40"), Some(1_900_000_000));
        assert_eq!(seconds("2024-02-29T00:00:00"), Some(1_709_164_800));
        assert_eq!(seconds("1950-01-01T00:00:00"), Some(0));
        assert_eq!(seconds("soon"), None);
        assert_eq!(seconds("2024-13-01T00:00:00"), None);
    }

    #[test]
    fn old_encryption_is_reported() {
        let certificate = |number, end: &str, bits, signature: &str| {
            let text = format!(
                "Subject: commonName=x\nIssuer: commonName=ca\nNot valid before: 2020-01-01T00:00:00\nNot valid after:  {end}\nPublic Key type: rsa\nPublic Key bits: {bits}\nSignature Algorithm: {signature}"
            );
            Port { scripts: vec![("ssl-cert".into(), text)], ..port(number, "https") }
        };
        let (good, soon, past) = ("2031-01-01T00:00:00", "2030-04-01T00:00:00", "2025-02-08T23:59:59");
        let mut e = Evidence {
            ports: vec![
                certificate(443, past, 1024, "sha1WithRSAEncryption"),
                certificate(8443, past, 2048, "sha256WithRSAEncryption"),
                certificate(9443, soon, 4096, "sha256WithRSAEncryption"),
                certificate(9444, good, 2048, "sha256WithRSAEncryption"),
            ],
            ..Default::default()
        };
        assert_eq!(
            encryption_warnings(&e, 1_900_000_000),
            [
                (
                    Severity::Medium,
                    "The security certificate on ports 443, 8443 expired on 2025-02-08. Renew it."
                ),
                (Severity::Low, "The security certificate on port 9443 expires on 2030-04-01. Renew it."),
                (
                    Severity::Medium,
                    "The security certificate on port 443 has a short 1024-bit key. Replace it."
                ),
                (
                    Severity::Medium,
                    "The security certificate on port 443 has an outdated SHA1 signature. Replace it."
                ),
            ]
            .map(|(severity, text)| Warning::new(severity, text))
        );
        let made_by_itself = e.ports[0].scripts[0].1.replace("=ca", "=x");
        e.ports.truncate(1);
        e.ports[0].scripts[0].1 = made_by_itself;
        assert_eq!(encryption_warnings(&e, 1_900_000_000).len(), 2);
        e.ports[0].number = 8009;
        assert!(encryption_warnings(&e, 1_900_000_000).is_empty());
        e.ports = vec![port(443, "https"), port(22, "ssh")];
        e.ports[0].scripts.push(("sslv2".into(), "\n  SSLv2 supported\n  ciphers: none".into()));
        e.ports[1].scripts.push(("sshv1".into(), "Server supports SSHv1".into()));
        let signing = |text: &str| vec![("smb2-security-mode".into(), format!("\n  3.1.1: \n    {text}"))];
        e.host_scripts = signing("Message signing enabled but not required");
        assert_eq!(encryption_warnings(&e, 0).len(), 3);
        e.host_scripts = signing("Message signing enabled and required");
        assert_eq!(encryption_warnings(&e, 0).len(), 2);
    }

    #[test]
    fn open_doors_lower_the_score() {
        let mut e = Evidence { ports: vec![port(80, "http")], ..Default::default() };
        let score = |e: &Evidence| interpret(IP, e, None).score.unwrap().value;
        assert_eq!(score(&e), 100);
        e.ports.push(port(23, "telnet"));
        assert_eq!(score(&e), 75);
        let vnc = "\n  Protocol version: 3.8\n  Security types: \n    None (1)";
        e.ports.push(Port { scripts: vec![("vnc-info".into(), vnc.into())], ..port(5900, "vnc") });
        assert_eq!(score(&e), 5);
    }

    #[test]
    fn open_databases_are_reported_when_they_answer() {
        let mut e = Evidence { ports: vec![port(3306, "mysql"), port(80, "http")], ..Default::default() };
        assert_eq!(open_service_warnings(&e).len(), 1);
        e.ports[0].confirmed = false;
        assert!(open_service_warnings(&e).is_empty());
    }

    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

    fn port(number: u16, service: &str) -> Port {
        Port { number, service: service.into(), confirmed: true, ..Default::default() }
    }

    fn has(report: &Report, action: &Action) -> bool {
        report.capabilities.iter().any(|c| c.action.as_ref().is_some_and(|(_, a)| a == action))
    }

    #[test]
    fn printer_with_web_page() {
        let e = Evidence {
            ports: vec![port(80, "http"), port(631, "ipp"), port(9100, "jetdirect")],
            printer: Some(PrinterInfo {
                model: "Example Jet".into(),
                supplies: vec![Supply { name: "Black".into(), percent: Some(5) }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let r = interpret(IP, &e, None);
        assert_eq!(r.kind, Kind::Printer);
        assert_eq!(r.model, "Example Jet");
        assert!(has(&r, &Action::PrinterSettings));
        assert!(has(&r, &Action::OpenUrl("http://192.0.2.20/".into())));
        assert_eq!(r.warnings, [Warning::new(Severity::Supplies, "Black is low (5%).")]);
    }

    #[test]
    fn samsung_tv_can_be_controlled_after_pairing() {
        let e = Evidence {
            vendor: "Samsung Electronics".into(),
            ports: vec![port(8001, "http"), port(8002, "https")],
            tv: Some(TvInfo {
                platform: Some(TvPlatform::Samsung),
                name: "Living room".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let r = interpret(IP, &e, None);
        assert_eq!(r.kind, Kind::Tv);
        assert_eq!(r.name, "Living room");
        assert_eq!(r.remote.0, Readiness::NeedsSetup);
        // The control API is not a page for people.
        assert!(!r.capabilities.iter().any(|c| c.title == "Open its web page"));
    }

    #[test]
    fn windows_pc_with_and_without_remote_desktop() {
        let mut windows = port(135, "msrpc");
        windows.os_type = "Windows".into();
        let mut e = Evidence { ports: vec![windows], ..Default::default() };
        let r = interpret(IP, &e, None);
        assert_eq!(r.kind, Kind::Computer);
        assert_eq!(r.remote.0, Readiness::No);
        e.ports.push(port(3389, "ms-wbt-server"));
        let r = interpret(IP, &e, None);
        assert_eq!(r.remote.0, Readiness::Ready);
        assert!(has(&r, &Action::RemoteDesktop(IP)));
    }

    #[test]
    fn gateway_beats_everything_but_this_pc() {
        let e = Evidence {
            is_gateway: true,
            ports: vec![port(445, ""), port(631, "ipp"), port(22, "ssh")],
            ..Default::default()
        };
        assert_eq!(interpret(IP, &e, None).kind, Kind::Router);
    }

    #[test]
    fn unconfirmed_web_ports_are_not_offered() {
        let mut e = Evidence { ports: vec![port(8000, "http-alt")], ..Default::default() };
        e.ports[0].confirmed = false;
        let r = interpret(IP, &e, None);
        assert_eq!(r.remote.0, Readiness::No);
        assert!(r.capabilities.is_empty());
    }

    #[test]
    fn error_pages_are_not_offered() {
        let mut e = Evidence { ports: vec![port(8080, "http")], ..Default::default() };
        e.ports[0].scripts.push(("http-title".into(), "404 - Not Found".into()));
        assert!(interpret(IP, &e, None).capabilities.is_empty());
        e.ports[0].scripts[0].1 = "Welcome".into();
        assert!(has(&interpret(IP, &e, None), &Action::OpenUrl("http://192.0.2.20:8080/".into())));
    }

    #[test]
    fn random_address_alone_suggests_a_phone() {
        let e = Evidence { mac: Some([0x02, 0, 0, 0, 0, 1]), ..Default::default() };
        assert_eq!(interpret(IP, &e, None).kind, Kind::Phone);
        assert_eq!(interpret(IP, &Evidence::default(), None).kind, Kind::Unknown);
    }

    #[test]
    fn the_users_category_decides_what_is_offered() {
        let e = Evidence { ports: vec![port(22, "ssh"), port(554, "rtsp")], ..Default::default() };
        let stream = Action::Copy(format!("rtsp://{IP}:554/"));
        let mut d = Device::new(IP, e, Stage::Done);
        assert!(d.report.kind == Kind::Camera && has(&d.report, &stream));
        let reasons = d.report.reasons.clone();
        d.choose(Some(Kind::Server));
        assert_eq!((d.report.kind, d.report.guess), (Kind::Server, Kind::Camera));
        assert!(!has(&d.report, &stream));
        // The explanation stays about what was recognised.
        assert_eq!(d.report.reasons, reasons);
        d.choose(None);
        assert!(d.report.kind == Kind::Camera && has(&d.report, &stream));
    }

    #[test]
    fn business_equipment_has_its_own_categories() {
        let kind = |name: &str, vendor: &str, gateway: bool| {
            let e = Evidence {
                dns_name: name.into(),
                vendor: vendor.into(),
                is_gateway: gateway,
                ports: vec![port(22, "ssh"), port(443, "https")],
                ..Default::default()
            };
            classify(&e).0
        };
        for (name, vendor, expected) in [
            ("apc-ups-1.lan", "", Kind::Ups),
            ("nmc3", "American Power Conversion", Kind::Ups),
            ("groups.lan", "", Kind::Server),
            ("upstairs", "", Kind::Server),
            ("core-switch", "Cisco Systems", Kind::Switch),
            ("USW-24-PoE unifi", "Ubiquiti", Kind::Switch),
            ("nintendo-switch", "Nintendo", Kind::Console),
            ("light-switch shelly", "Espressif", Kind::SmartHome),
            ("UAP-AC-Pro unifi", "Ubiquiti", Kind::AccessPoint),
            ("ap-hall", "Aruba", Kind::AccessPoint),
            ("something", "Cisco Systems", Kind::Network),
            ("fw", "Fortinet", Kind::Firewall),
            ("T46S yealink", "", Kind::IpPhone),
        ] {
            assert_eq!(kind(name, vendor, false), expected, "{name}");
        }
        assert_eq!(kind("pfsense", "", true), Kind::Firewall);
        assert_eq!(kind("core-switch", "Cisco Systems", true), Kind::Router);
        assert_eq!(with_article(Kind::Ups), "a UPS");
        assert_eq!(with_article(Kind::IpPhone), "an IP phone");
        assert_eq!(with_article(Kind::Server), "a server or NAS");
    }

    #[test]
    fn a_reason_is_given_once() {
        let e = Evidence { ports: vec![port(9100, "jetdirect"), port(515, "printer")], ..Default::default() };
        assert_eq!(interpret(IP, &e, None).reasons, ["Listens for print jobs"]);
    }
}
