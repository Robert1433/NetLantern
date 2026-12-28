//! Data types shared by the scanner, the classifier and the UI.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

pub type Mac = [u8; 6];

pub fn format_mac(mac: &Mac) -> String {
    mac.map(|b| format!("{b:02X}")).join(":")
}

/// Phones and laptops often hide their real address behind a random one.
/// Such addresses have the "locally administered" bit set.
pub fn is_random_mac(mac: &Mac) -> bool {
    mac[0] & 0x02 != 0
}

/// Saved in audits by name, so do not rename these.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Kind {
    Router,
    Computer,
    Server,
    Printer,
    Tv,
    Streamer,
    Speaker,
    Phone,
    Camera,
    Console,
    SmartHome,
    IpPhone,
    Ups,
    Switch,
    AccessPoint,
    Firewall,
    Network,
    Unknown,
}

impl Kind {
    pub const ALL: [Kind; 18] = [
        Kind::Router,
        Kind::Firewall,
        Kind::Switch,
        Kind::AccessPoint,
        Kind::Computer,
        Kind::Server,
        Kind::Printer,
        Kind::Tv,
        Kind::Streamer,
        Kind::Speaker,
        Kind::Phone,
        Kind::Camera,
        Kind::Console,
        Kind::SmartHome,
        Kind::IpPhone,
        Kind::Ups,
        Kind::Network,
        Kind::Unknown,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Router => "Router",
            Kind::Computer => "Computer",
            Kind::Server => "Server or NAS",
            Kind::Printer => "Printer",
            Kind::Tv => "TV",
            Kind::Streamer => "Streaming player",
            Kind::Speaker => "Speaker",
            Kind::Phone => "Phone or tablet",
            Kind::Camera => "Camera",
            Kind::Console => "Game console",
            Kind::SmartHome => "Smart home device",
            Kind::IpPhone => "IP phone",
            Kind::Ups => "UPS",
            Kind::Switch => "Switch",
            Kind::AccessPoint => "Access point",
            Kind::Firewall => "Firewall",
            Kind::Network => "Network equipment",
            Kind::Unknown => "Unknown device",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Port {
    pub number: u16,
    pub service: String,
    pub product: String,
    pub version: String,
    pub os_type: String,
    pub tls: bool,
    /// The service answered as expected; otherwise the name is a guess from the port number.
    pub confirmed: bool,
    pub scripts: Vec<(String, String)>,
}

impl Port {
    pub fn script(&self, id: &str) -> Option<&str> {
        self.scripts.iter().find(|(k, _)| k == id).map(|(_, v)| v.as_str())
    }

    pub fn describe(&self) -> String {
        [self.product.as_str(), self.version.as_str()]
            .iter()
            .filter(|s| !s.is_empty())
            .copied()
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Self-description a device gives over UPnP.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Upnp {
    pub server: String,
    pub device_type: String,
    pub friendly_name: String,
    pub manufacturer: String,
    pub model_name: String,
    pub model_number: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MdnsService {
    /// For example `_ipp._tcp`.
    pub service: String,
    pub instance: String,
    pub txt: Vec<(String, String)>,
}

impl MdnsService {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.txt.iter().find(|(k, v)| k.eq_ignore_ascii_case(key) && !v.is_empty()).map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Supply {
    pub name: String,
    /// `None` when the printer does not know the level.
    pub percent: Option<u8>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PrinterInfo {
    pub model: String,
    pub name: String,
    pub location: String,
    pub state: String,
    pub reasons: Vec<String>,
    pub color: Option<bool>,
    pub duplex: Option<bool>,
    pub paper: Vec<String>,
    pub supplies: Vec<Supply>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TvPlatform {
    Samsung,
    LgWebOs,
    Roku,
    AndroidTv,
    Chromecast,
    AppleTv,
    FireTv,
    Philips,
    Sony,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TvInfo {
    pub platform: Option<TvPlatform>,
    pub name: String,
    pub model: String,
    pub os: String,
}

/// A network socket of a switch or another device.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetPort {
    pub name: String,
    /// What the administrator wrote about it.
    pub note: String,
    pub up: bool,
    /// Megabits per second. Zero if unknown.
    pub megabits: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpsInfo {
    pub model: String,
    /// Percent.
    pub charge: Option<u8>,
    /// How long the battery would last, in minutes.
    pub minutes: Option<u32>,
    /// Percent of what the UPS can deliver.
    pub load: Option<u8>,
    /// Degrees Celsius.
    pub temperature: Option<i32>,
    pub on_battery: bool,
    pub low: bool,
    /// The battery is worn out.
    pub replace: bool,
}

/// What a device told over SNMP, after the user gave its access code.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SnmpInfo {
    pub description: String,
    pub name: String,
    pub contact: String,
    pub location: String,
    /// Seconds since it was switched on.
    pub uptime: Option<u64>,
    pub ups: Option<UpsInfo>,
    pub supplies: Vec<Supply>,
    pub ports: Vec<NetPort>,
    /// The access code is one that everyone tries first.
    pub common_code: bool,
    /// The device was too slow to tell everything.
    pub unfinished: bool,
}

/// Everything learned about one address, before it is interpreted.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Evidence {
    pub mac: Option<Mac>,
    pub vendor: String,
    pub dns_name: String,
    pub netbios_name: String,
    pub netbios_group: String,
    pub mdns_host: String,
    pub is_self: bool,
    pub is_gateway: bool,
    /// The scan ended before the ports of this device were checked.
    pub unfinished: bool,
    /// More than the usual ports were checked.
    pub deep: bool,
    /// Which list of ports and scripts was used, see `nmap::COVERAGE`.
    pub coverage: u8,
    pub ports: Vec<Port>,
    pub host_scripts: Vec<(String, String)>,
    pub os_guess: String,
    pub upnp: Vec<Upnp>,
    pub mdns: Vec<MdnsService>,
    pub printer: Option<PrinterInfo>,
    pub tv: Option<TvInfo>,
    pub snmp: Option<SnmpInfo>,
}

impl Evidence {
    /// Ink and toner levels, from the first source that knows them.
    pub fn supplies(&self) -> &[Supply] {
        let printer = self.printer.as_ref().map_or(&[][..], |p| &p.supplies);
        if printer.is_empty() { self.snmp.as_ref().map_or(&[], |s| &s.supplies) } else { printer }
    }

    pub fn port(&self, number: u16) -> Option<&Port> {
        self.ports.iter().find(|p| p.number == number)
    }

    pub fn has_port(&self, number: u16) -> bool {
        self.port(number).is_some()
    }

    pub fn mdns_service(&self, service: &str) -> Option<&MdnsService> {
        self.mdns.iter().find(|s| s.service.eq_ignore_ascii_case(service))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Readiness {
    /// Works right now.
    Ready,
    /// Possible, but needs a password, a pairing step or a setting.
    NeedsSetup,
    /// Not possible with what the device offers at the moment.
    No,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    OpenUrl(String),
    RemoteDesktop(Ipv4Addr),
    Ssh(Ipv4Addr),
    OpenShare(Ipv4Addr),
    PrinterSettings,
    CastSettings,
    WakeOnLan(Mac),
    Copy(String),
}

/// One thing the user can do with a device.
#[derive(Clone, Debug)]
pub struct Capability {
    pub title: String,
    pub detail: String,
    pub readiness: Readiness,
    /// Button label and what it does.
    pub action: Option<(String, Action)>,
}

/// How much a warning matters for security. The first two do not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Ink and toner. These change all the time.
    Supplies,
    /// The device needs care, such as a new battery.
    Upkeep,
    Low,
    Medium,
    High,
    /// Anyone in the network can take the device over.
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Supplies => "Supplies",
            Self::Upkeep => "Upkeep",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Warning {
    pub severity: Severity,
    pub text: String,
}

impl Warning {
    pub fn new(severity: Severity, text: impl Into<String>) -> Self {
        Self { severity, text: text.into() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    AtRisk,
    NeedsAttention,
    Good,
}

impl Level {
    pub const ALL: [Self; 3] = [Self::AtRisk, Self::NeedsAttention, Self::Good];

    pub fn label(self) -> &'static str {
        match self {
            Self::AtRisk => "At risk",
            Self::NeedsAttention => "Needs attention",
            Self::Good => "Good",
        }
    }
}

/// How safe a device looks from the network, from 0 to 100.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Score {
    pub value: u8,
    pub level: Level,
}

/// Interpretation of the evidence, ready to show.
#[derive(Clone, Debug)]
pub struct Report {
    /// The user's choice, or `guess` if there is none.
    pub kind: Kind,
    /// What the evidence suggests.
    pub guess: Kind,
    /// Why the evidence suggests that, strongest reason first.
    pub reasons: Vec<String>,
    pub name: String,
    pub model: String,
    pub remote: (Readiness, String),
    pub capabilities: Vec<Capability>,
    pub facts: Vec<(String, String)>,
    pub warnings: Vec<Warning>,
    /// Or why there is none.
    pub score: Result<Score, &'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Waiting,
    Scanning,
    Done,
}

#[derive(Clone, Debug)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub stage: Stage,
    pub evidence: Evidence,
    /// The category the user picked, if any.
    pub chosen: Option<Kind>,
    pub report: Report,
}

impl Device {
    pub fn new(ip: Ipv4Addr, evidence: Evidence, stage: Stage) -> Self {
        let report = crate::classify::interpret(ip, &evidence, None);
        Self { ip, stage, evidence, chosen: None, report }
    }

    /// Uses the user's category, or goes back to the recognised one.
    pub fn choose(&mut self, kind: Option<Kind>) {
        if self.chosen != kind {
            self.chosen = kind;
            self.report = crate::classify::interpret(self.ip, &self.evidence, kind);
        }
    }
}
