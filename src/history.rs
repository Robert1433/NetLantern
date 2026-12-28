//! Saved audits: scan results together with the user's own notes and logins.
//!
//! Every audit is one encrypted file, because it can hold passwords and describes
//! the inside of a network.

use crate::backup;
use crate::model::{Device, Evidence, Kind, Mac, Stage};
use crate::os;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::PathBuf;

/// 2: notes have a status. Version 0.2.0 would drop it when saving.
const FORMAT: u32 = 2;
const EXTENSION: &str = "audit";

/// Deliberately without `Debug`, so a password cannot end up in a log.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Login {
    pub purpose: String,
    pub username: String,
    pub password: String,
}

impl Login {
    pub fn is_empty(&self) -> bool {
        self.purpose.trim().is_empty() && self.username.trim().is_empty() && self.password.is_empty()
    }
}

/// How far the user is with one device. Saved by name, so do not rename these.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub enum Status {
    #[default]
    Open,
    Checked,
    Problem,
    Solved,
}

impl Status {
    pub const ALL: [Status; 4] = [Status::Open, Status::Checked, Status::Problem, Status::Solved];

    pub fn label(self) -> &'static str {
        match self {
            Status::Open => "Not checked",
            Status::Checked => "Checked",
            Status::Problem => "Has a problem",
            Status::Solved => "Solved",
        }
    }
}

/// What the user wrote about one device.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Annotation {
    pub name: String,
    /// The user's own category, or none to use the recognised one.
    pub kind: Option<Kind>,
    pub status: Status,
    pub notes: String,
    pub logins: Vec<Login>,
    /// The access code for SNMP. As secret as a password.
    pub snmp_code: String,
    /// When the user last changed it, in seconds since 1970. Zero if never.
    pub edited: u64,
}

impl Annotation {
    /// An emptied note is kept too, so that an older one does not come back.
    pub fn is_worth_saving(&self) -> bool {
        !self.is_empty() || self.edited > 0
    }

    /// The note for a new audit. The device has to be checked again, but a problem
    /// stays one until the user says that it is solved.
    pub fn for_new_audit(&self) -> Self {
        let status = if self.status == Status::Problem { Status::Problem } else { Status::Open };
        Self { status, ..self.clone() }
    }

    pub fn is_empty(&self) -> bool {
        self.name.trim().is_empty()
            && self.kind.is_none()
            && self.status == Status::Open
            && self.notes.trim().is_empty()
            && self.logins.iter().all(Login::is_empty)
            && self.snmp_code.is_empty()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct SavedDevice {
    ip: Ipv4Addr,
    evidence: Evidence,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Audit {
    format: u32,
    /// Empty until the audit is saved for the first time.
    #[serde(skip)]
    pub id: String,
    pub name: String,
    pub network: String,
    /// Seconds since 1970.
    pub scanned: u64,
    devices: Vec<SavedDevice>,
    pub annotations: BTreeMap<Ipv4Addr, Annotation>,
}

impl Audit {
    pub fn new(network: String) -> Self {
        Self { format: FORMAT, network, scanned: os::now(), ..Default::default() }
    }

    pub fn is_saved(&self) -> bool {
        !self.id.is_empty()
    }

    pub fn default_name(&self) -> String {
        format!("Audit {}", os::local_time(self.scanned))
    }

    /// The name to show; never empty.
    pub fn title(&self) -> String {
        let name = self.name.trim();
        if name.is_empty() { self.default_name() } else { name.to_owned() }
    }

    pub fn set_devices(&mut self, devices: &[Device]) {
        self.devices =
            devices.iter().map(|d| SavedDevice { ip: d.ip, evidence: d.evidence.clone() }).collect();
    }

    pub fn devices(&self) -> Vec<Device> {
        let mut devices: Vec<_> =
            self.devices.iter().map(|d| Device::new(d.ip, d.evidence.clone(), Stage::Done)).collect();
        self.apply_kinds(&mut devices);
        devices
    }

    /// Puts every device in the category its note asks for.
    pub fn apply_kinds(&self, devices: &mut [Device]) {
        for device in devices {
            device.choose(self.annotations.get(&device.ip).and_then(|a| a.kind));
        }
    }
}

/// What tells a device apart from all others, on any network. An IP address does
/// not: many networks use the same ones.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Identity {
    /// This PC. Audits can only be opened on the PC that saved them.
    ThisPc,
    Mac(Mac),
}

impl Identity {
    pub fn of(evidence: &Evidence) -> Option<Self> {
        if evidence.is_self {
            return Some(Self::ThisPc);
        }
        evidence.mac.filter(|mac| !is_reused(mac)).map(Self::Mac)
    }
}

/// Router redundancy protocols and Docker derive addresses from a small number, so
/// unrelated networks end up with the same ones.
fn is_reused(mac: &Mac) -> bool {
    matches!(
        mac,
        [0x00, 0x00, 0x5E, 0x00, 0x01 | 0x02, _]
            | [0x00, 0x00, 0x0C, 0x07, 0xAC, _]
            | [0x00, 0x00, 0x0C, 0x9F, 0xF0..=0xFF, _]
            | [0x00, 0x05, 0x73, 0xA0, 0x00..=0x0F, _]
            | [0x00, 0x07, 0xB4, ..]
            | [0x02, 0x42, ..]
    )
}

struct Remembered {
    identity: Identity,
    ip: Ipv4Addr,
    /// Several addresses had this identity, so the IP address has to match as well.
    shared: bool,
    /// When the note was changed, then when its audit was scanned.
    age: (u64, u64),
    note: Annotation,
    audit: String,
}

/// The notes from all saved audits, for recognising devices in a new scan.
#[derive(Default)]
pub struct Memory(Vec<Remembered>);

impl Memory {
    /// The latest note for a device and the title of the audit it comes from.
    pub fn find(&self, device: &Device, devices: &[Device]) -> Option<(&Annotation, &str)> {
        let identity = Identity::of(&device.evidence)?;
        // Audits from a backup know this PC only by its MAC address.
        self.find_as(identity, device, devices)
            .or_else(|| self.find_as(Identity::Mac(device.evidence.mac?), device, devices))
    }

    fn find_as(
        &self,
        identity: Identity,
        device: &Device,
        devices: &[Device],
    ) -> Option<(&Annotation, &str)> {
        let shared = devices.iter().filter(|d| Identity::of(&d.evidence) == Some(identity)).count() > 1;
        self.0
            .iter()
            .filter(|r| r.identity == identity && (r.ip == device.ip || !(shared || r.shared)))
            .max_by_key(|r| r.age)
            .filter(|r| !r.note.is_empty())
            .map(|r| (&r.note, r.audit.as_str()))
    }
}

/// An audit in a backup, with the id that its own file name has.
#[derive(Serialize, Deserialize)]
struct Entry {
    id: String,
    audit: Audit,
}

/// What happened to the audits of a backup.
#[derive(Debug, Default, PartialEq)]
pub struct Restored {
    pub added: usize,
    /// Were here already.
    pub known: usize,
    /// Need a newer version of the app.
    pub newer: usize,
}

/// One line in the list of saved audits.
pub struct Summary {
    pub id: String,
    pub title: String,
    pub network: String,
    pub scanned: u64,
    pub devices: usize,
}

pub struct Store {
    dir: PathBuf,
    temporary: bool,
}

impl Store {
    /// `NETLANTERN_AUDITS` can point to another folder, for example in tests.
    pub fn open() -> Self {
        let dir = std::env::var_os("NETLANTERN_AUDITS")
            .map(PathBuf::from)
            .unwrap_or_else(|| os::data_dir().join("audits"));
        Self { dir, temporary: false }
    }

    /// A store that disappears with the app, so the demo never touches real audits.
    pub fn temporary() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("netlantern-demo-{}-{count}", std::process::id());
        Self { dir: std::env::temp_dir().join(name), temporary: true }
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.{EXTENSION}"))
    }

    /// Saves the audit and gives it an id when it has none yet.
    pub fn save(&self, audit: &mut Audit) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir)
            .and_then(|()| os::make_private(&self.dir))
            .map_err(|e| e.to_string())?;
        if audit.id.is_empty() {
            let base = os::now();
            // Two audits in the same second still get different files.
            audit.id =
                (0..).map(|n| format!("{base}-{n}")).find(|id| !self.path(id).exists()).unwrap_or_default();
        }
        audit.format = audit.format.max(FORMAT);
        let json = serde_json::to_vec(audit).map_err(|e| e.to_string())?;
        let encrypted = os::encrypt(&json)?;
        // Write next to the old file first, so a crash never leaves half an audit.
        let partial = self.dir.join(format!("{}.partial", audit.id));
        std::fs::write(&partial, encrypted)
            .and_then(|()| std::fs::rename(&partial, self.path(&audit.id)))
            .map_err(|e| e.to_string())
    }

    pub fn load(&self, id: &str) -> Result<Audit, String> {
        let bytes = std::fs::read(self.path(id)).map_err(|e| e.to_string())?;
        let mut audit: Audit =
            serde_json::from_slice(&os::decrypt(&bytes)?).map_err(|e| format!("damaged file: {e}"))?;
        if audit.format > FORMAT {
            return Err("it was saved by a newer version of NetLantern".into());
        }
        audit.id = id.to_owned();
        Ok(audit)
    }

    /// All audits in one file that opens with the password, how many are in it, and
    /// how many could not be read and are missing.
    pub fn backup(&self, password: &str) -> Result<(Vec<u8>, usize, usize), String> {
        let (audits, unreadable) = self.load_all();
        let count = audits.len();
        let entries: Vec<Entry> =
            audits.into_iter().map(|audit| Entry { id: audit.id.clone(), audit }).collect();
        let json = serde_json::to_vec(&entries).map_err(|e| e.to_string())?;
        Ok((backup::lock(password, &json)?, count, unreadable))
    }

    /// Adds the audits from a backup. Nothing is overwritten: what is already here is
    /// skipped, and an audit that was changed since then is kept next to the old one.
    pub fn restore(&self, file: &[u8], password: &str) -> Result<Restored, String> {
        let entries: Vec<Entry> = serde_json::from_slice(&backup::unlock(password, file)?)
            .map_err(|_| "The backup cannot be read. It may come from a newer version.")?;
        let content = |audit: &Audit| serde_json::to_vec(audit).unwrap_or_default();
        let mut known: BTreeSet<Vec<u8>> = self.load_all().0.iter().map(content).collect();
        let mut done = Restored::default();
        for Entry { id, audit } in entries {
            if audit.format > FORMAT {
                done.newer += 1;
                continue;
            }
            let mut copy = audit.clone();
            // It may be another PC now. Its MAC address still tells which device it was.
            copy.devices.iter_mut().for_each(|d| d.evidence.is_self = false);
            let mut second = copy.clone();
            second.name = format!("{} (from backup)", audit.title());
            if [&audit, &copy, &second].into_iter().any(|a| known.contains(&content(a))) {
                done.known += 1;
                continue;
            }
            // Ids become file names, so one from a file is used only if it looks right.
            let fits = !id.is_empty() && id.chars().all(|c| c.is_ascii_digit() || c == '-');
            if fits && !self.path(&id).exists() {
                copy.id = id;
            } else {
                copy = second;
                copy.id = String::new();
            }
            self.save(&mut copy)?;
            known.insert(content(&copy));
            done.added += 1;
        }
        Ok(done)
    }

    pub fn delete(&self, id: &str) -> Result<(), String> {
        std::fs::remove_file(self.path(id)).map_err(|e| e.to_string())
    }

    /// All readable audits, newest first, and how many files could not be read.
    pub fn list(&self) -> (Vec<Summary>, usize) {
        let (audits, unreadable) = self.load_all();
        let summary = |audit: Audit| Summary {
            title: audit.title(),
            id: audit.id,
            network: audit.network,
            scanned: audit.scanned,
            devices: audit.devices.len(),
        };
        (audits.into_iter().map(summary).collect(), unreadable)
    }

    /// Shows every readable audit to `see`.
    pub fn for_each(&self, see: impl FnMut(&Audit)) {
        self.load_all().0.iter().for_each(see);
    }

    pub fn memory(&self) -> Memory {
        let mut memory = Vec::new();
        for audit in self.load_all().0 {
            let identities: Vec<_> = audit.devices.iter().map(|d| Identity::of(&d.evidence)).collect();
            for (device, identity) in audit.devices.iter().zip(&identities) {
                let (Some(identity), Some(note)) = (*identity, audit.annotations.get(&device.ip)) else {
                    continue;
                };
                memory.push(Remembered {
                    identity,
                    ip: device.ip,
                    shared: identities.iter().filter(|i| **i == Some(identity)).count() > 1,
                    // Audits from before notes had a time count from their scan.
                    age: (if note.edited > 0 { note.edited } else { audit.scanned }, audit.scanned),
                    note: note.clone(),
                    audit: audit.title(),
                });
            }
        }
        Memory(memory)
    }

    fn load_all(&self) -> (Vec<Audit>, usize) {
        let (mut found, mut unreadable) = (Vec::new(), 0);
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != EXTENSION) {
                continue;
            }
            let Some(id) = path.file_stem().and_then(|s| s.to_str()) else { continue };
            match self.load(id) {
                Ok(audit) => found.push(audit),
                Err(_) => unreadable += 1,
            }
        }
        found.sort_by(|a: &Audit, b| (b.scanned, &b.id).cmp(&(a.scanned, &a.id)));
        (found, unreadable)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if self.temporary {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);

    fn audit() -> Audit {
        let mut audit = Audit::new("Wi-Fi  ·  192.0.2.0/24".into());
        audit.set_devices(&crate::demo::devices());
        let login = Login {
            purpose: "Web page".into(),
            username: "admin".into(),
            password: "pa\u{e9}ss \"word\"".into(),
        };
        let note = Annotation {
            name: "Front desk".into(),
            kind: None,
            status: Status::Problem,
            notes: "Line 1\nLine 2".into(),
            logins: vec![login],
            snmp_code: "example".into(),
            edited: 0,
        };
        audit.annotations.insert(IP, note);
        audit
    }

    #[test]
    fn saved_audits_come_back_complete() {
        let store = Store::temporary();
        let mut first = audit();
        store.save(&mut first).unwrap();
        let loaded = store.load(&first.id).unwrap();
        assert!(loaded.annotations == first.annotations);
        let (before, after) = (crate::demo::devices(), loaded.devices());
        assert_eq!(before.len(), after.len());
        for (a, b) in before.iter().zip(&after) {
            assert_eq!((a.ip, a.report.kind, &a.report.name), (b.ip, b.report.kind, &b.report.name));
            assert_eq!(a.report.capabilities.len(), b.report.capabilities.len());
        }
    }

    #[test]
    fn files_do_not_show_their_content() {
        let store = Store::temporary();
        let mut saved = audit();
        store.save(&mut saved).unwrap();
        let bytes = std::fs::read(store.path(&saved.id)).unwrap();
        for text in ["admin", "Front desk", "192.0.2"] {
            assert!(!bytes.windows(text.len()).any(|w| w == text.as_bytes()), "{text} is readable");
        }
    }

    #[test]
    fn rename_list_and_delete() {
        let store = Store::temporary();
        let (mut a, mut b) = (audit(), audit());
        store.save(&mut a).unwrap();
        store.save(&mut b).unwrap();
        assert_ne!(a.id, b.id);
        assert_eq!(store.list().0.len(), 2);
        a.name = "Customer / office: 1st floor?".into();
        store.save(&mut a).unwrap();
        store.delete(&b.id).unwrap();
        std::fs::write(store.path("broken"), "not an audit").unwrap();
        let (list, unreadable) = store.list();
        assert_eq!((list.len(), unreadable), (1, 1));
        assert_eq!(list[0].title, "Customer / office: 1st floor?");
        assert_eq!(list[0].devices, crate::demo::devices().len());
    }

    #[test]
    fn a_chosen_category_is_saved_and_carried_over() {
        let store = Store::temporary();
        let mut audit = Audit::new(String::new());
        audit.set_devices(&[device(5, MAC)]);
        let note = Annotation { kind: Some(Kind::Camera), edited: 10, ..Default::default() };
        assert!(!note.is_empty());
        audit.annotations.insert(device(5, MAC).ip, note);
        store.save(&mut audit).unwrap();
        let opened = store.load(&audit.id).unwrap().devices();
        assert_eq!((opened[0].report.kind, opened[0].report.guess), (Kind::Camera, Kind::Unknown));
        let memory = store.memory();
        let (carried, _) = memory.find(&device(9, MAC), &[]).unwrap();
        assert_eq!(carried.kind, Some(Kind::Camera));
    }

    #[test]
    fn notes_from_before_categories_still_open() {
        let old = r#"{"name":"Desk","notes":"","logins":[],"edited":5}"#;
        let note: Annotation = serde_json::from_str(old).unwrap();
        assert!(note.name == "Desk" && note.kind.is_none());
    }

    #[test]
    fn a_new_audit_starts_with_unchecked_devices() {
        let with = |status| Annotation { status, ..Default::default() };
        assert!(with(Status::Checked).for_new_audit().is_empty());
        assert!(with(Status::Solved).for_new_audit().is_empty());
        assert_eq!(with(Status::Problem).for_new_audit().status, Status::Problem);
        assert!(!with(Status::Checked).is_empty());
    }

    #[test]
    fn a_backup_brings_everything_back_once() {
        let store = Store::temporary();
        let mut first = audit();
        store.save(&mut first).unwrap();
        let mut second = audit();
        second.name = "Second".into();
        store.save(&mut second).unwrap();
        let (file, count, unreadable) = store.backup("a long password").unwrap();
        assert_eq!((count, unreadable), (2, 0));

        // Nothing is missing, so nothing is added.
        let same = Restored { known: 2, ..Default::default() };
        assert_eq!(store.restore(&file, "a long password").unwrap(), same);
        assert!(store.restore(&file, "another password").is_err());

        // On an empty PC everything is new, but only the first time.
        let other = Store::temporary();
        assert_eq!(other.restore(&file, "a long password").unwrap().added, 2);
        assert_eq!(other.restore(&file, "a long password").unwrap(), same);
        let copy = other.load(&first.id).unwrap();
        assert_eq!(copy.name, first.name);
        assert!(copy.annotations == first.annotations);

        // A changed audit stays, and the older one comes next to it.
        second.name = "Second, changed".into();
        store.save(&mut second).unwrap();
        assert_eq!(store.restore(&file, "a long password").unwrap().added, 1);
        assert_eq!(store.restore(&file, "a long password").unwrap(), same);
        assert_eq!(store.load(&second.id).unwrap().name, "Second, changed");
        assert!(store.list().0.iter().any(|a| a.title == "Second (from backup)"));
    }

    #[test]
    fn a_backup_cannot_choose_where_it_is_written() {
        let store = Store::temporary();
        let entries = [Entry { id: "../../evil".into(), audit: audit() }];
        let file = backup::lock("a long password", &serde_json::to_vec(&entries).unwrap()).unwrap();
        assert_eq!(store.restore(&file, "a long password").unwrap().added, 1);
        assert_eq!(store.list().0.len(), 1);
    }

    #[test]
    fn older_audits_are_saved_in_the_new_format() {
        let store = Store::temporary();
        let mut old = audit();
        old.format = 1;
        store.save(&mut old).unwrap();
        assert_eq!(store.load(&old.id).unwrap().format, FORMAT);
    }

    #[test]
    fn an_empty_login_is_not_a_note() {
        let mut note = Annotation { logins: vec![Login::default()], ..Default::default() };
        assert!(note.is_empty());
        note.logins[0].password = " ".into();
        assert!(!note.is_empty());
    }

    const MAC: Mac = [0x00, 0x00, 0x5E, 0x00, 0x53, 0x77];

    fn device(host: u8, mac: Mac) -> Device {
        let evidence = Evidence { mac: Some(mac), ..Default::default() };
        Device::new(Ipv4Addr::new(192, 0, 2, host), evidence, Stage::Done)
    }

    /// Saves an audit in which every device has the given note and edit time.
    fn save(store: &Store, scanned: u64, devices: &[Device], name: &str, edited: u64) {
        let mut audit = Audit::new(String::new());
        audit.scanned = scanned;
        audit.name = format!("Audit {scanned}");
        audit.set_devices(devices);
        for d in devices {
            let note =
                Annotation { name: format!("{name}{}", d.ip.octets()[3]), edited, ..Default::default() };
            audit.annotations.insert(
                d.ip,
                if name.is_empty() { Annotation { edited, ..Default::default() } } else { note },
            );
        }
        store.save(&mut audit).unwrap();
    }

    fn found(store: &Store, device: &Device, devices: &[Device]) -> Option<String> {
        store.memory().find(device, devices).map(|(note, from)| format!("{} from {from}", note.name))
    }

    #[test]
    fn notes_follow_the_device_and_not_the_ip_address() {
        let store = Store::temporary();
        save(&store, 100, &[device(5, MAC)], "Camera ", 110);
        let moved = device(9, MAC);
        assert_eq!(found(&store, &moved, &[]).as_deref(), Some("Camera 5 from Audit 100"));
        // Another customer's device at the same address must never get the note.
        let mut other = MAC;
        other[5] = 0x78;
        assert_eq!(found(&store, &device(5, other), &[]), None);
        let unknown = Device::new(Ipv4Addr::new(192, 0, 2, 5), Evidence::default(), Stage::Done);
        assert_eq!(found(&store, &unknown, &[]), None);
    }

    #[test]
    fn the_latest_change_counts() {
        let store = Store::temporary();
        let d = [device(5, MAC)];
        save(&store, 100, &d, "Old ", 300);
        save(&store, 200, &d, "New ", 200);
        // The older audit was changed after the newer one was made.
        assert_eq!(found(&store, &d[0], &d).as_deref(), Some("Old 5 from Audit 100"));
        // Emptying the note later means that it should not come back.
        save(&store, 400, &d, "", 400);
        assert_eq!(found(&store, &d[0], &d), None);
    }

    #[test]
    fn shared_addresses_do_not_mix_up_devices() {
        let store = Store::temporary();
        let two = [device(5, MAC), device(6, MAC)];
        save(&store, 100, &two, "Host ", 100);
        assert_eq!(found(&store, &two[1], &two).as_deref(), Some("Host 6 from Audit 100"));
        assert_eq!(found(&store, &device(7, MAC), &[]), None);
        // The virtual address of a redundant router is the same at every customer.
        let router = [device(1, [0x00, 0x00, 0x5E, 0x00, 0x01, 0x01])];
        save(&store, 200, &router, "Router ", 200);
        assert_eq!(found(&store, &router[0], &router), None);
    }

    #[test]
    fn audits_from_newer_versions_are_left_alone() {
        let store = Store::temporary();
        let mut newer = audit();
        newer.format = FORMAT + 1;
        store.save(&mut newer).unwrap();
        assert!(store.load(&newer.id).is_err());
        assert_eq!(store.list().1, 1);
    }
}
