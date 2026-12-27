//! Saved audits: scan results together with the user's own notes and logins.
//!
//! Every audit is one encrypted file, because it can hold passwords and describes
//! the inside of a network.

use crate::model::{Device, Evidence, Stage};
use crate::win;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;

const FORMAT: u32 = 1;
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

/// What the user wrote about one device.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Annotation {
    pub name: String,
    pub notes: String,
    pub logins: Vec<Login>,
}

impl Annotation {
    pub fn is_empty(&self) -> bool {
        self.name.trim().is_empty() && self.notes.trim().is_empty() && self.logins.iter().all(Login::is_empty)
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
        Self { format: FORMAT, network, scanned: win::now(), ..Default::default() }
    }

    pub fn is_saved(&self) -> bool {
        !self.id.is_empty()
    }

    pub fn default_name(&self) -> String {
        format!("Audit {}", win::local_time(self.scanned))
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
        self.devices.iter().map(|d| Device::new(d.ip, d.evidence.clone(), Stage::Done)).collect()
    }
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
        let dir = std::env::var_os("NETLANTERN_AUDITS").map(PathBuf::from).unwrap_or_else(|| {
            let base = std::env::var_os("LOCALAPPDATA").map_or_else(std::env::temp_dir, PathBuf::from);
            base.join("NetLantern").join("audits")
        });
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
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        if audit.id.is_empty() {
            let base = win::now();
            // Two audits in the same second still get different files.
            audit.id =
                (0..).map(|n| format!("{base}-{n}")).find(|id| !self.path(id).exists()).unwrap_or_default();
        }
        let json = serde_json::to_vec(audit).map_err(|e| e.to_string())?;
        let encrypted = win::encrypt(&json)?;
        // Write next to the old file first, so a crash never leaves half an audit.
        let partial = self.dir.join(format!("{}.partial", audit.id));
        std::fs::write(&partial, encrypted)
            .and_then(|()| std::fs::rename(&partial, self.path(&audit.id)))
            .map_err(|e| e.to_string())
    }

    pub fn load(&self, id: &str) -> Result<Audit, String> {
        let bytes = std::fs::read(self.path(id)).map_err(|e| e.to_string())?;
        let mut audit: Audit =
            serde_json::from_slice(&win::decrypt(&bytes)?).map_err(|e| format!("damaged file: {e}"))?;
        if audit.format > FORMAT {
            return Err("it was saved by a newer version of NetLantern".into());
        }
        audit.id = id.to_owned();
        Ok(audit)
    }

    pub fn delete(&self, id: &str) -> Result<(), String> {
        std::fs::remove_file(self.path(id)).map_err(|e| e.to_string())
    }

    /// All readable audits, newest first, and how many files could not be read.
    pub fn list(&self) -> (Vec<Summary>, usize) {
        let (mut found, mut unreadable) = (Vec::new(), 0);
        for entry in std::fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.extension().is_none_or(|e| e != EXTENSION) {
                continue;
            }
            let Some(id) = path.file_stem().and_then(|s| s.to_str()) else { continue };
            match self.load(id) {
                Ok(audit) => found.push(Summary {
                    id: id.to_owned(),
                    title: audit.title(),
                    network: audit.network,
                    scanned: audit.scanned,
                    devices: audit.devices.len(),
                }),
                Err(_) => unreadable += 1,
            }
        }
        found.sort_by(|a, b| (b.scanned, &b.id).cmp(&(a.scanned, &a.id)));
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
        let note =
            Annotation { name: "Front desk".into(), notes: "Line 1\nLine 2".into(), logins: vec![login] };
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
    fn an_empty_login_is_not_a_note() {
        let mut note = Annotation { logins: vec![Login::default()], ..Default::default() };
        assert!(note.is_empty());
        note.logins[0].password = " ".into();
        assert!(!note.is_empty());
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
