//! Saved audits: the history page, and the user's own notes for each device.

use super::theme::{self, Palette, palette};
use super::{App, View, primary};
use crate::history::{Annotation, Audit, Login, Status, Summary};
use crate::model::{Device, Kind, Stage};
use crate::os;
use eframe::egui::{
    self, Align, Button, ComboBox, Frame, Label, Layout, Margin, RichText, ScrollArea, TextEdit, Ui, vec2,
};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// How long to wait after the last change before writing the file.
const SAVE_DELAY: Duration = Duration::from_millis(700);

/// Short-lived state of the notes and of the history page.
#[derive(Default)]
pub struct Editing {
    /// The login whose password is visible.
    revealed: Option<(Ipv4Addr, usize)>,
    /// The login that was asked to be removed and waits for a second click.
    removing: Option<(Ipv4Addr, usize)>,
    /// The audit being renamed, with the text typed so far.
    renaming: Option<(String, String)>,
    /// The audit that was asked to be deleted and waits for a second click.
    deleting: Option<String>,
}

enum Request {
    Open(String),
    Rename(String, String),
    Delete(String),
    Compare(String),
    Report(String),
}

impl App {
    /// Remembers that something changed. The file is written shortly after.
    pub(super) fn touch(&mut self) {
        self.changed = Some(Instant::now());
    }

    pub(super) fn save_when_due(&mut self, ctx: &egui::Context) {
        let Some(since) = self.changed else { return };
        match SAVE_DELAY.checked_sub(since.elapsed()) {
            Some(rest) if !rest.is_zero() => ctx.request_repaint_after(rest),
            _ => self.save_now(),
        }
    }

    /// Writes pending changes. An audit gets its file with the first note or when
    /// the user saves it, so plain scans leave nothing behind.
    pub(super) fn save_now(&mut self) {
        if self.changed.take().is_none() {
            return;
        }
        if self.audit.is_saved() || self.audit.annotations.values().any(Annotation::is_worth_saving) {
            self.write_audit();
        }
    }

    /// Call before the audit on screen is replaced. When it returns false, there are
    /// notes that could not be written, and replacing the audit would lose them.
    pub(super) fn all_saved(&mut self) -> bool {
        self.save_now();
        if self.save_error.is_some() && !self.write_audit() {
            self.say("Your notes are not saved yet, so this audit stays open.");
            return false;
        }
        true
    }

    fn write_audit(&mut self) -> bool {
        self.audit.set_devices(&self.devices);
        let mut copy = self.audit.clone();
        copy.annotations.retain(|_, a| {
            a.logins.retain(|l| !l.is_empty());
            a.is_worth_saving()
        });
        match self.store.save(&mut copy) {
            Ok(()) => {
                self.audit.id = copy.id;
                self.save_error = None;
                self.refresh_history();
                true
            }
            Err(e) => {
                self.save_error = Some(format!("Your notes could not be saved: {e}"));
                false
            }
        }
    }

    /// Copies notes from earlier audits to the devices of a running scan. They are
    /// saved with this audit once the user saves it or changes a note.
    pub(super) fn bring_notes(&mut self) {
        for device in &self.devices {
            // An entry can be empty: then the user has just removed the note.
            if self.audit.annotations.contains_key(&device.ip) {
                continue;
            }
            if let Some((note, audit)) = self.memory.find(device, &self.devices) {
                let note = note.for_new_audit();
                if note.is_empty() {
                    continue;
                }
                self.audit.annotations.insert(device.ip, note);
                self.origins.insert(device.ip, audit.to_owned());
            }
        }
    }

    pub(super) fn refresh_history(&mut self) {
        (self.history, self.unreadable) = self.store.list();
    }

    pub(super) fn say(&mut self, message: impl Into<String>) {
        self.toast = Some((message.into(), Instant::now()));
    }

    /// The name of the audit above the device list, or the button that creates it.
    pub(super) fn audit_name(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        if self.audit.is_saved() {
            let hint = self.audit.default_name();
            let field = TextEdit::singleline(&mut self.audit.name)
                .hint_text(hint)
                .font(theme::strong(15.0))
                .margin(vec2(10.0, 8.0))
                .desired_width(f32::INFINITY);
            let response = ui.add(field);
            name_for_screen_readers(&response, "Audit name");
            if response.changed() {
                self.touch();
            }
            let state = match (&self.save_error, self.changed.is_some()) {
                (Some(_), _) => "Not saved".to_owned(),
                (None, true) => "Saving".to_owned(),
                (None, false) => format!("Saved. Scanned {}", os::local_time(self.audit.scanned)),
            };
            let color = if self.save_error.is_some() { p.alert } else { p.muted };
            ui.label(RichText::new(state).small().color(color));
            ui.add_space(6.0);
        } else if self.scan.is_none() {
            let button = Button::new("Save this audit").min_size(vec2(ui.available_width(), 36.0));
            if ui.add(button).clicked() && self.write_audit() {
                self.say("Saved. You can change its name above the list.");
            }
            ui.add_space(6.0);
        }
    }

    pub(super) fn notes(&mut self, ui: &mut Ui, p: Palette, device: &Device) {
        let ip = device.ip;
        let mut note = self.audit.annotations.get(&ip).cloned().unwrap_or_default();
        let before = note.clone();
        ui.add_space(22.0);
        ui.label(RichText::new("Your notes").font(theme::strong(16.0)).color(p.text));
        ui.add_space(4.0);
        Frame::new().fill(p.panel).corner_radius(10).inner_margin(Margin::symmetric(16, 14)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            if let Some(audit) = self.origins.get(&ip) {
                let text = format!("Copied from “{audit}”. Changes are saved in this audit only.");
                ui.add(Label::new(RichText::new(text).small().color(p.muted)).wrap());
                ui.add_space(4.0);
            }
            let name = TextEdit::singleline(&mut note.name).hint_text(&*device.report.name);
            field(ui, p, "Name", name);
            category(ui, p, device, &mut note.kind);
            status(ui, p, &mut note.status);
            let notes = TextEdit::multiline(&mut note.notes)
                .hint_text("Where it is, who looks after it, what you found")
                .desired_rows(2);
            field(ui, p, "Description", notes);
            for index in 0..note.logins.len() {
                self.login(ui, p, (ip, index), &mut note.logins[index]);
            }
            if let Some((_, index)) = self.editing.removing.filter(|r| r.0 == ip && self.remove_confirmed) {
                note.logins.remove(index);
                self.editing.removing = None;
                self.editing.revealed = None;
            }
            self.remove_confirmed = false;
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("Add login").clicked() {
                    note.logins.push(Login::default());
                    self.editing.revealed = Some((ip, note.logins.len() - 1));
                }
                let text = format!("Saved with the audit, encrypted for your {}.", os::ACCOUNT);
                ui.add(Label::new(RichText::new(text).small().color(p.muted)).wrap());
            });
        });
        if note != before {
            // A new, still empty login is not a change worth remembering.
            if !(note.is_empty() && before.is_empty()) {
                note.edited = os::now();
            }
            self.audit.annotations.insert(ip, note);
            self.audit.apply_kinds(&mut self.devices);
            self.touch();
        }
    }

    fn login(&mut self, ui: &mut Ui, p: Palette, key: (Ipv4Addr, usize), login: &mut Login) {
        ui.add_space(6.0);
        ui.separator();
        ui.add_space(4.0);
        let purpose = TextEdit::singleline(&mut login.purpose).hint_text("Web page, SSH, camera app");
        field(ui, p, "Login for", purpose);
        field(ui, p, "Username", TextEdit::singleline(&mut login.username));
        let shown = self.editing.revealed == Some(key);
        field(ui, p, "Password", TextEdit::singleline(&mut login.password).password(!shown));
        ui.horizontal(|ui| {
            ui.add_space(LABEL_WIDTH + 8.0);
            // The buttons continue on a second line in a narrow window.
            ui.vertical(|ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button(if shown { "Hide password" } else { "Show password" }).clicked() {
                        self.editing.revealed = (!shown).then_some(key);
                    }
                    if ui.add_enabled(!login.password.is_empty(), Button::new("Copy password")).clicked() {
                        match os::copy_secret(&login.password) {
                            Ok(()) => self.say(os::SECRET_COPIED),
                            Err(e) => self.say(format!("That did not work: {e}")),
                        }
                    }
                    if self.editing.removing == Some(key) {
                        if ui.button(RichText::new("Remove login").color(p.alert)).clicked() {
                            self.remove_confirmed = true;
                        }
                        if ui.button("Keep").clicked() {
                            self.editing.removing = None;
                        }
                    } else if ui.button("Remove").clicked() {
                        self.editing.removing = Some(key);
                    }
                });
            });
        });
    }

    pub(super) fn history_page(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        let mut request = None;
        ScrollArea::vertical().auto_shrink(false).id_salt("history").show(ui, |ui| {
            Frame::new().inner_margin(Margin::symmetric(28, 22)).show(ui, |ui| {
                ui.set_max_width(ui.available_width().min(880.0));
                ui.label(RichText::new("Saved audits").font(theme::strong(24.0)).color(p.text));
                ui.add_space(10.0);
                if self.history.is_empty() {
                    let text = "Nothing saved yet. Scan a network, then select Save this audit or add a note to a device.";
                    ui.add(Label::new(RichText::new(text).color(p.muted)).wrap());
                }
                let can = Can { open: self.scan.is_none(), compare: self.history.len() > 1 };
                for audit in &self.history {
                    let open = self.audit.id == audit.id;
                    if let Some(r) = history_row(ui, p, audit, open, can, &mut self.editing) {
                        request = Some(r);
                    }
                }
                if self.unreadable > 0 {
                    ui.add_space(12.0);
                    let text = format!(
                        "{} saved audits cannot be opened. They belong to another {}, are damaged, or come from a newer version. They were left unchanged.",
                        self.unreadable,
                        os::ACCOUNT
                    );
                    ui.add(Label::new(RichText::new(text).color(p.muted)).wrap());
                }
                self.backup_section(ui, p);
            });
        });
        match request {
            Some(Request::Open(id)) => self.open_audit(&id),
            Some(Request::Rename(id, name)) => self.rename_audit(&id, name),
            Some(Request::Delete(id)) => self.delete_audit(&id),
            Some(Request::Compare(id)) => self.compare_audit(&id),
            Some(Request::Report(id)) => self.report_audit(&id),
            None => {}
        }
    }

    fn open_audit(&mut self, id: &str) {
        if !self.all_saved() {
            return;
        }
        match self.store.load(id) {
            Ok(audit) => {
                self.deep = None;
                self.snmp = None;
                self.devices = audit.devices();
                self.selected = self.devices.first().map(|d| d.ip);
                self.audit = audit;
                self.origins.clear();
                self.live = false;
                self.scanned = true;
                self.problem = None;
                self.search.clear();
                self.filter = None;
                self.editing = Editing::default();
                self.view = View::Devices;
            }
            Err(e) => self.say(format!("This audit could not be opened: {e}")),
        }
    }

    fn rename_audit(&mut self, id: &str, name: String) {
        let result = if self.audit.id == id {
            self.audit.name = name;
            self.write_audit();
            Ok(())
        } else {
            self.store.load(id).and_then(|mut audit| {
                audit.name = name;
                self.store.save(&mut audit)
            })
        };
        if let Err(e) = result {
            self.say(format!("The name could not be changed: {e}"));
        }
        self.refresh_history();
    }

    fn delete_audit(&mut self, id: &str) {
        match self.store.delete(id) {
            Ok(()) => {
                if self.audit.id == id {
                    // The scan results stay on screen, but the notes go with the file.
                    let network = std::mem::take(&mut self.audit.network);
                    let scanned = self.audit.scanned;
                    self.audit = Audit::new(network);
                    self.audit.scanned = scanned;
                    self.origins.clear();
                    self.changed = None;
                    self.save_error = None;
                }
                self.say("Audit deleted");
            }
            Err(e) => self.say(format!("The audit could not be deleted: {e}")),
        }
        self.refresh_history();
    }
}

const LABEL_WIDTH: f32 = 96.0;

pub(super) fn name_for_screen_readers(response: &egui::Response, name: &str) {
    response.ctx.accesskit_node_builder(response.id, |node| node.set_label(name));
}

fn field(ui: &mut Ui, p: Palette, label: &str, edit: TextEdit<'_>) {
    labelled(ui, p, label, |ui| {
        let response = ui.add(edit.margin(vec2(10.0, 7.0)).desired_width(f32::INFINITY));
        name_for_screen_readers(&response, label);
    });
}

fn labelled(ui: &mut Ui, p: Palette, label: &str, content: impl FnOnce(&mut Ui)) {
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(vec2(LABEL_WIDTH, 32.0), Layout::left_to_right(Align::Center), |ui| {
            ui.set_width(LABEL_WIDTH);
            ui.label(RichText::new(label).color(p.muted));
        });
        content(ui);
    });
}

/// The category with the reasons for it, and the user's way to correct it.
fn category(ui: &mut Ui, p: Palette, device: &Device, chosen: &mut Option<Kind>) {
    let automatic = format!("Automatic ({})", device.report.guess.label());
    labelled(ui, p, "Category", |ui| {
        ui.vertical(|ui| {
            let selected = chosen.map_or_else(|| automatic.clone(), |k| k.label().to_owned());
            let list = ComboBox::from_id_salt(("category", device.ip))
                .selected_text(selected)
                .width(260.0)
                .height(460.0)
                .show_ui(ui, |ui| {
                    let mut picked = ui.selectable_value(chosen, None, automatic).clicked();
                    for kind in Kind::ALL {
                        picked |= ui.selectable_value(chosen, Some(kind), kind.label()).clicked();
                    }
                    // Choosing with the keyboard would leave the list open.
                    if picked {
                        ui.close();
                    }
                });
            name_for_screen_readers(&list.response, "Category");
            ui.add(Label::new(RichText::new(explain(device, *chosen)).small().color(p.muted)).wrap());
            ui.add_space(4.0);
        });
    });
}

fn status(ui: &mut Ui, p: Palette, status: &mut Status) {
    labelled(ui, p, "Status", |ui| {
        ui.horizontal_wrapped(|ui| {
            for choice in Status::ALL {
                ui.selectable_value(status, choice, choice.label());
            }
        });
    });
}

fn explain(device: &Device, chosen: Option<Kind>) -> String {
    let (guess, reasons) = (device.report.guess, device.report.reasons.join(". "));
    match (chosen.is_some(), guess == Kind::Unknown) {
        (true, true) => "Chosen by you. NetLantern did not recognise it.".into(),
        (true, false) => format!("Chosen by you. NetLantern recognised: {}. {reasons}.", guess.label()),
        (false, true) if device.stage != Stage::Done => "Still checking this device.".into(),
        (false, true) => "Not enough clues to recognise it. Choose a category if you know what it is.".into(),
        (false, false) => format!("Why: {reasons}."),
    }
}

#[derive(Clone, Copy)]
struct Can {
    open: bool,
    compare: bool,
}

fn history_row(
    ui: &mut Ui,
    p: Palette,
    audit: &Summary,
    current: bool,
    can: Can,
    editing: &mut Editing,
) -> Option<Request> {
    let mut request = None;
    Frame::new().fill(p.panel).corner_radius(10).inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if let Some((id, name)) = &mut editing.renaming
            && *id == audit.id
        {
            let (mut done, mut cancel) = (false, false);
            ui.horizontal(|ui| {
                let width = (ui.available_width() - 190.0).max(160.0);
                let response =
                    ui.add(TextEdit::singleline(name).margin(vec2(10.0, 7.0)).desired_width(width));
                name_for_screen_readers(&response, "New name");
                done = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                done |= primary(ui, "Rename", 80.0).clicked();
                cancel = ui.button("Cancel").clicked();
            });
            if done {
                request = Some(Request::Rename(audit.id.clone(), name.trim().to_owned()));
            }
            if done || cancel {
                editing.renaming = None;
            }
            return;
        }
        if editing.deleting.as_ref() == Some(&audit.id) {
            let text = format!("Delete “{}” with its notes and logins? This cannot be undone.", audit.title);
            ui.add(Label::new(RichText::new(text).color(p.text)).wrap());
            ui.horizontal(|ui| {
                if ui.button(RichText::new("Delete audit").color(p.alert)).clicked() {
                    request = Some(Request::Delete(audit.id.clone()));
                    editing.deleting = None;
                }
                if ui.button("Keep it").clicked() {
                    editing.deleting = None;
                }
            });
            return;
        }
        ui.horizontal(|ui| {
            let width = (ui.available_width() - if can.compare { 440.0 } else { 345.0 }).max(160.0);
            ui.allocate_ui_with_layout(vec2(width, 40.0), Layout::top_down(Align::Min), |ui| {
                ui.set_width(width);
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.add(
                    Label::new(RichText::new(&audit.title).font(theme::strong(15.0)).color(p.text))
                        .truncate(),
                );
                let devices = if audit.devices == 1 { "device" } else { "devices" };
                let mut line = format!(
                    "{}  ·  {} {devices}  ·  {}",
                    os::local_time(audit.scanned),
                    audit.devices,
                    audit.network
                );
                if current {
                    line.insert_str(0, "Open now  ·  ");
                }
                ui.add(Label::new(RichText::new(line).small().color(p.muted)).truncate());
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Delete").clicked() {
                    editing.deleting = Some(audit.id.clone());
                }
                if ui.button("Rename").clicked() {
                    editing.renaming = Some((audit.id.clone(), audit.title.clone()));
                }
                if ui.button("Report").on_hover_text("Save as PDF or for Excel").clicked() {
                    request = Some(Request::Report(audit.id.clone()));
                }
                if can.compare
                    && ui.button("Compare").on_hover_text("See what changed since an earlier audit").clicked()
                {
                    request = Some(Request::Compare(audit.id.clone()));
                }
                let open = ui
                    .add_enabled(can.open, Button::new("Open"))
                    .on_disabled_hover_text("Wait for the scan to finish, or stop it.");
                if open.clicked() {
                    request = Some(Request::Open(audit.id.clone()));
                }
            });
        });
    });
    request
}
