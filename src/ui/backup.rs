//! Makes and restores backups, on the page with saved audits.

use super::App;
use super::files::Wanted;
use super::theme::{self, Palette};
use crate::backup::SHORTEST_PASSWORD;
use crate::history::Restored;
use eframe::egui::{Button, Label, RichText, TextEdit, Ui, vec2};
use std::path::{Path, PathBuf};

#[derive(Default)]
pub enum Form {
    #[default]
    Closed,
    Make {
        password: String,
        again: String,
    },
    Restore {
        path: PathBuf,
        password: String,
        problem: Option<String>,
    },
}

/// What the user pressed.
enum Step {
    Close,
    Make,
    Choose,
    Save(String),
    Restore(PathBuf, String),
}

impl App {
    pub(super) fn backup_section(&mut self, ui: &mut Ui, p: Palette) {
        ui.add_space(26.0);
        ui.label(RichText::new("Backup").font(theme::strong(16.0)).color(p.text));
        let free = self.dialog.is_none() && self.wanted.is_none();
        let mut step = None;
        let muted = |ui: &mut Ui, text: &str| {
            ui.add(Label::new(RichText::new(text).color(p.muted)).wrap());
        };
        match &mut self.backup {
            Form::Closed => {
                muted(ui, "One file with all audits, for another PC or after the system is reinstalled.");
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui.add_enabled(!self.history.is_empty(), Button::new("Make a backup")).clicked() {
                        step = Some(Step::Make);
                    }
                    if ui.add_enabled(free, Button::new("Restore a backup")).clicked() {
                        step = Some(Step::Choose);
                    }
                });
            }
            Form::Make { password, again } => {
                muted(
                    ui,
                    "Choose a password for the file. Several words are easy to remember and hard to guess. Without it nobody can open the backup, not even you.",
                );
                ui.add_space(4.0);
                secret(ui, "Password", password);
                secret(ui, "Password again", again);
                let long = password.chars().count() >= SHORTEST_PASSWORD;
                let hint = match (password.is_empty(), long, password == again) {
                    (true, ..) => "",
                    (_, false, _) => "At least 10 characters.",
                    (.., false) if !again.is_empty() => "The two passwords are different.",
                    _ => "",
                };
                if !hint.is_empty() {
                    ui.label(RichText::new(hint).color(p.muted));
                }
                ui.horizontal(|ui| {
                    if ui.add_enabled(free && long && password == again, Button::new("Save backup")).clicked()
                    {
                        step = Some(Step::Save(password.clone()));
                    }
                    if ui.button("Cancel").clicked() {
                        step = Some(Step::Close);
                    }
                });
            }
            Form::Restore { path, password, problem } => {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                muted(
                    ui,
                    &format!("Type the password of “{name}”. Audits that you already have are not changed."),
                );
                ui.add_space(4.0);
                secret(ui, "Password", password);
                if let Some(problem) = problem {
                    ui.add(Label::new(RichText::new(&*problem).color(p.alert)).wrap());
                }
                ui.horizontal(|ui| {
                    if ui.add_enabled(!password.is_empty(), Button::new("Restore")).clicked() {
                        step = Some(Step::Restore(path.clone(), password.clone()));
                    }
                    if ui.button("Cancel").clicked() {
                        step = Some(Step::Close);
                    }
                });
            }
        }
        match step {
            None => {}
            Some(Step::Close) => self.backup = Form::Closed,
            Some(Step::Make) => self.backup = Form::Make { password: String::new(), again: String::new() },
            Some(Step::Choose) => self.wanted = Some(Wanted::restore()),
            Some(Step::Save(password)) => self.wanted = Some(Wanted::backup(password)),
            Some(Step::Restore(path, password)) => self.restore_backup(path, password),
        }
    }

    pub(super) fn write_backup(&mut self, password: &str, path: &Path) {
        // The open audit may have changes that are not in its file yet.
        self.save_now();
        let result = self.store.backup(password).and_then(|(file, count, unreadable)| {
            save(path, &file).map_err(|e| e.to_string())?;
            Ok((count, unreadable))
        });
        match result {
            Ok((count, unreadable)) => {
                self.backup = Form::Closed;
                let audits = if count == 1 { "1 audit".to_owned() } else { format!("{count} audits") };
                self.say(match unreadable {
                    0 => format!("Backup saved with {audits}"),
                    n => format!("Backup saved with {audits}. {n} could not be read and are missing."),
                });
            }
            Err(e) => self.say(format!("The backup could not be saved: {e}")),
        }
    }

    pub(super) fn ask_backup_password(&mut self, path: PathBuf) {
        self.backup = Form::Restore { path, password: String::new(), problem: None };
    }

    fn restore_backup(&mut self, path: PathBuf, password: String) {
        let result = std::fs::read(&path)
            .map_err(|e| format!("The file could not be read: {e}"))
            .and_then(|file| self.store.restore(&file, &password));
        // Some audits may have been added before something went wrong.
        self.refresh_history();
        match result {
            Ok(done) => {
                self.backup = Form::Closed;
                self.say(describe(&done));
            }
            Err(e) => self.backup = Form::Restore { path, password, problem: Some(e) },
        }
    }
}

fn describe(done: &Restored) -> String {
    let mut text = match done.added {
        0 => "Nothing new in this backup".to_owned(),
        1 => "1 audit restored".to_owned(),
        n => format!("{n} audits restored"),
    };
    if done.added > 0 && done.known > 0 {
        let verb = if done.known == 1 { "was" } else { "were" };
        text += &format!(", {} {verb} already here", done.known);
    }
    if done.newer > 0 {
        text += &format!(". {} need a newer version of NetLantern", done.newer);
    }
    text
}

/// An older backup with the same name is replaced only by a complete new one.
fn save(path: &Path, file: &[u8]) -> std::io::Result<()> {
    let mut partial = path.to_owned();
    partial.as_mut_os_string().push(".partial");
    let result = std::fs::write(&partial, file).and_then(|()| std::fs::rename(&partial, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    result
}

fn secret(ui: &mut Ui, label: &str, text: &mut String) {
    let edit = TextEdit::singleline(text)
        .password(true)
        .hint_text(label)
        .margin(vec2(10.0, 7.0))
        .desired_width(320.0);
    let response = ui.add(edit);
    super::audits::name_for_screen_readers(&response, label);
}
