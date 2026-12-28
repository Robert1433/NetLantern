//! Asks where to save or open a file, with the dialog of the system.

use super::report::{Format, Order};
use super::{App, notifier};
use crate::backup;
use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};

/// What happens with the file once it is chosen.
pub enum Purpose {
    Report(Order),
    /// Written with this password.
    Backup(String),
    Restore,
}

/// A question that the next frame puts to the user.
pub struct Wanted {
    name: String,
    /// What the file is called in the dialog, and its extension.
    kind: (&'static str, &'static str),
    purpose: Purpose,
}

impl Wanted {
    pub fn report(name: &str, order: Order) -> Self {
        let kind =
            if order.format() == Format::Pdf { ("PDF document", "pdf") } else { ("Excel workbook", "xlsx") };
        Self { name: format!("{name}.{}", kind.1), kind, purpose: Purpose::Report(order) }
    }
}

impl Wanted {
    pub fn backup(password: String) -> Self {
        let day = crate::os::local_time(crate::os::now()).chars().take(10).collect::<String>();
        let name = format!("NetLantern {day}.{}", backup::EXTENSION);
        Self { name, kind: ("NetLantern backup", backup::EXTENSION), purpose: Purpose::Backup(password) }
    }

    pub fn restore() -> Self {
        let kind = ("NetLantern backup", backup::EXTENSION);
        Self { name: String::new(), kind, purpose: Purpose::Restore }
    }
}

pub struct Dialog {
    answer: Receiver<Option<PathBuf>>,
    extension: &'static str,
    purpose: Purpose,
}

impl App {
    /// Opens the dialog that was asked for. It gets its own thread, so scans go on
    /// while it is open.
    pub(super) fn open_dialog(&mut self, ctx: &egui::Context, frame: &eframe::Frame) {
        let Some(wanted) = self.wanted.take().filter(|_| self.dialog.is_none()) else { return };
        let (label, extension) = wanted.kind;
        let dialog = rfd::FileDialog::new().set_parent(frame).add_filter(label, &[extension]);
        let open = matches!(wanted.purpose, Purpose::Restore);
        let name = wanted.name;
        let (send, answer) = channel();
        let notify = notifier(ctx);
        std::thread::spawn(move || {
            let path = if open { dialog.pick_file() } else { dialog.set_file_name(name).save_file() };
            let _ = send.send(path);
            notify();
        });
        self.dialog = Some(Dialog { answer, extension, purpose: wanted.purpose });
    }

    pub(super) fn receive_file(&mut self) {
        let Some(dialog) = &self.dialog else { return };
        let answer = match dialog.answer.try_recv() {
            Ok(answer) => answer,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => None,
        };
        let Some(dialog) = self.dialog.take() else { return };
        let Some(mut path) = answer else { return };
        // Not every dialog on Linux adds the extension.
        let new_file = !matches!(dialog.purpose, Purpose::Restore);
        if new_file && path.extension().is_none_or(|e| !e.eq_ignore_ascii_case(dialog.extension)) {
            path.as_mut_os_string().push(format!(".{}", dialog.extension));
        }
        match dialog.purpose {
            Purpose::Report(order) => self.write_report(&order, &path),
            Purpose::Backup(password) => self.write_backup(&password, &path),
            Purpose::Restore => self.ask_backup_password(path),
        }
    }
}
