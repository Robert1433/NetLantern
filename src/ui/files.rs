//! Asks where to save or open a file, with the dialog of the system.

use super::report::{Format, Order};
use super::{App, notifier};
use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};

/// What happens with the file once it is chosen.
pub enum Purpose {
    Report(Order),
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
        let dialog = rfd::FileDialog::new()
            .set_parent(frame)
            .set_file_name(&wanted.name)
            .add_filter(label, &[extension]);
        let (send, answer) = channel();
        let notify = notifier(ctx);
        std::thread::spawn(move || {
            let _ = send.send(dialog.save_file());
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
        if path.extension().is_none_or(|e| !e.eq_ignore_ascii_case(dialog.extension)) {
            path.as_mut_os_string().push(format!(".{}", dialog.extension));
        }
        match dialog.purpose {
            Purpose::Report(order) => self.write_report(&order, &path),
        }
    }
}
