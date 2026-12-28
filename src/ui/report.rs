//! The page that saves an audit as a file for others to read.

use super::files::Wanted;
use super::theme::{self, palette};
use super::{App, View, primary};
use crate::history::Audit;
use crate::report::{self, Options};
use eframe::egui::{Align, Frame, Label, Layout, Margin, RichText, ScrollArea, Ui};

pub struct Page {
    id: String,
    title: String,
    options: Options,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Format {
    Pdf,
    Excel,
}

/// A report that waits for the user to choose where it goes.
pub struct Order {
    id: String,
    options: Options,
    format: Format,
}

impl Order {
    pub fn format(&self) -> Format {
        self.format
    }
}

impl App {
    pub(super) fn report_audit(&mut self, id: &str) {
        let Some(audit) = self.history.iter().find(|a| a.id == id) else { return };
        // Logins are never included because they were included the last time.
        self.report =
            Some(Page { id: id.to_owned(), title: audit.title.clone(), options: Options::default() });
        self.view = View::Report;
    }

    pub(super) fn report_page(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        let Some(page) = &mut self.report else { return };
        let mut back = false;
        let mut format = None;
        ScrollArea::vertical().auto_shrink(false).id_salt("report").show(ui, |ui| {
            Frame::new().inner_margin(Margin::symmetric(28, 22)).show(ui, |ui| {
                ui.set_max_width(ui.available_width().min(780.0));
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Make a report").font(theme::strong(24.0)).color(p.text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        back = ui.button("Back to saved audits").clicked();
                    });
                });
                ui.add_space(6.0);
                let text = format!(
                    "“{}” becomes a file you can hand over: what needs attention, and every device with its details.",
                    page.title
                );
                ui.add(Label::new(RichText::new(text).color(p.muted)).wrap());
                ui.add_space(16.0);
                ui.checkbox(&mut page.options.notes, "Include my descriptions");
                ui.checkbox(&mut page.options.logins, "Include usernames and passwords");
                if page.options.logins {
                    let text = "The file is not encrypted. Everyone who opens it can read these passwords.";
                    ui.add(Label::new(RichText::new(text).color(p.alert)).wrap());
                }
                ui.add_space(16.0);
                ui.add_enabled_ui(self.dialog.is_none(), |ui| {
                    ui.horizontal(|ui| {
                        if primary(ui, "Save as PDF", 140.0).clicked() {
                            format = Some(Format::Pdf);
                        }
                        if primary(ui, "Save for Excel", 140.0).clicked() {
                            format = Some(Format::Excel);
                        }
                    });
                });
            });
        });
        if let Some(format) = format {
            let order = Order { id: page.id.clone(), options: page.options, format };
            // The open audit may have changes that are not in its file yet.
            self.save_now();
            match self.store.load(&order.id) {
                Ok(audit) => self.wanted = Some(Wanted::report(&report::file_name(&audit), order)),
                Err(e) => self.say(format!("This audit could not be opened: {e}")),
            }
        }
        if back {
            self.view = View::History;
        }
    }

    pub(super) fn write_report(&mut self, order: &Order, path: &std::path::Path) {
        let make = |audit: &Audit| match order.format {
            Format::Pdf => report::pdf(audit, order.options),
            Format::Excel => report::excel(audit, order.options),
        };
        let result = self
            .store
            .load(&order.id)
            .and_then(|audit| make(&audit))
            .and_then(|bytes| std::fs::write(path, bytes).map_err(|e| e.to_string()));
        match result {
            Ok(()) => self.say("Report saved"),
            Err(e) => self.say(format!("The report could not be saved: {e}")),
        }
    }
}
