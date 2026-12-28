//! The page that shows what changed between two saved audits.

use super::App;
use super::theme::{self, Palette, icon, palette};
use super::{View, icon_text};
use crate::compare::{Change, Comparison, Entry, compare};
use crate::history::Summary;
use eframe::egui::{Align, ComboBox, Frame, Label, Layout, Margin, RichText, ScrollArea, Sense, Ui, vec2};

pub struct Page {
    /// Ids of the two audits.
    older: String,
    newer: String,
    result: Result<Comparison, String>,
}

impl App {
    /// Compares this audit with the one before it, preferably of the same network.
    pub(super) fn compare_audit(&mut self, id: &str) {
        let Some(at) = self.history.iter().position(|a| a.id == id) else { return };
        // The newest audit comes first in the list.
        let earlier = &self.history[at + 1..];
        let same = earlier.iter().find(|a| a.network == self.history[at].network);
        let (older, newer) = match same.or(earlier.first()) {
            Some(other) => (other.id.clone(), id.to_owned()),
            None => match self.history[..at].last() {
                Some(other) => (id.to_owned(), other.id.clone()),
                None => return,
            },
        };
        self.compare_ids(older, newer);
    }

    fn compare_ids(&mut self, older: String, newer: String) {
        let result = if older == newer {
            Err("Choose two different audits.".to_owned())
        } else {
            self.store
                .load(&older)
                .and_then(|a| Ok(compare(&a, &self.store.load(&newer)?)))
                .map_err(|e| format!("These audits could not be compared: {e}"))
        };
        self.comparison = Some(Page { older, newer, result });
        self.view = View::Compare;
    }

    pub(super) fn compare_page(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        let Some(page) = &self.comparison else { return };
        let (mut older, mut newer) = (page.older.clone(), page.newer.clone());
        let mut back = false;
        ScrollArea::vertical().auto_shrink(false).id_salt("compare").show(ui, |ui| {
            Frame::new().inner_margin(Margin::symmetric(28, 22)).show(ui, |ui| {
                ui.set_max_width(ui.available_width().min(780.0));
                ui.horizontal(|ui| {
                    ui.label(RichText::new("What changed").font(theme::strong(24.0)).color(p.text));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        back = ui.button("Back to saved audits").clicked();
                    });
                });
                ui.add_space(10.0);
                picker(ui, p, "From", &self.history, &mut older);
                picker(ui, p, "To", &self.history, &mut newer);
                match &page.result {
                    Err(e) => {
                        ui.add_space(14.0);
                        ui.add(Label::new(RichText::new(e).color(p.alert)).wrap());
                    }
                    Ok(result) => show(ui, p, result),
                }
            });
        });
        if back {
            self.view = View::History;
        } else if older != page.older || newer != page.newer {
            self.compare_ids(older, newer);
        }
    }
}

fn picker(ui: &mut Ui, p: Palette, label: &str, audits: &[Summary], chosen: &mut String) {
    let title = |a: &Summary| format!("{}  ·  {}", a.title, crate::os::local_time(a.scanned));
    let current = audits.iter().find(|a| a.id == *chosen).map(title).unwrap_or_default();
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(vec2(48.0, 32.0), Layout::left_to_right(Align::Center), |ui| {
            ui.set_width(48.0);
            ui.label(RichText::new(label).color(p.muted));
        });
        let list = ComboBox::from_id_salt(("compare", label)).width(420.0).selected_text(current).show_ui(
            ui,
            |ui| {
                for audit in audits {
                    if ui.selectable_value(chosen, audit.id.clone(), title(audit)).clicked() {
                        ui.close();
                    }
                }
            },
        );
        super::audits::name_for_screen_readers(&list.response, label);
    });
}

fn show(ui: &mut Ui, p: Palette, result: &Comparison) {
    let muted = |ui: &mut Ui, text: &str| {
        ui.add(Label::new(RichText::new(text).color(p.muted)).wrap());
    };
    ui.add_space(12.0);
    if result.other_network {
        muted(
            ui,
            "These audits do not cover the same networks. Devices in a network that only one of them covers are listed as new or missing.",
        );
    }
    let same = result.same;
    muted(ui, &format!("{same} {} without changes", if same == 1 { "device" } else { "devices" }));
    if result.added.is_empty() && result.removed.is_empty() && result.changed.is_empty() {
        ui.add_space(8.0);
        ui.label(RichText::new("Nothing changed.").font(theme::strong(16.0)).color(p.text));
        return;
    }
    let heading = |ui: &mut Ui, title: &str, count: usize| {
        ui.add_space(20.0);
        ui.label(RichText::new(format!("{title} ({count})")).font(theme::strong(16.0)).color(p.text));
        ui.add_space(4.0);
    };
    if !result.added.is_empty() {
        heading(ui, "New devices", result.added.len());
        result.added.iter().for_each(|e| card(ui, p, e, &[]));
    }
    if !result.removed.is_empty() {
        heading(ui, "Not found any more", result.removed.len());
        result.removed.iter().for_each(|e| card(ui, p, e, &[]));
        muted(
            ui,
            "They may only be switched off or asleep. Phones can also come back as a new device, because they change their address.",
        );
    }
    if !result.changed.is_empty() {
        heading(ui, "Changed devices", result.changed.len());
        result.changed.iter().for_each(|(entry, changes)| card(ui, p, entry, changes));
    }
}

fn card(ui: &mut Ui, p: Palette, entry: &Entry, changes: &[Change]) {
    Frame::new().fill(p.panel).corner_radius(10).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().interact_size.y = 20.0;
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(26.0, 22.0), Sense::hover());
            icon_text(ui, rect.center(), theme::kind_icon(entry.kind), 16.0, p.text);
            ui.add_space(6.0);
            ui.label(RichText::new(&entry.name).font(theme::strong(14.5)).color(p.text));
            let line = format!("{}  ·  {}", entry.ip, entry.kind.label());
            ui.add(Label::new(RichText::new(line).small().color(p.muted)).truncate());
        });
        for change in changes {
            ui.horizontal_top(|ui| {
                ui.add_space(36.0);
                let (rect, _) = ui.allocate_exact_size(vec2(16.0, 18.0), Sense::hover());
                if change.alert {
                    icon_text(ui, rect.center(), icon::WARNING, 12.0, p.alert);
                } else {
                    ui.painter().circle_filled(rect.center(), 2.0, p.muted);
                }
                ui.add(Label::new(RichText::new(&change.text).size(13.5).color(p.text)).wrap());
            });
        }
    });
}
