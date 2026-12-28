//! The list of devices, grouped by category.

use super::theme::{self, icon, palette};
use super::{App, icon_text};
use crate::compare::display_name;
use crate::history::{Annotation, Audit, Status};
use crate::model::{Device, Kind, Stage};
use eframe::egui::{self, Label, RichText, ScrollArea, Sense, TextEdit, Ui, vec2};

impl App {
    pub(super) fn device_list(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        self.audit_name(ui);
        ui.add(
            TextEdit::singleline(&mut self.search)
                .hint_text("Search name, model, address or notes")
                .margin(vec2(10.0, 8.0))
                .desired_width(f32::INFINITY),
        );
        let done = self.devices.iter().filter(|d| d.stage == Stage::Done).count();
        let total = self.devices.len();
        let status = if self.discovering {
            format!("Looking in the next network. {total} devices so far")
        } else if self.scan.is_some() {
            format!("Identifying devices: {done} of {total}")
        } else if total == 1 {
            "1 device".to_owned()
        } else {
            format!("{total} devices")
        };
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            let count = |status| self.devices.iter().filter(|d| status_of(&self.audit, d) == status).count();
            let open = count(Status::Open);
            let started = self.scan.is_none() && open < total;
            let progress = if started { format!("{open} of {total} not checked") } else { status };
            ui.label(RichText::new(progress).small().color(p.muted));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let list = egui::ComboBox::from_id_salt("filter")
                    .width(150.0)
                    .selected_text(self.filter.map_or("All devices", Status::label))
                    .show_ui(ui, |ui| {
                        let mut picked = ui.selectable_value(&mut self.filter, None, "All devices").clicked();
                        for status in Status::ALL {
                            let text = format!("{} ({})", status.label(), count(status));
                            picked |= ui.selectable_value(&mut self.filter, Some(status), text).clicked();
                        }
                        ui.separator();
                        picked |= ui.checkbox(&mut self.by_score, "Lowest score first").clicked();
                        if picked {
                            ui.close();
                        }
                    });
                super::audits::name_for_screen_readers(&list.response, "Show");
            });
        });

        let search = self.search.trim().to_lowercase();
        let mut clicked = None;
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            let mut shown = 0;
            let note = |d: &Device| self.audit.annotations.get(&d.ip).filter(|n| !n.is_empty());
            let mut show = |ui: &mut Ui, title: &str, keep: &dyn Fn(&Device) -> bool, by_score: bool| {
                let mut group: Vec<&Device> = self
                    .devices
                    .iter()
                    .filter(|d| keep(d) && matches(d, note(d), &search))
                    .filter(|d| self.filter.is_none_or(|f| f == status_of(&self.audit, d)))
                    .collect();
                if group.is_empty() {
                    return;
                }
                group.sort_by_key(|d| (d.report.score.map_or(0, |s| s.value) * u8::from(by_score), d.ip));
                shown += group.len();
                ui.add_space(8.0);
                ui.label(RichText::new(title).font(theme::strong(12.5)).color(p.muted));
                for device in group {
                    if row(ui, device, note(device), self.selected == Some(device.ip)).clicked() {
                        clicked = Some(device.ip);
                    }
                }
            };
            if self.by_score {
                show(ui, "Lowest score first", &|d| d.report.score.is_ok(), true);
                show(ui, "Without a score", &|d| d.report.score.is_err(), false);
            } else {
                for kind in Kind::ALL {
                    show(ui, kind.label(), &|d| d.report.kind == kind, false);
                }
            }
            if shown == 0 {
                ui.add_space(24.0);
                ui.label(RichText::new("No device matches.").color(p.muted));
            }
        });
        if clicked.is_some() {
            self.editing = Default::default();
            self.selected = clicked;
        }
    }
}

fn status_of(audit: &Audit, device: &Device) -> Status {
    audit.annotations.get(&device.ip).map(|n| n.status).unwrap_or_default()
}

/// Passwords are never searched, so typing one does not reveal where it is used.
fn matches(device: &Device, note: Option<&Annotation>, search: &str) -> bool {
    let r = &device.report;
    let noted = note.is_some_and(|n| {
        [&n.name, &n.notes]
            .into_iter()
            .chain(n.logins.iter().flat_map(|l| [&l.purpose, &l.username]))
            .any(|text| text.to_lowercase().contains(search))
    });
    search.is_empty()
        || noted
        || [&r.name, &r.model, &device.evidence.vendor, &device.ip.to_string()]
            .into_iter()
            .any(|text| text.to_lowercase().contains(search))
}

fn row(ui: &mut Ui, device: &Device, note: Option<&Annotation>, selected: bool) -> egui::Response {
    let name = display_name(device, note);
    let status = note.map(|n| n.status).unwrap_or_default();
    let p = palette(ui);
    let r = &device.report;
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 56.0), Sense::click());
    response.widget_info(|| {
        let mut text = format!("{name}, {}", r.kind.label());
        if status != Status::Open {
            text += &format!(", {}", status.label());
        }
        if let Ok(score) = r.score {
            text += &format!(", network score {}, {}", score.value, score.level.label());
        }
        egui::WidgetInfo::selected(egui::Role::Button, true, selected, text)
    });
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    if !ui.is_rect_visible(rect) {
        return response;
    }
    if selected || response.hovered() {
        ui.painter().rect_filled(rect, 10.0, if selected { p.hover } else { p.raised });
    }
    if response.has_focus() {
        ui.painter().rect_stroke(rect, 10.0, egui::Stroke::new(1.5, p.glow), egui::StrokeKind::Inside);
    }
    let badge = rect.left_center() + vec2(28.0, 0.0);
    ui.painter().circle_filled(badge, 18.0, if selected { p.glow } else { p.raised });
    let color = if selected { p.on_glow } else { p.text };
    icon_text(ui, badge, super::theme::kind_icon(r.kind), 16.0, color);

    let mut right = rect.right() - 12.0;
    if device.stage != Stage::Done {
        let spot = egui::Rect::from_center_size(rect.right_center() - vec2(20.0, 0.0), vec2(16.0, 16.0));
        egui::Spinner::new().size(16.0).color(p.muted).paint_at(ui, spot);
        right -= 24.0;
    } else if let Ok(score) = r.score {
        let area = egui::Rect::from_center_size(rect.right_center() - vec2(24.0, 0.0), vec2(34.0, 22.0));
        let color = p.level(score.level);
        ui.painter().rect_stroke(
            area,
            6.0,
            egui::Stroke::new(1.0, color.gamma_multiply(0.6)),
            egui::StrokeKind::Inside,
        );
        ui.painter().text(
            area.center(),
            egui::Align2::CENTER_CENTER,
            score.value.to_string(),
            theme::strong(12.5),
            color,
        );
        right -= 36.0;
    }
    // The score says nothing about ink or batteries, and some devices have none.
    let unscored = |w: &crate::model::Warning| r.score.is_err() || crate::score::points(w.severity) == 0;
    if device.stage == Stage::Done && r.warnings.iter().any(unscored) {
        icon_text(ui, egui::pos2(right - 8.0, rect.center().y), icon::WARNING, 14.0, p.alert);
        right -= 24.0;
    }

    // A small sign on the badge, like a sticker.
    let mark = match status {
        Status::Open => None,
        Status::Checked => Some((p.ready, icon::CHECK)),
        Status::Problem => Some((p.alert, icon::WARNING)),
        Status::Solved => Some((p.setup, icon::CHECK)),
    };
    if let Some((color, glyph)) = mark {
        let at = badge + vec2(13.0, 12.0);
        ui.painter().circle_filled(at, 9.0, if selected { p.hover } else { p.panel });
        icon_text(ui, at, glyph, 11.0, color);
    }

    let written = |n: &Annotation| !Annotation { status: Status::Open, ..n.clone() }.is_empty();
    if note.is_some_and(written) {
        icon_text(ui, egui::pos2(right - 8.0, rect.center().y), icon::NOTE, 13.0, p.muted);
        right -= 24.0;
    }

    let left = rect.left() + 56.0;
    let line = |ui: &mut Ui, y: f32, text: RichText| {
        let area = egui::Rect::from_min_max(egui::pos2(left, y - 10.0), egui::pos2(right, y + 10.0));
        let mut child = ui.new_child(
            egui::UiBuilder::new().max_rect(area).layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        child.add(Label::new(text).truncate().selectable(false).show_tooltip_when_elided(false));
    };
    line(ui, rect.center().y - 10.0, RichText::new(name).font(theme::strong(14.5)).color(p.text));
    let subtitle = if r.model.is_empty() || r.model == r.name {
        device.ip.to_string()
    } else {
        format!("{}  ·  {}", device.ip, r.model)
    };
    line(ui, rect.center().y + 10.0, RichText::new(subtitle).small().color(p.muted));
    response
}
