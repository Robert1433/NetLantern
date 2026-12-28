//! The list of devices, grouped by category.

use super::theme::{self, icon, palette};
use super::{App, icon_text};
use crate::compare::display_name;
use crate::history::Annotation;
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
        let status = if self.scan.is_some() {
            format!("Identifying devices: {done} of {total}")
        } else if total == 1 {
            "1 device".to_owned()
        } else {
            format!("{total} devices")
        };
        ui.add_space(2.0);
        ui.label(RichText::new(status).small().color(p.muted));

        let search = self.search.trim().to_lowercase();
        let mut clicked = None;
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            let mut shown = 0;
            let note = |d: &Device| self.audit.annotations.get(&d.ip).filter(|n| !n.is_empty());
            for kind in Kind::ALL {
                let mut group: Vec<&Device> = self
                    .devices
                    .iter()
                    .filter(|d| d.report.kind == kind && matches(d, note(d), &search))
                    .collect();
                if group.is_empty() {
                    continue;
                }
                group.sort_by_key(|d| d.ip);
                shown += group.len();
                ui.add_space(8.0);
                ui.label(RichText::new(kind.label()).font(theme::strong(12.5)).color(p.muted));
                for device in group {
                    if row(ui, device, note(device), self.selected == Some(device.ip)).clicked() {
                        clicked = Some(device.ip);
                    }
                }
            }
            if shown == 0 {
                ui.add_space(24.0);
                ui.label(RichText::new("No device matches your search.").color(p.muted));
            }
        });
        if clicked.is_some() {
            self.editing = Default::default();
            self.selected = clicked;
        }
    }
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
    let p = palette(ui);
    let r = &device.report;
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 56.0), Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, true, selected, format!("{name}, {}", r.kind.label()))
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
    } else if !r.warnings.is_empty() {
        icon_text(ui, rect.right_center() - vec2(20.0, 0.0), icon::WARNING, 14.0, p.alert);
        right -= 24.0;
    }

    if note.is_some() {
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
