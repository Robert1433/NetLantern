//! Everything about the selected device, starting with what can be done with it.

use super::theme::{self, Palette, icon, palette};
use super::{App, icon_text, notifier};
use crate::compare::display_name;
use crate::model::{Action, Capability, Device, Level, Readiness, Severity, Stage, Supply};
use crate::scan;
use crate::score::{self, points};
use eframe::egui::{
    self, Align, Button, Color32, Frame, Grid, Label, Layout, Margin, RichText, ScrollArea, Sense, Stroke,
    Ui, vec2,
};

impl App {
    pub(super) fn device_detail(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        let device = self.devices.iter().find(|d| Some(d.ip) == self.selected).cloned();
        let mut action = None;
        ScrollArea::vertical().auto_shrink(false).id_salt(("detail", self.selected)).show(ui, |ui| {
            Frame::new().inner_margin(Margin::symmetric(28, 22)).show(ui, |ui| {
                ui.set_max_width(ui.available_width().min(780.0));
                for problem in [&self.save_error, &self.problem].into_iter().flatten() {
                    note(ui, p, icon::WARNING, p.alert, problem);
                    ui.add_space(12.0);
                }
                let Some(device) = &device else {
                    ui.label(RichText::new("Choose a device from the list.").color(p.muted));
                    return;
                };
                self.header(ui, p, device);
                ui.add_space(16.0);
                remote(ui, p, device);
                network_score(ui, p, device);
                self.notes(ui, p, device);
                section(ui, p, "What you can do");
                if device.report.capabilities.is_empty() {
                    let text = if device.stage == Stage::Done {
                        "This device offers nothing to other computers on the network."
                    } else {
                        "Still checking this device."
                    };
                    ui.label(RichText::new(text).color(p.muted));
                }
                for capability in &device.report.capabilities {
                    if let Some(a) = capability_row(ui, p, capability) {
                        action = Some(a);
                    }
                }
                let supplies = device.evidence.supplies();
                if !supplies.is_empty() {
                    section(ui, p, "Ink and toner");
                    supplies.iter().for_each(|s| supply(ui, p, s));
                }
                // The others stand next to the score they lower.
                let mut care = device.report.warnings.iter().filter(|w| points(w.severity) == 0).peekable();
                if care.peek().is_some() {
                    section(ui, p, "Worth checking");
                    care.for_each(|w| note(ui, p, icon::WARNING, p.alert, &w.text));
                }
                section(ui, p, "Details");
                details(ui, p, device);
                super::snmp::ports(ui, p, device);
                services(ui, p, device);
                self.snmp_section(ui, p, device);
            });
        });
        if let Some(action) = action {
            let ctx = ui.ctx().clone();
            self.act(&ctx, &action);
        }
    }

    fn header(&mut self, ui: &mut Ui, p: Palette, device: &Device) {
        let r = &device.report;
        let name = display_name(device, self.audit.annotations.get(&device.ip)).to_owned();
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(56.0, 56.0), Sense::hover());
            ui.painter().circle_filled(rect.center(), 28.0, p.raised);
            icon_text(ui, rect.center(), theme::kind_icon(r.kind), 25.0, p.text);
            ui.add_space(6.0);
            let button_width = 120.0;
            let text_width = (ui.available_width() - button_width - 16.0).max(120.0);
            ui.allocate_ui_with_layout(vec2(text_width, 56.0), Layout::top_down(Align::Min), |ui| {
                ui.set_width(text_width);
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.add(Label::new(RichText::new(name).font(theme::strong(24.0)).color(p.text)).truncate());
                let mut line = r.kind.label().to_owned();
                if !r.model.is_empty() && r.model != r.name {
                    line += &format!("  ·  {}", r.model);
                }
                ui.add(Label::new(RichText::new(line).color(p.muted)).truncate());
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if device.stage != Stage::Done {
                    ui.add(egui::Spinner::new().size(22.0).color(p.muted));
                    return;
                }
                // A saved audit may belong to another network with the same addresses.
                let Some(nmap) = self.nmap.clone().filter(|_| self.live) else { return };
                let button = Button::new("Scan deeper").min_size(vec2(button_width, 36.0));
                let response = ui
                    .add_enabled(self.deep.is_none() && self.scan.is_none() && self.snmp.is_none(), button)
                    .on_hover_text("Checks the 1000 most common ports. Takes a few minutes.")
                    .on_disabled_hover_text("Wait for the current scan to finish.");
                if response.clicked() {
                    self.deep = Some((device.ip, scan::deep(device, nmap, notifier(ui.ctx()))));
                }
            });
        });
        if self.deep.as_ref().is_some_and(|(ip, _)| *ip == device.ip) {
            ui.add_space(8.0);
            ui.label(RichText::new("Scanning deeper. You can keep using the app meanwhile.").color(p.muted));
        }
    }
}

fn section(ui: &mut Ui, p: Palette, title: &str) {
    ui.add_space(22.0);
    ui.label(RichText::new(title).font(theme::strong(16.0)).color(p.text));
    ui.add_space(4.0);
}

/// Answers the first question people have: can I control this from here?
fn remote(ui: &mut Ui, p: Palette, device: &Device) {
    let (readiness, answer) = &device.report.remote;
    let answer = if device.stage == Stage::Done { answer.as_str() } else { "Still checking this device." };
    let color = if device.stage == Stage::Done { p.readiness(*readiness).0 } else { p.muted };
    Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.6)))
        .corner_radius(12)
        .inner_margin(Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (rect, _) = ui.allocate_exact_size(vec2(30.0, 40.0), Sense::hover());
                icon_text(ui, rect.center(), icon::REMOTE, 22.0, color);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(RichText::new("Can I control it remotely?").small().color(p.muted));
                    ui.add(Label::new(RichText::new(answer).font(theme::strong(15.0)).color(p.text)).wrap());
                });
            });
        });
}

fn capability_row(ui: &mut Ui, p: Palette, c: &Capability) -> Option<Action> {
    let (color, glyph, label) = p.readiness(c.readiness);
    let mut clicked = None;
    Frame::new().fill(p.panel).corner_radius(10).inner_margin(Margin::symmetric(14, 11)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            let (rect, response) = ui.allocate_exact_size(vec2(26.0, 38.0), Sense::hover());
            icon_text(ui, rect.center(), glyph, 16.0, color);
            response.on_hover_text(label);
            ui.add_space(6.0);
            let button_width = if c.action.is_some() { 150.0 } else { 0.0 };
            let width = (ui.available_width() - button_width - 12.0).max(160.0);
            ui.allocate_ui_with_layout(vec2(width, 38.0), Layout::top_down(Align::Min), |ui| {
                ui.set_width(width);
                ui.spacing_mut().item_spacing.y = 1.0;
                let title_color = if c.readiness == Readiness::No { p.muted } else { p.text };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&c.title).font(theme::strong(14.5)).color(title_color));
                    if c.readiness != Readiness::Ready {
                        ui.label(RichText::new(label).small().color(color));
                    }
                });
                ui.add(Label::new(RichText::new(&c.detail).size(13.5).color(p.muted)).wrap());
            });
            if let Some((text, action)) = &c.action {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(Button::new(text).min_size(vec2(96.0, 34.0))).clicked() {
                        clicked = Some(action.clone());
                    }
                });
            }
        });
    });
    clicked
}

/// The score and everything that lowered it.
fn network_score(ui: &mut Ui, p: Palette, device: &Device) {
    let muted = |ui: &mut Ui, text: &str| {
        ui.add(Label::new(RichText::new(text).small().color(p.muted)).wrap());
    };
    section(ui, p, "Network score");
    Frame::new().fill(p.panel).corner_radius(12).inner_margin(Margin::symmetric(16, 14)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if device.stage != Stage::Done {
            ui.label(RichText::new("Still checking this device.").color(p.muted));
            return;
        }
        match device.report.score {
            Ok(score) => {
                let color = p.level(score.level);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(score.value.to_string()).font(theme::strong(28.0)).color(color));
                    ui.label(RichText::new("of 100").color(p.muted));
                    ui.add_space(6.0);
                    ui.label(RichText::new(score.level.label()).font(theme::strong(15.0)).color(color));
                });
            }
            Err(why) => {
                ui.add(Label::new(RichText::new(format!("No score. {why}")).color(p.text)).wrap());
            }
        }
        let mut problems: Vec<_> = device.report.warnings.iter().filter(|w| points(w.severity) > 0).collect();
        problems.sort_by_key(|w| std::cmp::Reverse(w.severity));
        for w in &problems {
            ui.add_space(4.0);
            ui.horizontal_top(|ui| {
                let color = p.level(match w.severity {
                    Severity::Critical => Level::AtRisk,
                    _ => Level::NeedsAttention,
                });
                let cost = RichText::new(format!("−{}", points(w.severity))).font(theme::strong(14.0));
                ui.allocate_ui_with_layout(vec2(34.0, 20.0), Layout::left_to_right(Align::Min), |ui| {
                    ui.set_width(34.0);
                    ui.label(cost.color(color));
                });
                ui.add(Label::new(RichText::new(&w.text).color(p.text)).wrap());
            });
        }
        if device.report.score.is_ok() && problems.is_empty() {
            ui.label(RichText::new("Nothing was found that lowers it.").color(p.text));
        }
        ui.add_space(4.0);
        if let Some(remark) = score::remark(&device.evidence) {
            muted(ui, remark);
        }
        muted(ui, "Covers only what can be seen from the network, not weak passwords or missing updates.");
    });
}

fn note(ui: &mut Ui, p: Palette, glyph: &str, color: Color32, text: &str) {
    Frame::new().fill(p.panel).corner_radius(10).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(26.0, 22.0), Sense::hover());
            icon_text(ui, rect.center(), glyph, 15.0, color);
            ui.add_space(6.0);
            ui.add(Label::new(RichText::new(text).color(p.text)).wrap());
        });
    });
}

fn supply(ui: &mut Ui, p: Palette, s: &Supply) {
    ui.spacing_mut().interact_size.y = 20.0;
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(vec2(150.0, 20.0), Layout::left_to_right(Align::Center), |ui| {
            ui.set_width(150.0);
            ui.add(Label::new(RichText::new(&s.name).color(p.text)).truncate());
        });
        let (rect, _) = ui.allocate_exact_size(vec2(260.0, 8.0), Sense::hover());
        ui.painter().rect_filled(rect, 4.0, p.hover);
        match s.percent {
            Some(n) => {
                let mut bar = rect;
                bar.set_width(rect.width() * f32::from(n) / 100.0);
                ui.painter().rect_filled(bar, 4.0, if n <= 10 { p.alert } else { p.ready });
                ui.label(RichText::new(format!("{n}%")).color(p.muted));
            }
            None => {
                ui.label(RichText::new("Level not reported").color(p.muted));
            }
        }
    });
}

fn details(ui: &mut Ui, p: Palette, device: &Device) {
    ui.spacing_mut().interact_size.y = 20.0;
    Grid::new(("facts", device.ip)).num_columns(2).spacing(vec2(24.0, 8.0)).show(ui, |ui| {
        for (key, value) in &device.report.facts {
            ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
                ui.set_min_width(150.0);
                ui.label(RichText::new(key).color(p.muted));
            });
            ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
                ui.set_max_width(
                    (ui.ctx().content_rect().right() - ui.min_rect().left() - 40.0).clamp(160.0, 540.0),
                );
                ui.add(Label::new(RichText::new(value).color(p.text)).wrap());
            });
            ui.end_row();
        }
    });
}

fn services(ui: &mut Ui, p: Palette, device: &Device) {
    let ports = &device.evidence.ports;
    if ports.is_empty() {
        return;
    }
    ui.add_space(14.0);
    let title =
        RichText::new(format!("Open ports ({})", ports.len())).font(theme::strong(14.5)).color(p.text);
    egui::CollapsingHeader::new(title).id_salt(("ports", device.ip)).show(ui, |ui| {
        Grid::new(("ports-grid", device.ip)).num_columns(3).spacing(vec2(24.0, 6.0)).show(ui, |ui| {
            for port in ports {
                ui.label(RichText::new(port.number.to_string()).monospace().color(p.text));
                let service = match (port.service.is_empty(), port.confirmed) {
                    (true, _) => "unknown".to_owned(),
                    (false, true) => port.service.clone(),
                    (false, false) => format!("{} (guess)", port.service),
                };
                ui.label(RichText::new(service).color(p.text));
                ui.label(RichText::new(port.describe()).color(p.muted));
                ui.end_row();
            }
        });
    });
}
