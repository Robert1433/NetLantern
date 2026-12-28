//! Asks for the SNMP access code of a device and shows its network ports.

use super::theme::{self, Palette};
use super::{App, notifier};
use crate::model::{Device, SnmpInfo, Stage};
use crate::os;
use crate::scan;
use eframe::egui::{self, Button, Frame, Grid, Label, Margin, RichText, TextEdit, Ui, vec2};
use std::net::Ipv4Addr;

impl App {
    pub(super) fn snmp_section(&mut self, ui: &mut Ui, p: Palette, device: &Device) {
        // A saved audit may belong to another network with the same addresses.
        if !self.live || device.stage != Stage::Done || device.evidence.is_self {
            return;
        }
        let title = RichText::new("Read more over SNMP").font(theme::strong(14.5)).color(p.text);
        ui.add_space(14.0);
        egui::CollapsingHeader::new(title).id_salt(("snmp", device.ip)).show(ui, |ui| {
            Frame::new().fill(p.panel).corner_radius(10).inner_margin(Margin::symmetric(16, 14)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let text = "Many switches, printers and UPSes tell their state over SNMP to those who know the access code (“community”). It is set on the device itself.";
                ui.add(Label::new(RichText::new(text).color(p.muted)).wrap());
                ui.add_space(6.0);
                self.snmp_form(ui, p, device);
            });
        });
    }

    fn snmp_form(&mut self, ui: &mut Ui, p: Palette, device: &Device) {
        let saved = self.audit.annotations.get(&device.ip).map(|n| n.snmp_code.clone()).unwrap_or_default();
        let mut code = saved.clone();
        let busy = self.snmp.as_ref().is_some_and(|(ip, _)| *ip == device.ip);
        let free = self.snmp.is_none() && self.deep.is_none() && self.scan.is_none();
        ui.horizontal(|ui| {
            let edit = TextEdit::singleline(&mut code)
                .password(true)
                .hint_text("Access code")
                .margin(vec2(10.0, 7.0))
                .desired_width(240.0);
            let response = ui.add(edit);
            super::audits::name_for_screen_readers(&response, "SNMP access code");
            let enter = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let button = ui
                .add_enabled(free && !code.trim().is_empty(), Button::new("Read").min_size(vec2(90.0, 34.0)))
                .on_disabled_hover_text("Type the code, and wait for running scans to finish.");
            if button.clicked() || (enter && free && !code.trim().is_empty()) {
                self.snmp_problem = None;
                let scan = scan::snmp(device.ip, code.trim().to_owned(), notifier(ui.ctx()));
                self.snmp = Some((device.ip, scan));
            }
            if busy {
                ui.add(egui::Spinner::new().size(20.0).color(p.muted));
            }
        });
        if let Some((ip, problem)) = &self.snmp_problem
            && *ip == device.ip
        {
            ui.add(Label::new(RichText::new(problem).color(p.alert)).wrap());
        }
        let text = format!(
            "The code is saved with the audit, encrypted for your {}. On the network it travels unencrypted, because SNMP versions 1 and 2c cannot do better.",
            os::ACCOUNT
        );
        ui.add(Label::new(RichText::new(text).small().color(p.muted)).wrap());
        if code != saved {
            let note = self.audit.annotations.entry(device.ip).or_default();
            note.snmp_code = code;
            note.edited = os::now();
            self.touch();
        }
    }

    pub(super) fn receive_snmp(&mut self, ip: Ipv4Addr, result: Result<SnmpInfo, String>) {
        let info = match result {
            Ok(info) => info,
            Err(problem) => {
                self.snmp_problem = Some((ip, problem));
                return;
            }
        };
        if let Some(device) = self.devices.iter_mut().find(|d| d.ip == ip) {
            let mut evidence = device.evidence.clone();
            evidence.snmp = Some(info);
            *device = Device::new(ip, evidence, Stage::Done);
        }
        if self.audit.is_saved() {
            self.touch();
        }
        self.say("Done. The new details are on this page.");
    }
}

/// The sockets of a switch, with what is written about them.
pub fn ports(ui: &mut Ui, p: Palette, device: &Device) {
    let Some(ports) = device.evidence.snmp.as_ref().map(|s| &s.ports).filter(|p| !p.is_empty()) else {
        return;
    };
    ui.add_space(14.0);
    let title =
        RichText::new(format!("Network ports ({})", ports.len())).font(theme::strong(14.5)).color(p.text);
    egui::CollapsingHeader::new(title).id_salt(("sockets", device.ip)).default_open(true).show(ui, |ui| {
        Grid::new(("sockets-grid", device.ip)).num_columns(3).spacing(vec2(24.0, 6.0)).show(ui, |ui| {
            for port in ports {
                ui.label(RichText::new(&port.name).color(p.text));
                let state = match (port.up, port.megabits) {
                    (false, _) => RichText::new("Not in use").color(p.muted),
                    (true, 0) => RichText::new("In use").color(p.ready),
                    (true, n) if n >= 1000 => {
                        RichText::new(format!("{} Gbit/s", f64::from(n) / 1000.0)).color(p.ready)
                    }
                    (true, n) => RichText::new(format!("{n} Mbit/s")).color(p.ready),
                };
                ui.label(state);
                ui.label(RichText::new(&port.note).color(p.muted));
                ui.end_row();
            }
        });
    });
}
