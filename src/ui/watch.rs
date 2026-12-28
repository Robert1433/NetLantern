//! The button in the top bar that watches for unknown devices.

use super::theme::{self, Palette, palette};
use super::{App, notifier};
use crate::model::Device;
use crate::os;
use crate::watch::{self, Check, Known};
use eframe::egui::{
    self, Button, Label, Popup, PopupCloseBehavior, RichText, ScrollArea, Ui, UserAttentionType, vec2,
};
use std::time::Duration;

const MINUTES: [u64; 4] = [5, 15, 30, 60];

pub struct Watching {
    watch: Option<watch::Watch>,
    minutes: u64,
    what: String,
    last: Option<(u64, usize, Option<String>)>,
    /// Unknown devices and when they appeared, newest first.
    newcomers: Vec<(u64, Device)>,
}

impl Default for Watching {
    fn default() -> Self {
        Self { watch: None, minutes: 15, what: String::new(), last: None, newcomers: Vec::new() }
    }
}

impl App {
    pub(super) fn watch_button(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        let text = match (self.watching.newcomers.len(), &self.watching.watch) {
            (0, None) => RichText::new("Watch"),
            (0, Some(_)) => RichText::new("Watching").color(p.glow),
            (1, _) => RichText::new("1 unknown device").color(p.alert),
            (n, _) => RichText::new(format!("{n} unknown devices")).color(p.alert),
        };
        let button = ui.add(Button::new(text).min_size(vec2(80.0, 36.0)));
        Popup::from_toggle_button_response(&button)
            .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
            .show(|ui| {
                ui.set_width(360.0);
                self.watch_popup(ui, p);
            });
    }

    fn watch_popup(&mut self, ui: &mut Ui, p: Palette) {
        let muted = |ui: &mut Ui, text: &str| {
            ui.add(Label::new(RichText::new(text).color(p.muted)).wrap());
        };
        ui.label(RichText::new("Watch for unknown devices").font(theme::strong(16.0)).color(p.text));
        if self.watching.watch.is_some() {
            let minutes = self.watching.minutes;
            ui.add(Label::new(format!("{}, every {minutes} minutes", self.watching.what)).wrap());
            match &self.watching.last {
                None => muted(ui, "Looking for the first time."),
                Some((time, devices, problem)) => {
                    let found = if *devices == 1 { "1 device" } else { &format!("{devices} devices") };
                    muted(ui, &format!("Last check {}: {found}", os::local_time(*time)));
                    if let Some(problem) = problem {
                        ui.add(Label::new(RichText::new(problem).color(p.alert)).wrap());
                    }
                }
            }
            if ui.button("Stop watching").clicked() {
                self.watching.watch = None;
            }
        } else {
            muted(
                ui,
                "Checks the chosen networks again and again, and tells you when a device appears that is not in a saved audit or in the current list. This works only while NetLantern is open.",
            );
            ui.horizontal(|ui| {
                ui.label("Every");
                for minutes in MINUTES {
                    ui.selectable_value(&mut self.watching.minutes, minutes, format!("{minutes} min"));
                }
            });
            // The list of known devices is not complete before the scan ends.
            let ready = self.scan.is_none() && self.networks.iter().any(|c| c.on);
            if ui.add_enabled(ready, Button::new("Start watching")).clicked() {
                self.start_watching(ui.ctx());
            }
        }
        if self.watching.newcomers.is_empty() {
            return;
        }
        ui.separator();
        ScrollArea::vertical().max_height(260.0).min_scrolled_height(260.0).show(ui, |ui| {
            for (time, device) in &self.watching.newcomers {
                ui.add(Label::new(RichText::new(&device.report.name).color(p.text)).wrap());
                let mac = device.evidence.mac.map(|m| format!("  ·  {}", crate::model::format_mac(&m)));
                let line = format!("{}{}", device.ip, mac.unwrap_or_default());
                muted(ui, &format!("{line}\nAppeared {}", os::local_time(*time)));
                ui.add_space(6.0);
            }
        });
        if self.watching.newcomers.iter().any(|(_, d)| watch::has_made_up_mac(d)) {
            muted(ui, "Phones can change their address, so a phone you know may appear here as new.");
        }
        muted(ui, "Scan again to see what these devices are.");
        if ui.button("Clear this list").clicked() {
            self.watching.newcomers.clear();
        }
    }

    fn start_watching(&mut self, ctx: &egui::Context) {
        let networks = self.chosen_networks();
        let mut known = Known::default();
        self.store.for_each(|audit| known.add(crate::compare::ranges(audit), &audit.devices()));
        known.add(crate::compare::ranges(&self.audit), &self.devices);
        let every = Duration::from_secs(self.watching.minutes * 60);
        // Waiting minutes for every try would make this impossible to test.
        #[cfg(debug_assertions)]
        let every = std::env::var("NETLANTERN_WATCH_SECONDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .map_or(every, Duration::from_secs);
        self.watching.what = super::networks::label(&networks);
        self.watching.last = None;
        self.watching.watch = Some(watch::start(networks, every, known, self.nmap.clone(), notifier(ctx)));
    }

    pub(super) fn receive_checks(&mut self, ctx: &egui::Context) {
        let Some(watch) = &self.watching.watch else { return };
        for Check { time, devices, newcomers, problem } in watch.checks.try_iter() {
            self.watching.last = Some((time, devices, problem));
            if !newcomers.is_empty() {
                let attention = egui::ViewportCommand::RequestUserAttention(UserAttentionType::Informational);
                ctx.send_viewport_cmd(attention);
            }
            self.watching.newcomers.splice(0..0, newcomers.into_iter().map(|d| (time, d)));
        }
    }
}
