//! The window: a list of devices on the left, the selected one on the right.

mod audits;
mod backup;
mod compare;
mod detail;
mod files;
mod list;
mod networks;
mod report;
mod snmp;
pub mod theme;
mod watch;

use crate::actions;
use crate::history::{Audit, Memory, Status, Store, Summary};
use crate::model::{Action, Device, Stage};
use crate::net::Network;
use crate::nmap::Nmap;
use crate::os;
use crate::scan::{self, Event, Scan};
use eframe::egui::{
    self, Align, Align2, Button, CentralPanel, Color32, Frame, Label, Layout, Margin, Panel, RichText, Sense,
    Stroke, Ui, vec2,
};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use theme::{icon, palette};

#[derive(Default)]
pub struct Options {
    pub demo: bool,
    pub light: bool,
    pub select: Option<usize>,
    /// Start on the page with saved audits.
    pub history: bool,
    /// Start on the page that compares two audits.
    pub compare: bool,
    /// Start on the page that makes a report.
    pub report: bool,
    pub screenshot: Option<std::path::PathBuf>,
}

#[derive(Clone, Copy, PartialEq)]
enum View {
    Devices,
    History,
    Compare,
    Report,
}

pub struct App {
    view: View,
    store: Store,
    /// The audit on screen. It has no file until it is saved.
    audit: Audit,
    history: Vec<Summary>,
    comparison: Option<compare::Page>,
    report: Option<report::Page>,
    /// The file dialog to open next, and the one that is open.
    wanted: Option<files::Wanted>,
    dialog: Option<files::Dialog>,
    backup: backup::Form,
    /// Notes from saved audits, held only while a scan is running.
    memory: Memory,
    /// The audits that notes in the current scan were copied from.
    origins: BTreeMap<Ipv4Addr, String>,
    unreadable: usize,
    /// When something that is not saved yet was last changed.
    changed: Option<Instant>,
    save_error: Option<String>,
    editing: audits::Editing,
    remove_confirmed: bool,
    /// The devices come from a scan in this session, not from a saved audit.
    live: bool,
    networks: Vec<networks::Choice>,
    /// The range being typed, and what is wrong with the choice of networks.
    new_range: String,
    range_problem: Option<String>,
    watching: watch::Watching,
    nmap: Option<Nmap>,
    scan: Option<Scan>,
    deep: Option<(Ipv4Addr, Scan)>,
    /// A device being asked over SNMP, and what went wrong the last time.
    snmp: Option<(Ipv4Addr, Scan)>,
    snmp_problem: Option<(Ipv4Addr, String)>,
    discovering: bool,
    scanned: bool,
    devices: Vec<Device>,
    selected: Option<Ipv4Addr>,
    search: String,
    /// Show only the devices with this status.
    filter: Option<Status>,
    /// One list with the lowest score first, in place of the categories.
    by_score: bool,
    problem: Option<String>,
    toast: Option<(String, Instant)>,
    screenshot: Option<std::path::PathBuf>,
    frames: u32,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, options: Options) -> Self {
        theme::install(&cc.egui_ctx);
        if options.light {
            cc.egui_ctx.set_theme(egui::Theme::Light);
        } else if options.demo {
            cc.egui_ctx.set_theme(egui::Theme::Dark);
        }
        let mut app = Self {
            view: View::Devices,
            store: if options.demo { Store::temporary() } else { Store::open() },
            audit: Audit::default(),
            history: Vec::new(),
            comparison: None,
            report: None,
            wanted: None,
            dialog: None,
            backup: backup::Form::default(),
            memory: Memory::default(),
            origins: BTreeMap::new(),
            unreadable: 0,
            changed: None,
            save_error: None,
            editing: audits::Editing::default(),
            remove_confirmed: false,
            live: false,
            networks: networks::choices(if options.demo { vec![demo_network()] } else { os::networks() }),
            new_range: String::new(),
            range_problem: None,
            watching: watch::Watching::default(),
            nmap: None,
            scan: None,
            deep: None,
            snmp: None,
            snmp_problem: None,
            discovering: false,
            scanned: false,
            devices: Vec::new(),
            selected: None,
            search: String::new(),
            filter: None,
            by_score: false,
            problem: None,
            toast: None,
            screenshot: options.screenshot,
            frames: 0,
        };
        if options.demo
            && let Some(index) = options.select
        {
            app.devices = crate::demo::devices();
            app.audit = crate::demo::audit();
            let _ = app.store.save(&mut crate::demo::earlier_audit());
            app.touch();
            app.save_now();
            app.scanned = true;
            app.live = true;
            app.selected = app.devices.get(index).map(|d| d.ip);
        }
        app.refresh_history();
        if options.history {
            app.view = View::History;
        }
        if options.compare
            && let Some(id) = app.history.first().map(|a| a.id.clone())
        {
            app.compare_audit(&id);
        }
        if options.report
            && let Some(id) = app.history.first().map(|a| a.id.clone())
        {
            app.report_audit(&id);
        }
        app
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        let chosen = self.chosen_networks();
        if chosen.is_empty() || !self.all_saved() {
            return;
        }
        self.audit = Audit::new(networks::label(&chosen));
        self.memory = self.store.memory();
        self.origins.clear();
        self.editing = audits::Editing::default();
        self.view = View::Devices;
        self.live = true;
        self.devices.clear();
        self.filter = None;
        self.selected = None;
        self.deep = None;
        self.snmp = None;
        self.snmp_problem = None;
        self.problem = None;
        self.scanned = true;
        self.discovering = true;
        self.scan = Some(scan::networks(chosen, self.nmap.clone(), notifier(ctx)));
    }

    fn stop_scan(&mut self) {
        // Dropping the scan ends its Nmap processes.
        self.scan = None;
        self.memory = Memory::default();
        self.discovering = false;
        for device in &mut self.devices {
            device.stage = Stage::Done;
        }
    }

    fn receive(&mut self) {
        let mut events = Vec::new();
        if let Some(scan) = &self.scan {
            events.extend(scan.events.try_iter().map(|e| (true, e)));
        }
        if let Some((_, scan)) = &self.deep {
            events.extend(scan.events.try_iter().map(|e| (false, e)));
        }
        if let Some((ip, scan)) = &self.snmp
            && let Some(Event::Snmp(result)) = scan.events.try_iter().next()
        {
            let ip = *ip;
            self.snmp = None;
            self.receive_snmp(ip, result);
        }
        for (main, event) in events {
            match event {
                // Handled above.
                Event::Snmp(_) => {}
                Event::NmapReady(Ok(nmap)) => self.nmap = Some(nmap),
                Event::NmapReady(Err(e)) | Event::Problem(e) => self.problem = Some(e),
                Event::Discovering => self.discovering = true,
                Event::Found(devices) => {
                    self.discovering = false;
                    let first = devices.iter().find(|d| d.evidence.is_gateway).or(devices.first());
                    self.selected = self.selected.or(first.map(|d| d.ip));
                    self.devices.extend(devices);
                    self.bring_notes();
                }
                Event::Updated(device) => {
                    match self.devices.iter_mut().find(|d| d.ip == device.ip) {
                        Some(known) => *known = device,
                        None => self.devices.push(device),
                    }
                    self.bring_notes();
                    if self.audit.is_saved() {
                        self.touch();
                    }
                }
                Event::Finished if main => {
                    self.scan = None;
                    self.memory = Memory::default();
                    self.discovering = false;
                    if self.devices.is_empty() && self.problem.is_none() {
                        self.problem = Some(
                            "No device answered. Check the range, and that this computer can reach it."
                                .into(),
                        );
                    }
                }
                Event::Finished => self.deep = None,
            }
        }
    }

    fn act(&mut self, ctx: &egui::Context, action: &Action) {
        if let Action::Copy(text) = action {
            ctx.copy_text(text.clone());
        }
        let message = match actions::run(action) {
            Ok(message) => message,
            Err(e) => format!("That did not work: {e}"),
        };
        self.toast = Some((message, Instant::now()));
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        let frame = Frame::new().fill(p.panel).inner_margin(Margin::symmetric(20, 12));
        Panel::top("top").frame(frame).show_separator_line(false).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.set_min_height(36.0);
                ui.label(RichText::new("NetLantern").font(theme::strong(20.0)).color(p.text));
                ui.add_space(16.0);
                self.network_picker(ui);
                self.watch_button(ui);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let dark = ui.visuals().dark_mode;
                    let (glyph, hint) =
                        if dark { (icon::SUN, "Light theme") } else { (icon::MOON, "Dark theme") };
                    let toggle =
                        Button::new(RichText::new(glyph).font(theme::icons(16.0))).min_size(vec2(36.0, 36.0));
                    let response = ui.add(toggle).on_hover_text(hint);
                    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, hint));
                    if response.clicked() {
                        ui.ctx().set_theme(if dark { egui::Theme::Light } else { egui::Theme::Dark });
                    }
                    let in_history = self.view != View::Devices;
                    let audits = Button::new("Saved audits").min_size(vec2(110.0, 36.0)).selected(in_history);
                    if ui.add(audits).clicked() {
                        self.save_now();
                        self.refresh_history();
                        self.view = if in_history { View::Devices } else { View::History };
                    }
                    if self.scan.is_some() {
                        if ui.add(Button::new("Stop").min_size(vec2(110.0, 36.0))).clicked() {
                            self.stop_scan();
                        }
                    } else if self.scanned {
                        let ready = self.networks.iter().any(|c| c.on);
                        let button = |ui: &mut Ui| primary(ui, "Scan again", 110.0).clicked();
                        if ui.add_enabled_ui(ready, button).inner {
                            let ctx = ui.ctx().clone();
                            self.start_scan(&ctx);
                        }
                    }
                });
            });
        });
        self.progress(ui);
    }

    /// A thin line under the top bar that fills up while devices are identified.
    fn progress(&self, ui: &mut Ui) {
        let p = palette(ui);
        Panel::top("progress").exact_size(3.0).frame(Frame::new()).show_separator_line(false).show(
            ui,
            |ui| {
                let rect = ui.max_rect();
                ui.painter().rect_filled(rect, 0.0, p.line);
                if self.scan.is_none() {
                    return;
                }
                let mut bar = rect;
                if self.discovering || self.devices.is_empty() {
                    let t = (ui.input(|i| i.time) * 0.6).fract() as f32;
                    let width = rect.width() * 0.25;
                    bar.min.x = rect.left() + (rect.width() + width) * t - width;
                    bar.max.x = bar.min.x + width;
                    ui.ctx().request_repaint_after(Duration::from_millis(33));
                } else {
                    let done = self.devices.iter().filter(|d| d.stage == Stage::Done).count();
                    let part = done as f32 / self.devices.len() as f32;
                    bar.max.x = rect.left()
                        + rect.width()
                            * ui.ctx().animate_value_with_time(ui.scope_id().with("bar"), part, 0.3);
                }
                ui.painter().rect_filled(bar.intersect(rect), 0.0, p.glow);
            },
        );
    }

    /// Shown before the first scan and while the first devices are being found.
    fn welcome(&mut self, ui: &mut Ui) {
        let p = palette(ui);
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.5 - 210.0).max(20.0));
            lantern(ui, p, self.discovering);
            ui.add_space(20.0);
            if self.discovering {
                ui.label(RichText::new("Looking for devices").font(theme::strong(26.0)).color(p.text));
                let far = self.networks.iter().any(|c| c.on && c.network.routed);
                let time = if far { "up to a minute for each network" } else { "about ten seconds" };
                ui.label(RichText::new(format!("This takes {time}.")).color(p.muted));
                return;
            }
            if self.scan.is_some() {
                ui.label(RichText::new("Getting ready").font(theme::strong(26.0)).color(p.text));
                ui.label(
                    RichText::new("Unpacking the scanner. This is slower only the first time.")
                        .color(p.muted),
                );
                return;
            }
            ui.label(RichText::new("See what is on your network").font(theme::strong(26.0)).color(p.text));
            ui.label(RichText::new("Find every device and what you can do with it.").color(p.muted));
            ui.add_space(18.0);
            if self.networks.is_empty() {
                ui.label("Connect to Wi-Fi or plug in a cable, then try again.");
                if primary(ui, "Try again", 160.0).clicked() {
                    self.networks = networks::choices(os::networks());
                }
            } else {
                let ready = self.networks.iter().any(|c| c.on);
                let button = |ui: &mut Ui| primary(ui, "Scan network", 180.0).clicked();
                if ui.add_enabled_ui(ready, button).inner {
                    let ctx = ui.ctx().clone();
                    self.start_scan(&ctx);
                }
            }
            if let Some(problem) = &self.problem {
                ui.add_space(14.0);
                ui.label(RichText::new(problem).color(p.alert));
            }
            ui.add_space(14.0);
            ui.label(
                RichText::new("Scan only networks you own or have permission to scan.")
                    .small()
                    .color(p.muted),
            );
        });
    }

    fn toast(&mut self, ui: &Ui) {
        const SHOWN: Duration = Duration::from_secs(4);
        let Some((message, since)) = &self.toast else { return };
        if since.elapsed() > SHOWN {
            self.toast = None;
            return;
        }
        let p = palette(ui);
        egui::Area::new(egui::Id::unique("toast"))
            .anchor(Align2::CENTER_BOTTOM, vec2(0.0, -24.0))
            .order(egui::Order::Foreground)
            .show(ui.ctx(), |ui| {
                Frame::new().fill(p.text).corner_radius(8).inner_margin(Margin::symmetric(18, 11)).show(
                    ui,
                    |ui| {
                        ui.add(Label::new(RichText::new(message).color(p.panel)).extend());
                    },
                );
            });
        ui.ctx().request_repaint_after(SHOWN.saturating_sub(since.elapsed()));
    }

    /// Saves a picture of the window and closes it. Used for the README.
    fn take_screenshot(&mut self, ui: &Ui) {
        self.frames += 1;
        if self.screenshot.is_none() {
            return;
        }
        ui.ctx().request_repaint();
        if self.frames == 20
            && let Some(path) = self.screenshot.clone()
        {
            let ctx = ui.ctx().clone();
            let callback = egui::ScreenshotCallback::new(move |image| {
                if let Err(e) = save_png(&path, &image) {
                    eprintln!("Could not save {}: {e}", path.display());
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            });
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Screenshot(callback));
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.receive();
        self.receive_file();
        self.receive_checks(ctx);
        // Scan results arrive without the user's categories, and notes can change them.
        self.audit.apply_kinds(&mut self.devices);
        self.save_when_due(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.save_now();
    }

    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        let p = palette(ui);
        ui.painter().rect_filled(ui.max_rect(), 0.0, p.back);
        self.top_bar(ui);
        if self.view != View::Devices {
            CentralPanel::default().frame(Frame::new().fill(p.back)).show(ui, |ui| match self.view {
                View::Compare => self.compare_page(ui),
                View::Report => self.report_page(ui),
                _ => self.history_page(ui),
            });
        } else if self.devices.is_empty() {
            CentralPanel::default()
                .frame(Frame::new().fill(p.back).inner_margin(24))
                .show(ui, |ui| self.welcome(ui));
        } else {
            Panel::left("devices")
                .default_size(340.0)
                .resizable(true)
                .frame(Frame::new().fill(p.panel).inner_margin(Margin::symmetric(12, 14)))
                .show(ui, |ui| self.device_list(ui));
            CentralPanel::default().frame(Frame::new().fill(p.back)).show(ui, |ui| self.device_detail(ui));
        }
        self.open_dialog(ui.ctx(), frame);
        self.toast(ui);
        self.take_screenshot(ui);
    }
}

fn notifier(ctx: &egui::Context) -> Arc<dyn Fn() + Send + Sync> {
    let ctx = ctx.clone();
    Arc::new(move || ctx.request_repaint())
}

fn primary(ui: &mut Ui, text: &str, width: f32) -> egui::Response {
    let p = palette(ui);
    ui.add(
        Button::new(RichText::new(text).font(theme::strong(14.5)).color(p.on_glow))
            .fill(p.glow)
            .stroke(Stroke::NONE)
            .min_size(vec2(width, 36.0)),
    )
}

/// The app's sign: a light with rings around it. The rings travel outwards
/// while the network is being searched.
fn lantern(ui: &mut Ui, p: theme::Palette, searching: bool) {
    let (rect, _) = ui.allocate_exact_size(vec2(180.0, 180.0), Sense::hover());
    let time = if searching { ui.input(|i| i.time) as f32 * 0.35 } else { 0.0 };
    for ring in 0..3 {
        let t = (ring as f32 / 3.0 + time).fract();
        let color = p.glow.gamma_multiply(0.55 * (1.0 - t));
        ui.painter().circle_stroke(rect.center(), 26.0 + 62.0 * t, Stroke::new(2.0, color));
    }
    ui.painter().circle_filled(rect.center(), 20.0, p.glow);
    if searching {
        ui.ctx().request_repaint_after(Duration::from_millis(33));
    }
}

fn icon_text(ui: &Ui, at: egui::Pos2, glyph: &str, size: f32, color: Color32) {
    ui.painter().text(at, Align2::CENTER_CENTER, glyph, theme::icons(size), color);
}

fn save_png(path: &std::path::Path, image: &egui::ColorImage) -> Result<(), Box<dyn std::error::Error>> {
    let file = std::io::BufWriter::new(std::fs::File::create(path)?);
    let mut encoder = png::Encoder::new(file, image.resolution()[0] as u32, image.resolution()[1] as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let bytes: Vec<u8> = image.pixels().iter().flat_map(|c| c.to_array()).collect();
    encoder.write_header()?.write_image_data(&bytes)?;
    Ok(())
}

fn demo_network() -> Network {
    Network {
        adapter: "Wi-Fi".into(),
        ip: Ipv4Addr::new(192, 0, 2, 10),
        prefix: 24,
        gateway: Some(Ipv4Addr::new(192, 0, 2, 1)),
        dns: Vec::new(),
        routed: false,
    }
}
