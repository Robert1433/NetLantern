//! Colours, fonts and icons.

use crate::model::{Kind, Level, Readiness};
use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle, Theme,
};

#[derive(Clone, Copy)]
pub struct Palette {
    pub back: Color32,
    pub panel: Color32,
    pub raised: Color32,
    pub hover: Color32,
    pub line: Color32,
    pub text: Color32,
    pub muted: Color32,
    /// The lantern's light. Used only for the main action and the selection.
    pub glow: Color32,
    pub on_glow: Color32,
    pub ready: Color32,
    pub setup: Color32,
    pub caution: Color32,
    pub alert: Color32,
}

const fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

const NIGHT: Palette = Palette {
    back: rgb(0x111A20),
    panel: rgb(0x17232B),
    raised: rgb(0x1F2F39),
    hover: rgb(0x283B47),
    line: rgb(0x2A3D49),
    text: rgb(0xE9F0F2),
    muted: rgb(0x9DB0BA),
    glow: rgb(0xF5B54A),
    on_glow: rgb(0x2B1C02),
    ready: rgb(0x5CC99A),
    setup: rgb(0x7DB8EC),
    caution: rgb(0xE6C364),
    alert: rgb(0xF08C78),
};

const DAY: Palette = Palette {
    back: rgb(0xEEF2F3),
    panel: rgb(0xFFFFFF),
    raised: rgb(0xF3F6F7),
    hover: rgb(0xE3EAED),
    line: rgb(0xD5DEE2),
    text: rgb(0x16252D),
    muted: rgb(0x52666F),
    glow: rgb(0xF5B54A),
    on_glow: rgb(0x2B1C02),
    ready: rgb(0x147A50),
    setup: rgb(0x1F66A8),
    caution: rgb(0x7F5C00),
    alert: rgb(0xB23A22),
};

pub fn palette(ui: &egui::Ui) -> Palette {
    if ui.visuals().dark_mode { NIGHT } else { DAY }
}

impl Palette {
    pub fn level(&self, level: Level) -> Color32 {
        match level {
            Level::AtRisk => self.alert,
            Level::NeedsAttention => self.caution,
            Level::Good => self.ready,
        }
    }

    pub fn readiness(&self, r: Readiness) -> (Color32, &'static str, &'static str) {
        match r {
            Readiness::Ready => (self.ready, icon::CHECK, "Ready"),
            Readiness::NeedsSetup => (self.setup, icon::SETTINGS, "Needs setup"),
            Readiness::No => (self.muted, icon::BLOCKED, "Not available"),
        }
    }
}

/// Glyphs from the icon font that ships with Windows 10 and 11. The icon font for
/// Linux has the same codes; `scripts/linux-icons.py` makes it.
pub mod icon {
    pub const CHECK: &str = "\u{E73E}";
    pub const SETTINGS: &str = "\u{E713}";
    pub const BLOCKED: &str = "\u{ECE4}";
    pub const WARNING: &str = "\u{E7BA}";
    pub const SUN: &str = "\u{E706}";
    pub const MOON: &str = "\u{E708}";
    pub const REMOTE: &str = "\u{E8AF}";
    pub const NOTE: &str = "\u{E70B}";
}

pub fn kind_icon(kind: Kind) -> &'static str {
    match kind {
        Kind::Router => "\u{E701}",
        Kind::Computer => "\u{E977}",
        Kind::Server => "\u{EDA2}",
        Kind::Printer => "\u{E749}",
        Kind::Tv => "\u{E7F4}",
        Kind::Streamer => "\u{EC15}",
        Kind::Speaker => "\u{E7F5}",
        Kind::Phone => "\u{E8EA}",
        Kind::Camera => "\u{E714}",
        Kind::Console => "\u{E7FC}",
        Kind::SmartHome => "\u{E80F}",
        Kind::IpPhone => "\u{E717}",
        Kind::Ups => "\u{E945}",
        Kind::Switch => "\u{E8AB}",
        Kind::AccessPoint => "\u{EC05}",
        Kind::Firewall => "\u{EA18}",
        Kind::Network => "\u{E968}",
        Kind::Unknown => "\u{E9CE}",
    }
}

pub fn strong(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("strong".into()))
}

pub fn icons(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("icons".into()))
}

pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(fonts());
    for (theme, p) in [(Theme::Dark, NIGHT), (Theme::Light, DAY)] {
        ctx.style_mut_of(theme, |style| {
            style.text_styles = [
                (TextStyle::Heading, strong(24.0)),
                (TextStyle::Body, FontId::proportional(14.5)),
                (TextStyle::Button, FontId::proportional(14.5)),
                (TextStyle::Small, FontId::proportional(12.5)),
                (TextStyle::Monospace, FontId::monospace(13.0)),
            ]
            .into();
            style.spacing.item_spacing = egui::vec2(8.0, 6.0);
            style.spacing.button_padding = egui::vec2(14.0, 7.0);
            style.spacing.interact_size.y = 32.0;
            style.interaction.selectable_labels = true;

            let v = &mut style.visuals;
            v.panel_fill = p.back;
            v.window_fill = p.panel;
            v.window_stroke = Stroke::new(1.0, p.line);
            v.extreme_bg_color = p.raised;
            v.faint_bg_color = p.raised;
            v.override_text_color = None;
            v.weak_text_color = Some(p.muted);
            v.hyperlink_color = p.setup;
            v.selection.bg_fill = p.glow.gamma_multiply(0.35);
            // Also the text of a selected button, so it has to be easy to read.
            v.selection.stroke = Stroke::new(1.5, p.text);
            let radius = CornerRadius::same(8);
            for (w, fill, stroke) in [
                (&mut v.widgets.noninteractive, p.panel, p.line),
                (&mut v.widgets.inactive, p.raised, p.line),
                (&mut v.widgets.hovered, p.hover, p.muted),
                (&mut v.widgets.active, p.hover, p.glow),
                (&mut v.widgets.open, p.hover, p.line),
            ] {
                w.bg_fill = fill;
                w.weak_bg_fill = fill;
                w.bg_stroke = Stroke::new(1.0, stroke);
                w.fg_stroke = Stroke::new(1.0, p.text);
                w.corner_radius = radius;
                w.expansion = 0.0;
            }
        });
    }
}

/// The regular, semibold and icon font. Windows already has good ones, so the app
/// looks native there and stays small.
#[cfg(windows)]
fn font_files() -> [Option<FontData>; 3] {
    let folder = std::env::var_os("WINDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "C:\\Windows".into())
        .join("Fonts");
    let load = |files: &[&str]| {
        files.iter().find_map(|file| std::fs::read(folder.join(file)).ok()).map(FontData::from_owned)
    };
    [load(&["segoeui.ttf"]), load(&["seguisb.ttf", "segoeuib.ttf"]), load(&["SegoeIcons.ttf", "segmdl2.ttf"])]
}

/// Linux systems have different fonts, so the app brings its own.
#[cfg(target_os = "linux")]
fn font_files() -> [Option<FontData>; 3] {
    let own = |bytes| Some(FontData::from_static(bytes));
    [
        own(include_bytes!("../../assets/fonts/Inter-Regular.ttf")),
        own(include_bytes!("../../assets/fonts/Inter-SemiBold.ttf")),
        own(include_bytes!("../../assets/linux/icons.ttf")),
    ]
}

fn fonts() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    let fallback = fonts.families[&FontFamily::Proportional].clone();
    let families =
        [FontFamily::Proportional, FontFamily::Name("strong".into()), FontFamily::Name("icons".into())];
    for ((family, name), file) in families.into_iter().zip(["regular", "strong", "icons"]).zip(font_files()) {
        let mut names = fallback.clone();
        if let Some(data) = file {
            fonts.font_data.insert(name.to_owned(), data.into());
            names.insert(0, name.to_owned());
        }
        fonts.families.insert(family, names);
    }
    fonts
}
