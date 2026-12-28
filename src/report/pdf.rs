//! Lays the report out on A4 pages.

use super::{ABOUT_SCORES, Content, Item, Options};
use crate::history::{Audit, Status};
use crate::model::Level;
use crate::{os, score};
use krilla::Document;
use krilla::color::rgb;
use krilla::geom::{PathBuilder, Point, Rect};
use krilla::metadata::Metadata;
use krilla::page::PageSettings;
use krilla::paint::Fill;
use krilla::surface::Surface;
use krilla::text::{Font, GlyphId, KrillaGlyph};
use skrifa::MetadataProvider;
use skrifa::instance::{LocationRef, Size};

const PAGE: (f32, f32) = (595.0, 842.0);
const MARGIN: f32 = 50.0;
const WIDTH: f32 = PAGE.0 - 2.0 * MARGIN;
/// Text never goes below this line. The page number does.
const BOTTOM: f32 = PAGE.1 - 60.0;
/// Where values start when a name stands in front of them.
const INDENT: f32 = 130.0;

const INK: u32 = 0x1B2A32;
const MUTED: u32 = 0x5A6B75;
const LINE: u32 = 0xD3DCE1;
const GLOW: u32 = 0xF7B34B;
const ALERT: u32 = 0xA8261C;

#[derive(Clone, Copy, PartialEq)]
enum Weight {
    Regular,
    Strong,
}
use Weight::{Regular, Strong};

const FACES: [&[u8]; 2] = [
    include_bytes!("../../assets/fonts/Inter-Regular.ttf"),
    include_bytes!("../../assets/fonts/Inter-SemiBold.ttf"),
];

enum Mark {
    Text { x: f32, y: f32, size: f32, weight: Weight, color: u32, text: String },
    Bar { x: f32, y: f32, width: f32, height: f32, color: u32 },
}

struct Layout {
    faces: [skrifa::FontRef<'static>; 2],
    /// Finished pages and the one being filled. Page numbers need the total, so
    /// nothing is drawn before the end.
    pages: Vec<Vec<Mark>>,
    y: f32,
}

pub fn pdf(audit: &Audit, options: Options) -> Result<Vec<u8>, String> {
    let content = Content::new(audit, options);
    let mut layout = Layout::new()?;
    layout.report(&content);
    layout.draw(&content.title)
}

impl Layout {
    fn new() -> Result<Self, String> {
        let face = |data| skrifa::FontRef::new(data).map_err(|e| e.to_string());
        Ok(Self { faces: [face(FACES[0])?, face(FACES[1])?], pages: vec![Vec::new()], y: MARGIN })
    }

    fn report(&mut self, content: &Content) {
        self.text(0.0, 9.5, Regular, MUTED, "Network audit");
        self.text(0.0, 22.0, Strong, INK, &content.title);
        self.y += 2.0;
        let about = format!("{}  ·  Scanned {}", content.network, content.scanned);
        self.text(0.0, 10.0, Regular, MUTED, &about);
        self.y += 8.0;
        self.bar(GLOW, 2.0);
        self.y += 14.0;
        for (name, value) in content.summary() {
            self.pair(name, &value.to_string(), INK);
        }
        self.y += 6.0;
        self.text(0.0, 9.5, Regular, MUTED, ABOUT_SCORES);

        self.heading("What needs attention");
        let mut any = false;
        let mut urgent: Vec<&Item> = content.items.iter().filter(|i| i.needs_attention()).collect();
        urgent.sort_by_key(|i| i.device.report.score.map_or(101, |s| s.value));
        for item in urgent {
            any = true;
            self.space(32.0);
            self.text(0.0, 10.5, Strong, INK, &format!("{}  ·  {}", item.name, item.device.ip));
            if let Ok(score) = item.device.report.score {
                let text =
                    format!("Network score {} of 100, {}", score.value, score.level.label().to_lowercase());
                self.text(12.0, 9.5, Regular, MUTED, &text);
            }
            if item.status == Status::Problem {
                let text = if item.notes.is_empty() { "Marked as a problem" } else { &item.notes };
                self.text(12.0, 9.5, Regular, INK, text);
            }
            for finding in &item.findings {
                self.text(12.0, 9.5, Regular, ALERT, &finding.text);
            }
            self.y += 6.0;
        }
        if !any {
            self.text(
                0.0,
                9.5,
                Regular,
                INK,
                "Nothing was found. This scan is a first look, not a full security test.",
            );
        }

        // Room for the first device too, or the heading would stand alone.
        self.space(260.0);
        self.heading("Devices");
        for item in &content.items {
            // A device that would be split goes to the next page, if it fits there.
            let (pages, marks, y) = (self.pages.len(), self.pages.last().map_or(0, Vec::len), self.y);
            self.device(item);
            if self.pages.len() == pages + 1 && self.y - MARGIN + BOTTOM - y < BOTTOM - MARGIN {
                self.pages.truncate(pages);
                self.pages.iter_mut().skip(pages - 1).for_each(|p| p.truncate(marks));
                self.pages.push(Vec::new());
                self.y = MARGIN;
                self.device(item);
            }
        }
    }

    fn device(&mut self, item: &Item) {
        let (e, r) = (&item.device.evidence, &item.device.report);
        self.space(70.0);
        self.bar(LINE, 0.7);
        self.y += 9.0;
        self.text(0.0, 12.0, Strong, INK, &item.name);
        let model = if r.model.is_empty() { String::new() } else { format!("  ·  {}", r.model) };
        self.text(0.0, 9.5, Regular, MUTED, &format!("{}{model}", r.kind.label()));
        self.y += 3.0;
        let color = if item.status == Status::Problem { ALERT } else { INK };
        self.pair("Audit status", item.status.label(), color);
        match r.score {
            Ok(s) => {
                let color = if s.level == Level::AtRisk { ALERT } else { INK };
                self.pair(
                    "Network score",
                    &format!("{} of 100, {}", s.value, s.level.label().to_lowercase()),
                    color,
                );
                if let Some(remark) = score::remark(e) {
                    self.pair("", remark, MUTED);
                }
            }
            Err(why) => self.pair("Network score", &format!("None. {why}"), INK),
        }
        if !item.notes.is_empty() {
            self.pair("Description", &item.notes, INK);
        }
        for (name, value) in &r.facts {
            self.pair(name, value, INK);
        }
        self.pair("Remote control", &r.remote.1, INK);
        for login in &item.logins {
            let parts =
                [("", &login.purpose), ("username ", &login.username), ("password ", &login.password)];
            let text: Vec<String> =
                parts.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}{v}")).collect();
            self.pair("Login", &text.join(", "), INK);
        }
        for finding in &item.findings {
            self.pair("Finding", &finding.text, ALERT);
        }
        let ports: Vec<String> = e
            .ports
            .iter()
            .map(|p| {
                let software = p.describe();
                let name = if software.is_empty() { &p.service } else { &software };
                if name.is_empty() { p.number.to_string() } else { format!("{} {name}", p.number) }
            })
            .collect();
        if e.unfinished {
            self.pair("Open ports", "Not checked. The scan stopped before this device was finished.", INK);
        } else {
            self.pair("Open ports", if ports.is_empty() { "None found" } else { "" }, INK);
            if !ports.is_empty() {
                // Next to the name that was just written, not below it.
                self.y -= line_height(9.5);
                self.text(INDENT, 9.5, Regular, INK, &ports.join("\n"));
            }
        }
        self.y += 12.0;
    }

    fn heading(&mut self, text: &str) {
        self.y += 18.0;
        self.space(80.0);
        self.text(0.0, 15.0, Strong, INK, text);
        self.y += 6.0;
    }

    fn pair(&mut self, name: &str, value: &str, color: u32) {
        self.space(line_height(9.5));
        self.put(0.0, 9.5, Regular, MUTED, name);
        if value.is_empty() {
            self.y += line_height(9.5);
        } else {
            self.text(INDENT, 9.5, Regular, color, value);
        }
    }

    /// Starts a new page unless this much room is left.
    fn space(&mut self, height: f32) {
        if self.y + height > BOTTOM {
            self.pages.push(Vec::new());
            self.y = MARGIN;
        }
    }

    fn bar(&mut self, color: u32, height: f32) {
        let mark = Mark::Bar { x: MARGIN, y: self.y, width: WIDTH, height, color };
        self.add(mark);
        self.y += height;
    }

    /// Writes text over as many lines and pages as it needs.
    fn text(&mut self, indent: f32, size: f32, weight: Weight, color: u32, text: &str) {
        for line in self.wrap(text, size, weight, WIDTH - indent) {
            self.space(line_height(size));
            self.put(indent, size, weight, color, &line);
            self.y += line_height(size);
        }
    }

    fn put(&mut self, indent: f32, size: f32, weight: Weight, color: u32, text: &str) {
        let y = self.y + size;
        self.add(Mark::Text { x: MARGIN + indent, y, size, weight, color, text: text.to_owned() });
    }

    fn add(&mut self, mark: Mark) {
        if let Some(page) = self.pages.last_mut() {
            page.push(mark);
        }
    }

    fn wrap(&self, text: &str, size: f32, weight: Weight, width: f32) -> Vec<String> {
        let mut lines = Vec::new();
        for paragraph in text.lines() {
            let mut line = String::new();
            for word in paragraph.split(' ') {
                let longer = if line.is_empty() { word.to_owned() } else { format!("{line} {word}") };
                if self.width(&longer, size, weight) <= width {
                    line = longer;
                    continue;
                }
                if !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                }
                // A word that is longer than a line is cut.
                for c in word.chars() {
                    line.push(c);
                    if self.width(&line, size, weight) > width && line.chars().count() > 1 {
                        line.pop();
                        lines.push(std::mem::replace(&mut line, c.to_string()));
                    }
                }
            }
            lines.push(line);
        }
        lines
    }

    fn width(&self, text: &str, size: f32, weight: Weight) -> f32 {
        self.glyphs(text, weight).iter().map(|g| g.x_advance * size).sum()
    }

    fn glyphs(&self, text: &str, weight: Weight) -> Vec<KrillaGlyph> {
        let face = &self.faces[weight as usize];
        let (map, metrics) = (face.charmap(), face.glyph_metrics(Size::new(1.0), LocationRef::default()));
        text.char_indices()
            .filter(|(_, c)| !c.is_control())
            .map(|(at, c)| {
                // Letters that the font lacks, such as Chinese ones, become question marks.
                let glyph = map.map(c).or_else(|| map.map('?')).unwrap_or_default();
                let advance = metrics.advance_width(glyph).unwrap_or_default();
                KrillaGlyph {
                    glyph_id: GlyphId::new(glyph.to_u32()),
                    text_range: at..at + c.len_utf8(),
                    x_advance: advance,
                    x_offset: 0.0,
                    y_offset: 0.0,
                    y_advance: 0.0,
                    location: None,
                }
            })
            .collect()
    }

    fn draw(self, title: &str) -> Result<Vec<u8>, String> {
        let font = |data: &'static [u8]| Font::new(data.into(), 0).ok_or("The font could not be read");
        let fonts = [font(FACES[0])?, font(FACES[1])?];
        let mut document = Document::new();
        document.set_metadata(
            Metadata::new()
                .title(title.to_owned())
                .creator(format!("NetLantern {}", env!("CARGO_PKG_VERSION")))
                .language("en".to_owned()),
        );
        let total = self.pages.len();
        for (index, marks) in self.pages.iter().enumerate() {
            let settings = PageSettings::from_wh(PAGE.0, PAGE.1).ok_or("The page has no size")?;
            let mut page = document.start_page_with(settings);
            let mut surface = page.surface();
            marks.iter().for_each(|m| self.draw_mark(&mut surface, &fonts, m));
            let foot = format!(
                "Page {} of {total}  ·  Made with NetLantern on {}",
                index + 1,
                os::local_time(os::now())
            );
            let y = PAGE.1 - 32.0;
            let mark = Mark::Text { x: MARGIN, y, size: 8.0, weight: Regular, color: MUTED, text: foot };
            self.draw_mark(&mut surface, &fonts, &mark);
            surface.finish();
            page.finish();
        }
        document.finish().map_err(|e| format!("{e:?}"))
    }

    fn draw_mark(&self, surface: &mut Surface, fonts: &[Font; 2], mark: &Mark) {
        let fill = |color: u32| {
            let [_, r, g, b] = color.to_be_bytes();
            Some(Fill { paint: rgb::Color::new(r, g, b).into(), ..Default::default() })
        };
        match mark {
            Mark::Text { x, y, size, weight, color, text } => {
                surface.set_fill(fill(*color));
                let glyphs = self.glyphs(text, *weight);
                let font = fonts[*weight as usize].clone();
                surface.draw_glyphs(Point::from_xy(*x, *y), &glyphs, font, text, *size, false);
            }
            Mark::Bar { x, y, width, height, color } => {
                surface.set_fill(fill(*color));
                let mut path = PathBuilder::new();
                if let Some(rect) = Rect::from_xywh(*x, *y, *width, *height) {
                    path.push_rect(rect);
                }
                if let Some(path) = path.finish() {
                    surface.draw_path(&path);
                }
            }
        }
    }
}

fn line_height(size: f32) -> f32 {
    size * 1.45
}
