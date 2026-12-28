//! Reports about an audit, as a PDF or an Excel workbook.
//!
//! A report is not encrypted, so logins are left out unless the user asks for them.

mod pdf;

use crate::compare::{display_name, findings};
use crate::history::{Annotation, Audit, Login, Status};
use crate::model::{Device, Level, Warning, format_mac};
use crate::os;
use rust_xlsxwriter::{Color, Format, FormatAlign, Workbook, Worksheet, XlsxError};

pub use pdf::pdf;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Options {
    /// Descriptions the user wrote.
    pub notes: bool,
    /// Usernames and passwords.
    pub logins: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { notes: true, logins: false }
    }
}

/// An audit, cut down to what may appear in the report.
struct Content {
    title: String,
    network: String,
    scanned: String,
    items: Vec<Item>,
}

struct Item {
    name: String,
    status: Status,
    findings: Vec<Warning>,
    notes: String,
    logins: Vec<Login>,
    device: Device,
}

impl Item {
    fn needs_attention(&self) -> bool {
        self.status == Status::Problem || !self.findings.is_empty()
    }
}

impl Content {
    fn new(audit: &Audit, options: Options) -> Self {
        let mut items: Vec<Item> = audit
            .devices()
            .into_iter()
            .map(|device| {
                let note = audit.annotations.get(&device.ip);
                let allowed = |yes: bool| note.filter(|_| yes);
                Item {
                    name: display_name(&device, note).to_owned(),
                    status: note.map(|n: &Annotation| n.status).unwrap_or_default(),
                    findings: findings(&device).cloned().collect(),
                    notes: allowed(options.notes).map(|n| n.notes.trim().to_owned()).unwrap_or_default(),
                    logins: allowed(options.logins).map(|n| n.logins.clone()).unwrap_or_default(),
                    device,
                }
            })
            .collect();
        items.iter_mut().for_each(|i| i.logins.retain(|l| !l.is_empty()));
        if options.logins {
            for item in &mut items {
                let code = audit.annotations.get(&item.device.ip).map(|n| n.snmp_code.clone());
                if let Some(password) = code.filter(|c| !c.is_empty()) {
                    item.logins.push(Login { purpose: "SNMP".into(), password, ..Default::default() });
                }
            }
        }
        items.sort_by_key(|i| i.device.ip);
        Self {
            title: audit.title(),
            network: audit.network.clone(),
            scanned: os::local_time(audit.scanned),
            items,
        }
    }

    fn count(&self, status: Status) -> usize {
        self.items.iter().filter(|i| i.status == status).count()
    }

    /// The figures at the top of a report.
    fn summary(&self) -> Vec<(&'static str, usize)> {
        let mut list = vec![
            ("Devices", self.items.len()),
            ("With findings", self.items.iter().filter(|i| i.needs_attention()).count()),
        ];
        list.extend(Status::ALL.map(|s| (s.label(), self.count(s))));
        let count = |level: Option<Level>| {
            let same = |i: &&Item| i.device.report.score.map(|s| s.level).ok() == level;
            (score_label(level), self.items.iter().filter(same).count())
        };
        list.extend(Level::ALL.map(|l| count(Some(l))));
        list.push(count(None));
        list
    }
}

fn score_label(level: Option<Level>) -> &'static str {
    match level {
        Some(Level::AtRisk) => "Score: at risk",
        Some(Level::NeedsAttention) => "Score: needs attention",
        Some(Level::Good) => "Score: good",
        None => "Without a score",
    }
}

/// What a reader has to know about the scores.
const ABOUT_SCORES: &str = "The network score starts at 100 and drops for every security problem, more for serious ones. It covers only what can be seen from the network, not weak passwords or missing updates.";

/// A file name for the report that every system accepts.
pub fn file_name(audit: &Audit) -> String {
    let clean: String = audit
        .title()
        .chars()
        .map(|c| if c.is_control() || r#"<>:"/\|?*"#.contains(c) { '-' } else { c })
        .take(80)
        .collect();
    format!("{} report", clean.trim_matches(['.', ' ']))
}

pub fn excel(audit: &Audit, options: Options) -> Result<Vec<u8>, String> {
    workbook(&Content::new(audit, options), options).map_err(|e| e.to_string())
}

fn workbook(content: &Content, options: Options) -> Result<Vec<u8>, XlsxError> {
    let mut book = Workbook::new();
    let bold = Format::new().set_bold();

    let sheet = book.add_worksheet().set_name("Summary")?;
    sheet.write_with_format(0, 0, &content.title, &Format::new().set_bold().set_font_size(16))?;
    for (row, (key, value)) in
        [("Network", &content.network), ("Scanned", &content.scanned)].into_iter().enumerate()
    {
        sheet.write_with_format(row as u32 + 2, 0, key, &bold)?;
        sheet.write_string(row as u32 + 2, 1, value)?;
    }
    for (row, (key, value)) in content.summary().into_iter().enumerate() {
        sheet.write_with_format(row as u32 + 5, 0, key, &bold)?;
        sheet.write_with_format(
            row as u32 + 5,
            1,
            value as u32,
            &Format::new().set_align(FormatAlign::Left),
        )?;
    }
    let wrap = Format::new().set_text_wrap().set_align(FormatAlign::Top);
    let below = content.summary().len() as u32 + 6;
    sheet.write_with_format(
        below,
        0,
        "About the scores",
        &Format::new().set_bold().set_align(FormatAlign::Top),
    )?;
    sheet.write_with_format(below, 1, ABOUT_SCORES, &wrap)?;
    sheet.set_column_width(0, 24)?.set_column_width(1, 44)?;

    let mut columns = vec![
        ("Name", 28),
        ("Category", 18),
        ("IP address", 15),
        ("Status", 14),
        ("Score", 8),
        ("Level", 16),
        ("Findings", 60),
        ("MAC address", 19),
        ("Network chip by", 24),
        ("Model", 28),
        ("Open ports", 24),
        ("Remote control", 44),
    ];
    if options.notes {
        columns.push(("Description", 50));
    }
    let rows = content.items.iter().map(|i| {
        let (e, r) = (&i.device.evidence, &i.device.report);
        let ports: Vec<String> = e.ports.iter().map(|p| p.number.to_string()).collect();
        let mut row = vec![
            i.name.clone(),
            r.kind.label().into(),
            i.device.ip.to_string(),
            i.status.label().into(),
            r.score.map(|s| s.value.to_string()).unwrap_or_default(),
            r.score.map_or("No score", |s| s.level.label()).into(),
            i.findings.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join("\n"),
            e.mac.as_ref().map(format_mac).unwrap_or_default(),
            e.vendor.clone(),
            r.model.clone(),
            ports.join(", "),
            r.remote.1.clone(),
        ];
        if options.notes {
            row.push(i.notes.clone());
        }
        row
    });
    table(book.add_worksheet().set_name("Devices")?, &columns, rows)?;

    let columns = [("Name", 28), ("IP address", 15), ("Severity", 12), ("Finding", 110)];
    let rows = content.items.iter().flat_map(|i| {
        let line = |w: &Warning| {
            vec![i.name.clone(), i.device.ip.to_string(), w.severity.label().into(), w.text.clone()]
        };
        i.findings.iter().map(line)
    });
    table(book.add_worksheet().set_name("Findings")?, &columns, rows)?;

    let columns =
        [("Name", 28), ("IP address", 15), ("Port", 8), ("Service", 20), ("Software", 44), ("Encrypted", 12)];
    let rows = content.items.iter().flat_map(|i| {
        i.device.evidence.ports.iter().map(|p| {
            vec![
                i.name.clone(),
                i.device.ip.to_string(),
                p.number.to_string(),
                p.service.clone(),
                p.describe(),
                if p.tls { "Yes".into() } else { String::new() },
            ]
        })
    });
    table(book.add_worksheet().set_name("Ports")?, &columns, rows)?;

    if options.logins {
        let columns =
            [("Name", 28), ("IP address", 15), ("Login for", 28), ("Username", 28), ("Password", 28)];
        let rows = content.items.iter().flat_map(|i| {
            i.logins.iter().map(|l| {
                let name = i.name.clone();
                vec![name, i.device.ip.to_string(), l.purpose.clone(), l.username.clone(), l.password.clone()]
            })
        });
        table(book.add_worksheet().set_name("Logins")?, &columns, rows)?;
    }
    book.save_to_buffer()
}

/// Everything is written as text: a device chooses its own name, and it must not
/// be able to put a formula into the workbook.
fn table(
    sheet: &mut Worksheet,
    columns: &[(&str, u32)],
    rows: impl Iterator<Item = Vec<String>>,
) -> Result<(), XlsxError> {
    let head = Format::new().set_bold().set_background_color(Color::RGB(0xE4_EA_ED));
    let cell = Format::new().set_text_wrap().set_align(FormatAlign::Top);
    for (at, (name, width)) in columns.iter().enumerate() {
        sheet.write_with_format(0, at as u16, *name, &head)?;
        sheet.set_column_width(at as u16, *width)?;
    }
    let mut last = 0;
    for row in rows {
        last += 1;
        for (at, text) in row.iter().enumerate() {
            match text.parse::<u32>() {
                Ok(number) if matches!(columns[at].0, "Port" | "Score") => {
                    sheet.write_with_format(last, at as u16, number, &cell)?
                }
                // Excel refuses files with longer cells.
                _ => sheet.write_string_with_format(
                    last,
                    at as u16,
                    text.chars().take(32_000).collect::<String>(),
                    &cell,
                )?,
            };
        }
    }
    sheet.autofilter(0, 0, last, columns.len() as u16 - 1)?.set_freeze_panes(1, 1)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read};

    fn text_of(xlsx: Vec<u8>) -> String {
        let mut zip = zip::ZipArchive::new(Cursor::new(xlsx)).unwrap();
        let mut all = String::new();
        for i in 0..zip.len() {
            zip.by_index(i).unwrap().read_to_string(&mut all).unwrap();
        }
        all
    }

    #[test]
    fn logins_are_left_out_unless_asked_for() {
        let audit = crate::demo::audit();
        let secret = audit.annotations.values().find_map(|a| a.logins.first()).unwrap().password.clone();
        let plain = text_of(excel(&audit, Options::default()).unwrap());
        assert!(plain.contains("Office printer") && !plain.contains(&secret) && !plain.contains("Logins"));
        let full = text_of(excel(&audit, Options { notes: false, logins: true }).unwrap());
        assert!(full.contains(&secret) && !full.contains("Reception, ground floor"));
        let content = Content::new(&audit, Options::default());
        assert!(content.items.iter().all(|i| i.logins.is_empty()));
    }

    #[test]
    fn scores_are_in_the_report() {
        let audit = crate::demo::audit();
        let content = Content::new(&audit, Options::default());
        let summary = content.summary();
        let scores: usize =
            summary.iter().filter(|(k, _)| k.to_lowercase().contains("score")).map(|s| s.1).sum();
        assert_eq!(scores, content.items.len());
        let text = text_of(excel(&audit, Options::default()).unwrap());
        assert!(text.contains(ABOUT_SCORES) && text.contains("Needs attention"));
    }

    #[test]
    fn device_names_cannot_become_formulas() {
        let mut audit = crate::demo::audit();
        audit.annotations.values_mut().for_each(|n| n.name = "=1+1".into());
        let text = text_of(excel(&audit, Options::default()).unwrap());
        assert!(text.contains("=1+1") && !text.contains("<f>"));
    }

    #[test]
    fn file_names_are_accepted_everywhere() {
        let mut audit = crate::demo::audit();
        audit.name = "Office: 1/2 <new>.".into();
        assert_eq!(file_name(&audit), "Office- 1-2 -new- report");
    }

    #[test]
    fn a_pdf_can_be_made_from_any_text() {
        let mut audit = crate::demo::audit();
        for n in audit.annotations.values_mut() {
            n.name = "Ștefan's 打印机 \u{7} ".repeat(20);
            n.notes = "x".repeat(4000) + "\n\nend";
        }
        assert!(pdf(&audit, Options { notes: true, logins: true }).unwrap().starts_with(b"%PDF"));
        assert!(pdf(&Audit::default(), Options::default()).unwrap().starts_with(b"%PDF"));
    }
}
