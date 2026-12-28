// Release builds are a normal window app, without a console behind it.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod backup;
mod classify;
mod compare;
mod demo;
mod history;
mod model;
mod net;
mod nmap;
mod os;
mod probe;
mod report;
mod scan;
mod score;
mod ui;
mod watch;

use eframe::egui;

fn main() {
    let mut options = ui::Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--cli" => {
                cli();
                return;
            }
            "--check" => {
                // Used by the build server: does the bundled Nmap start on this system?
                if let Err(e) = nmap::Nmap::prepare() {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
                println!("Nmap {} works", nmap::VERSION);
                return;
            }
            "--demo" => options.demo = true,
            "--light" => options.light = true,
            "--history" => options.history = true,
            "--compare" => options.compare = true,
            "--report" => options.report = true,
            "--select" => options.select = args.next().and_then(|n| n.parse().ok()),
            "--screenshot" => options.screenshot = args.next().map(Into::into),
            _ => eprintln!("Unknown option {arg}"),
        }
    }
    if let Err(e) = os::check_desktop() {
        eprintln!("{e}");
        std::process::exit(1);
    }
    let viewport = egui::ViewportBuilder::default()
        .with_title("NetLantern")
        // Linux desktops find the icon and the menu entry by this name.
        .with_app_id("netlantern")
        .with_inner_size([1120.0, 760.0])
        .with_min_inner_size([860.0, 520.0])
        .with_icon(icon());
    let native = eframe::NativeOptions { viewport, ..Default::default() };
    let result =
        eframe::run_native("NetLantern", native, Box::new(|cc| Ok(Box::new(ui::App::new(cc, options)))));
    if let Err(e) = result {
        eprintln!("NetLantern could not open its window. {}\n\nDetails: {e}", os::WINDOW_HINT);
        std::process::exit(1);
    }
}

fn icon() -> egui::IconData {
    let mut reader = png::Decoder::new(std::io::Cursor::new(include_bytes!("../assets/icon.png")))
        .read_info()
        .expect("the bundled icon is a valid PNG");
    let mut rgba = vec![0; reader.output_buffer_size().unwrap_or_default()];
    let info = reader.next_frame(&mut rgba).expect("the bundled icon is a valid PNG");
    egui::IconData { rgba, width: info.width, height: info.height }
}

/// Scans the first network and prints the result as text (debug builds only
/// have a console to print to).
fn cli() {
    let Some(network) = os::networks().into_iter().next() else {
        println!("No network connection found.");
        return;
    };
    println!("Scanning {} on {}", network.cidr(), network.adapter);
    let started = std::time::Instant::now();
    let scan = scan::networks(vec![network], None, std::sync::Arc::new(|| {}));
    for event in &scan.events {
        let t = started.elapsed().as_secs_f32();
        match event {
            scan::Event::NmapReady(Ok(n)) => println!("[{t:.1}s] Nmap ready, raw packets: {}", n.raw),
            scan::Event::NmapReady(Err(e)) | scan::Event::Problem(e) => println!("[{t:.1}s] {e}"),
            scan::Event::Discovering => println!("[{t:.1}s] Looking for devices"),
            scan::Event::Found(list) => println!("[{t:.1}s] {} devices", list.len()),
            scan::Event::Updated(d) if d.stage == model::Stage::Done => {
                let r = &d.report;
                println!("\n[{t:.1}s] {} | {} | {} | {}", d.ip, r.kind.label(), r.name, r.model);
                println!("    why: {}", r.reasons.join("; "));
                println!("    remote: {}", r.remote.1);
                for c in &r.capabilities {
                    println!("    [{:?}] {} - {}", c.readiness, c.title, c.detail);
                }
                for (k, v) in &r.facts {
                    println!("    {k}: {v}");
                }
                for p in &d.evidence.ports {
                    println!("    port {} {} {}", p.number, p.service, p.describe());
                }
                for w in &r.warnings {
                    println!("    ! [{:?}] {}", w.severity, w.text);
                }
                match r.score {
                    Ok(s) => println!("    score: {} ({})", s.value, s.level.label()),
                    Err(why) => println!("    score: none. {why}"),
                }
            }
            scan::Event::Updated(_) | scan::Event::Snmp(_) => {}
            scan::Event::Finished => println!("\n[{t:.1}s] Finished"),
        }
    }
}
