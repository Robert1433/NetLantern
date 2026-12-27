// The interface that uses the remaining parts follows in its own change.
#![allow(dead_code)]

mod classify;
mod model;
mod net;
mod nmap;
mod probe;
mod scan;

fn main() {
    cli();
}

/// Scans the first network and prints the result as text.
fn cli() {
    let Some(network) = net::networks().into_iter().next() else {
        println!("No network connection found.");
        return;
    };
    println!("Scanning {} on {}", network.cidr(), network.adapter);
    let started = std::time::Instant::now();
    let scan = scan::network(network, None, std::sync::Arc::new(|| {}));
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
                    println!("    ! {w}");
                }
            }
            scan::Event::Updated(_) => {}
            scan::Event::Finished => println!("\n[{t:.1}s] Finished"),
        }
    }
}
