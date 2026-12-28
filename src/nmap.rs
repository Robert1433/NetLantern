//! The bundled Nmap: unpacking it, running it and reading its XML output.

use crate::model::{Evidence, Mac, Port};
use crate::net::Network;
use crate::os;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

#[cfg(windows)]
static BUNDLE: &[u8] = include_bytes!("../third_party/nmap/nmap-win32-slim.zip");
#[cfg(target_os = "linux")]
static BUNDLE: &[u8] = include_bytes!("../third_party/nmap/nmap-linux-slim.zip");
pub const VERSION: &str = "7.993";

/// Ports that say something about what a home or office device is.
const PORTS: &str = "21-23,53,80-82,88,111,135,139,443,445,515,548,554,631,873,1400,1433,1883,\
1925,1926,2049,2323,2375,3000,3001,3306,3389,3493,3689,5000,5001,5060,5357,5432,5555,5900,5901,\
5985,6053,6379,6466,6467,6668,7000,7100,7547,8000-8002,8006,8008,8009,8060,8080,8081,8086,8096,\
8123,8200,8291,8443,8554,8728,8883,8888,9000,9080,9090,9100,9197,9295,9999,10000,22000,27017,\
32400,34567,37777,47984,47989,49152,55000,62078";

/// Ports that tell whether a device exists. Most devices answer on one of them, even
/// if only to refuse.
const ROUTED_PORTS: &str = "22,23,80,135,139,443,445,554,3389,5060,8080,9100,62078";

/// Goes up when a scan starts to check more, so that audits from before are not
/// compared on things they never looked at. Version 0.2.0 saved nothing, which reads as 0.
pub const COVERAGE: u8 = 1;
const PORTS_SINCE_1: [u16; 5] = [1433, 2375, 3493, 6379, 27017];
const SCRIPTS_SINCE_1: [&str; 3] = ["sslv2", "sshv1", "smb2-security-mode"];

/// Is this one of the ports that every scan with this coverage checks?
pub fn is_usual_port(number: u16, coverage: u8) -> bool {
    if coverage < 1 && PORTS_SINCE_1.contains(&number) {
        return false;
    }
    PORTS.split(',').any(|part| match part.split_once('-') {
        Some((from, to)) => {
            from.parse().is_ok_and(|from| number >= from) && to.parse().is_ok_and(|to| number <= to)
        }
        None => part.parse() == Ok(number),
    })
}

/// Does every scan with this coverage run this script, and not only a deeper one?
pub fn is_usual_script(id: &str, coverage: u8) -> bool {
    !(coverage < 1 && SCRIPTS_SINCE_1.contains(&id)) && SCRIPTS.split(',').any(|s| s == id)
}

/// Scripts read what a service tells every visitor. None of them tries to log in,
/// not even anonymously; keep it that way when adding one.
const SCRIPTS: &str = "http-title,ssl-cert,sslv2,sshv1,smb-protocols,smb2-security-mode,rdp-ntlm-info,\
vnc-info";
const DEEP_SCRIPTS: &str = "http-title,ssl-cert,smb-protocols,rdp-ntlm-info,vnc-info,nbstat,ssh-hostkey,sshv1,\
ssl-date,sslv2,tls-alpn,http-generator,mysql-info,rtsp-methods,hnap-info,afp-serverinfo,\
imap-capabilities,pop3-capabilities,smtp-commands,smb2-security-mode,smb2-time";

#[derive(Clone)]
pub struct Nmap {
    dir: PathBuf,
    /// Nmap can send raw packets: Npcap is installed, or the app runs as root.
    pub raw: bool,
    vendors: std::sync::Arc<HashMap<String, String>>,
}

impl Nmap {
    /// Unpacks Nmap into the user's own data folder and checks that it starts.
    pub fn prepare() -> Result<Self, String> {
        // A scan and the watcher may both be the first.
        static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
        let _guard = ONE_AT_A_TIME.lock();
        let dir = os::data_dir().join(format!("nmap-{VERSION}"));
        unpack(&dir).map_err(|e| format!("Could not unpack Nmap to {}: {e}", dir.display()))?;

        let vendors = std::fs::read(dir.join("nmap-mac-prefixes"))
            .map(|bytes| parse_vendors(&String::from_utf8_lossy(&bytes)))
            .unwrap_or_default();
        let mut nmap = Self { dir, raw: false, vendors: vendors.into() };
        let never = AtomicBool::new(false);
        nmap.run(&["--version"], &never, Duration::from_secs(20))
            .map_err(|e| format!("The bundled Nmap could not start ({e}). {}", os::NMAP_HINT))?;
        nmap.raw =
            nmap.run(&["--iflist"], &never, Duration::from_secs(20)).is_ok_and(|out| os::can_capture(&out));
        Ok(nmap)
    }

    pub fn vendor(&self, mac: &Mac) -> Option<&str> {
        lookup_vendor(&self.vendors, mac)
    }

    /// Finds the addresses that answer, with their MAC and DNS name when known.
    pub fn discover(
        &self,
        network: &Network,
        cancel: &AtomicBool,
    ) -> Result<HashMap<Ipv4Addr, Evidence>, String> {
        let args = discover_args(network, self.raw);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        parse(&self.run(&args, cancel, Duration::from_secs(120))?)
    }

    /// Identifies the services on one device.
    pub fn identify(&self, ip: Ipv4Addr, cancel: &AtomicBool) -> Result<Evidence, String> {
        let ip_text = ip.to_string();
        let args = [
            "--unprivileged",
            "-sT",
            "-Pn",
            "-n",
            "-T4",
            "-sV",
            "--version-light",
            "--max-retries",
            "1",
            "--max-rtt-timeout",
            "700ms",
            "--host-timeout",
            "100s",
            "--script-timeout",
            "15s",
            "--script",
            SCRIPTS,
            "-p",
            PORTS,
            "-oX",
            "-",
            &ip_text,
        ];
        self.single(ip, &args, cancel, Duration::from_secs(120))
    }

    /// A slower look at the 1000 most common ports with more identification scripts.
    pub fn deep_scan(&self, ip: Ipv4Addr, cancel: &AtomicBool) -> Result<Evidence, String> {
        let ip_text = ip.to_string();
        let mut args = vec![
            "-sT",
            "-Pn",
            "-n",
            "-T4",
            "-sV",
            "--max-retries",
            "2",
            "--host-timeout",
            "280s",
            "--script-timeout",
            "30s",
            "--script",
            DEEP_SCRIPTS,
            "--top-ports",
            "1000",
        ];
        // OS fingerprinting needs raw packets.
        args.push(if self.raw { "-O" } else { "--unprivileged" });
        args.extend(["-oX", "-", &ip_text]);
        self.single(ip, &args, cancel, Duration::from_secs(300))
    }

    fn single(
        &self,
        ip: Ipv4Addr,
        args: &[&str],
        cancel: &AtomicBool,
        limit: Duration,
    ) -> Result<Evidence, String> {
        parse(&self.run(args, cancel, limit)?)?
            .remove(&ip)
            .ok_or_else(|| "Nmap returned no result for this device".to_owned())
    }

    fn run(&self, args: &[&str], cancel: &AtomicBool, limit: Duration) -> Result<String, String> {
        let mut child = os::background(&self.dir.join(os::NMAP_FILE))
            .args(args)
            .current_dir(&self.dir)
            .env("NMAPDIR", &self.dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        os::tie_to_app(&child);

        // Both pipes are drained on their own threads so Nmap can never block on them.
        let mut stdout = child.stdout.take().ok_or("no output pipe")?;
        let mut stderr = child.stderr.take().ok_or("no error pipe")?;
        let out = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stdout.read_to_end(&mut bytes);
            bytes
        });
        let err = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stderr.read_to_end(&mut bytes);
            bytes
        });

        let started = std::time::Instant::now();
        let status = loop {
            match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) => break status,
                None if cancel.load(Ordering::Relaxed) || started.elapsed() > limit => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let stopped = cancel.load(Ordering::Relaxed);
                    return Err(if stopped { "stopped" } else { "took too long" }.into());
                }
                None => std::thread::sleep(Duration::from_millis(40)),
            }
        };
        let out = String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned();
        if status.success() {
            return Ok(out);
        }
        let err = String::from_utf8_lossy(&err.join().unwrap_or_default()).into_owned();
        let lines: Vec<&str> = err.lines().map(str::trim).filter(|l| !l.is_empty()).take(2).collect();
        Err(match lines.is_empty() {
            true => format!("exit code {:#x}", status.code().unwrap_or(-1)),
            false => lines.join(" ").chars().take(240).collect(),
        })
    }
}

fn discover_args(network: &Network, raw: bool) -> Vec<String> {
    let mut args: Vec<String> =
        ["-sn", "-T4", "--max-retries", "2", "-oX", "-"].into_iter().map(str::to_owned).collect();
    // Left alone, Nmap asks the name servers of this PC, which are often on the internet.
    let dns = network.local_dns();
    if dns.is_empty() {
        args.push("-n".into());
    } else {
        let list: Vec<String> = dns.iter().map(ToString::to_string).collect();
        args.extend(["--dns-servers".into(), list.join(",")]);
    }
    if !raw {
        args.push("--unprivileged".into());
    }
    if network.routed {
        // Nothing but answers to these can show a device behind a router. Without a rate,
        // waiting for unused addresses takes longer than the whole scan is allowed to.
        args.push(format!("-PS{ROUTED_PORTS}"));
        args.extend(["--min-rate", "500", "--max-rtt-timeout", "700ms"].map(str::to_owned));
        if raw {
            args.push("-PE".into());
        }
    }
    args.push(network.cidr());
    args
}

/// Makes the folder match the bundle: writes files that are missing or differ, and
/// removes scripts and script data that an earlier version of the app left there.
fn unpack(dir: &Path) -> std::io::Result<()> {
    let mut expected = HashSet::new();
    let mut archive = zip::ZipArchive::new(Cursor::new(BUNDLE)).map_err(std::io::Error::other)?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(std::io::Error::other)?;
        let Some(name) = entry.enclosed_name() else { continue };
        let path = dir.join(name);
        expected.insert(path.clone());
        if entry.is_dir() {
            std::fs::create_dir_all(&path)?;
            continue;
        }
        let mut wanted = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut wanted)?;
        if std::fs::read(&path).is_ok_and(|current| current == wanted) {
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, wanted)?;
    }
    os::make_executable(&dir.join(os::NMAP_FILE))?;
    for folder in ["scripts", "nselib"] {
        prune(&dir.join(folder), &expected)?;
    }
    Ok(())
}

fn prune(folder: &Path, expected: &HashSet<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        // The type of the entry itself, so links are never followed.
        if entry.file_type()?.is_dir() {
            prune(&entry.path(), expected)?;
        } else if !expected.contains(&entry.path()) {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn parse_vendors(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once(' '))
        .map(|(prefix, name)| (prefix.to_ascii_uppercase(), name.trim().to_owned()))
        .collect()
}

fn lookup_vendor<'a>(vendors: &'a HashMap<String, String>, mac: &Mac) -> Option<&'a str> {
    let hex: String = mac.iter().map(|b| format!("{b:02X}")).collect();
    // Newer assignments are longer than the classic 24 bits; the longest wins.
    [9, 7, 6].iter().find_map(|&n| vendors.get(&hex[..n])).map(String::as_str)
}

fn parse(xml: &str) -> Result<HashMap<Ipv4Addr, Evidence>, String> {
    let options = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(xml, options)
        .map_err(|e| format!("Unreadable Nmap output: {e}"))?;
    let mut hosts = HashMap::new();
    for host in doc.descendants().filter(|n| n.has_tag_name("host")) {
        let up = host
            .children()
            .find(|n| n.has_tag_name("status"))
            .is_some_and(|s| s.attribute("state") == Some("up"));
        if !up {
            continue;
        }
        let mut ip = None;
        let unfinished = host.attribute("timedout") == Some("true");
        let mut evidence = Evidence { unfinished, ..Default::default() };
        for address in host.children().filter(|n| n.has_tag_name("address")) {
            let value = address.attribute("addr").unwrap_or_default();
            match address.attribute("addrtype") {
                Some("ipv4") => ip = value.parse::<Ipv4Addr>().ok(),
                Some("mac") => evidence.mac = parse_mac(value),
                _ => {}
            }
        }
        let Some(ip) = ip else { continue };
        for node in host.descendants() {
            match node.tag_name().name() {
                "hostname" if evidence.dns_name.is_empty() => {
                    evidence.dns_name = node.attribute("name").unwrap_or_default().to_owned();
                }
                "port" => evidence.ports.extend(parse_port(node)),
                "osmatch" if evidence.os_guess.is_empty() => {
                    let name = node.attribute("name").unwrap_or_default();
                    let accuracy = node.attribute("accuracy").unwrap_or("?");
                    evidence.os_guess = format!("{name} ({accuracy}% match)");
                }
                _ => {}
            }
        }
        for node in host.children().filter(|n| n.has_tag_name("hostscript")) {
            evidence.host_scripts.extend(scripts(node));
        }
        hosts.insert(ip, evidence);
    }
    Ok(hosts)
}

fn parse_mac(text: &str) -> Option<Mac> {
    let bytes: Vec<u8> = text.split(':').map(|b| u8::from_str_radix(b, 16)).collect::<Result<_, _>>().ok()?;
    bytes.try_into().ok()
}

fn parse_port(node: roxmltree::Node) -> Option<Port> {
    let child = |name: &str| node.children().find(|n| n.has_tag_name(name));
    if child("state")?.attribute("state") != Some("open") {
        return None;
    }
    let mut port = Port {
        number: node.attribute("portid")?.parse().ok()?,
        scripts: scripts(node),
        ..Default::default()
    };
    if let Some(service) = child("service") {
        let text = |name: &str| service.attribute(name).unwrap_or_default().to_owned();
        port.service = text("name");
        port.product = text("product");
        port.version = text("version");
        port.os_type = text("ostype");
        port.confirmed = service.attribute("method") == Some("probed");
        port.tls = service.attribute("tunnel") == Some("ssl");
    }
    Some(port)
}

fn scripts(node: roxmltree::Node) -> Vec<(String, String)> {
    node.children()
        .filter(|n| n.has_tag_name("script"))
        .filter_map(|n| Some((n.attribute("id")?.to_owned(), n.attribute("output")?.trim().to_owned())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_the_usual_ports() {
        assert!([21, 22, 23, 80, 8001, 62078].into_iter().all(|p| is_usual_port(p, 0)));
        assert!(![20, 24, 1234, 8003].into_iter().any(|p| is_usual_port(p, COVERAGE)));
        assert!(is_usual_port(1433, 1) && !is_usual_port(1433, 0));
        assert!(
            is_usual_script("sslv2", 1) && !is_usual_script("sslv2", 0) && is_usual_script("ssl-cert", 0)
        );
    }

    #[test]
    fn names_are_never_looked_up_on_the_internet() {
        let mut network = Network {
            adapter: String::new(),
            ip: [10, 0, 0, 7].into(),
            prefix: 24,
            gateway: None,
            dns: vec![[8, 8, 8, 8].into()],
            routed: false,
        };
        let args = discover_args(&network, false);
        assert!(args.contains(&"-n".to_owned()) && !args.contains(&"--dns-servers".to_owned()));
        network.dns.push([10, 0, 0, 1].into());
        let args = discover_args(&network, false);
        let at = args.iter().position(|a| a == "--dns-servers").unwrap();
        assert_eq!(args[at + 1], "10.0.0.1");
        assert!(!args.contains(&"-n".to_owned()));
        assert!(!args.iter().any(|a| a.starts_with("-PS")));
        network.routed = true;
        let args = discover_args(&network, false);
        assert!(args.iter().any(|a| a.starts_with("-PS")) && args.contains(&"--min-rate".to_owned()));
        assert_eq!(args.last().unwrap(), "10.0.0.0/24");
    }

    const SAMPLE: &str = r#"<?xml version="1.0"?><!DOCTYPE nmaprun>
<nmaprun><host><status state="up"/>
<address addr="192.0.2.10" addrtype="ipv4"/>
<address addr="00:00:5E:00:53:0A" addrtype="mac" vendor="Example"/>
<hostnames><hostname name="printer.lan" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="Example httpd" version="2.0" tunnel="ssl"/>
<script id="http-title" output="Hello&#xa;"/></port>
<port protocol="tcp" portid="81"><state state="closed"/></port>
</ports><hostscript><script id="smb-protocols" output="3.1.1"/></hostscript></host>
<host><status state="down"/><address addr="192.0.2.11" addrtype="ipv4"/></host></nmaprun>"#;

    #[test]
    fn reads_hosts_ports_and_scripts() {
        let hosts = parse(SAMPLE).unwrap();
        assert_eq!(hosts.len(), 1);
        let e = &hosts[&Ipv4Addr::new(192, 0, 2, 10)];
        assert_eq!(e.mac, Some([0, 0, 0x5E, 0, 0x53, 0x0A]));
        assert_eq!(e.dns_name, "printer.lan");
        assert_eq!(e.ports.len(), 1);
        assert_eq!(e.ports[0].describe(), "Example httpd 2.0");
        assert!(e.ports[0].tls);
        assert_eq!(e.ports[0].script("http-title"), Some("Hello"));
        assert_eq!(e.host_scripts[0].0, "smb-protocols");
    }

    #[test]
    fn longest_vendor_prefix_wins() {
        let vendors = parse_vendors("# comment\n00005E Broad\n00005E0053 Ignored\n00005E005 Narrow\n");
        assert_eq!(lookup_vendor(&vendors, &[0, 0, 0x5E, 0, 0x53, 1]), Some("Narrow"));
        assert_eq!(lookup_vendor(&vendors, &[0, 0, 0x5E, 0xFF, 0, 1]), Some("Broad"));
        assert_eq!(lookup_vendor(&vendors, &[1, 2, 3, 4, 5, 6]), None);
    }

    #[test]
    fn bundle_has_nmap_but_not_npcap() {
        let archive = zip::ZipArchive::new(Cursor::new(BUNDLE)).unwrap();
        let names: Vec<String> = archive.file_names().map(str::to_lowercase).collect();
        assert!(names.iter().any(|n| n == os::NMAP_FILE));
        assert!(names.iter().any(|n| n == "license"));
        assert!(!names.iter().any(|n| n.contains("npcap") && !n.contains("license")));
    }

    #[test]
    fn unpacking_removes_scripts_from_earlier_versions() {
        let dir = std::env::temp_dir().join(format!("netlantern-test-{}", std::process::id()));
        unpack(&dir).unwrap();
        let old = [dir.join("scripts/ftp-anon.nse"), dir.join("nselib/data/passwords.lst")];
        for file in &old {
            std::fs::write(file, "old").unwrap();
        }
        unpack(&dir).unwrap();
        let removed = old.iter().all(|f| !f.exists());
        let kept = dir.join("scripts/http-title.nse").exists() && dir.join("nselib/http.lua").exists();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(removed && kept);
    }

    #[test]
    fn bundle_has_exactly_the_scripts_that_are_used() {
        let archive = zip::ZipArchive::new(Cursor::new(BUNDLE)).unwrap();
        let mut bundled: Vec<&str> =
            archive.file_names().filter_map(|n| n.strip_prefix("scripts/")?.strip_suffix(".nse")).collect();
        let mut used: Vec<&str> = DEEP_SCRIPTS.split(',').collect();
        bundled.sort_unstable();
        used.sort_unstable();
        assert_eq!(bundled, used);
        assert!(SCRIPTS.split(',').all(|s| used.contains(&s)));
        // No word lists for guessing names or passwords either.
        assert!(!archive.file_names().any(|n| n.ends_with(".lst")));
    }
}
