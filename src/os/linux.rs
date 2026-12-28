//! Linux: encryption, a private clipboard, network adapters and starting programs.

use crate::model::Mac;
use crate::net::Network;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use secret_service::EncryptionType;
use secret_service::blocking::{Collection, SecretService};
use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub const ACCOUNT: &str = "user account";
pub const SECRET_COPIED: &str = "Password copied. Clipboard managers are asked not to keep it.";
pub const NMAP_FILE: &str = "nmap";
pub const NMAP_HINT: &str = "Check that your home folder allows programs to run.";
pub const WINDOW_HINT: &str = "Check that Mesa or the driver of your graphics card is installed.";

/// System libraries that the window loads once the app runs, with the Debian
/// package of each. Without them the window code stops with an error that does
/// not name them.
const WAYLAND_LIBRARIES: &[(&str, &str)] = &[
    ("libwayland-client.so.0", "libwayland-client0"),
    ("libwayland-egl.so.1", "libwayland-egl1"),
    ("libxkbcommon.so.0", "libxkbcommon0"),
    ("libEGL.so.1", "libegl1"),
];
const X11_LIBRARIES: &[(&str, &str)] = &[
    ("libX11.so.6", "libx11-6"),
    ("libX11-xcb.so.1", "libx11-xcb1"),
    ("libXcursor.so.1", "libxcursor1"),
    ("libXi.so.6", "libxi6"),
    ("libxkbcommon.so.0", "libxkbcommon0"),
    ("libxkbcommon-x11.so.0", "libxkbcommon-x11-0"),
];

/// Can a window open here? If not, says what to do about it.
pub fn check_desktop() -> Result<(), String> {
    let set = |name| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    // The window code prefers Wayland in the same way.
    let libraries = if set("WAYLAND_DISPLAY") || set("WAYLAND_SOCKET") {
        WAYLAND_LIBRARIES
    } else if set("DISPLAY") {
        X11_LIBRARIES
    } else {
        return Err("NetLantern needs a desktop. Start it from a graphical session.".into());
    };
    missing_libraries(libraries, can_load)
}

fn missing_libraries(libraries: &[(&str, &str)], can_load: impl Fn(&str) -> bool) -> Result<(), String> {
    let (names, packages): (Vec<_>, Vec<_>) =
        libraries.iter().copied().filter(|(name, _)| !can_load(name)).unzip();
    if names.is_empty() {
        return Ok(());
    }
    Err(format!(
        "NetLantern cannot open its window, because these system libraries are missing:\n  {}\n\n\
        On Debian, Ubuntu and Kali, install them with:\n  sudo apt update && sudo apt install {}\n\n\
        On other systems, install the packages that contain them.",
        names.join("\n  "),
        packages.join(" ")
    ))
}

/// Tries the name without a version too, as the window code does.
fn can_load(library: &str) -> bool {
    let plain = library.split_inclusive(".so").next().unwrap_or(library);
    [library, plain].into_iter().any(|name| {
        let Ok(name) = CString::new(name) else { return false };
        // SAFETY: the name is a valid C string. The library stays loaded, because
        // the window needs it next.
        !unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) }.is_null()
    })
}

/// Where unpacked files and audits go.
pub fn data_dir() -> PathBuf {
    let home = |rest: &str| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(rest));
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| home(".local/share"))
        .unwrap_or_else(std::env::temp_dir)
        .join("netlantern")
}

pub fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_owned()
}

pub fn make_executable(file: &Path) -> std::io::Result<()> {
    set_mode(file, 0o755)
}

/// Closes a folder to other users.
pub fn make_private(folder: &Path) -> std::io::Result<()> {
    set_mode(folder, 0o700)
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// A program that ends together with this app, so a crash or a closed window never
/// leaves Nmap running in the background.
pub fn background(program: &Path) -> Command {
    let mut command = Command::new(program);
    // Linux sends the signal when the thread that started the program ends. That
    // thread always waits for the program, so it only ends early with the app.
    unsafe {
        command.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    command
}

/// `background` has already done this.
pub fn tie_to_app(_: &Child) {}

/// Raw packets need root.
pub fn can_capture(_: &str) -> bool {
    unsafe { libc::geteuid() == 0 }
}

// ---- Encryption ----

const MAGIC: &[u8] = b"NLA1";
const NONCE: usize = 24;
const KEY_NAME: (&str, &str) = ("application", "netlantern-audits");

/// Encrypts with a key that is kept in the user's keyring (GNOME Keyring, KWallet
/// or another one that offers the Secret Service).
pub fn encrypt(data: &[u8]) -> Result<Vec<u8>, String> {
    seal(&audit_key(true)?, data)
}

pub fn decrypt(data: &[u8]) -> Result<Vec<u8>, String> {
    unseal(&audit_key(false)?, data)
}

fn seal(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; NONCE];
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let payload = Payload { msg: data, aad: MAGIC };
    let sealed = XChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(&XNonce::from(nonce), payload)
        .map_err(|_| "could not encrypt")?;
    Ok([MAGIC, &nonce, &sealed].concat())
}

fn unseal(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, String> {
    let rest = data.strip_prefix(MAGIC).ok_or("not an audit from this system")?;
    let (nonce, sealed) = rest.split_first_chunk::<NONCE>().ok_or("damaged file")?;
    let payload = Payload { msg: sealed, aad: MAGIC };
    XChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&XNonce::from(*nonce), payload)
        .map_err(|_| "damaged file, or its key is no longer in the keyring".into())
}

/// The key stays in memory after the first use, so the keyring is asked only once.
fn audit_key(create: bool) -> Result<[u8; 32], String> {
    static KEY: Mutex<Option<[u8; 32]>> = Mutex::new(None);
    let mut known = KEY.lock().unwrap();
    if let Some(key) = *known {
        return Ok(key);
    }
    let key = keyring_key(create)?;
    *known = Some(key);
    Ok(key)
}

#[cfg(not(test))]
fn keyring_key(create: bool) -> Result<[u8; 32], String> {
    from_keyring(create)
}

/// Tests must not touch the user's keyring, and there is none on a build server.
#[cfg(test)]
fn keyring_key(_: bool) -> Result<[u8; 32], String> {
    Ok([7; 32])
}

#[cfg_attr(test, expect(dead_code))]
fn from_keyring(create: bool) -> Result<[u8; 32], String> {
    let service = SecretService::connect(EncryptionType::Dh).map_err(|e| {
        format!("no password keyring was found. Install and unlock GNOME Keyring or KWallet ({e})")
    })?;
    let locked = |e| format!("the password keyring could not be opened ({e})");
    if let Some(key) = find_key(&service).map_err(locked)? {
        return Ok(key);
    }
    if !create {
        return Err("its key is not in the keyring".into());
    }
    let collection = default_collection(&service).map_err(locked)?;
    collection.unlock().map_err(locked)?;
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| e.to_string())?;
    let label = "NetLantern audits";
    collection
        .create_item(label, HashMap::from([KEY_NAME]), &key, false, "application/octet-stream")
        .map_err(locked)?;
    // Read it back: audits must never depend on a key that was not kept.
    find_key(&service).map_err(locked)?.ok_or_else(|| "the keyring did not keep the key".into())
}

fn default_collection<'a>(service: &'a SecretService) -> Result<Collection<'a>, secret_service::Error> {
    service.get_default_collection().or_else(|_| service.create_collection("Default", "default"))
}

fn find_key(service: &SecretService) -> Result<Option<[u8; 32]>, secret_service::Error> {
    let found = service.search_items(HashMap::from([KEY_NAME]))?;
    for item in found.unlocked.iter().chain(&found.locked) {
        item.unlock()?;
        if let Ok(key) = item.get_secret()?.as_slice().try_into() {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

// ---- Clipboard and time ----

/// Copies text and asks clipboard managers not to put it in their history.
pub fn copy_secret(text: &str) -> Result<(), String> {
    use arboard::SetExtLinux;
    // On Linux the text is gone once its owner is dropped, so keep the owner.
    static CLIPBOARD: Mutex<Option<arboard::Clipboard>> = Mutex::new(None);
    let mut owner = CLIPBOARD.lock().unwrap();
    if owner.is_none() {
        *owner = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
    }
    let clipboard = owner.as_mut().ok_or("no clipboard")?;
    clipboard.set().exclude_from_history().text(text).map_err(|e| e.to_string())
}

/// Formats seconds since 1970 as local time, such as `2030-01-31 14:05`.
pub fn local_time(seconds: u64) -> String {
    let Ok(time) = libc::time_t::try_from(seconds) else { return String::new() };
    let t = unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&time, &mut t).is_null() {
            return String::new();
        }
        t
    };
    let (year, month) = (t.tm_year + 1900, t.tm_mon + 1);
    format!("{year:04}-{month:02}-{:02} {:02}:{:02}", t.tm_mday, t.tm_hour, t.tm_min)
}

// ---- Starting programs ----

/// Without `notify-send` the alert is only in the window.
pub fn notify(title: &str, text: &str) {
    // The text has names from the network, and some desktops read it as markup.
    let text = text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let started = background(Path::new("notify-send"))
        .args(["--app-name=NetLantern", "--", title, &text])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = started;
}

pub fn open_url(url: &str) -> Result<(), String> {
    start(&[("xdg-open", &[url])], "Install xdg-utils to open links.")
}

pub fn remote_desktop(ip: Ipv4Addr) -> Result<(), String> {
    let url = &*format!("rdp://{ip}");
    let programs: &[(&str, &[&str])] =
        &[("remmina", &["-c", url]), ("krdc", &[url]), ("gnome-connections", &[url])];
    start(programs, "Install Remmina, KRDC or GNOME Connections to use Remote Desktop.")
}

pub fn open_share(ip: Ipv4Addr) -> Result<(), String> {
    start(&[("xdg-open", &[&format!("smb://{ip}/")])], "Install xdg-utils to open shared folders.")
}

pub fn printer_settings() -> Result<(), String> {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    let gnome: (&str, &[&str]) = ("gnome-control-center", &["printers"]);
    let kde: (&str, &[&str]) = ("systemsettings", &["kcm_printer_manager"]);
    let common: (&str, &[&str]) = ("system-config-printer", &[]);
    let programs = if desktop.contains("GNOME") {
        [gnome, common, kde]
    } else if desktop.contains("KDE") {
        [kde, common, gnome]
    } else {
        [common, gnome, kde]
    };
    start(&programs, "Open the printer settings of your desktop to add it.")
}

/// Not offered on Linux, because there is no common way to open it.
pub fn cast_settings() -> Result<(), String> {
    Err("not available on Linux".into())
}

pub fn ssh(ip: Ipv4Addr) -> Result<(), String> {
    // The user name is typed in the terminal and stays one argument, so it cannot
    // start other commands.
    const SCRIPT: &str = r#"printf 'User name on %s: ' "$1"; read -r user; ssh -l "$user" "$1"
printf '\nPress Enter to close. '; read -r _"#;
    let ip = &*ip.to_string();
    let after = |first: &'static str| [first, "sh", "-c", SCRIPT, "netlantern", ip];
    let (dash_e, dashes, dash_x) = (after("-e"), after("--"), after("-x"));
    let chosen = std::env::var("TERMINAL").unwrap_or_default();
    let programs: &[(&str, &[&str])] = &[
        (&chosen, &dash_e),
        ("ptyxis", &dashes),
        ("gnome-terminal", &dashes),
        ("kgx", &dashes),
        ("konsole", &dash_e),
        ("xfce4-terminal", &dash_x),
        ("mate-terminal", &dash_x),
        ("kitty", &dashes[1..]),
        ("alacritty", &dash_e),
        ("foot", &dashes[1..]),
        ("x-terminal-emulator", &dash_e),
        ("xterm", &dash_e),
    ];
    start(programs, "No terminal program was found.")
}

/// Starts the first of these programs that is installed.
fn start(programs: &[(&str, &[&str])], none: &str) -> Result<(), String> {
    for (program, arguments) in programs.iter().filter(|(p, _)| !p.is_empty()) {
        let result = Command::new(program)
            .args(*arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn();
        match result {
            Ok(mut child) => {
                // Someone has to wait for it, or it stays behind as a zombie.
                std::thread::spawn(move || child.wait());
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(none.into())
}

// ---- Network ----

/// Connected IPv4 networks; the ones that lead to the internet come first.
pub fn networks() -> Vec<Network> {
    let routes = std::fs::read_to_string("/proc/net/route").map(|t| parse_routes(&t)).unwrap_or_default();
    let dns = name_servers();
    let mut found: Vec<(u32, Network)> = Vec::new();
    unsafe {
        let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut list) != 0 {
            return Vec::new();
        }
        let mut next = list;
        while let Some(a) = next.as_ref() {
            next = a.ifa_next;
            let up = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
            if a.ifa_flags & up != up || a.ifa_flags & libc::IFF_LOOPBACK as u32 != 0 {
                continue;
            }
            let (Some(ip), Some(mask)) = (ipv4(a.ifa_addr), ipv4(a.ifa_netmask)) else { continue };
            let prefix = u32::from(mask).leading_ones() as u8;
            if ip.is_link_local() || !ip.is_private() || prefix >= 31 {
                continue;
            }
            let adapter = CStr::from_ptr(a.ifa_name).to_string_lossy().into_owned();
            let (metric, gateway) = routes.get(&adapter).map_or((u32::MAX, None), |r| (r.0, Some(r.1)));
            found.push((metric, Network { adapter, ip, prefix, gateway, dns: dns.clone(), routed: false }));
        }
        libc::freeifaddrs(list);
    }
    found.sort_by_key(|(metric, n)| (n.gateway.is_none(), *metric));
    found.into_iter().map(|(_, n)| n).collect()
}

/// The name servers of this system. systemd-resolved puts itself in the usual file
/// and lists the servers that it asks in another one.
fn name_servers() -> Vec<Ipv4Addr> {
    let read = |file| std::fs::read_to_string(file).map(|t| parse_name_servers(&t)).unwrap_or_default();
    let servers = read("/etc/resolv.conf");
    if servers.iter().any(Ipv4Addr::is_loopback) { read("/run/systemd/resolve/resolv.conf") } else { servers }
}

fn parse_name_servers(text: &str) -> Vec<Ipv4Addr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|l| l.split_whitespace().next()?.parse().ok())
        .collect()
}

unsafe fn ipv4(address: *const libc::sockaddr) -> Option<Ipv4Addr> {
    unsafe {
        if address.is_null() || i32::from((*address).sa_family) != libc::AF_INET {
            return None;
        }
        let v4 = address as *const libc::sockaddr_in;
        Some(Ipv4Addr::from(u32::from_be((*v4).sin_addr.s_addr)))
    }
}

/// The best default route of each adapter, as metric and gateway.
fn parse_routes(table: &str) -> HashMap<String, (u32, Ipv4Addr)> {
    let mut routes: HashMap<String, (u32, Ipv4Addr)> = HashMap::new();
    for line in table.lines().skip(1) {
        let columns: Vec<&str> = line.split_whitespace().collect();
        let [adapter, "00000000", gateway, _, _, _, metric, "00000000", ..] = columns[..] else { continue };
        let (Ok(gateway), Ok(metric)) = (u32::from_str_radix(gateway, 16), metric.parse()) else { continue };
        if gateway == 0 {
            continue;
        }
        // The kernel prints the address as it lies in memory.
        let route = (metric, Ipv4Addr::from(gateway.to_ne_bytes()));
        routes.entry(adapter.to_owned()).and_modify(|r| *r = (*r).min(route)).or_insert(route);
    }
    routes
}

/// How many addresses are asked at once. The kernel remembers about a thousand.
const BATCH: usize = 256;
/// The kernel asks three times, one second apart.
const ANSWER_TIME: Duration = Duration::from_millis(3200);

/// Asks every address for its MAC. Needs no root: sending anything to an address
/// makes the kernel ask for its MAC first, and the answers are open to everyone.
/// It also finds devices whose firewall ignores everything else.
pub fn arp_sweep(source: Ipv4Addr, hosts: &[Ipv4Addr], cancel: &AtomicBool) -> BTreeMap<Ipv4Addr, Mac> {
    let mut found = BTreeMap::new();
    let adapter = networks().into_iter().find(|n| n.ip == source).map(|n| n.adapter).unwrap_or_default();
    let Ok(socket) = UdpSocket::bind((source, 0)) else { return found };
    for batch in hosts.chunks(BATCH) {
        for ip in batch {
            // Port 9 throws away everything it gets.
            let _ = socket.send_to(&[], (*ip, 9));
        }
        let started = Instant::now();
        while started.elapsed() < ANSWER_TIME && !cancel.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(200));
        }
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let table = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
        found.extend(parse_arp(&table, &adapter).into_iter().filter(|(ip, _)| batch.contains(ip)));
    }
    // This computer is not in its own table.
    if hosts.contains(&source)
        && let Ok(text) = std::fs::read_to_string(format!("/sys/class/net/{adapter}/address"))
        && let Some(mac) = parse_mac(text.trim())
    {
        found.insert(source, mac);
    }
    found
}

fn parse_arp(table: &str, adapter: &str) -> Vec<(Ipv4Addr, Mac)> {
    const COMPLETE: u32 = 2;
    let entry = |line: &str| {
        let columns: Vec<&str> = line.split_whitespace().collect();
        let [ip, _, flags, mac, _, device] = columns[..] else { return None };
        let flags = u32::from_str_radix(flags.strip_prefix("0x")?, 16).ok()?;
        (flags & COMPLETE != 0 && device == adapter).then_some((ip.parse().ok()?, parse_mac(mac)?))
    };
    table.lines().skip(1).filter_map(entry).collect()
}

fn parse_mac(text: &str) -> Option<Mac> {
    let bytes: Vec<u8> = text.split(':').map(|b| u8::from_str_radix(b, 16)).collect::<Result<_, _>>().ok()?;
    bytes.try_into().ok().filter(|mac| *mac != [0; 6])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_missing_libraries_and_their_packages() {
        assert_eq!(missing_libraries(WAYLAND_LIBRARIES, |_| true), Ok(()));
        let message = missing_libraries(WAYLAND_LIBRARIES, |l| l != "libEGL.so.1").unwrap_err();
        assert!(message.contains("missing:\n  libEGL.so.1\n\n"), "{message}");
        assert!(message.contains("sudo apt install libegl1\n"), "{message}");
    }

    #[test]
    fn finds_libraries_that_are_there() {
        assert!(can_load("libc.so.6"));
        assert!(!can_load("libnetlantern-missing.so.1"));
    }

    #[test]
    fn another_key_opens_nothing() {
        let sealed = seal(&[1; 32], b"secret").unwrap();
        assert_eq!(unseal(&[1; 32], &sealed).unwrap(), b"secret");
        assert!(unseal(&[2; 32], &sealed).is_err());
        assert!(unseal(&[1; 32], &sealed[..20]).is_err());
        assert_ne!(sealed, seal(&[1; 32], b"secret").unwrap());
    }

    #[test]
    fn reads_name_servers() {
        let text = "# made by a tool\nsearch lan\nnameserver 192.0.2.1\nnameserver ::1\n nameserver 198.51.100.7 # x\n";
        assert_eq!(parse_name_servers(text), [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 7)]);
    }

    #[test]
    fn reads_the_default_route_with_the_lowest_metric() {
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
            eth0\t00000000\t010200C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            eth0\t00000000\t020200C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            eth0\t000200C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        let routes = parse_routes(table);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes["eth0"], (100, Ipv4Addr::new(192, 0, 2, 2)));
    }

    #[test]
    fn only_answered_addresses_of_the_adapter_count() {
        let table = "IP address       HW type     Flags       HW address            Mask     Device\n\
            192.0.2.1        0x1         0x2         00:00:5e:00:53:01     *        eth0\n\
            192.0.2.2        0x1         0x0         00:00:00:00:00:00     *        eth0\n\
            192.0.2.3        0x1         0x2         00:00:5e:00:53:03     *        wlan0\n";
        let expected = [(Ipv4Addr::new(192, 0, 2, 1), [0, 0, 0x5E, 0, 0x53, 1])];
        assert_eq!(parse_arp(table, "eth0"), expected);
    }

    #[test]
    fn programs_that_are_missing_are_reported() {
        let error = start(&[("", &[]), ("netlantern-no-such-program", &[])], "Install it.");
        assert_eq!(error, Err("Install it.".into()));
    }
}
