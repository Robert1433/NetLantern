//! Windows: encryption, a private clipboard, network adapters and starting programs.

use crate::model::Mac;
use crate::net::Network;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::{FILETIME, GlobalFree, LocalFree, SYSTEMTIME};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH, SendARP,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN, SOCKET_ADDRESS};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
    ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, DispatchMessageW, LoadIconW, MSG, PM_REMOVE, PeekMessageW, SW_SHOWNORMAL,
};

const IF_TYPE_LOOPBACK: u32 = 24;
const OPER_STATUS_UP: i32 = 1;

const CREATE_NEW_CONSOLE: u32 = 0x10;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const ACCOUNT: &str = "Windows account";
pub const SECRET_COPIED: &str = "Password copied. It stays out of the clipboard history.";
pub const NMAP_FILE: &str = "nmap.exe";
pub const NMAP_HINT: &str =
    "It needs the Microsoft Visual C++ Redistributable (x86), which most PCs already have.";

pub const WINDOW_HINT: &str = "Update your graphics driver, then try again.";

/// Windows always has what a window needs.
pub fn check_desktop() -> Result<(), String> {
    Ok(())
}

/// Where unpacked files and audits go.
pub fn data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA").map_or_else(std::env::temp_dir, PathBuf::from).join("NetLantern")
}

pub fn host_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// Files need no extra permission to be started or kept private here: the user's
/// app data folder is closed to other users.
pub fn make_executable(_: &Path) -> std::io::Result<()> {
    Ok(())
}

pub fn make_private(_: &Path) -> std::io::Result<()> {
    Ok(())
}

/// A program that runs in the background, without a console window.
pub fn background(program: &Path) -> Command {
    let mut command = Command::new(program);
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

/// `--iflist` prints a DEV/WINDEVICE table that maps to real capture devices
/// only when Npcap is present and usable by this user.
pub fn can_capture(iflist: &str) -> bool {
    iflist.contains("\\Device\\NPF_")
}

const CF_UNICODETEXT: u32 = 13;

/// Encrypts with a key that Windows ties to the signed-in user, so the result can
/// be read only by the same user on the same PC.
pub fn encrypt(data: &[u8]) -> Result<Vec<u8>, String> {
    crypt(data, true)
}

pub fn decrypt(data: &[u8]) -> Result<Vec<u8>, String> {
    crypt(data, false)
}

fn crypt(data: &[u8], encrypt: bool) -> Result<Vec<u8>, String> {
    let blob = |bytes: &[u8]| -> Result<CRYPT_INTEGER_BLOB, String> {
        let len = u32::try_from(bytes.len()).map_err(|_| "too much data")?;
        Ok(CRYPT_INTEGER_BLOB { cbData: len, pbData: bytes.as_ptr().cast_mut() })
    };
    // Keeps other programs from decrypting the file by accident. It is not a secret.
    let (input, purpose) = (blob(data)?, blob(b"NetLantern audit")?);
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let null = std::ptr::null();
    let flags = CRYPTPROTECT_UI_FORBIDDEN;
    unsafe {
        let ok = if encrypt {
            CryptProtectData(&input, null, &purpose, null.cast(), null.cast(), flags, &mut output)
        } else {
            let no_text = std::ptr::null_mut();
            CryptUnprotectData(&input, no_text, &purpose, null.cast(), null.cast(), flags, &mut output)
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let bytes = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        // The buffer may hold passwords, so clear it before giving it back.
        std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
        LocalFree(output.pbData.cast());
        Ok(bytes)
    }
}

/// Copies text and asks Windows to keep it out of the clipboard history and of the
/// clipboard that is synchronised between devices.
pub fn copy_secret(text: &str) -> Result<(), String> {
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let bytes = |units: &[u16]| units.iter().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>();
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("another program is using the clipboard".into());
        }
        EmptyClipboard();
        let mut result = Ok(());
        for (name, value) in [
            ("ExcludeClipboardContentFromMonitorProcessing", 1u32),
            ("CanIncludeInClipboardHistory", 0),
            ("CanUploadToCloudClipboard", 0),
        ] {
            let format = RegisterClipboardFormatW(wide(name).as_ptr());
            result = result.and(put(format, &value.to_le_bytes()));
        }
        // The text goes last, and only if the markers that protect it are in place.
        let result = result.and_then(|()| put(CF_UNICODETEXT, &bytes(&wide(text))));
        CloseClipboard();
        result
    }
}

unsafe fn put(format: u32, data: &[u8]) -> Result<(), String> {
    let failed = || Err(std::io::Error::last_os_error().to_string());
    unsafe {
        let memory = GlobalAlloc(GMEM_MOVEABLE, data.len());
        let target = if memory.is_null() { std::ptr::null_mut() } else { GlobalLock(memory) };
        if target.is_null() {
            return failed();
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), target.cast(), data.len());
        GlobalUnlock(memory);
        // Windows owns the memory once this succeeds.
        if SetClipboardData(format, memory).is_null() {
            let error = failed();
            GlobalFree(memory);
            return error;
        }
    }
    Ok(())
}

/// Formats seconds since 1970 as local time, such as `2030-01-31 14:05`.
pub fn local_time(seconds: u64) -> String {
    // Windows counts steps of 100 ns since 1601.
    let ticks = seconds.saturating_add(11_644_473_600).saturating_mul(10_000_000);
    let file_time = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    let ok = unsafe {
        let (mut utc, mut local): (SYSTEMTIME, SYSTEMTIME) = std::mem::zeroed();
        (FileTimeToSystemTime(&file_time, &mut utc) != 0
            && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0)
            .then_some(local)
    };
    ok.map_or_else(String::new, |t| {
        format!("{:04}-{:02}-{:02} {:02}:{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute)
    })
}

/// Puts the process in a job that Windows ends together with this app, so a
/// crash or a closed window never leaves Nmap running in the background.
pub fn tie_to_app(process: &Child) {
    static JOB: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let job = *JOB.get_or_init(|| unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of_val(&info) as u32,
        );
        job as usize
    });
    unsafe {
        AssignProcessToJobObject(job as HANDLE, process.as_raw_handle() as HANDLE);
    }
}

/// Shows a notification. Windows wants an icon next to the clock for it, which goes
/// away after a while.
pub fn notify(title: &str, text: &str) {
    const SECONDS: u64 = 20;
    fn fill<const N: usize>(text: &str) -> [u16; N] {
        let mut out = [0; N];
        // The last one stays zero. Half a character at the end is not shown.
        out.iter_mut().zip(text.encode_utf16().take(N - 1)).for_each(|(o, c)| *o = c);
        out
    }
    let (title, text) = (fill(title), fill(text));
    std::thread::spawn(move || unsafe {
        let class: Vec<u16> = "STATIC\0".encode_utf16().collect();
        let module = GetModuleHandleW(std::ptr::null());
        let window = CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            module,
            std::ptr::null(),
        );
        if window.is_null() {
            return;
        }
        let mut data: NOTIFYICONDATAW = std::mem::zeroed();
        data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        data.hWnd = window;
        data.uFlags = NIF_ICON | NIF_INFO | NIF_TIP;
        // The icon that the build puts in the program.
        data.hIcon = LoadIconW(module, std::ptr::without_provenance(1));
        data.szTip = fill("NetLantern");
        data.szInfoTitle = title;
        data.szInfo = text;
        data.dwInfoFlags = NIIF_WARNING;
        if Shell_NotifyIconW(NIM_ADD, &data) != 0 {
            let started = std::time::Instant::now();
            while started.elapsed().as_secs() < SECONDS {
                let mut message: MSG = std::mem::zeroed();
                while PeekMessageW(&mut message, window, 0, 0, PM_REMOVE) != 0 {
                    DispatchMessageW(&message);
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Shell_NotifyIconW(NIM_DELETE, &data);
        }
        DestroyWindow(window);
    });
}

pub fn open_url(url: &str) -> Result<(), String> {
    open(url, "")
}

pub fn remote_desktop(ip: Ipv4Addr) -> Result<(), String> {
    open("mstsc.exe", &format!("/v:{ip}"))
}

pub fn open_share(ip: Ipv4Addr) -> Result<(), String> {
    open(&format!(r"\\{ip}"), "")
}

pub fn printer_settings() -> Result<(), String> {
    open("ms-settings:printers", "")
}

pub fn cast_settings() -> Result<(), String> {
    open("ms-settings-connectabledevices:devicediscovery", "")
}

pub fn ssh(ip: Ipv4Addr) -> Result<(), String> {
    // The user name is typed in the terminal. It goes to ssh through a
    // variable that cmd expands late, so it cannot start other commands.
    let script = format!(
        "title SSH {ip}& set \"NL_USER=\"& set /p \"NL_USER=User name on {ip}: \"& \
         ssh -l \"!NL_USER!\" {ip}"
    );
    Command::new("cmd.exe")
        .raw_arg(format!("/V:ON /K {script}"))
        .creation_flags(CREATE_NEW_CONSOLE)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn open(target: &str, arguments: &str) -> Result<(), String> {
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (verb, file, args) = (wide("open"), wide(target), wide(arguments));
    let code = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            args.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } as usize;
    // ShellExecute reports success with any value above 32.
    if code > 32 { Ok(()) } else { Err(format!("Windows could not open {target} (error {code})")) }
}

unsafe fn from_wide(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let len = (0..).take_while(|&i| *ptr.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

unsafe fn ipv4(address: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
    unsafe {
        let sockaddr = address.lpSockaddr;
        if sockaddr.is_null() || (*sockaddr).sa_family != AF_INET {
            return None;
        }
        let v4 = sockaddr as *const SOCKADDR_IN;
        Some(Ipv4Addr::from(u32::from_be((*v4).sin_addr.S_un.S_addr)))
    }
}

/// Connected IPv4 networks; the ones that lead to the internet come first.
pub fn networks() -> Vec<Network> {
    let mut size = 32 * 1024u32;
    let mut buffer: Vec<u64> = Vec::new();
    let mut status = 111;
    // The needed size can grow between two calls, so try a few times.
    for _ in 0..4 {
        buffer.resize(size as usize / 8 + 1, 0);
        status = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                std::ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != 111 {
            break;
        }
    }
    let mut found: Vec<(u32, Network)> = Vec::new();
    if status != 0 {
        return Vec::new();
    }
    unsafe {
        let mut adapter = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !adapter.is_null() {
            let a = &*adapter;
            adapter = a.Next;
            if a.IfType == IF_TYPE_LOOPBACK || a.OperStatus != OPER_STATUS_UP {
                continue;
            }
            let mut gateway = None;
            let mut g = a.FirstGatewayAddress;
            while !g.is_null() && gateway.is_none() {
                gateway = ipv4(&(*g).Address);
                g = (*g).Next;
            }
            let mut dns = Vec::new();
            let mut d = a.FirstDnsServerAddress;
            while !d.is_null() {
                dns.extend(ipv4(&(*d).Address));
                d = (*d).Next;
            }
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                let prefix = (*u).OnLinkPrefixLength;
                if let Some(ip) = ipv4(&(*u).Address)
                    && !ip.is_link_local()
                    && ip.is_private()
                    && prefix < 31
                {
                    found.push((
                        a.Ipv4Metric,
                        Network {
                            adapter: from_wide(a.FriendlyName),
                            ip,
                            prefix,
                            gateway,
                            dns: dns.clone(),
                            routed: false,
                        },
                    ));
                }
                u = (*u).Next;
            }
        }
    }
    found.sort_by_key(|(metric, n)| (n.gateway.is_none(), *metric));
    found.into_iter().map(|(_, n)| n).collect()
}

fn arp(ip: Ipv4Addr, source: Ipv4Addr) -> Option<Mac> {
    let mut mac = [0u8; 8];
    let mut len = mac.len() as u32;
    let status = unsafe {
        SendARP(u32::from(ip).to_be(), u32::from(source).to_be(), mac.as_mut_ptr().cast(), &mut len)
    };
    let mac: Mac = mac[..6].try_into().ok()?;
    (status == 0 && len == 6 && mac != [0; 6]).then_some(mac)
}

/// Asks every address for its MAC. Needs no driver and no admin rights, and it
/// also finds devices whose firewall ignores everything else.
pub fn arp_sweep(source: Ipv4Addr, hosts: &[Ipv4Addr], cancel: &AtomicBool) -> BTreeMap<Ipv4Addr, Mac> {
    let next = AtomicUsize::new(0);
    let found = Mutex::new(BTreeMap::new());
    std::thread::scope(|scope| {
        for _ in 0..128.min(hosts.len()) {
            scope.spawn(|| {
                while !cancel.load(Ordering::Relaxed) {
                    let Some(&ip) = hosts.get(next.fetch_add(1, Ordering::Relaxed)) else {
                        break;
                    };
                    if let Some(mac) = arp(ip, source) {
                        found.lock().unwrap().insert(ip, mac);
                    }
                }
            });
        }
    });
    found.into_inner().unwrap()
}
