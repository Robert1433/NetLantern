//! Carries out what the buttons promise, using tools Windows already has.

use crate::model::Action;
use std::os::windows::process::CommandExt;
use std::process::Command;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

const CREATE_NEW_CONSOLE: u32 = 0x10;

/// Runs the action and returns a short message for the user.
/// `Action::Copy` is handled by the UI, which owns the clipboard.
pub fn run(action: &Action) -> Result<String, String> {
    match action {
        Action::OpenUrl(url) => open(url, "").map(|()| "Opened in your browser".into()),
        Action::RemoteDesktop(ip) => {
            open("mstsc.exe", &format!("/v:{ip}")).map(|()| "Starting Remote Desktop".into())
        }
        Action::OpenShare(ip) => open(&format!(r"\\{ip}"), "").map(|()| "Opening shared folders".into()),
        Action::PrinterSettings => {
            open("ms-settings:printers", "").map(|()| "Choose Add device in the window that opened".into())
        }
        Action::CastSettings => {
            open("ms-settings-connectabledevices:devicediscovery", "").map(|()| "Looking for screens".into())
        }
        Action::Ssh(ip) => {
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
                .map(|_| "Terminal opened".into())
                .map_err(|e| e.to_string())
        }
        Action::WakeOnLan(mac) => crate::net::wake(mac)
            .map(|()| "Wake-up signal sent. Give the device a minute to start.".into())
            .map_err(|e| e.to_string()),
        Action::Copy(_) => Ok("Copied".into()),
    }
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
