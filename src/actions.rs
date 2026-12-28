//! Carries out what the buttons promise, using tools the system already has.

use crate::model::Action;
use crate::os;

/// Runs the action and returns a short message for the user.
/// `Action::Copy` is handled by the UI, which owns the clipboard.
pub fn run(action: &Action) -> Result<String, String> {
    let (result, message) = match action {
        Action::OpenUrl(url) => (os::open_url(url), "Opened in your browser"),
        Action::RemoteDesktop(ip) => (os::remote_desktop(*ip), "Starting Remote Desktop"),
        Action::OpenShare(ip) => (os::open_share(*ip), "Opening shared folders"),
        Action::PrinterSettings => {
            let message = if cfg!(windows) {
                "Choose Add device in the window that opened"
            } else {
                "Choose to add a printer in the window that opens"
            };
            (os::printer_settings(), message)
        }
        Action::CastSettings => (os::cast_settings(), "Looking for screens"),
        Action::Ssh(ip) => (os::ssh(*ip), "Terminal opened"),
        Action::WakeOnLan(mac) => (
            crate::net::wake(mac).map_err(|e| e.to_string()),
            "Wake-up signal sent. Give the device a minute to start.",
        ),
        Action::Copy(_) => (Ok(()), "Copied"),
    };
    result.map(|()| message.to_owned())
}
