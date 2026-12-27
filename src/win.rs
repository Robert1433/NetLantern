//! Small pieces of Windows: encryption, a private clipboard and local time.

use windows_sys::Win32::Foundation::{FILETIME, GlobalFree, LocalFree, SYSTEMTIME};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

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

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_round_trip() {
        let secret = b"correct horse";
        let encrypted = encrypt(secret).unwrap();
        assert!(!encrypted.windows(secret.len()).any(|w| w == secret));
        assert_eq!(decrypt(&encrypted).unwrap(), secret);
        let mut damaged = encrypted;
        let middle = damaged.len() / 2;
        damaged[middle] ^= 0xFF;
        assert!(decrypt(&damaged).is_err());
    }

    #[test]
    fn local_time_is_readable() {
        // Noon in UTC is the same day in nearly every time zone.
        let text = local_time(1_900_000_000);
        assert!(text.starts_with("2030-03-1"), "{text}");
        assert_eq!(text.len(), 16);
    }
}
