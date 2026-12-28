//! Everything that differs between Windows and Linux. Both files offer the same
//! functions, so the rest of the app does not need to know which one it runs on.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::*;
#[cfg(windows)]
pub use windows::*;

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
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
