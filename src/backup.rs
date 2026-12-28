//! The backup file: audits, locked with a password instead of the user account,
//! so that they can be opened on another PC or after the system was reinstalled.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

pub const EXTENSION: &str = "nlbackup";
pub const SHORTEST_PASSWORD: usize = 10;

const MAGIC: &[u8] = b"NETLANTERN BACKUP 1\n";
const SALT: usize = 16;
const NONCE: usize = 24;
/// Three numbers of four bytes: memory in KiB, rounds and lanes of Argon2.
const COST: usize = 12;
const HEADER: usize = MAGIC.len() + COST + SALT + NONCE;

/// Guessing a password costs an attacker this much for every try.
#[cfg(not(test))]
const MEMORY: u32 = 64 * 1024;
#[cfg(test)]
const MEMORY: u32 = 64;
const ROUNDS: u32 = 3;
/// A made-up file must not make the app use all memory or run for ever.
const MOST_MEMORY: u32 = 1024 * 1024;
const MOST_ROUNDS: u32 = 20;

/// Locks the data. The header is protected too, though anyone can read it.
pub fn lock(password: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut random = [0u8; SALT + NONCE];
    getrandom::fill(&mut random).map_err(|e| e.to_string())?;
    let cost = [MEMORY, ROUNDS, 1].map(u32::to_le_bytes).concat();
    let mut file = [MAGIC, &cost, &random].concat();
    let sealed = cipher(password, &file)?
        .encrypt(&nonce(&file)?, Payload { msg: data, aad: &file })
        .map_err(|_| "could not encrypt")?;
    file.extend(sealed);
    Ok(file)
}

pub fn unlock(password: &str, file: &[u8]) -> Result<Vec<u8>, String> {
    if !file.starts_with(MAGIC) {
        return Err("This is not a NetLantern backup, or it comes from a newer version.".into());
    }
    let (header, sealed) = file.split_at_checked(HEADER).ok_or("The file is damaged.")?;
    cipher(password, header)?
        .decrypt(&nonce(header)?, Payload { msg: sealed, aad: header })
        .map_err(|_| "The password is wrong, or the file is damaged.".into())
}

fn nonce(header: &[u8]) -> Result<XNonce, String> {
    let bytes: [u8; NONCE] = header[HEADER - NONCE..].try_into().map_err(|_| "The file is damaged.")?;
    Ok(XNonce::from(bytes))
}

fn cipher(password: &str, header: &[u8]) -> Result<XChaCha20Poly1305, String> {
    let rest = &header[MAGIC.len()..];
    let number = |at: usize| u32::from_le_bytes([rest[at], rest[at + 1], rest[at + 2], rest[at + 3]]);
    let (memory, rounds, lanes) = (number(0), number(4), number(8));
    if memory > MOST_MEMORY || rounds > MOST_ROUNDS || lanes > 8 {
        return Err("The file is damaged.".into());
    }
    let params = Params::new(memory, rounds, lanes, None).map_err(|_| "The file is damaged.")?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &rest[COST..COST + SALT], &mut key)
        .map_err(|e| e.to_string())?;
    Ok(XChaCha20Poly1305::new(&Key::from(key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_only_with_the_password_and_unchanged() {
        let file = lock("correct horse", b"secret text").unwrap();
        assert_eq!(unlock("correct horse", &file).unwrap(), b"secret text");
        assert!(unlock("correct horsf", &file).is_err());
        assert!(!file.windows(6).any(|w| w == b"secret"));
        for at in (0..file.len()).filter(|at| !(MAGIC.len()..MAGIC.len() + COST).contains(at)) {
            let mut broken = file.clone();
            broken[at] ^= 1;
            assert!(unlock("correct horse", &broken).is_err(), "byte {at}");
        }
        for end in 0..file.len() {
            assert!(unlock("correct horse", &file[..end]).is_err());
        }
    }

    #[test]
    fn two_backups_never_look_the_same() {
        assert_ne!(lock("correct horse", b"x").unwrap(), lock("correct horse", b"x").unwrap());
    }

    #[test]
    fn absurd_costs_are_refused() {
        let mut file = lock("correct horse", b"x").unwrap();
        file[MAGIC.len()..MAGIC.len() + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(unlock("correct horse", &file).is_err());
    }
}
