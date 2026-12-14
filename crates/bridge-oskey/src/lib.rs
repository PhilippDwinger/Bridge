//! Secrets protected by the operating system's key store (ADR 0040, docs/02 §5): on Windows DPAPI for the signed-in
//! user (`CryptProtectData`, user scope, never a dialog), on other systems nothing yet.
//!
//! The only crate of Bridge with `unsafe`: two calls into `crypt32.dll` and one into `kernel32.dll`, each in its own
//! block with the reason it is sound. Only `bridge-core::crypto` uses this crate (invariant N1, ADR 0008); everything
//! else goes through `bridge_node::keyfile`.

use zeroize::Zeroizing;

/// Largest secret or protected blob handled here (bytes).
pub const MAX_BYTES: usize = 64 * 1024;

/// Why protecting or opening failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// This system has no key store Bridge uses.
    Unsupported,
    /// More than [`MAX_BYTES`].
    TooLarge,
    /// The key store refused: protected by another user or PC, with other entropy, or damaged.
    Refused,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "no key store of the operating system on this system",
            Self::TooLarge => "too large",
            Self::Refused => "the key store of the operating system refused it",
        })
    }
}

impl std::error::Error for Error {}

/// The key store this system protects secrets with, if any: `"windows-user"` (DPAPI, user scope).
#[must_use]
pub const fn kind() -> Option<&'static str> {
    if cfg!(windows) { Some("windows-user") } else { None }
}

/// Protects `secret` for the signed-in user, bound to `entropy` (the same is needed to open it). Each call gives
/// another blob (DPAPI adds its own random salt).
pub fn protect(secret: &[u8], entropy: &[u8]) -> Result<Vec<u8>, Error> {
    if secret.len() > MAX_BYTES || entropy.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    system::protect(secret, entropy)
}

/// Opens a blob of [`protect`] with the same `entropy`. The secret is wiped from memory when dropped.
pub fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if blob.len() > MAX_BYTES || entropy.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    if blob.is_empty() {
        return Err(Error::Refused);
    }
    let secret = system::unprotect(blob, entropy)?;
    if secret.len() > MAX_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(secret)
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod system {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use zeroize::{Zeroize as _, Zeroizing};

    use super::Error;

    /// An input blob over `bytes` (at most `MAX_BYTES`, checked by the callers). DPAPI takes `*mut u8` but only reads
    /// input blobs.
    fn input(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB, Error> {
        let length = u32::try_from(bytes.len()).map_err(|_| Error::TooLarge)?;
        Ok(CRYPT_INTEGER_BLOB { cbData: length, pbData: bytes.as_ptr().cast_mut() })
    }

    /// Copies DPAPI's output into memory we own, wipes the output and frees it (exactly once).
    fn take(output: CRYPT_INTEGER_BLOB) -> Zeroizing<Vec<u8>> {
        if output.pbData.is_null() {
            return Zeroizing::new(Vec::new());
        }
        let length = usize::try_from(output.cbData).unwrap_or(0);
        let mut copy = Zeroizing::new(Vec::new());
        {
            // SAFETY: after a successful call DPAPI hands over `cbData` bytes at `pbData`, allocated with `LocalAlloc`
            // and owned by us alone; this is the only view of them, and it ends before they are freed below.
            let bytes = unsafe { std::slice::from_raw_parts_mut(output.pbData, length) };
            copy.extend_from_slice(bytes);
            bytes.zeroize();
        }
        // SAFETY: `pbData` came from `LocalAlloc` inside DPAPI, is not null and is freed only here.
        unsafe { LocalFree(output.pbData.cast()) };
        copy
    }

    pub(super) fn protect(secret: &[u8], entropy: &[u8]) -> Result<Vec<u8>, Error> {
        let (data, extra) = (input(secret)?, input(entropy)?);
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: `data` and `extra` point to slices that live for the whole call (DPAPI only reads them);
        // description, reserved and prompt may be null; `output` is a valid place DPAPI writes its allocation to.
        let done = unsafe {
            CryptProtectData(
                &data,
                std::ptr::null(),
                &extra,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if done == 0 {
            return Err(Error::Refused);
        }
        let blob = take(output);
        Ok(blob.to_vec())
    }

    pub(super) fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (data, extra) = (input(blob)?, input(entropy)?);
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: as in `protect`; the description out-pointer may be null (we do not want it).
        let done = unsafe {
            CryptUnprotectData(
                &data,
                std::ptr::null_mut(),
                &extra,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if done == 0 {
            return Err(Error::Refused);
        }
        Ok(take(output))
    }
}

#[cfg(not(windows))]
mod system {
    use zeroize::Zeroizing;

    use super::Error;

    pub(super) fn protect(_secret: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Unsupported)
    }

    pub(super) fn unprotect(_blob: &[u8], _entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Err(Error::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTROPY: &[u8] = b"bridge4/test/v1";

    #[test]
    fn limits_hold_on_every_system() {
        let big = vec![7u8; MAX_BYTES + 1];
        assert_eq!(protect(&big, ENTROPY), Err(Error::TooLarge));
        assert_eq!(protect(b"x", &big), Err(Error::TooLarge));
        assert_eq!(unprotect(&big, ENTROPY).err(), Some(Error::TooLarge));
        assert_eq!(unprotect(b"", ENTROPY).err(), Some(Error::Refused), "nothing is no blob");
    }

    #[cfg(not(windows))]
    #[test]
    fn other_systems_have_no_key_store() {
        assert_eq!(kind(), None);
        assert_eq!(protect(b"secret", ENTROPY), Err(Error::Unsupported));
        assert_eq!(unprotect(b"blob", ENTROPY).err(), Some(Error::Unsupported));
    }

    #[cfg(windows)]
    #[test]
    fn a_secret_comes_back_only_with_the_same_entropy_and_unchanged_blob() -> Result<(), Error> {
        assert_eq!(kind(), Some("windows-user"));
        let secret = b"{\"v\":4,\"t\":\"secret\",\"sign\":\"...\"}";
        let blob = protect(secret, ENTROPY)?;
        assert!(!blob.windows(secret.len()).any(|w| w == secret), "the secret is not in the blob");
        assert_ne!(protect(secret, ENTROPY)?, blob, "every blob is new");
        assert_eq!(unprotect(&blob, ENTROPY)?.as_slice(), secret);
        assert_eq!(unprotect(&blob, b"bridge4/other/v1").err(), Some(Error::Refused), "other entropy");
        for at in [0, blob.len() / 2, blob.len() - 1] {
            let mut changed = blob.clone();
            changed[at] ^= 1;
            assert_eq!(unprotect(&changed, ENTROPY).err(), Some(Error::Refused), "byte {at} changed");
        }
        assert_eq!(unprotect(&blob[..blob.len() - 1], ENTROPY).err(), Some(Error::Refused), "cut short");
        assert_eq!(unprotect(b"no DPAPI blob at all", ENTROPY).err(), Some(Error::Refused));
        assert_eq!(unprotect(&protect(b"", ENTROPY)?, ENTROPY)?.len(), 0, "an empty secret too");
        let large = vec![42u8; MAX_BYTES / 2];
        assert_eq!(unprotect(&protect(&large, ENTROPY)?, ENTROPY)?.as_slice(), large.as_slice());
        Ok(())
    }
}
