//! The Bridge PIN (docs/11 §27, ADR 0044): a secret sealed with a key from a PIN.
//!
//! Key = Argon2id (version 0x13) over the PIN with a random 16-byte salt; the secret is sealed with ChaCha20-Poly1305
//! under a random nonce. Associated data: `"bridge4/<domain>\n"` ‖ `bound` (what the caller keeps readable next to the
//! secret, e.g. the IDs of an admin key) - none of it can be changed unnoticed. Salt and nonce are made here, never by
//! a caller (invariant N1, ADR 0008). Parameters read from a file are bounded before anything is computed (Z5).

use rand_core::{CryptoRng, RngCore};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::crypto;
use crate::encoding::{b64, b64_fixed, b64_var};
use crate::error::{CoreError, CoreResult};

/// Fewest characters of a PIN.
pub const MIN_PIN_CHARS: usize = 6;
/// Most characters of a PIN.
pub const MAX_PIN_CHARS: usize = 64;
/// Memory of every new seal (KiB): 64 MiB.
pub const MEMORY_KIB: u32 = 64 * 1024;
/// Passes of every new seal.
pub const PASSES: u32 = 3;
/// Lanes of every new seal.
pub const LANES: u32 = 1;
/// Memory accepted when reading (KiB): 19 MiB (OWASP's minimum) to 256 MiB.
pub const MEMORY_KIB_RANGE: std::ops::RangeInclusive<u32> = 19_456..=262_144;
/// Passes accepted when reading.
pub const PASSES_RANGE: std::ops::RangeInclusive<u32> = 1..=10;
/// Lanes accepted when reading.
pub const LANES_RANGE: std::ops::RangeInclusive<u32> = 1..=4;
/// Largest sealed secret.
pub const MAX_SECRET_BYTES: usize = 16 * 1024;
const TAG_BYTES: usize = 16;
const KDF: &str = "argon2id";

/// Why a PIN is refused (docs/11 §27.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinProblem {
    /// Fewer than [`MIN_PIN_CHARS`] characters.
    TooShort,
    /// More than [`MAX_PIN_CHARS`] characters.
    TooLong,
    /// A control character (line break, tab ...).
    Control,
    /// Only one character, repeated (`000000`).
    OneCharacter,
    /// Digits counting up or down (`123456`, `987654`).
    Sequence,
}

impl PinProblem {
    /// Stable name (for catalogs and APIs).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooShort => "too_short",
            Self::TooLong => "too_long",
            Self::Control => "control",
            Self::OneCharacter => "one_character",
            Self::Sequence => "sequence",
        }
    }
}

/// Whether `pin` may become a Bridge PIN.
pub fn check_pin(pin: &str) -> Result<(), PinProblem> {
    let chars: Vec<char> = pin.chars().take(MAX_PIN_CHARS + 1).collect();
    if chars.len() > MAX_PIN_CHARS {
        return Err(PinProblem::TooLong);
    }
    if chars.len() < MIN_PIN_CHARS {
        return Err(PinProblem::TooShort);
    }
    if chars.iter().any(|c| c.is_control()) {
        return Err(PinProblem::Control);
    }
    if chars.iter().all(|c| *c == chars[0]) {
        return Err(PinProblem::OneCharacter);
    }
    if chars.iter().all(char::is_ascii_digit) {
        let steps: Vec<i16> = chars.windows(2).map(|pair| (pair[1] as i16) - (pair[0] as i16)).collect();
        if steps.iter().all(|step| *step == 1) || steps.iter().all(|step| *step == -1) {
            return Err(PinProblem::Sequence);
        }
    }
    Ok(())
}

/// A secret sealed with a PIN: the Argon2id parameters, salt, nonce and ciphertext.
#[derive(Clone, PartialEq, Eq)]
pub struct PinSealed {
    memory_kib: u32,
    passes: u32,
    lanes: u32,
    salt: [u8; 16],
    nonce: [u8; 12],
    data: Vec<u8>,
}

impl std::fmt::Debug for PinSealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinSealed").field("memory_kib", &self.memory_kib).field("bytes", &self.data.len()).finish()
    }
}

fn associated(domain: &str, bound: &[u8]) -> Vec<u8> {
    [b"bridge4/".as_slice(), domain.as_bytes(), b"\n", bound].concat()
}

fn key_of(pin: &str, sealed: &PinSealed) -> CoreResult<Zeroizing<[u8; 32]>> {
    if !MEMORY_KIB_RANGE.contains(&sealed.memory_kib)
        || !PASSES_RANGE.contains(&sealed.passes)
        || !LANES_RANGE.contains(&sealed.lanes)
    {
        return Err(CoreError::format("pin: parameters out of range"));
    }
    if pin.len() > MAX_PIN_CHARS * 4 {
        return Err(CoreError::CannotOpen);
    }
    crypto::argon2id(pin.as_bytes(), &sealed.salt, sealed.memory_kib, sealed.passes, sealed.lanes)
}

/// Seals `secret` (at most [`MAX_SECRET_BYTES`]) with a key from `pin` (which must pass [`check_pin`]); `domain` and
/// `bound` become the associated data.
pub fn seal<R: RngCore + CryptoRng>(
    pin: &str,
    secret: &[u8],
    domain: &str,
    bound: &[u8],
    rng: &mut R,
) -> CoreResult<PinSealed> {
    check_pin(pin).map_err(|problem| CoreError::format(format!("pin: {}", problem.as_str())))?;
    if secret.len() > MAX_SECRET_BYTES {
        return Err(CoreError::TooLarge("pin secret".into()));
    }
    let mut sealed = PinSealed {
        memory_kib: MEMORY_KIB,
        passes: PASSES,
        lanes: LANES,
        salt: [0u8; 16],
        nonce: [0u8; 12],
        data: Vec::new(),
    };
    rng.fill_bytes(&mut sealed.salt);
    rng.fill_bytes(&mut sealed.nonce);
    let key = key_of(pin, &sealed)?;
    sealed.data = crypto::aead_seal(&key, &sealed.nonce, secret, &associated(domain, bound))?;
    Ok(sealed)
}

/// Opens `sealed` with `pin` (wrong PIN, other `domain`/`bound` or any changed byte: [`CoreError::CannotOpen`]).
pub fn open(pin: &str, sealed: &PinSealed, domain: &str, bound: &[u8]) -> CoreResult<Zeroizing<Vec<u8>>> {
    let key = key_of(pin, sealed)?;
    Ok(Zeroizing::new(crypto::aead_open(&key, &sealed.nonce, &sealed.data, &associated(domain, bound))?))
}

impl PinSealed {
    /// As JSON: `{"kdf":"argon2id","m","tc","p","salt","nonce","data"}`.
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "kdf": KDF,
            "m": self.memory_kib,
            "tc": self.passes,
            "p": self.lanes,
            "salt": b64(&self.salt),
            "nonce": b64(&self.nonce),
            "data": b64(&self.data),
        })
    }

    /// From JSON, strictly: exactly these fields, parameters in range.
    pub fn from_value(value: &Value) -> CoreResult<Self> {
        let Value::Object(object) = value else { return Err(CoreError::format("pin: not an object")) };
        if object.len() != 7 {
            return Err(CoreError::format("pin: fields"));
        }
        let text = |object: &Map<String, Value>, name: &str| -> CoreResult<String> {
            object
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| CoreError::format(format!("pin: {name}")))
        };
        let number = |name: &str, range: &std::ops::RangeInclusive<u32>| -> CoreResult<u32> {
            object
                .get(name)
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| range.contains(n))
                .ok_or_else(|| CoreError::format(format!("pin: {name}")))
        };
        if text(object, "kdf")? != KDF {
            return Err(CoreError::format("pin: kdf"));
        }
        let data = b64_var(&text(object, "data")?, "data", MAX_SECRET_BYTES + TAG_BYTES)?;
        if data.len() < TAG_BYTES {
            return Err(CoreError::format("pin: data"));
        }
        Ok(Self {
            memory_kib: number("m", &MEMORY_KIB_RANGE)?,
            passes: number("tc", &PASSES_RANGE)?,
            lanes: number("p", &LANES_RANGE)?,
            salt: b64_fixed::<16>(&text(object, "salt")?, "salt")?,
            nonce: b64_fixed::<12>(&text(object, "nonce")?, "nonce")?,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use rand_core::OsRng;

    use super::*;

    #[test]
    fn pin_rules() {
        for good in ["482915", "tulpe-77", "Ünïcödé!", "13579b", "112233", "abcdef"] {
            assert_eq!(check_pin(good), Ok(()), "{good}");
        }
        assert_eq!(check_pin("12345"), Err(PinProblem::TooShort));
        assert_eq!(check_pin(""), Err(PinProblem::TooShort));
        assert_eq!(check_pin(&"ab".repeat(33)), Err(PinProblem::TooLong));
        assert_eq!(check_pin(&"ab".repeat(32)), Ok(()), "64 is fine");
        assert_eq!(check_pin("abc\ndef"), Err(PinProblem::Control));
        assert_eq!(check_pin("abc\u{7f}def"), Err(PinProblem::Control));
        assert_eq!(check_pin("000000"), Err(PinProblem::OneCharacter));
        assert_eq!(check_pin("ääääää"), Err(PinProblem::OneCharacter));
        assert_eq!(check_pin("123456"), Err(PinProblem::Sequence));
        assert_eq!(check_pin("3456789"), Err(PinProblem::Sequence));
        assert_eq!(check_pin("987654"), Err(PinProblem::Sequence));
        assert_eq!(check_pin("123457"), Ok(()));
        // A huge input is refused without collecting it all.
        assert_eq!(check_pin(&"x".repeat(1_000_000)), Err(PinProblem::TooLong));
    }

    #[test]
    fn seal_and_open() -> CoreResult<()> {
        let sealed = seal("tulpe-77", b"admin secret", "admin-pin", b"ids", &mut OsRng)?;
        assert_eq!(open("tulpe-77", &sealed, "admin-pin", b"ids")?.as_slice(), b"admin secret");
        let again = PinSealed::from_value(&sealed.to_value())?;
        assert_eq!(again, sealed);
        assert_eq!(open("tulpe-77", &again, "admin-pin", b"ids")?.as_slice(), b"admin secret");
        let other = seal("tulpe-77", b"admin secret", "admin-pin", b"ids", &mut OsRng)?;
        assert_ne!(other.salt, sealed.salt, "fresh salt");
        assert_ne!(other.data, sealed.data, "fresh key and nonce");
        assert!(!format!("{sealed:?}").contains("salt"), "debug shows no secret material");
        Ok(())
    }

    #[test]
    fn attacks_fail() -> CoreResult<()> {
        let sealed = seal("tulpe-77", b"admin secret", "admin-pin", b"ids", &mut OsRng)?;
        assert_eq!(open("tulpe-78", &sealed, "admin-pin", b"ids"), Err(CoreError::CannotOpen), "wrong PIN");
        assert_eq!(open("tulpe-77", &sealed, "other", b"ids"), Err(CoreError::CannotOpen), "other domain");
        assert_eq!(open("tulpe-77", &sealed, "admin-pin", b"idz"), Err(CoreError::CannotOpen), "changed fields");
        let mut changed = sealed.clone();
        changed.salt[0] ^= 1;
        assert_eq!(open("tulpe-77", &changed, "admin-pin", b"ids"), Err(CoreError::CannotOpen), "salt");
        let mut changed = sealed.clone();
        changed.nonce[3] ^= 1;
        assert_eq!(open("tulpe-77", &changed, "admin-pin", b"ids"), Err(CoreError::CannotOpen), "nonce");
        let mut changed = sealed.clone();
        changed.data[0] ^= 1;
        assert_eq!(open("tulpe-77", &changed, "admin-pin", b"ids"), Err(CoreError::CannotOpen), "data");
        let mut changed = sealed.clone();
        changed.passes = 2;
        assert_eq!(open("tulpe-77", &changed, "admin-pin", b"ids"), Err(CoreError::CannotOpen), "passes");
        // Parameters out of range are refused before anything is computed (a file can not ask for 4 GiB).
        let mut huge = sealed.to_value();
        huge["m"] = json!(4u64 * 1024 * 1024);
        assert!(PinSealed::from_value(&huge).is_err());
        let mut changed = sealed.clone();
        changed.memory_kib = 4 * 1024 * 1024;
        assert!(matches!(open("tulpe-77", &changed, "admin-pin", b"ids"), Err(CoreError::BadFormat(_))));
        for (field, bad) in [("tc", json!(0)), ("tc", json!(11)), ("p", json!(5)), ("kdf", json!("scrypt"))] {
            let mut value = sealed.to_value();
            value[field] = bad;
            assert!(PinSealed::from_value(&value).is_err(), "{field}");
        }
        let mut extra = sealed.to_value();
        extra["more"] = json!(1);
        assert!(PinSealed::from_value(&extra).is_err(), "extra field");
        let mut short = sealed.to_value();
        short["data"] = json!(b64(&[0u8; 8]));
        assert!(PinSealed::from_value(&short).is_err(), "shorter than a tag");
        assert!(PinSealed::from_value(&json!([])).is_err());
        // Weak PINs and huge secrets are never sealed.
        assert!(seal("123456", b"x", "admin-pin", b"", &mut OsRng).is_err());
        assert!(matches!(
            seal("tulpe-77", &vec![0u8; MAX_SECRET_BYTES + 1], "admin-pin", b"", &mut OsRng),
            Err(CoreError::TooLarge(_))
        ));
        Ok(())
    }
}
