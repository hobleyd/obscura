//! Whether a master password is good enough to be one.
//!
//! It is all that protects a vault from someone who copies a browser's files,
//! where the secret key can't be hidden.

use crate::{Error, Result, secret::SecretString};
use data_encoding::HEXUPPER;
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

/// Guesses, as a power of ten. At Argon2id's price, a thousand machines trying a
/// thousand a second each would need four months for this many.
const ENOUGH: f64 = 13.0;
const SHORTEST: usize = 12;

/// Every answer has hundreds of lines. A Wi-Fi sign-in page doesn't.
const PLAUSIBLE: usize = 100;

fn check(password: &SecretString) -> Result<()> {
    let text = password.expose();
    let guesses = zxcvbn::zxcvbn(text, &["obscura"]).guesses_log10();
    if text.chars().count() < SHORTEST || guesses < ENOUGH { Err(Error::WeakPassword) } else { Ok(()) }
}

fn sha1(password: &SecretString) -> Zeroizing<String> {
    Zeroizing::new(HEXUPPER.encode(&Sha1::digest(password.expose().as_bytes())))
}

/// What to ask Have I Been Pwned's range service: the first 5 of the 40 digits of
/// the password's SHA-1, which about one password in a million shares. Refuses a
/// weak password first, so nothing is asked about one.
pub fn breach_query(password: &SecretString) -> Result<String> {
    check(password)?;
    Ok(sha1(password)[..5].to_owned())
}

/// Given the service's answer to `breach_query`.
pub fn accept(password: &SecretString, answer: &str) -> Result<()> {
    check(password)?;
    let hash = sha1(password);
    let (mut lines, mut found) = (0, false);
    for line in answer.lines() {
        let (rest, count) = line.trim().split_once(':').ok_or(Error::BreachCheck)?;
        if rest.len() != 35 {
            return Err(Error::BreachCheck);
        }
        lines += 1;
        // Lines with a count of 0 are padding, to hide which prefix was asked for.
        found |= rest.eq_ignore_ascii_case(&hash[5..]) && count != "0";
    }
    match (found, lines >= PLAUSIBLE) {
        (true, _) => Err(Error::BreachedPassword),
        (false, true) => Ok(()),
        (false, false) => Err(Error::BreachCheck),
    }
}

/// An answer with nothing in it, for tests.
#[doc(hidden)]
pub fn no_breaches() -> String {
    format!("{}:0\r\n", "0".repeat(35)).repeat(PLAUSIBLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(s: &str) -> SecretString {
        SecretString::new(s)
    }

    #[test]
    fn refuses_what_is_easy_to_guess() {
        for bad in [
            "",
            "123456789012",
            "password1234",
            "Password1234!",
            "aaaaaaaaaaaaaaaa",
            "qwertyuiop[]",
            "ObscuraObscura1",
            "Tr0ub4dor&3",
            "summer2026!!",
            "abcdefghijklmnop",
        ] {
            assert_eq!(breach_query(&pw(bad)), Err(Error::WeakPassword), "{bad}");
            assert_eq!(accept(&pw(bad), &no_breaches()), Err(Error::WeakPassword), "{bad}");
        }
        for good in ["lantern gravel mosaic otter", "x7Kq9vPz2mWt4RbL", "correct horse battery staple"] {
            assert!(breach_query(&pw(good)).is_ok(), "{good}");
        }
    }

    #[test]
    fn refuses_what_has_leaked_or_cannot_be_checked() {
        let p = pw("correct horse battery staple");
        // printf 'correct horse battery staple' | sha1sum
        assert_eq!(breach_query(&p).unwrap(), "ABF7A");
        let rest = "AD6438836DBE526AA231ABDE2D0EEF74D42";
        let with = |line: &str| format!("{}{line}\r\n", no_breaches());
        assert_eq!(accept(&p, &no_breaches()), Ok(()));
        assert_eq!(accept(&p, &with(&format!("{rest}:7"))), Err(Error::BreachedPassword));
        assert_eq!(accept(&p, &with(&format!("{rest}:0"))), Ok(()));
        for bad in ["", "<html>Sign in to Wi-Fi</html>", "0000:1"] {
            assert_eq!(accept(&p, bad), Err(Error::BreachCheck), "{bad}");
        }
    }
}
