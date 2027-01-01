//! Time-based one-time passwords (RFC 6238).

use crate::{Error, Result, secret::SecretString};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Algorithm {
    #[default]
    #[serde(rename = "SHA1")]
    Sha1,
    #[serde(rename = "SHA256")]
    Sha256,
    #[serde(rename = "SHA512")]
    Sha512,
}

impl Algorithm {
    pub fn parse(name: &str) -> Result<Self> {
        match name.to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(Error::Invalid("TOTP algorithm")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totp {
    /// Base32, upper case, unpadded.
    secret: SecretString,
    #[serde(default)]
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub account: String,
}

impl Totp {
    pub fn new(secret: &str, algorithm: Algorithm, digits: u32, period: u64) -> Result<Self> {
        let clean: String = secret
            .chars()
            .filter(|c| !matches!(c, ' ' | '-' | '='))
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let totp = Self {
            secret: SecretString::new(clean),
            algorithm,
            digits,
            period,
            issuer: String::new(),
            account: String::new(),
        };
        totp.key()?;
        Ok(totp)
    }

    /// An `otpauth://totp/` address from a QR code, or a bare secret.
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        if !text.to_ascii_lowercase().starts_with("otpauth:") {
            return Self::new(text, Algorithm::Sha1, 6, 30);
        }
        let url = Url::parse(text).map_err(|_| Error::Invalid("TOTP address"))?;
        if url.host_str() != Some("totp") {
            return Err(Error::Invalid("TOTP address"));
        }
        let get = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned());
        let secret = Zeroizing::new(get("secret").ok_or(Error::Invalid("TOTP secret"))?);
        let number = |name, default| match get(name) {
            Some(v) => v.parse().map_err(|_| Error::Invalid("TOTP address")),
            None => Ok(default),
        };
        let algorithm = get("algorithm").map_or(Ok(Algorithm::Sha1), |a| Algorithm::parse(&a))?;
        let digits = u32::try_from(number("digits", 6)?).map_err(|_| Error::Invalid("TOTP digits"))?;
        let mut totp = Self::new(&secret, algorithm, digits, number("period", 30)?)?;

        // The path is "issuer:account", percent-encoded; borrow the query decoder,
        // which reads + as a space, so protect any real one.
        let path = url.path().trim_start_matches('/').replace('+', "%2B");
        let label = url::form_urlencoded::parse(format!("l={}", path.replace('&', "%26")).as_bytes())
            .next()
            .map(|(_, v)| v.into_owned())
            .unwrap_or_default();
        let (prefix, account) = label.split_once(':').unwrap_or(("", &label));
        totp.issuer = get("issuer").unwrap_or_else(|| prefix.trim().into());
        totp.account = account.trim().into();
        Ok(totp)
    }

    /// The decoded secret, having checked every setting: a stored record is input too.
    fn key(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !(5..=10).contains(&self.digits) {
            return Err(Error::Invalid("TOTP digits"));
        }
        if !(1..=3600).contains(&self.period) {
            return Err(Error::Invalid("TOTP period"));
        }
        // Services hand out secrets with stray trailing bits; everyone ignores them.
        let mut spec = BASE32_NOPAD.specification();
        spec.check_trailing_bits = false;
        let key = spec
            .encoding()
            .expect("base32 is valid")
            .decode(self.secret.expose().as_bytes())
            .map_err(|_| Error::Invalid("TOTP secret"))?;
        if key.is_empty() { Err(Error::Invalid("TOTP secret")) } else { Ok(Zeroizing::new(key)) }
    }

    pub fn code(&self, unix_seconds: u64) -> Result<SecretString> {
        let key = self.key()?;
        let counter = (unix_seconds / self.period).to_be_bytes();
        macro_rules! mac {
            ($hash:ty) => {{
                let mut mac = Hmac::<$hash>::new_from_slice(&key).expect("HMAC takes any key length");
                mac.update(&counter);
                mac.finalize().into_bytes().to_vec()
            }};
        }
        let mac = Zeroizing::new(match self.algorithm {
            Algorithm::Sha1 => mac!(sha1::Sha1),
            Algorithm::Sha256 => mac!(sha2::Sha256),
            Algorithm::Sha512 => mac!(sha2::Sha512),
        });
        let at = usize::from(mac[mac.len() - 1] & 15);
        let number = u32::from_be_bytes(mac[at..at + 4].try_into().expect("4 bytes")) & 0x7fff_ffff;
        let code = u64::from(number) % 10u64.pow(self.digits);
        Ok(SecretString::new(format!("{code:0width$}", width = self.digits as usize)))
    }

    pub fn seconds_left(&self, unix_seconds: u64) -> u64 {
        let period = self.period();
        period - unix_seconds % period
    }

    /// How many seconds each code lasts.
    pub fn period(&self) -> u64 {
        self.period.max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_vectors() {
        let seed = b"1234567890123456789012345678901234567890123456789012345678901234";
        let totp = |a, n: usize| Totp::new(&BASE32_NOPAD.encode(&seed[..n]), a, 8, 30).unwrap();
        let (s1, s256, s512) =
            (totp(Algorithm::Sha1, 20), totp(Algorithm::Sha256, 32), totp(Algorithm::Sha512, 64));
        for (time, a, b, c) in [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ] {
            assert_eq!(s1.code(time).unwrap().expose(), a);
            assert_eq!(s256.code(time).unwrap().expose(), b);
            assert_eq!(s512.code(time).unwrap().expose(), c);
        }
        assert_eq!(s1.seconds_left(59), 1);
        assert_eq!(s1.seconds_left(60), 30);
    }

    #[test]
    fn parses_addresses_and_bare_secrets() {
        let t = Totp::parse(
            "otpauth://totp/ACME%20Co:john+a@example.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!((t.issuer.as_str(), t.account.as_str()), ("ACME Co", "john+a@example.com"));
        assert_eq!((t.algorithm, t.digits, t.period), (Algorithm::Sha256, 8, 60));
        assert_eq!(
            Totp::parse("jbsw y3dp ehpk 3pxp").unwrap().code(0).unwrap(),
            Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP").unwrap().code(0).unwrap()
        );
        for bad in [
            "",
            "not base32!",
            "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/x",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=99",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
        ] {
            assert!(Totp::parse(bad).is_err(), "{bad}");
        }
    }
}
