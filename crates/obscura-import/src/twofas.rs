//! 2FAS Auth backups (`.2fas`).

use crate::{Error, Notice};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use data_encoding::BASE64;
use obscura_core::totp::{Algorithm, Totp};
use serde::Deserialize;
use sha2::Sha256;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Backup {
    schema_version: u32,
    #[serde(default)]
    services: Vec<Service>,
    services_encrypted: Option<String>,
}

#[derive(Deserialize)]
struct Service {
    #[serde(default)]
    name: String,
    secret: Zeroizing<String>,
    #[serde(default)]
    otp: Otp,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Otp {
    account: Option<String>,
    label: Option<String>,
    issuer: Option<String>,
    digits: Option<u32>,
    period: Option<u64>,
    algorithm: Option<String>,
    token_type: Option<String>,
}

const ITERATIONS: u32 = 10_000;

pub fn read(file: &[u8], password: Option<&str>) -> Result<(Vec<Totp>, Vec<Notice>), Error> {
    let backup: Backup = serde_json::from_slice(file).map_err(|_| Error::Format("2FAS"))?;
    // Every version so far has these fields; the number is only a sanity check.
    if backup.schema_version == 0 {
        return Err(Error::Format("2FAS"));
    }
    let services = match backup.services_encrypted.filter(|s| !s.is_empty()) {
        Some(sealed) => decrypt(&sealed, password.ok_or(Error::PasswordNeeded)?)?,
        None => backup.services,
    };

    let (mut codes, mut notices) = (Vec::new(), Vec::new());
    for s in services {
        let kind = s.otp.token_type.as_deref().unwrap_or("TOTP");
        let made = if kind.eq_ignore_ascii_case("TOTP") {
            s.otp
                .algorithm
                .as_deref()
                .map_or(Ok(Algorithm::Sha1), Algorithm::parse)
                .and_then(|a| Totp::new(&s.secret, a, s.otp.digits.unwrap_or(6), s.otp.period.unwrap_or(30)))
                .map_err(|e| e.to_string())
        } else {
            Err(format!("{kind} codes are not supported"))
        };
        let text = |t: Option<String>| t.filter(|t| !t.trim().is_empty());
        match made {
            Ok(mut code) => {
                code.issuer = text(s.otp.issuer).unwrap_or(s.name);
                code.account = text(s.otp.account).or(text(s.otp.label)).unwrap_or_default();
                codes.push(code);
            }
            Err(why) => notices.push(Notice { entry: s.name, message: format!("not imported: {why}") }),
        }
    }
    Ok((codes, notices))
}

/// base64(ciphertext and tag) : base64(salt) : base64(nonce)
fn decrypt(sealed: &str, password: &str) -> Result<Vec<Service>, Error> {
    let parts = sealed
        .split(':')
        .map(|p| {
            // Android's encoder can wrap its lines.
            let p: String = p.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            BASE64.decode(p.as_bytes())
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Error::Format("2FAS"))?;
    let [ciphertext, salt, nonce] = &parts[..] else {
        return Err(Error::Format("2FAS"));
    };
    let nonce: [u8; 12] = nonce[..].try_into().map_err(|_| Error::Format("2FAS"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, ITERATIONS, &mut *key);
    let json = Aes256Gcm::new((&*key).into())
        .decrypt(&Nonce::from(nonce), &ciphertext[..])
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)?;
    serde_json::from_slice(&json).map_err(|_| Error::Format("2FAS"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVICES: &str = r#"[
        {"name":"GitHub","secret":"JBSWY3DPEHPK3PXP","otp":{"account":"me","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"},"order":{"position":0}},
        {"name":"Old","secret":"JBSWY3DPEHPK3PXP","otp":{"tokenType":"HOTP","counter":3}},
        {"name":"Steam","secret":"JBSWY3DPEHPK3PXP","otp":{"tokenType":"STEAM"}},
        {"name":"Bad","secret":"!!","otp":{}}]"#;

    fn check((codes, notices): (Vec<Totp>, Vec<Notice>)) {
        assert_eq!(codes.len(), 1);
        assert_eq!((codes[0].issuer.as_str(), codes[0].account.as_str()), ("GitHub", "me"));
        let names: Vec<_> = notices.iter().map(|n| n.entry.as_str()).collect();
        assert_eq!(names, ["Old", "Steam", "Bad"]);
        assert!(!format!("{notices:?}").contains("!!"));
    }

    #[test]
    fn plain() {
        check(
            read(format!(r#"{{"schemaVersion":4,"services":{SERVICES},"groups":[]}}"#).as_bytes(), None)
                .unwrap(),
        );
        assert_eq!(read(b"{}", None).unwrap_err(), Error::Format("2FAS"));
    }

    #[test]
    fn protected() {
        let (salt, nonce) = ([5u8; 256], [6u8; 12]);
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(b"pw", &salt, ITERATIONS, &mut key);
        let ct = Aes256Gcm::new((&key).into()).encrypt(&Nonce::from(nonce), SERVICES.as_bytes()).unwrap();
        let sealed = [&ct[..], &salt, &nonce].map(|p| BASE64.encode(p) + "\\n").join(":");
        let file = format!(r#"{{"schemaVersion":4,"services":[],"servicesEncrypted":"{sealed}"}}"#);
        check(read(file.as_bytes(), Some("pw")).unwrap());
        assert_eq!(read(file.as_bytes(), Some("no")).unwrap_err(), Error::Decrypt);
        assert_eq!(read(file.as_bytes(), None).unwrap_err(), Error::PasswordNeeded);
    }
}
