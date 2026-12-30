//! Bitwarden JSON exports, plain or password-protected.

use crate::{Error, Notice};
use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use obscura_core::{
    Uuid,
    item::{Field, Item, OldPassword},
    matching::{Association, Scope, split_app_id},
    passkey::Passkey,
    secret::SecretString,
    totp::Totp,
};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", default)]
#[derive(Default)]
struct Export {
    encrypted: Option<bool>,
    password_protected: bool,
    salt: String,
    kdf_type: u32,
    kdf_iterations: u32,
    kdf_memory: Option<u32>,
    kdf_parallelism: Option<u32>,
    data: String,
    folders: Option<Vec<Folder>>,
    items: Vec<Entry>,
}

#[derive(Deserialize)]
struct Folder {
    id: String,
    name: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Entry {
    #[serde(rename = "type")]
    kind: u32,
    name: Option<String>,
    folder_id: Option<String>,
    notes: Option<SecretString>,
    login: Option<Login>,
    fields: Option<Vec<CustomField>>,
    password_history: Option<Vec<History>>,
    creation_date: Option<String>,
    revision_date: Option<String>,
    card: Option<Map<String, Value>>,
    identity: Option<Map<String, Value>>,
    ssh_key: Option<Map<String, Value>>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Login {
    uris: Option<Vec<Uri>>,
    username: Option<String>,
    password: Option<SecretString>,
    totp: Option<SecretString>,
    fido2_credentials: Option<Vec<Fido2>>,
}

#[derive(Deserialize)]
struct Uri {
    uri: Option<String>,
    #[serde(rename = "match")]
    mode: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct CustomField {
    name: Option<String>,
    value: Option<SecretString>,
    #[serde(rename = "type")]
    kind: u32,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct History {
    last_used_date: Option<String>,
    password: SecretString,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fido2 {
    credential_id: String,
    key_value: SecretString,
    rp_id: String,
    user_handle: Option<String>,
    user_name: Option<String>,
    user_display_name: Option<String>,
    creation_date: Option<String>,
    counter: Option<String>,
}

pub fn read(file: &[u8], password: Option<&str>) -> Result<(Vec<Item>, Vec<Notice>), Error> {
    let mut export: Export = serde_json::from_slice(file).map_err(|_| Error::Format("Bitwarden"))?;
    match export.encrypted {
        None => return Err(Error::Format("Bitwarden")),
        Some(true) if !export.password_protected => return Err(Error::AccountRestricted),
        Some(true) => {
            let json = decrypt(&export, password.ok_or(Error::PasswordNeeded)?)?;
            export = serde_json::from_slice(&json).map_err(|_| Error::Format("Bitwarden"))?;
        }
        Some(false) => {}
    }
    let mut notices = Vec::new();
    let folders: HashMap<String, String> =
        export.folders.unwrap_or_default().into_iter().filter_map(|f| Some((f.id, f.name?))).collect();
    let items = export
        .items
        .into_iter()
        .map(|e| {
            let folder = e.folder_id.as_ref().and_then(|id| folders.get(id)).cloned().unwrap_or_default();
            Item { folder, ..convert(e, &mut notices) }
        })
        .collect();
    Ok((items, notices))
}

fn convert(entry: Entry, notices: &mut Vec<Notice>) -> Item {
    let title = entry.name.unwrap_or_default();
    let mut notice = |message: String| notices.push(Notice { entry: title.clone(), message });
    let mut item = Item {
        title: title.clone(),
        notes: entry.notes.unwrap_or_default(),
        created: seconds(entry.creation_date.as_deref()),
        modified: seconds(entry.revision_date.as_deref()),
        ..Item::default()
    };

    if let Some(login) = entry.login {
        item.username = login.username.unwrap_or_default();
        item.password = login.password.unwrap_or_default();
        for uri in login.uris.unwrap_or_default() {
            let Some(address) = uri.uri.filter(|u| !u.trim().is_empty()) else { continue };
            match association(&address, uri.mode) {
                Ok((a, note)) => {
                    if !item.associations.contains(&a) {
                        item.associations.push(a);
                    }
                    if let Some(note) = note {
                        notice(format!("{address}: {note}"));
                    }
                }
                Err(why) => {
                    notice(format!("{address}: {why}; kept as a field"));
                    item.fields.push(Field {
                        name: "Address".into(),
                        value: SecretString::new(address),
                        hidden: false,
                    });
                }
            }
        }
        if let Some(totp) = login.totp.filter(|t| !t.is_empty()) {
            match Totp::parse(totp.expose()) {
                Ok(t) => item.totp.push(t),
                Err(why) => {
                    notice(format!("one-time code not usable ({why}); kept as a hidden field"));
                    item.fields.push(Field {
                        name: "One-time code secret".into(),
                        value: totp,
                        hidden: true,
                    });
                }
            }
        }
        for key in login.fido2_credentials.unwrap_or_default() {
            match passkey(&key) {
                Some(p) => {
                    item.passkeys.push(p);
                    // Obscura always reports 0, which a site that saw more may refuse.
                    if key.counter.as_deref().is_some_and(|c| c != "0") {
                        notice(format!(
                            "the passkey for {} had a use counter; check that it still signs in",
                            key.rp_id
                        ));
                    }
                }
                None => {
                    notice(format!("the passkey for {} could not be read; register a new one", key.rp_id))
                }
            }
        }
    }
    for f in entry.fields.unwrap_or_default() {
        if let Some(value) = f.value {
            item.fields.push(Field { name: f.name.unwrap_or_default(), value, hidden: f.kind == 1 });
        }
    }
    // Obscura has no special kinds for these yet; as fields, nothing is lost.
    for (name, value) in [entry.card, entry.identity, entry.ssh_key].into_iter().flatten().flatten() {
        if let Value::String(value) = value {
            item.fields.push(Field { name, value: SecretString::new(value), hidden: true });
        }
    }
    if !matches!(entry.kind, 1 | 2) {
        notice("not a login: imported as a record with fields".into());
    }
    for old in entry.password_history.unwrap_or_default() {
        item.password_history
            .push(OldPassword { password: old.password, replaced: seconds(old.last_used_date.as_deref()) });
    }
    item
}

type Associated = (Association, Option<&'static str>);

fn association(address: &str, mode: Option<u32>) -> Result<Associated, &'static str> {
    if let Some(package) = address.strip_prefix("androidapp://") {
        return Ok((Association::AndroidApp { package: package.into(), certificates: vec![] }, None));
    }
    if let Some(app) = address.strip_prefix("iosapp://") {
        let (team_id, bundle_id) = split_app_id(app);
        return Ok((Association::IosApp { bundle_id, team_id }, None));
    }
    // 0 domain, 1 host, 2 starts with, 3 exact, 4 regular expression, 5 never
    let (scope, note) = match mode {
        None | Some(0) => (Scope::Site, None),
        Some(1) => (Scope::Host, None),
        Some(2 | 3) => (Scope::Host, Some("now matches the whole host, not only that path")),
        Some(4) => return Err("regular expressions are not supported"),
        Some(5) => return Err("was set never to match"),
        Some(_) => return Err("unknown kind of match"),
    };
    let mut place = Association::website(address, scope).map_err(|_| "not a web address")?;
    let secured =
        place.secure().then_some("was saved for http; now filled only on https, which others can't fake");
    Ok((place, secured.or(note)))
}

fn passkey(key: &Fido2) -> Option<Passkey> {
    let decode = |s: &str| BASE64URL_NOPAD.decode(s.trim_end_matches('=').as_bytes()).ok();
    // A GUID, or base64url after "b64." for ids that aren't 16 bytes.
    let id = match key.credential_id.strip_prefix("b64.") {
        Some(rest) => decode(rest)?,
        None => Uuid::parse_str(&key.credential_id).ok()?.as_bytes().to_vec(),
    };
    let pkcs8 = Zeroizing::new(decode(key.key_value.expose())?);
    let user = decode(key.user_handle.as_deref().unwrap_or_default())?;
    let mut passkey = Passkey::import(&id, &key.rp_id, &user, &pkcs8).ok()?;
    passkey.user_name = key.user_name.clone().unwrap_or_default();
    passkey.display_name = key.user_display_name.clone().unwrap_or_default();
    passkey.created = seconds(key.creation_date.as_deref());
    Some(passkey)
}

/// `2024-01-31T12:34:56...Z` to Unix seconds; 0 if absent or odd.
fn seconds(date: Option<&str>) -> u64 {
    let parse = |d: &str| -> Option<u64> {
        let n = |r: std::ops::Range<usize>| d.get(r)?.parse::<u64>().ok();
        let (y, m, day) = (n(0..4)?, n(5..7)?, n(8..10)?);
        if y < 1970 || !(1..=12).contains(&m) || !(1..=31).contains(&day) {
            return None;
        }
        // Days from the civil calendar, counting years from March.
        let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
        let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
        Some(days * 86400 + n(11..13)? * 3600 + n(14..16)? * 60 + n(17..19)?)
    };
    date.and_then(parse).unwrap_or(0)
}

/// Bitwarden's "2.iv|ciphertext|mac": AES-256-CBC, then HMAC-SHA256.
fn decrypt(export: &Export, password: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let bad = || Error::Format("Bitwarden");
    let mut master = Zeroizing::new([0u8; 32]);
    match export.kdf_type {
        // Bounded, so a damaged file can't hang the import.
        0 if (1..=10_000_000).contains(&export.kdf_iterations) => pbkdf2::pbkdf2_hmac::<Sha256>(
            password.as_bytes(),
            export.salt.as_bytes(),
            export.kdf_iterations,
            &mut *master,
        ),
        1 => {
            let memory = export.kdf_memory.filter(|m| (1..=1024).contains(m)).ok_or_else(bad)?;
            let lanes = export.kdf_parallelism.ok_or_else(bad)?;
            if export.kdf_iterations > 100 {
                return Err(bad());
            }
            let params =
                Params::new(memory * 1024, export.kdf_iterations, lanes, Some(32)).map_err(|_| bad())?;
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(
                    password.as_bytes(),
                    &Sha256::digest(export.salt.as_bytes()),
                    &mut *master,
                )
                .map_err(|_| bad())?;
        }
        _ => return Err(bad()),
    }
    let expand = |info: &[u8]| {
        let mut key = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::from_prk(&*master)
            .expect("the key is as long as the hash")
            .expand(info, &mut *key)
            .expect("32 bytes is a valid HKDF length");
        key
    };

    let parts = export
        .data
        .strip_prefix("2.")
        .ok_or_else(bad)?
        .split('|')
        .map(|p| BASE64.decode(p.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| bad())?;
    let [iv, ciphertext, tag] = &parts[..] else { return Err(bad()) };
    let mut mac = Hmac::<Sha256>::new_from_slice(&*expand(b"mac")).expect("HMAC takes any key length");
    mac.update(iv);
    mac.update(ciphertext);
    mac.verify_slice(tag).map_err(|_| Error::Decrypt)?;
    cbc::Decryptor::<Aes256>::new_from_slices(&*expand(b"enc"), iv)
        .map_err(|_| bad())?
        .decrypt_padded_vec::<Pkcs7>(ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockModeEncrypt;
    use obscura_core::matching::{Match, Target};

    // The PKCS#8 key is the P-256 scalar 0707...07, made for this test.
    fn export() -> String {
        let mut der = data_encoding::HEXLOWER
            .decode(b"3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420")
            .unwrap();
        der.extend([7; 32]);
        let key = BASE64URL_NOPAD.encode(&der);
        format!(
            r#"{{"encrypted":false,"folders":[],"items":[
            {{"type":1,"name":"Example","notes":null,"creationDate":"2024-02-29T12:00:01.000Z","revisionDate":"1970-01-02T00:00:00Z",
              "fields":[{{"name":"pin","value":"12","type":1}},{{"name":"x","value":null,"type":0}}],
              "passwordHistory":[{{"lastUsedDate":"2020-01-01T00:00:00Z","password":"old"}}],
              "login":{{"username":"me","password":"hunter2","totp":"JBSWY3DPEHPK3PXP",
                "uris":[{{"match":null,"uri":"https://www.example.com/login"}},{{"match":1,"uri":"b.example.org"}},
                        {{"match":null,"uri":"androidapp://com.example"}},{{"match":null,"uri":"iosapp://com.example"}},
                        {{"match":4,"uri":"^https://.*$"}}],
                "fido2Credentials":[{{"credentialId":"00112233-4455-6677-8899-aabbccddeeff","keyType":"public-key","keyAlgorithm":"ECDSA",
                  "keyCurve":"P-256","keyValue":"{key}","rpId":"example.com","userHandle":"dQ","userName":"me","counter":"0",
                  "rpName":"Example","userDisplayName":"Me","discoverable":"true","creationDate":"2024-01-01T00:00:00Z"}}]}}}},
            {{"type":1,"name":"Steam","login":{{"totp":"steam://ABC","uris":null}}}},
            {{"type":2,"name":"Note","notes":"text","secureNote":{{"type":0}}}},
            {{"type":3,"name":"Visa","card":{{"number":"4111","code":"123","brand":null}}}}]}}"#
        )
    }

    fn check((items, notices): (Vec<Item>, Vec<Notice>)) {
        assert_eq!(items.len(), 4);
        let i = &items[0];
        assert_eq!((i.username.as_str(), i.password.expose()), ("me", "hunter2"));
        assert_eq!((i.created, i.modified), (1709208001, 86400));
        assert_eq!((i.totp.len(), i.passkeys.len(), i.associations.len()), (1, 1, 4));
        assert_eq!(i.password_history[0].replaced, 1577836800);
        assert_eq!(i.passkeys[0].credential_id, "ABEiM0RVZneImaq7zN3u_w");
        assert!(i.passkeys[0].sign(&[0; 32], true).is_ok());
        assert_eq!(i.matches(&Target::web("https://example.com").unwrap()), Match::Site);
        assert_eq!(i.matches(&Target::web("https://c.example.org").unwrap()), Match::No);
        assert_eq!(i.matches(&Target::ios("ABCDE12345.com.example")), Match::NeedsConfirmation);
        assert_eq!(items[1].fields[0].value.expose(), "steam://ABC");
        assert_eq!(items[2].notes.expose(), "text");
        assert_eq!(items[3].fields.len(), 2);
        assert_eq!(notices.len(), 3, "{notices:?}");
        assert!(!format!("{notices:?}").contains("ABC"));
    }

    #[test]
    fn plain() {
        check(read(export().as_bytes(), None).unwrap());
        assert_eq!(read(b"{}", None).unwrap_err(), Error::Format("Bitwarden"));
        assert_eq!(read(br#"{"encrypted":true}"#, None).unwrap_err(), Error::AccountRestricted);
    }

    #[test]
    fn protected() {
        for (kind, iterations) in [(0, 5000), (1, 3)] {
            let mut master = [0u8; 32];
            if kind == 0 {
                pbkdf2::pbkdf2_hmac::<Sha256>(b"pw", b"c2FsdA==", iterations, &mut master);
            } else {
                Argon2::new(
                    Algorithm::Argon2id,
                    Version::V0x13,
                    Params::new(16 * 1024, iterations, 2, Some(32)).unwrap(),
                )
                .hash_password_into(b"pw", &Sha256::digest(b"c2FsdA=="), &mut master)
                .unwrap();
            }
            let hk = Hkdf::<Sha256>::from_prk(&master).unwrap();
            let (mut enc, mut mac_key, iv) = ([0u8; 32], [0u8; 32], [3u8; 16]);
            hk.expand(b"enc", &mut enc).unwrap();
            hk.expand(b"mac", &mut mac_key).unwrap();
            let ct = cbc::Encryptor::<Aes256>::new_from_slices(&enc, &iv)
                .unwrap()
                .encrypt_padded_vec::<Pkcs7>(export().as_bytes());
            let mut mac = Hmac::<Sha256>::new_from_slice(&mac_key).unwrap();
            mac.update(&iv);
            mac.update(&ct);
            let tag = mac.finalize().into_bytes();
            let data = format!("2.{}|{}|{}", BASE64.encode(&iv), BASE64.encode(&ct), BASE64.encode(&tag));
            let file = format!(
                r#"{{"encrypted":true,"passwordProtected":true,"salt":"c2FsdA==","kdfType":{kind},"kdfIterations":{iterations},
                "kdfMemory":16,"kdfParallelism":2,"encKeyValidation_DO_NOT_EDIT":"x","data":"{data}"}}"#
            );
            check(read(file.as_bytes(), Some("pw")).unwrap());
            assert_eq!(read(file.as_bytes(), Some("no")).unwrap_err(), Error::Decrypt);
            assert_eq!(read(file.as_bytes(), None).unwrap_err(), Error::PasswordNeeded);
        }
    }

    #[test]
    fn folders_come_too() {
        let file = br#"{"encrypted":false,"folders":[{"id":"a","name":"Work"}],"items":[
            {"type":1,"name":"In","folderId":"a"},{"type":1,"name":"Out","folderId":null},{"type":1,"name":"Lost","folderId":"b"}]}"#;
        let folders: Vec<String> = read(file, None).unwrap().0.into_iter().map(|i| i.folder).collect();
        assert_eq!(folders, ["Work", "", ""]);
    }

    #[test]
    fn old_http_logins_are_for_https_from_now_on() {
        let file =
            br#"{"encrypted":false,"items":[{"type":1,"name":"Bank","login":{"username":"u","password":"p",
            "uris":[{"uri":"http://bank.example.com/login"},{"uri":"http://192.168.1.10:8080"}]}}]}"#;
        let (items, notices) = read(file, None).unwrap();
        let at = |url: &str| items[0].matches(&Target::web(url).unwrap());
        assert_eq!((at("http://bank.example.com"), at("http://x.example.com")), (Match::No, Match::No));
        assert_eq!(at("https://bank.example.com"), Match::Exact);
        assert_eq!(at("http://192.168.1.10:8080"), Match::Exact);
        assert_eq!(notices.len(), 1);
        assert!(notices[0].message.contains("https"));
    }
}
