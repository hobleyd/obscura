//! What Android leaves to a password manager: deciding whether an app may use a
//! site's passkeys, and writing the client data for it.

use crate::passkeys::{decode, encode};
use data_encoding::HEXLOWER_PERMISSIVE;
use obscura_core::{Error, Result, matching::Target};
use serde::Serialize;
use serde_json::Value;

/// Digital Asset Links: the site names the app and one of its signers.
/// Statements that only point to others (`include`) aren't followed.
pub fn site_trusts(links: &str, app: &Target) -> bool {
    let Target::Android { package, certificates } = app else { return false };
    let Ok(Value::Array(statements)) = serde_json::from_str(links) else { return false };
    statements.iter().any(|s| {
        let to = &s["target"];
        let shares = s["relation"]
            .as_array()
            .is_some_and(|r| r.iter().any(|r| r == "delegate_permission/common.get_login_creds"));
        let signed = to["sha256_cert_fingerprints"].as_array().is_some_and(|known| {
            known.iter().filter_map(Value::as_str).any(|k| {
                let k = k.replace(':', "");
                certificates.iter().any(|c| c.eq_ignore_ascii_case(&k))
            })
        });
        shares && to["namespace"] == "android_app" && to["package_name"] == package.as_str() && signed
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientData<'a> {
    r#type: &'a str,
    challenge: &'a str,
    origin: &'a str,
    cross_origin: bool,
    android_package_name: &'a str,
}

/// The origin is the app's signer, which the site checks.
pub fn client_data(create: bool, challenge: &str, app: &Target) -> Result<String> {
    let Target::Android { package, certificates } = app else { return Err(Error::Invalid("app")) };
    // Several signers at once is rare, and there's no telling which the site expects.
    let [signer] = certificates.as_slice() else { return Err(Error::Invalid("app")) };
    let signer = HEXLOWER_PERMISSIVE.decode(signer.as_bytes()).map_err(|_| Error::Invalid("app"))?;
    let data = ClientData {
        r#type: if create { "webauthn.create" } else { "webauthn.get" },
        challenge: &encode(&decode(challenge)?),
        origin: &format!("android:apk-key-hash:{}", encode(&signer)),
        cross_origin: false,
        android_package_name: package,
    };
    serde_json::to_string(&data).map_err(|_| Error::Invalid("challenge"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_app_the_site_names_is_trusted() {
        let links = |relation: &str, package: &str, print: &str| {
            serde_json::json!([
                { "relation": ["delegate_permission/common.handle_all_urls"], "target": { "namespace": "web", "site": "https://x.example" } },
                { "relation": [relation], "target": {
                    "namespace": "android_app", "package_name": package, "sha256_cert_fingerprints": ["00:11", print] } }
            ])
            .to_string()
        };
        let (creds, app) = ("delegate_permission/common.get_login_creds", Target::android("com.x:ab12"));
        assert!(site_trusts(&links(creds, "com.x", "AB:12"), &app));
        assert!(!site_trusts(&links(creds, "com.x", "AB:13"), &app));
        assert!(!site_trusts(&links(creds, "com.y", "AB:12"), &app));
        // Opening a site's links isn't permission to sign in to it.
        assert!(!site_trusts(&links("delegate_permission/common.handle_all_urls", "com.x", "AB:12"), &app));
        assert!(!site_trusts(&links(creds, "com.x", "AB:12"), &Target::android("com.x")));
        assert!(!site_trusts("<html>", &app) && !site_trusts("{}", &app) && !site_trusts("[{}]", &app));
    }

    #[test]
    fn client_data_names_the_signer() {
        assert_eq!(
            client_data(false, "Y2g", &Target::android("com.x:00ff")).unwrap(),
            r#"{"type":"webauthn.get","challenge":"Y2g","origin":"android:apk-key-hash:AP8","crossOrigin":false,"androidPackageName":"com.x"}"#
        );
        assert!(client_data(true, "Y2g", &Target::android("com.x")).is_err());
        assert!(client_data(true, "not base64!", &Target::android("com.x:00ff")).is_err());
    }
}
