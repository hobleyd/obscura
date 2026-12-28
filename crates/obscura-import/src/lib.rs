//! Reads exports from Bitwarden and 2FAS, on the device.
//!
//! Both offer password-protected exports, and both kinds are read here, so
//! there is no need to leave a plaintext export on disk.

pub mod bitwarden;
pub mod twofas;

use obscura_core::{item::Item, matching::Association, totp::Totp};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("this is not a {0} export")]
    Format(&'static str),
    #[error("this export is protected: its password is needed")]
    PasswordNeeded,
    #[error("wrong password, or the export is damaged")]
    Decrypt,
    #[error("this export is tied to a Bitwarden account; export again as \"password protected\"")]
    AccountRestricted,
}

/// Something that needs a look. Never holds a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub entry: String,
    pub message: String,
}

fn simplify(text: &str) -> String {
    text.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

/// For each code, the one login it clearly belongs to, for the person to
/// confirm. None if there is no candidate or more than one.
pub fn suggest(items: &[Item], codes: &[Totp]) -> Vec<Option<usize>> {
    codes
        .iter()
        .map(|code| {
            let issuer = simplify(&code.issuer);
            if issuer.is_empty() {
                return None;
            }
            let mut found = items.iter().enumerate().filter(|(_, item)| {
                let named = simplify(&item.title) == issuer
                    || item
                        .associations
                        .iter()
                        .filter_map(Association::site_label)
                        .any(|l| simplify(l) == issuer);
                named && (code.account.is_empty() || code.account.eq_ignore_ascii_case(&item.username))
            });
            match (found.next(), found.next()) {
                (Some((i, _)), None) => Some(i),
                _ => None,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use obscura_core::matching::Scope;

    #[test]
    fn suggests_only_a_single_clear_match() {
        let item = |title: &str, site: &str, user: &str| Item {
            title: title.into(),
            username: user.into(),
            associations: vec![Association::website(site, Scope::Site).unwrap()],
            ..Item::default()
        };
        let items = [
            item("Work code", "https://www.github.com", "me"),
            item("Work code 2", "https://github.com", "other"),
            item("Dropbox", "https://db.example", "me"),
        ];
        let code = |issuer: &str, account: &str| {
            let mut t = Totp::parse("JBSWY3DPEHPK3PXP").unwrap();
            (t.issuer, t.account) = (issuer.into(), account.into());
            t
        };
        let codes = [
            code("GitHub", "ME"),
            code("GitHub", ""),
            code("Drop Box", ""),
            code("Nope", "me"),
            code("", "me"),
        ];
        assert_eq!(suggest(&items, &codes), [Some(0), None, Some(2), None, None]);
    }
}
