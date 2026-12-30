//! Which records belong to a site or app, and what to offer when one doesn't.
//!
//! This is the phishing defence: nothing is filled on `NeedsConfirmation` or
//! `No` until the person has seen exactly what they would be adding.

use crate::{Error, Result, item::Item};
use serde::{Deserialize, Serialize};
use unicode_security::confusable_detection::skeleton;
use url::{Host, Url};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Association {
    Website {
        /// Lower case, punycode.
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(default)]
        scope: Scope,
        /// Saved for plain http, so it may be filled there. Off for everything else.
        #[serde(default)]
        insecure: bool,
    },
    IosApp {
        bundle_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        team_id: Option<String>,
    },
    AndroidApp {
        package: String,
        /// SHA-256 of the signing certificates, hex. A package name alone
        /// proves nothing: any sideloaded app can claim one.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        certificates: Vec<String>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Any host under the same registrable domain.
    #[default]
    Site,
    /// This host and port only.
    Host,
}

/// Where credentials are being asked for, as reported by the browser or OS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Web(Url),
    Ios { bundle_id: String, team_id: Option<String> },
    Android { package: String, certificates: Vec<String> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Match {
    No,
    /// Names agree, but the app's signer isn't recorded or can't be checked.
    NeedsConfirmation,
    /// Another address of the same site: right only if nothing is `Exact`.
    Site,
    /// This very address or app.
    Exact,
}

/// "Add this site to the record?"
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Proposal {
    pub association: Association,
    /// Exactly what to show; never the page's title or an app's own name.
    pub display: String,
    pub warnings: Vec<Warning>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "site", rename_all = "snake_case")]
pub enum Warning {
    /// Resembles this site, already on the record: likely phishing.
    LooksLike(String),
    /// Plain http.
    Insecure,
    /// The name has non-Latin letters; the punycode is shown.
    Internationalised,
    /// The app's signer is unknown.
    UnknownSigner,
    /// The record has this app from another signer: likely a repackaged copy.
    DifferentSigner,
}

impl Target {
    pub fn web(url: &str) -> Result<Self> {
        let url = Url::parse(url).map_err(|_| Error::Invalid("address"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
            return Err(Error::Invalid("address"));
        }
        Ok(Self::Web(url))
    }

    /// Apple's App ID, `TEAMID.bundle.id`, or a bare bundle id.
    pub fn ios(app_id: &str) -> Self {
        let (team_id, bundle_id) = split_app_id(app_id);
        Self::Ios { bundle_id, team_id }
    }

    /// `package:HEX,HEX`: a package and the SHA-256s of its signers, if known.
    pub fn android(app: &str) -> Self {
        let (package, signers) = app.split_once(':').unwrap_or((app, ""));
        let certificates = signers.split(',').filter(|c| !c.is_empty()).map(str::to_lowercase).collect();
        Self::Android { package: package.into(), certificates }
    }
}

pub fn split_app_id(app_id: &str) -> (Option<String>, String) {
    match app_id.split_once('.') {
        Some((team, rest))
            if team.len() == 10 && team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) =>
        {
            (Some(team.into()), rest.into())
        }
        _ => (None, app_id.into()),
    }
}

/// The part someone registers, by the public suffix list, private suffixes
/// (github.io) included. None for IP addresses, localhost and bare suffixes.
fn registrable(host: &str) -> Option<&str> {
    if matches!(Host::parse(host), Ok(Host::Domain(_))) {
        psl::domain_str(host.trim_end_matches('.'))
    } else {
        None
    }
}

fn host_of(url: &Url) -> String {
    url.host_str().unwrap_or_default().trim_end_matches('.').to_owned()
}

impl Association {
    /// From an address, as typed or imported. A missing scheme means https.
    pub fn website(address: &str, scope: Scope) -> Result<Self> {
        let address = address.trim();
        let url = if address.contains("://") {
            Target::web(address)?
        } else {
            Target::web(&format!("https://{address}"))?
        };
        Ok(Self::from_target(&url, scope))
    }

    fn from_target(target: &Target, scope: Scope) -> Self {
        match target {
            Target::Web(url) => Self::Website {
                host: host_of(url),
                port: url.port(),
                scope,
                insecure: url.scheme() == "http",
            },
            Target::Ios { bundle_id, team_id } => {
                Self::IosApp { bundle_id: bundle_id.clone(), team_id: team_id.clone() }
            }
            Target::Android { package, certificates } => {
                Self::AndroidApp { package: package.clone(), certificates: certificates.clone() }
            }
        }
    }

    /// Imported from a manager that thought nothing of http: https from now on, if
    /// the address is on the internet. True if that changed it. What's on a home
    /// network may have nothing but http.
    pub fn secure(&mut self) -> bool {
        match self {
            Self::Website { host, insecure, .. }
                if *insecure && psl::suffix(host.as_bytes()).is_some_and(|s| s.is_known()) =>
            {
                *insecure = false;
                true
            }
            _ => false,
        }
    }

    /// The host, bundle id or package.
    pub fn name(&self) -> &str {
        match self {
            Self::Website { host, .. } => host,
            Self::IosApp { bundle_id, .. } => bundle_id,
            Self::AndroidApp { package, .. } => package,
        }
    }

    /// "example.com" for https://www.example.com. None where nothing is above the host.
    pub fn registrable(&self) -> Option<&str> {
        match self {
            Self::Website { host, .. } => registrable(host),
            _ => None,
        }
    }

    /// "example" for https://www.example.com: for suggesting, never for filling.
    pub fn site_label(&self) -> Option<&str> {
        self.registrable()?.split('.').next()
    }

    pub fn matches(&self, target: &Target) -> Match {
        match (self, target) {
            (Self::Website { host, port, scope, insecure }, Target::Web(url)) => {
                let there = host_of(url);
                let https = url.scheme() == "https";
                if *host == there && *port == url.port() {
                    return if https || *insecure { Match::Exact } else { Match::No };
                }
                // http can be faked by anyone on the network, for names that
                // don't even exist, so it's never more than one address.
                match (scope, registrable(host), registrable(&there)) {
                    (Scope::Site, Some(a), Some(b)) if https && a == b => Match::Site,
                    _ => Match::No,
                }
            }
            (Self::IosApp { bundle_id, team_id }, Target::Ios { bundle_id: b, team_id: t }) => {
                if bundle_id != b {
                    return Match::No;
                }
                match (team_id, t) {
                    (Some(x), Some(y)) if x == y => Match::Exact,
                    (Some(_), Some(_)) => Match::No,
                    _ => Match::NeedsConfirmation,
                }
            }
            (Self::AndroidApp { package, certificates }, Target::Android { package: p, certificates: c }) => {
                if package != p {
                    Match::No
                } else if certificates.is_empty() || c.is_empty() {
                    Match::NeedsConfirmation
                } else if c.iter().any(|c| certificates.iter().any(|k| k.eq_ignore_ascii_case(c))) {
                    Match::Exact
                } else {
                    Match::No
                }
            }
            _ => Match::No,
        }
    }
}

impl Item {
    pub fn matches(&self, target: &Target) -> Match {
        self.associations.iter().map(|a| a.matches(target)).max().unwrap_or(Match::No)
    }

    /// What to offer when this record was picked for a target it isn't for.
    pub fn propose(&self, target: &Target) -> Proposal {
        let mut warnings = Vec::new();
        let display = match target {
            Target::Web(url) => {
                let host = host_of(url);
                for a in &self.associations {
                    if let Association::Website { host: known, .. } = a
                        && looks_like(&host, known)
                    {
                        warnings.push(Warning::LooksLike(known.clone()));
                    }
                }
                if url.scheme() == "http" {
                    warnings.push(Warning::Insecure);
                }
                if host.split('.').any(|l| l.starts_with("xn--")) {
                    warnings.push(Warning::Internationalised);
                }
                match url.port() {
                    Some(port) => format!("{host}:{port}"),
                    None => host,
                }
            }
            Target::Ios { bundle_id, team_id } => {
                if team_id.is_none() {
                    warnings.push(Warning::UnknownSigner);
                }
                bundle_id.clone()
            }
            Target::Android { package, certificates } => {
                if certificates.is_empty() {
                    warnings.push(Warning::UnknownSigner);
                }
                package.clone()
            }
        };
        let other_signer = |a: &Association| match (a, target) {
            (Association::IosApp { bundle_id, .. }, Target::Ios { bundle_id: b, .. }) => {
                bundle_id == b && a.matches(target) == Match::No
            }
            (Association::AndroidApp { package, .. }, Target::Android { package: p, .. }) => {
                package == p && a.matches(target) == Match::No
            }
            _ => false,
        };
        if self.associations.iter().any(other_signer) {
            warnings.push(Warning::DifferentSigner);
        }
        // Only the host that was seen: covering the whole site is a choice to make.
        Proposal { association: Association::from_target(target, Scope::Host), display, warnings }
    }

    /// Applies an accepted proposal. An app whose signer was missing is
    /// completed in place, not listed twice.
    pub fn accept(&mut self, proposal: Proposal, now: u64) {
        let new = proposal.association;
        if self.associations.contains(&new) {
            return;
        }
        let unsigned = self.associations.iter_mut().find(|a| match (&**a, &new) {
            (
                Association::IosApp { bundle_id: a, team_id: None },
                Association::IosApp { bundle_id: b, .. },
            ) => a == b,
            (
                Association::AndroidApp { package: a, certificates },
                Association::AndroidApp { package: b, .. },
            ) => a == b && certificates.is_empty(),
            _ => false,
        });
        match unsigned {
            Some(old) => *old = new,
            None => self.associations.push(new),
        }
        self.modified = now;
    }
}

fn looks_like(host: &str, known: &str) -> bool {
    let (Some(a), Some(b)) = (registrable(host), registrable(known)) else {
        return false;
    };
    if a == b {
        return false;
    }
    // example.com.evil.net
    if format!(".{host}.").contains(&format!(".{b}.")) {
        return true;
    }
    let label = |d: &str| {
        let unicode = idna::domain_to_unicode(d).0;
        let first = unicode.split('.').next().unwrap_or_default().to_lowercase();
        skeleton(&first).collect::<Vec<char>>()
    };
    let (a, b) = (label(a), label(b));
    let allowed = match b.len() {
        0..4 => 0,
        4..8 => 1,
        _ => 2,
    };
    // Zero edits is the same name under another suffix, or in lookalike letters.
    distance(&a, &b) <= allowed
}

/// Edit distance, counting a swap of neighbours as one.
fn distance(a: &[char], b: &[char]) -> usize {
    let mut d = vec![vec![0; b.len() + 1]; a.len() + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            d[i][j] = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[a.len()][b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(address: &str) -> Association {
        Association::website(address, Scope::Site).unwrap()
    }
    fn web(url: &str) -> Target {
        Target::web(url).unwrap()
    }

    #[test]
    fn websites() {
        use Match::{Exact, No, Site};
        for (saved, url, want) in [
            ("example.com", "https://login.example.com/x", Site),
            ("https://www.example.com.au", "https://example.com.au", Site),
            ("example.com", "https://example.com.evil.net", No),
            ("example.com", "https://notexample.com", No),
            ("example.com", "https://example.com@evil.net/", No),
            ("example.com", "http://example.com", No),
            ("http://example.com", "https://example.com", Exact),
            ("http://example.com", "http://example.com", Exact),
            // Anyone on the network could invent these.
            ("http://example.com", "http://login.example.com", No),
            ("http://example.com", "http://example.com:81", No),
            ("http://example.com", "https://login.example.com", Site),
            ("https://nas.example.com:5001", "https://nas.example.com:5001", Exact),
            ("https://nas.example.com:5001", "https://nas.example.com", Site),
            // Shared suffixes: neighbours are strangers.
            ("a.com.au", "https://b.com.au", No),
            ("me.github.io", "https://you.github.io", No),
            // No registrable domain: exact host and port.
            ("http://192.168.1.10:8080", "http://192.168.1.10:8080/a", Exact),
            ("http://192.168.1.10:8080", "http://192.168.1.10:9090", No),
            ("http://192.168.1.10", "http://192.168.1.11", No),
            ("http://localhost:3000", "http://localhost:3000", Exact),
            ("EXAMPLE.com.", "https://example.com", Exact),
        ] {
            assert_eq!(site(saved).matches(&web(url)), want, "{saved} at {url}");
        }
        let host = Association::website("a.example.com", Scope::Host).unwrap();
        assert_eq!(host.matches(&web("https://a.example.com")), Exact);
        assert_eq!(host.matches(&web("https://b.example.com")), No);
        assert_eq!(host.matches(&web("https://a.example.com:8443")), No);
        assert!(Target::web("javascript:alert(1)").is_err());
        assert!(Target::web("file:///etc/passwd").is_err());
    }

    #[test]
    fn imported_http_becomes_https_except_at_home() {
        for (address, changes) in [
            ("http://bank.com", true),
            ("https://bank.com", false),
            ("http://192.168.1.10", false),
            ("http://nas.lan", false),
            ("http://localhost:3000", false),
        ] {
            let mut a = site(address);
            assert_eq!(a.secure(), changes, "{address}");
            let http = web(&address.replace("https", "http"));
            assert_eq!(
                a.matches(&http) == Match::Exact,
                !changes && address.starts_with("http:"),
                "{address}"
            );
        }
    }

    #[test]
    fn apps_are_matched_by_signer() {
        let android = |certs: &[&str]| Target::Android {
            package: "com.bank".into(),
            certificates: certs.iter().map(|c| c.to_string()).collect(),
        };
        let saved = Association::from_target(&android(&["AB"]), Scope::Host);
        assert_eq!(saved.matches(&android(&["ab"])), Match::Exact);
        assert_eq!(saved.matches(&android(&["cd"])), Match::No);
        assert_eq!(saved.matches(&android(&[])), Match::NeedsConfirmation);

        let saved = Association::from_target(&Target::ios("ABCDE12345.com.bank"), Scope::Host);
        assert_eq!(saved.matches(&Target::ios("ABCDE12345.com.bank")), Match::Exact);
        assert_eq!(saved.matches(&Target::ios("ZZZZZ12345.com.bank")), Match::No);
        assert_eq!(saved.matches(&Target::ios("com.bank")), Match::NeedsConfirmation);
        assert_eq!(saved.matches(&web("https://bank.com")), Match::No);
    }

    #[test]
    fn offers_to_add_what_is_missing() {
        let mut item = Item { associations: vec![site("example.com")], ..Item::default() };
        let p = item.propose(&web("https://unrelated.org/login"));
        assert_eq!((p.display.as_str(), p.warnings.len()), ("unrelated.org", 0));
        item.accept(p, 9);
        assert_eq!(item.modified, 9);
        assert_eq!(item.matches(&web("https://unrelated.org")), Match::Exact);
        assert_eq!(item.matches(&web("https://other.unrelated.org")), Match::No);

        // An imported app gains its signer rather than a second entry.
        item.associations = vec![Association::AndroidApp { package: "com.x".into(), certificates: vec![] }];
        let target = Target::Android { package: "com.x".into(), certificates: vec!["ab".into()] };
        let p = item.propose(&target);
        item.accept(p, 10);
        assert_eq!((item.associations.len(), item.matches(&target)), (1, Match::Exact));
    }

    #[test]
    fn warns_about_a_repackaged_app() {
        let app =
            |cert: &str| Target::Android { package: "com.bank".into(), certificates: vec![cert.into()] };
        let pairs = [
            (app("aa"), app("bb")),
            (Target::ios("ABCDE12345.com.bank"), Target::ios("ZZZZZ12345.com.bank")),
        ];
        for (real, fake) in pairs {
            let mut item =
                Item { associations: vec![Association::from_target(&real, Scope::Host)], ..Item::default() };
            let p = item.propose(&fake);
            assert_eq!(p.warnings, [Warning::DifferentSigner]);
            // Even if accepted, the genuine app's entry is untouched.
            item.accept(p, 1);
            assert_eq!((item.associations.len(), item.matches(&real)), (2, Match::Exact));
        }
    }

    #[test]
    fn warns_about_lookalikes() {
        let item = Item { associations: vec![site("paypal.com")], ..Item::default() };
        let looks = |url: &str| {
            let p = item.propose(&web(url));
            p.warnings.contains(&Warning::LooksLike("paypal.com".into()))
        };
        for bad in [
            "https://paypa1.com",
            "https://paypla.com",
            "https://paypal.com.evil.net",
            "https://paypal.co",
            // Cyrillic а
            "https://p\u{430}ypal.com",
        ] {
            assert!(looks(bad), "{bad}");
        }
        assert!(!looks("https://example.org"));
        let p = item.propose(&web("http://p\u{430}ypal.com"));
        assert!(p.display.starts_with("xn--"));
        assert!(p.warnings.contains(&Warning::Insecure) && p.warnings.contains(&Warning::Internationalised));
    }
}
