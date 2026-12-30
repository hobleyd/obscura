//! The web app's files, read once at the start. Optional: whoever controls the
//! server controls this code, so a person can prefer not to offer it.

use anyhow::Context;
use axum::{
    http::{HeaderName, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use std::{collections::HashMap, path::Path};

/// Its own files only, and no HTML from strings (`popup.js` never makes any). The
/// other address is for checking a new master password (`obscura_core::strength`).
const POLICY: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; \
    connect-src 'self' https://api.pwnedpasswords.com; worker-src 'self'; manifest-src 'self'; form-action 'none'; frame-ancestors 'none'; \
    base-uri 'none'; require-trusted-types-for 'script'; trusted-types obscura";

const HEADERS: [(HeaderName, HeaderValue); 4] = [
    (header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(POLICY)),
    (HeaderName::from_static("cross-origin-opener-policy"), HeaderValue::from_static("same-origin")),
    (HeaderName::from_static("cross-origin-resource-policy"), HeaderValue::from_static("same-origin")),
    (
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ),
];

#[derive(Default)]
pub struct Web(HashMap<String, (&'static str, Vec<u8>)>);

impl Web {
    /// Everything in `dir`. Serving from memory leaves no path to escape from.
    pub fn load(dir: &Path) -> anyhow::Result<Self> {
        let mut files = HashMap::new();
        let mut folders = vec![dir.to_owned()];
        while let Some(folder) = folders.pop() {
            for entry in
                std::fs::read_dir(&folder).with_context(|| format!("reading {}", folder.display()))?
            {
                let path = entry?.path();
                if path.is_dir() {
                    folders.push(path);
                    continue;
                }
                let kind = match path.extension().and_then(|e| e.to_str()) {
                    Some("html") => "text/html; charset=utf-8",
                    Some("js") => "text/javascript",
                    Some("css") => "text/css",
                    Some("wasm") => "application/wasm",
                    Some("png") => "image/png",
                    Some("webmanifest") => "application/manifest+json",
                    _ => continue,
                };
                let name = path.strip_prefix(dir)?.to_str().context("a file's name")?;
                let name = if name == "index.html" { "/".into() } else { format!("/{name}") };
                files.insert(name, (kind, std::fs::read(&path)?));
            }
        }
        anyhow::ensure!(files.contains_key("/"), "{} has no index.html", dir.display());
        Ok(Self(files))
    }

    pub fn get(&self, uri: &Uri) -> Response {
        match self.0.get(uri.path()) {
            Some((kind, bytes)) => (HEADERS, [(header::CONTENT_TYPE, *kind)], bytes.clone()).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }
}
