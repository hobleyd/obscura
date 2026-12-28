//! Authenticated encryption bound to where the ciphertext belongs.
//!
//! Layout: version (1) | nonce (24) | XChaCha20-Poly1305 ciphertext and tag.
//! 24-byte random nonces do not repeat in practice. The context is
//! authenticated, not stored: a ciphertext moved to another record, vault or
//! revision does not decrypt.

use crate::{
    Error, Result,
    secret::{Key, random},
};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const HEADER: usize = 25;
const BLOCK: usize = 256;

/// `purpose` and every part are length-prefixed, so no two contexts encode alike.
fn aad(purpose: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = b"obscura".to_vec();
    out.push(VERSION);
    for part in std::iter::once(&purpose.as_bytes()).chain(parts) {
        out.extend((part.len() as u64).to_be_bytes());
        out.extend(*part);
    }
    out
}

/// Encrypts, padded to 256 bytes so the server learns little from the size.
pub fn seal(key: &Key, purpose: &str, parts: &[&[u8]], plaintext: &[u8]) -> Vec<u8> {
    let used = 4 + plaintext.len();
    let mut padded = Zeroizing::new(Vec::with_capacity(used.next_multiple_of(BLOCK)));
    padded.extend(u32::try_from(plaintext.len()).expect("an item is under 4 GiB").to_be_bytes());
    padded.extend(plaintext);
    padded.resize(used.next_multiple_of(BLOCK), 0);

    let nonce: [u8; 24] = random();
    let sealed = XChaCha20Poly1305::new(key.as_bytes().into())
        .encrypt(&XNonce::from(nonce), Payload { msg: &padded, aad: &aad(purpose, parts) })
        .expect("encrypting to memory cannot fail");
    let mut out = Vec::with_capacity(HEADER + sealed.len());
    out.push(VERSION);
    out.extend(nonce);
    out.extend(sealed);
    out
}

pub fn open(key: &Key, purpose: &str, parts: &[&[u8]], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    match sealed.first() {
        Some(&VERSION) => {}
        Some(&other) => return Err(Error::UnsupportedVersion(other)),
        None => return Err(Error::Decrypt),
    }
    let nonce: [u8; 24] = sealed.get(1..HEADER).and_then(|n| n.try_into().ok()).ok_or(Error::Decrypt)?;
    let padded = Zeroizing::new(
        XChaCha20Poly1305::new(key.as_bytes().into())
            .decrypt(&XNonce::from(nonce), Payload { msg: &sealed[HEADER..], aad: &aad(purpose, parts) })
            .map_err(|_| Error::Decrypt)?,
    );
    let (length, rest) = padded.split_first_chunk::<4>().ok_or(Error::Decrypt)?;
    let length = u32::from_be_bytes(*length) as usize;
    Ok(Zeroizing::new(rest.get(..length).ok_or(Error::Decrypt)?.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_hides_length() {
        let key = Key::generate();
        for n in [0, 1, 251, 252, 253, 5000] {
            let sealed = seal(&key, "t", &[b"a"], &vec![7; n]);
            assert_eq!((sealed.len() - HEADER - 16) % BLOCK, 0);
            assert_eq!(*open(&key, "t", &[b"a"], &sealed).unwrap(), vec![7; n]);
        }
        assert_eq!(seal(&key, "t", &[], b"a").len(), seal(&key, "t", &[], b"abcdefgh").len());
    }

    #[test]
    fn rejects_every_flipped_byte_and_truncation() {
        let key = Key::generate();
        let sealed = seal(&key, "t", &[], b"hello");
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(open(&key, "t", &[], &bad).is_err(), "byte {i}");
            assert!(open(&key, "t", &[], &sealed[..i]).is_err(), "length {i}");
        }
    }

    #[test]
    fn context_is_binding_and_unambiguous() {
        let key = Key::generate();
        let sealed = seal(&key, "t", &[b"ab", b"c"], b"x");
        for (purpose, parts) in
            [("t", vec![&b"a"[..], b"bc"]), ("t", vec![&b"abc"[..]]), ("u", vec![&b"ab"[..], b"c"])]
        {
            assert_eq!(open(&key, purpose, &parts, &sealed), Err(Error::Decrypt));
        }
        assert!(open(&Key::generate(), "t", &[b"ab", b"c"], &sealed).is_err());
    }
}
