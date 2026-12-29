//! New passwords.

use crate::secret::{SecretString, random};
use zeroize::Zeroizing;

const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGIT: &[u8] = b"23456789";
const SYMBOL: &[u8] = b"!#$%&*+-=?@^_";

/// Evenly from `0..n`, by discarding the bytes that would favour some values.
fn below(n: usize) -> usize {
    let limit = 256 - 256 % n;
    loop {
        let byte = usize::from(random::<1>()[0]);
        if byte < limit {
            return byte % n;
        }
    }
}

/// At least one of each kind; no l, I, O, 0 or 1, which look alike.
pub fn password(length: usize, symbols: bool) -> SecretString {
    let length = length.clamp(8, 128);
    let kinds: &[&[u8]] = if symbols { &[LOWER, UPPER, DIGIT, SYMBOL] } else { &[LOWER, UPPER, DIGIT] };
    let all = kinds.concat();
    // Whole passwords are redrawn, rather than a kind forced into place, so
    // every acceptable password is equally likely.
    loop {
        let made: Zeroizing<Vec<u8>> = Zeroizing::new((0..length).map(|_| all[below(all.len())]).collect());
        if kinds.iter().all(|kind| made.iter().any(|c| kind.contains(c))) {
            return SecretString::new(std::str::from_utf8(&made).expect("ASCII"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_every_kind_and_the_right_length() {
        for (length, symbols) in [(8, true), (20, true), (20, false), (128, true)] {
            for _ in 0..50 {
                let p = password(length, symbols);
                let p = p.expose();
                assert_eq!(p.len(), length);
                assert!(p.bytes().any(|c| c.is_ascii_digit()) && p.bytes().any(|c| c.is_ascii_uppercase()));
                assert_eq!(p.bytes().any(|c| c.is_ascii_punctuation()), symbols);
            }
        }
        assert_ne!(password(20, true), password(20, true));
        assert_eq!(password(1, true).expose().len(), 8);
    }

    #[test]
    fn draws_evenly() {
        let mut seen = [0u32; 70];
        (0..70_000).for_each(|_| seen[below(70)] += 1);
        assert!(seen.iter().all(|n| (800..1200).contains(n)), "{seen:?}");
    }
}
