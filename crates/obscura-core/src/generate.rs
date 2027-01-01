//! New passwords and pass phrases.

use crate::secret::{SecretString, random};
use serde::{Deserialize, Serialize};
use std::ops::RangeInclusive;
use zeroize::Zeroizing;

const LOWER: &str = "abcdefghijkmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGIT: &str = "23456789";

const LENGTH: RangeInclusive<usize> = 8..=128;
/// Four words are 51 bits: enough against guessing at a site, and the least
/// that's worth offering.
const WORDS: RangeInclusive<usize> = 4..=12;

/// How the person wants them made.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Recipe {
    /// Of a password, in characters.
    pub length: usize,
    /// The special characters a password may have. None if empty.
    pub symbols: String,
    /// In a pass phrase.
    pub words: usize,
    /// Between them: punctuation or a space.
    pub separator: char,
}

impl Default for Recipe {
    fn default() -> Self {
        Self { length: 20, symbols: "!#$%&*+-=?@^_".into(), words: 5, separator: '-' }
    }
}

impl Recipe {
    /// The nearest one that can be followed.
    pub fn tidy(self) -> Self {
        let mut symbols = String::new();
        for c in self.symbols.chars().filter(char::is_ascii_punctuation) {
            if !symbols.contains(c) {
                symbols.push(c);
            }
        }
        let fits = self.separator == ' ' || self.separator.is_ascii_punctuation();
        Self {
            length: self.length.clamp(*LENGTH.start(), *LENGTH.end()),
            symbols,
            words: self.words.clamp(*WORDS.start(), *WORDS.end()),
            separator: if fits { self.separator } else { Self::default().separator },
        }
    }
}

/// Evenly from `0..n`, by discarding the draws that would favour some values.
fn below(n: usize) -> usize {
    let limit = 65536 - 65536 % n;
    loop {
        let draw = usize::from(u16::from_le_bytes(random()));
        if draw < limit {
            return draw % n;
        }
    }
}

/// At least one of each kind; no l, I, O, 0 or 1, which look alike.
pub fn password(recipe: &Recipe) -> SecretString {
    let Recipe { length, symbols, .. } = recipe.clone().tidy();
    let kinds: Vec<&[u8]> =
        [LOWER, UPPER, DIGIT, &symbols].into_iter().filter(|k| !k.is_empty()).map(str::as_bytes).collect();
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

fn list() -> Vec<&'static str> {
    include_str!("words.txt").lines().filter(|line| !line.starts_with('#')).collect()
}

/// Each word is one of 7772: 12.9 bits.
pub fn phrase(recipe: &Recipe) -> SecretString {
    let Recipe { words, separator, .. } = recipe.clone().tidy();
    let list = list();
    // Big enough from the start: growing would leave copies behind.
    let mut made = String::with_capacity(words * 16);
    for i in 0..words {
        if i > 0 {
            made.push(separator);
        }
        made.push_str(list[below(list.len())]);
    }
    SecretString::new(made)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipe(length: usize, symbols: &str) -> Recipe {
        Recipe { length, symbols: symbols.into(), ..Recipe::default() }
    }

    #[test]
    fn has_every_kind_and_the_right_length() {
        for (length, symbols) in [(8, "!#$%"), (20, "-"), (20, ""), (128, "!@")] {
            for _ in 0..50 {
                let p = password(&recipe(length, symbols));
                let p = p.expose();
                assert_eq!(p.len(), length);
                assert!(p.bytes().any(|c| c.is_ascii_digit()) && p.bytes().any(|c| c.is_ascii_uppercase()));
                assert_eq!(p.chars().any(|c| c.is_ascii_punctuation()), !symbols.is_empty());
                assert!(p.chars().all(|c| c.is_ascii_alphanumeric() || symbols.contains(c)), "{p}");
            }
        }
        assert_ne!(password(&Recipe::default()), password(&Recipe::default()));
    }

    #[test]
    fn has_the_right_words_and_separator() {
        let list = list();
        assert_eq!(list.len(), 7772);
        assert!(list.iter().all(|w| (3..=9).contains(&w.len()) && w.bytes().all(|c| c.is_ascii_lowercase())));
        assert_eq!(list.iter().collect::<std::collections::BTreeSet<_>>().len(), list.len());
        for (words, separator) in [(4, '-'), (5, ' '), (12, '.')] {
            for _ in 0..20 {
                let p = phrase(&Recipe { words, separator, ..Recipe::default() });
                let found: Vec<_> = p.expose().split(separator).collect();
                assert_eq!(found.len(), words);
                assert!(found.iter().all(|w| list.contains(w)), "{found:?}");
            }
        }
        assert_ne!(phrase(&Recipe::default()), phrase(&Recipe::default()));
    }

    #[test]
    fn tidies_what_it_cannot_follow() {
        let odd = Recipe { length: 1, symbols: "a!! é@!\n".into(), words: 99, separator: 'x' };
        assert_eq!(odd.tidy(), Recipe { length: 8, symbols: "!@".into(), words: 12, separator: '-' });
        assert_eq!(Recipe::default().tidy(), Recipe::default());
    }

    #[test]
    fn draws_evenly() {
        let mut seen = [0u32; 57];
        for _ in 0..57_000 {
            seen[below(57)] += 1;
        }
        // 1000 each, with a standard deviation of about 31.
        assert!(seen.iter().all(|&n| (800..1200).contains(&n)), "{seen:?}");
        // The list's whole length is in reach, its last word included.
        assert!((0..200_000).map(|_| below(7772)).max() > Some(7700));
    }
}
