//! Limits on what strangers can ask for, held in memory.

use obscura_core::{Uuid, secret::random};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

const BURST: f64 = 30.0;
const PER_SECOND: f64 = 0.5;
const MAX_CLIENTS: usize = 10_000;

/// A token bucket for each address.
#[derive(Default)]
pub struct Limiter(Mutex<HashMap<IpAddr, (f64, Instant)>>);

impl Limiter {
    pub fn allow(&self, client: IpAddr, now: Instant) -> bool {
        // One household or attacker has a whole IPv6 /64.
        let client = match client.to_canonical() {
            IpAddr::V6(ip) => IpAddr::V6((ip.to_bits() >> 64 << 64).into()),
            v4 => v4,
        };
        let refill = |(tokens, at): (f64, Instant)| {
            (tokens + now.saturating_duration_since(at).as_secs_f64() * PER_SECOND).min(BURST)
        };
        let mut clients = self.0.lock().expect("not poisoned");
        if clients.len() >= MAX_CLIENTS && !clients.contains_key(&client) {
            clients.retain(|_, bucket| refill(*bucket) < BURST);
            if clients.len() >= MAX_CLIENTS {
                return false;
            }
        }
        let bucket = clients.entry(client).or_insert((BURST, now));
        let tokens = refill(*bucket);
        let allowed = tokens >= 1.0;
        *bucket = (if allowed { tokens - 1.0 } else { tokens }, now);
        allowed
    }
}

const LIFETIME: Duration = Duration::from_secs(120);
const MAX_PENDING: usize = 10_000;

/// Challenges given out and not yet answered. Each works once.
#[derive(Default)]
pub struct Challenges(Mutex<HashMap<[u8; 32], (Uuid, Uuid, Instant)>>);

impl Challenges {
    /// None if too many are waiting.
    pub fn issue(&self, account: Uuid, device: Uuid, now: Instant) -> Option<[u8; 32]> {
        let mut pending = self.0.lock().expect("not poisoned");
        if pending.len() >= MAX_PENDING {
            pending.retain(|_, (.., at)| now.saturating_duration_since(*at) < LIFETIME);
            if pending.len() >= MAX_PENDING {
                return None;
            }
        }
        let nonce = random();
        pending.insert(nonce, (account, device, now));
        Some(nonce)
    }

    /// Uses one up, whether or not it turns out to fit.
    pub fn take(&self, nonce: &[u8], account: Uuid, device: Uuid, now: Instant) -> Option<[u8; 32]> {
        let nonce: [u8; 32] = nonce.try_into().ok()?;
        let (a, d, at) = self.0.lock().expect("not poisoned").remove(&nonce)?;
        (a == account && d == device && now.saturating_duration_since(at) < LIFETIME).then_some(nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_each_address_and_recovers() {
        let (l, t) = (Limiter::default(), Instant::now());
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!((0..100).filter(|_| l.allow(ip("192.0.2.1"), t)).count(), 30);
        assert!(l.allow(ip("192.0.2.2"), t));
        assert!(!l.allow(ip("::ffff:192.0.2.1"), t));
        assert!(l.allow(ip("192.0.2.1"), t + Duration::from_secs(2)));
        assert_eq!((0..100).filter(|n| l.allow(ip(&format!("2001:db8::{n}")), t)).count(), 30);
    }

    #[test]
    fn challenges_work_once_for_whom_they_were_made_and_expire() {
        let (c, t) = (Challenges::default(), Instant::now());
        let (a, d) = (Uuid::new_v4(), Uuid::new_v4());
        let n = c.issue(a, d, t).unwrap();
        assert_eq!(c.take(&n, a, d, t), Some(n));
        assert_eq!(c.take(&n, a, d, t), None);
        let n = c.issue(a, d, t).unwrap();
        assert_eq!(c.take(&n, a, Uuid::new_v4(), t), None);
        let n = c.issue(a, d, t).unwrap();
        assert_eq!(c.take(&n, a, d, t + LIFETIME), None);
    }
}
