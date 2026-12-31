//! Making a source that keeps presenting wrong credentials wait.
//!
//! A wait that only delays the answer to a wrong guess limits nothing:
//! the guess was still tried. So while a source waits, nothing it
//! presents is looked at, right or wrong. That would let anyone who
//! shares an address with an assistant (a hosted one comes from its
//! vendor's addresses, with everybody else's) shut that assistant out by
//! guessing badly on purpose. So a source that has once presented a good
//! credential is never made to wait. What is left is a limit on sources
//! the door has never let in.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Wrong tries a source gets before it is made to wait.
pub const FREE: u32 = 5;
/// The longest wait, reached after nine more.
pub const LONGEST: Duration = Duration::from_secs(300);
/// How many sources are remembered.
const MOST: usize = 4096;
/// How long a source that is not waiting is remembered.
const FORGET: Duration = Duration::from_secs(3600);

struct Source {
    /// It has presented a good credential.
    good: bool,
    failures: u32,
    until: Option<Instant>,
    seen: Instant,
}

#[derive(Default)]
pub struct Backoff {
    sources: HashMap<IpAddr, Source>,
}

/// Where a request came from, as the proxy in front of the door says: the
/// last address in `X-Forwarded-For`, which is the one the proxy itself
/// saw. `None` when no proxy said.
///
/// One IPv6 network counts as one source, since whoever has an address
/// in it has all of them.
pub fn source(forwarded: Option<&str>) -> Option<IpAddr> {
    let last = forwarded?.rsplit(',').next()?.trim();
    Some(match last.parse::<IpAddr>().ok()?.to_canonical() {
        IpAddr::V6(v6) if !v6.is_loopback() => {
            let network = u128::from(v6) & !u128::from(u64::MAX);
            IpAddr::V6(network.into())
        }
        other => other,
    })
}

impl Backoff {
    /// How long `from` has still to wait, if it has to.
    pub fn wait(&self, from: IpAddr, now: Instant) -> Option<Duration> {
        let source = self.sources.get(&from)?;
        let left = source.until?.checked_duration_since(now)?;
        (!source.good && !left.is_zero()).then_some(left)
    }

    /// Notes a wrong credential from `from`. Returns how many it has
    /// presented and how long it now waits.
    pub fn failed(&mut self, from: IpAddr, now: Instant) -> (u32, Option<Duration>) {
        self.make_room(from, now);
        let source = self.sources.entry(from).or_insert(Source {
            good: false,
            failures: 0,
            until: None,
            seen: now,
        });
        source.seen = now;
        source.failures = source.failures.saturating_add(1);
        if source.good || source.failures <= FREE {
            return (source.failures, None);
        }
        // One second, then twice as long each time.
        let doublings = (source.failures - FREE - 1).min(16);
        let wait = Duration::from_secs(1 << doublings).min(LONGEST);
        source.until = Some(now + wait);
        (source.failures, Some(wait))
    }

    /// Notes a good credential from `from`.
    pub fn passed(&mut self, from: IpAddr, now: Instant) {
        if let Some(source) = self.sources.get_mut(&from) {
            if !source.good {
                *source = Source {
                    good: true,
                    failures: 0,
                    until: None,
                    seen: now,
                };
            }
            source.seen = now;
            return;
        }
        self.make_room(from, now);
        self.sources.insert(
            from,
            Source {
                good: true,
                failures: 0,
                until: None,
                seen: now,
            },
        );
    }

    /// Keeps the table bounded. A source that has been let in is the last
    /// to go, so a crowd of strangers cannot push it out.
    fn make_room(&mut self, coming: IpAddr, now: Instant) {
        if self.sources.len() < MOST || self.sources.contains_key(&coming) {
            return;
        }
        self.sources.retain(|_, s| {
            let waiting = s.until.is_some_and(|until| until > now);
            s.good || waiting || now.duration_since(s.seen) < FORGET
        });
        if self.sources.len() < MOST {
            return;
        }
        let oldest = |good: bool| {
            self.sources
                .iter()
                .filter(|(_, s)| s.good == good)
                .min_by_key(|(_, s)| s.seen)
                .map(|(ip, _)| *ip)
        };
        if let Some(ip) = oldest(false).or_else(|| oldest(true)) {
            self.sources.remove(&ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_source_is_the_address_the_proxy_saw() {
        assert_eq!(source(None), None);
        assert_eq!(source(Some("not an address")), None);
        assert_eq!(source(Some("203.0.113.7")), Some(ip("203.0.113.7")));
        // What a client wrote in the header itself comes first, and is
        // not believed.
        assert_eq!(
            source(Some("10.0.0.1, 198.51.100.9")),
            Some(ip("198.51.100.9"))
        );
        assert_eq!(
            source(Some("2001:db8:1:2:aaaa:bbbb:cccc:dddd")),
            Some(ip("2001:db8:1:2::")),
            "one network, one source"
        );
        assert_eq!(source(Some("::ffff:203.0.113.7")), Some(ip("203.0.113.7")));
        assert_eq!(source(Some("::1")), Some(ip("::1")));
    }

    #[test]
    fn a_stranger_waits_longer_each_time_and_is_not_heard_meanwhile() {
        let mut b = Backoff::default();
        let (stranger, other) = (ip("203.0.113.7"), ip("203.0.113.8"));
        let start = Instant::now();
        for n in 1..=FREE {
            assert_eq!(b.failed(stranger, start), (n, None));
            assert_eq!(b.wait(stranger, start), None);
        }
        let second = Duration::from_secs(1);
        assert_eq!(b.failed(stranger, start), (FREE + 1, Some(second)));
        assert_eq!(b.wait(stranger, start), Some(second));
        assert_eq!(b.wait(other, start), None, "nobody else waits");
        // Asking again while waiting does not make the wait longer.
        assert_eq!(
            b.wait(stranger, start + second / 2),
            Some(second / 2),
            "the wait runs down"
        );
        let mut now = start + second;
        assert_eq!(b.wait(stranger, now), None);
        let mut waits = Vec::new();
        for _ in 0..12 {
            let (_, wait) = b.failed(stranger, now);
            let wait = wait.unwrap();
            waits.push(wait.as_secs());
            now += wait;
        }
        assert_eq!(waits, [2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300, 300]);
    }

    #[test]
    fn a_source_that_was_let_in_never_waits() {
        let mut b = Backoff::default();
        let shared = ip("198.51.100.9");
        let now = Instant::now();
        // Shut out first, then let in: the wait ends there.
        for _ in 0..FREE + 3 {
            b.failed(shared, now);
        }
        assert!(b.wait(shared, now).is_some());
        b.passed(shared, now);
        assert_eq!(b.wait(shared, now), None);
        // Someone else at the same address guessing badly changes nothing.
        for _ in 0..1000 {
            assert_eq!(b.failed(shared, now).1, None);
        }
        assert_eq!(b.wait(shared, now), None);
    }

    #[test]
    fn a_crowd_of_strangers_does_not_push_out_a_source_that_was_let_in() {
        let mut b = Backoff::default();
        let now = Instant::now();
        let known = ip("198.51.100.9");
        b.passed(known, now);
        for n in 0..(MOST as u32 * 2) {
            let stranger = IpAddr::V4((0x0a00_0000 + n).into());
            b.failed(stranger, now + Duration::from_millis(u64::from(n)));
        }
        assert!(b.sources.len() <= MOST);
        assert!(b.sources.get(&known).is_some_and(|s| s.good));
    }
}
