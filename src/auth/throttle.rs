//! In-memory attempt limiter for endpoints that an unauthenticated client can reach.

use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

/// The limiter stops tracking new keys at this size, which bounds its memory use.
const MAX_KEYS: usize = 10_000;

/// At most `max` events per key within `window`.
#[derive(Debug, Clone, Copy)]
pub struct Limit {
    pub max: usize,
    pub window: Duration,
}

/// Counts events per key over a sliding window.
///
/// The counts live in process memory, so a restart clears them.
#[derive(Debug, Default)]
pub struct AttemptLimiter {
    events: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl AttemptLimiter {
    /// Returns `Err(wait)` if `key` has reached `limit`. `wait` is the time until the oldest
    /// counted event leaves the window.
    pub fn check(&self, key: &str, limit: Limit) -> Result<(), Duration> {
        let now = Instant::now();
        let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let Some(times) = events.get_mut(key) else {
            return Ok(());
        };
        expire(times, now, limit.window);
        if times.len() < limit.max {
            return Ok(());
        }
        let oldest_counted = times[times.len() - limit.max];
        Err(limit.window.saturating_sub(now - oldest_counted))
    }

    /// Records one event for `key`.
    pub fn record(&self, key: &str, limit: Limit) {
        let now = Instant::now();
        let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        if !events.contains_key(key) && events.len() >= MAX_KEYS {
            events.retain(|_, times| {
                expire(times, now, limit.window);
                !times.is_empty()
            });
            if events.len() >= MAX_KEYS {
                return;
            }
        }
        let times = events.entry(key.to_owned()).or_default();
        expire(times, now, limit.window);
        times.push_back(now);
    }

    /// Forgets all events for `key`.
    pub fn clear(&self, key: &str) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
}

fn expire(times: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while times.front().is_some_and(|t| now - *t >= window) {
        times.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Limit = Limit {
        max: 3,
        window: Duration::from_secs(60),
    };

    #[test]
    fn blocks_a_key_at_the_limit_and_reports_the_wait() {
        let limiter = AttemptLimiter::default();
        for _ in 0..3 {
            assert!(limiter.check("a", LIMIT).is_ok());
            limiter.record("a", LIMIT);
        }
        let wait = limiter.check("a", LIMIT).unwrap_err();
        assert!(wait <= LIMIT.window && wait > Duration::from_secs(58));
        assert!(limiter.check("b", LIMIT).is_ok());

        limiter.clear("a");
        assert!(limiter.check("a", LIMIT).is_ok());
    }

    #[test]
    fn forgets_events_older_than_the_window() {
        let limiter = AttemptLimiter::default();
        let short = Limit {
            max: 1,
            window: Duration::from_millis(20),
        };
        limiter.record("a", short);
        assert!(limiter.check("a", short).is_err());
        std::thread::sleep(Duration::from_millis(30));
        assert!(limiter.check("a", short).is_ok());
    }

    #[test]
    fn stops_tracking_new_keys_when_full() {
        let limiter = AttemptLimiter::default();
        let one = Limit {
            max: 1,
            window: Duration::from_secs(60),
        };
        for i in 0..MAX_KEYS {
            limiter.record(&i.to_string(), one);
        }
        limiter.record("overflow", one);
        assert!(limiter.check("overflow", one).is_ok());
        assert!(limiter.check("0", one).is_err());
    }
}
