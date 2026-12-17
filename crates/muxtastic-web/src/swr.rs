//! Stale-while-revalidate cache for slow API answers.
//!
//! The UI polls every few seconds. Some answers scan most of the database
//! (`/api/stats` takes ~0.7 s on a week of history), so a poll that found the
//! cached copy expired used to wait for a full recomputation. Here an expired
//! copy is still answered at once while one background task computes the next
//! one; only a cache miss (first request, or a copy older than
//! [`MAX_STALE`]) waits. The caller stores only answers that were slow to
//! compute, so a small database is always answered fresh.

use std::any::Any;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Copies older than this are recomputed before answering, not served.
pub const MAX_STALE: Duration = Duration::from_secs(600);
/// Keys kept; the least recently used goes first.
pub const MAX_ENTRIES: usize = 64;

struct Entry {
    value: Arc<dyn Any + Send + Sync>,
    computed: Instant,
    used: Instant,
    refreshing: bool,
}

/// What a lookup found.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup<T> {
    /// Recent enough: answer it.
    Fresh(T),
    /// Expired: answer it, and recompute in the background when `refresh`
    /// (no other refresh of this key is running).
    Stale { value: T, refresh: bool },
    /// Nothing usable: compute before answering.
    Miss,
}

#[derive(Default)]
pub struct SwrCache {
    entries: Mutex<HashMap<String, Entry>>,
}

impl SwrCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// The cached value of `key` if it was computed within `fresh`; an
    /// older one up to [`MAX_STALE`] marks the key as refreshing.
    pub fn lookup<T: Clone + Send + Sync + 'static>(
        &self,
        key: &str,
        fresh: Duration,
    ) -> Lookup<T> {
        self.lookup_at(key, fresh, Instant::now())
    }

    fn lookup_at<T: Clone + Send + Sync + 'static>(
        &self,
        key: &str,
        fresh: Duration,
        now: Instant,
    ) -> Lookup<T> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(entry) = entries.get_mut(key) else {
            return Lookup::Miss;
        };
        let Some(value) = entry.value.downcast_ref::<T>().cloned() else {
            return Lookup::Miss;
        };
        let age = now.saturating_duration_since(entry.computed);
        if age > MAX_STALE {
            return Lookup::Miss;
        }
        entry.used = now;
        if age < fresh {
            return Lookup::Fresh(value);
        }
        let refresh = !entry.refreshing;
        entry.refreshing = true;
        Lookup::Stale { value, refresh }
    }

    pub fn store<T: Send + Sync + 'static>(&self, key: &str, value: T) {
        self.store_at(key, value, Instant::now());
    }

    fn store_at<T: Send + Sync + 'static>(&self, key: &str, value: T, now: Instant) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !entries.contains_key(key) && entries.len() >= MAX_ENTRIES {
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.used)
                .map(|(key, _)| key.clone())
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(
            key.to_owned(),
            Entry {
                value: Arc::new(value),
                computed: now,
                used: now,
                refreshing: false,
            },
        );
    }

    /// Forget `key`: its answer is cheap enough to compute every time.
    pub fn remove(&self, key: &str) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        entries.remove(key);
    }

    /// A background refresh failed: the next lookup may try again.
    pub fn refresh_failed(&self, key: &str) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(entry) = entries.get_mut(key) {
            entry.refreshing = false;
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRESH: Duration = Duration::from_secs(10);

    #[test]
    fn fresh_then_stale_with_one_refresh_then_miss() {
        let cache = SwrCache::new();
        let start = Instant::now();
        assert_eq!(cache.lookup_at::<u32>("k", FRESH, start), Lookup::Miss);
        cache.store_at("k", 1u32, start);
        assert_eq!(
            cache.lookup_at("k", FRESH, start + Duration::from_secs(5)),
            Lookup::Fresh(1u32)
        );
        // Expired: served, and only the first caller refreshes.
        let later = start + Duration::from_secs(11);
        assert_eq!(
            cache.lookup_at("k", FRESH, later),
            Lookup::Stale {
                value: 1u32,
                refresh: true
            }
        );
        assert_eq!(
            cache.lookup_at("k", FRESH, later),
            Lookup::Stale {
                value: 1u32,
                refresh: false
            }
        );
        // A failed refresh lets the next caller try again.
        cache.refresh_failed("k");
        assert_eq!(
            cache.lookup_at("k", FRESH, later),
            Lookup::Stale {
                value: 1u32,
                refresh: true
            }
        );
        // The refreshed value is fresh again.
        cache.store_at("k", 2u32, later);
        assert_eq!(cache.lookup_at("k", FRESH, later), Lookup::Fresh(2u32));
        // Too old to serve at all.
        assert_eq!(
            cache.lookup_at::<u32>("k", FRESH, later + MAX_STALE + FRESH),
            Lookup::Miss
        );
        // Another type under the same key is a miss, not a panic.
        assert_eq!(cache.lookup_at::<String>("k", FRESH, later), Lookup::Miss);
    }

    #[test]
    fn keeps_at_most_max_entries_dropping_the_least_recently_used() {
        let cache = SwrCache::new();
        let start = Instant::now();
        for index in 0..MAX_ENTRIES {
            cache.store_at(
                &format!("k{index}"),
                index,
                start + Duration::from_millis(index as u64),
            );
        }
        // k0 is the oldest but was just used; k1 goes instead.
        assert!(matches!(
            cache.lookup_at::<usize>("k0", FRESH, start + Duration::from_secs(1)),
            Lookup::Fresh(0)
        ));
        cache.store_at("new", 0usize, start + Duration::from_secs(2));
        assert_eq!(cache.len(), MAX_ENTRIES);
        assert_eq!(
            cache.lookup_at::<usize>("k1", FRESH, start + Duration::from_secs(2)),
            Lookup::Miss
        );
        assert!(matches!(
            cache.lookup_at::<usize>("k0", FRESH, start + Duration::from_secs(2)),
            Lookup::Fresh(0)
        ));
    }
}
