// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Generic rate limiting using the token bucket algorithm.
//!
//! This module provides a reusable rate limiter that can be used for:
//! - Client: Connection attempt rate limiting
//! - Server: Authentication attempt rate limiting (fail2ban-like)
//!
//! # Token Bucket Algorithm
//!
//! The token bucket algorithm allows for bursting while maintaining
//! a sustained rate limit. Each bucket:
//! - Has a maximum capacity (burst size)
//! - Refills at a configured rate
//! - Requires one token per operation
//!
//! # Examples
//!
//! ```
//! use bssh::shared::rate_limit::{RateLimiter, RateLimitConfig};
//! use std::time::Duration;
//!
//! // Create a rate limiter for string keys (e.g., hostnames)
//! let config = RateLimitConfig::new(10, 2.0, Duration::from_secs(300));
//! let limiter: RateLimiter<String> = RateLimiter::with_config(config);
//!
//! // Use with different key types
//! // For IP addresses: RateLimiter<std::net::IpAddr>
//! // For user IDs: RateLimiter<u64>
//! ```

use anyhow::{Result, bail};
use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::warn;

/// Configuration for rate limiting.
///
/// This struct defines the parameters for the token bucket algorithm:
/// - `max_tokens`: Maximum tokens (burst capacity)
/// - `refill_rate`: Tokens added per second
/// - `cleanup_after`: Duration after which inactive buckets are removed
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Maximum tokens per bucket (burst capacity)
    pub max_tokens: u32,
    /// Tokens refilled per second
    pub refill_rate: f64,
    /// Duration after which inactive buckets are cleaned up
    pub cleanup_after: Duration,
}

impl RateLimitConfig {
    /// Create a new rate limit configuration.
    ///
    /// # Arguments
    ///
    /// * `max_tokens` - Maximum tokens per bucket (burst capacity)
    /// * `refill_rate` - Tokens refilled per second (sustained rate)
    /// * `cleanup_after` - Duration after which inactive buckets are removed
    ///
    /// # Examples
    ///
    /// ```
    /// use bssh::shared::rate_limit::RateLimitConfig;
    /// use std::time::Duration;
    ///
    /// // Allow burst of 10, sustained 2/sec, cleanup after 5 minutes
    /// let config = RateLimitConfig::new(10, 2.0, Duration::from_secs(300));
    /// ```
    pub fn new(max_tokens: u32, refill_rate: f64, cleanup_after: Duration) -> Self {
        Self {
            max_tokens,
            refill_rate,
            cleanup_after,
        }
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_tokens: 10,                          // Allow burst of 10 operations
            refill_rate: 2.0,                        // 2 operations per second sustained
            cleanup_after: Duration::from_secs(300), // Clean up after 5 minutes
        }
    }
}

/// How many buckets there are at most.
const MAX_BUCKETS: usize = 65_536;

/// How many buckets one attempt drops at most because they are not needed anymore. It
/// adds at most one, so they get fewer.
const DROPS_PER_ATTEMPT: usize = 2;

/// Longer than any bucket is kept, and short enough for every clock.
const MAX_WAIT_SECS: f64 = 1e9;

/// Token bucket for a single key.
#[derive(Debug)]
struct TokenBucket {
    /// Current token count
    tokens: f64,
    /// Last refill timestamp
    last_refill: Instant,
    /// Its place in [`Buckets::by_full`].
    place: Place,
}

/// When a bucket is full again, and a number that no other bucket has.
type Place = (Instant, u64);

#[derive(Debug)]
struct Buckets<K> {
    of_keys: HashMap<K, TokenBucket>,
    /// The first one is the first to be full again.
    by_full: BTreeMap<Place, K>,
    last_number: u64,
}

impl<K> Default for Buckets<K> {
    fn default() -> Self {
        Self {
            of_keys: HashMap::new(),
            by_full: BTreeMap::new(),
            last_number: 0,
        }
    }
}

impl<K: Hash + Eq + Clone> Buckets<K> {
    fn remove(&mut self, key: &K) {
        if let Some(bucket) = self.of_keys.remove(key) {
            self.by_full.remove(&bucket.place);
        }
    }

    fn drop_first(&mut self) {
        if let Some((_, key)) = self.by_full.pop_first() {
            self.of_keys.remove(&key);
        }
    }

    /// Drop some buckets that say no more than a new one.
    fn drop_unneeded(&mut self, now: Instant, config: &RateLimitConfig) {
        for _ in 0..DROPS_PER_ATTEMPT {
            let first = self.by_full.first_key_value();
            let bucket = first.and_then(|(_, key)| self.of_keys.get(key));
            if bucket.is_none_or(|bucket| bucket.tokens_at(now, config) < maximum(config)) {
                return;
            }
            self.drop_first();
        }
    }

    /// Change the tokens of `key`, which starts with a full bucket, and return them.
    fn update(
        &mut self,
        key: &K,
        config: &RateLimitConfig,
        now: Instant,
        change: impl FnOnce(&mut f64),
    ) -> f64 {
        let maximum = maximum(config);
        let old = self.of_keys.remove(key);
        let mut tokens = maximum;
        let number = if let Some(bucket) = old {
            self.by_full.remove(&bucket.place);
            tokens = bucket.tokens_at(now, config);
            bucket.place.1
        } else {
            // The bucket that is full first has the least to lose. One of a key at its
            // limit is the last one.
            if self.of_keys.len() >= MAX_BUCKETS {
                self.drop_first();
            }
            self.last_number += 1;
            self.last_number
        };
        change(&mut tokens);
        let tokens = tokens.min(maximum);
        // Also without a refill, the emptiest is the last one.
        let until_full = (maximum - tokens) / config.refill_rate.max(1e-6);
        let place = (
            now + Duration::from_secs_f64(until_full.min(MAX_WAIT_SECS)),
            number,
        );
        self.by_full.insert(place, key.clone());
        let bucket = TokenBucket {
            tokens,
            last_refill: now,
            place,
        };
        self.of_keys.insert(key.clone(), bucket);
        tokens
    }
}

fn maximum(config: &RateLimitConfig) -> f64 {
    f64::from(config.max_tokens)
}

impl TokenBucket {
    fn tokens_at(&self, now: Instant, config: &RateLimitConfig) -> f64 {
        let elapsed = now.duration_since(self.last_refill);
        if elapsed >= config.cleanup_after {
            return maximum(config);
        }
        (self.tokens + elapsed.as_secs_f64() * config.refill_rate).min(maximum(config))
    }
}

/// Generic token bucket rate limiter.
///
/// This rate limiter can be used with any hashable key type, making it
/// suitable for various use cases:
/// - Connection rate limiting by hostname (String)
/// - Authentication rate limiting by IP address (IpAddr)
/// - API rate limiting by user ID (u64)
///
/// # Type Parameters
///
/// * `K` - The key type used to identify rate limit buckets.
///   Must implement `Hash`, `Eq`, `Clone`, and `Send + Sync`.
///
/// # Thread Safety
///
/// The rate limiter is thread-safe and can be shared across async tasks.
///
/// # Number of keys
///
/// A bucket is dropped some time after it is full again or was not used for
/// `cleanup_after`. There are at most 65,536. A further one takes the place of the one
/// that is full first, so a key at its limit keeps it, and no new key is refused. An
/// attempt takes about the same time for any number of keys.
///
/// # Examples
///
/// ```
/// use bssh::shared::rate_limit::{RateLimiter, RateLimitConfig};
/// use std::time::Duration;
///
/// #[tokio::main]
/// async fn main() {
///     let limiter: RateLimiter<String> = RateLimiter::new();
///
///     // Acquire a token for a host
///     if limiter.try_acquire(&"example.com".to_string()).await.is_ok() {
///         println!("Allowed");
///     } else {
///         println!("Rate limited");
///     }
/// }
/// ```
#[derive(Debug)]
pub struct RateLimiter<K>
where
    K: Hash + Eq + Clone + Send + Sync,
{
    /// Token buckets per key
    buckets: Arc<RwLock<Buckets<K>>>,
    /// Rate limit configuration
    config: RateLimitConfig,
}

impl<K> RateLimiter<K>
where
    K: Hash + Eq + Clone + Send + Sync + std::fmt::Display,
{
    /// Create a new rate limiter with default settings.
    ///
    /// Default: 10 operations burst, 2 operations/second sustained,
    /// cleanup after 5 minutes of inactivity.
    pub fn new() -> Self {
        Self {
            buckets: Arc::new(RwLock::new(Buckets::default())),
            config: RateLimitConfig::default(),
        }
    }

    /// Create a new rate limiter with custom configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - The rate limit configuration
    ///
    /// # Examples
    ///
    /// ```
    /// use bssh::shared::rate_limit::{RateLimiter, RateLimitConfig};
    /// use std::time::Duration;
    ///
    /// let config = RateLimitConfig::new(5, 1.0, Duration::from_secs(60));
    /// let limiter: RateLimiter<String> = RateLimiter::with_config(config);
    /// ```
    pub fn with_config(config: RateLimitConfig) -> Self {
        Self {
            buckets: Arc::new(RwLock::new(Buckets::default())),
            config,
        }
    }

    /// Create a new rate limiter with simple configuration.
    ///
    /// # Arguments
    ///
    /// * `max_tokens` - Maximum tokens (burst capacity)
    /// * `refill_rate` - Tokens refilled per second
    ///
    /// # Examples
    ///
    /// ```
    /// use bssh::shared::rate_limit::RateLimiter;
    ///
    /// // Allow burst of 5, sustained 1/sec
    /// let limiter: RateLimiter<String> = RateLimiter::with_simple_config(5, 1.0);
    /// ```
    pub fn with_simple_config(max_tokens: u32, refill_rate: f64) -> Self {
        Self {
            buckets: Arc::new(RwLock::new(Buckets::default())),
            config: RateLimitConfig {
                max_tokens,
                refill_rate,
                cleanup_after: Duration::from_secs(300),
            },
        }
    }

    /// Try to acquire a token for the given key.
    ///
    /// Returns `Ok(())` if a token was acquired, or an error if rate limited.
    ///
    /// # Arguments
    ///
    /// * `key` - The key identifying the rate limit bucket
    ///
    /// # Returns
    ///
    /// - `Ok(())` if the operation is allowed
    /// - `Err(...)` if rate limited, with the wait time in the error message
    ///
    /// # Examples
    ///
    /// ```
    /// use bssh::shared::rate_limit::RateLimiter;
    ///
    /// #[tokio::main]
    /// async fn main() {
    ///     let limiter: RateLimiter<String> = RateLimiter::new();
    ///
    ///     match limiter.try_acquire(&"key".to_string()).await {
    ///         Ok(()) => println!("Allowed"),
    ///         Err(e) => println!("Rate limited: {e}"),
    ///     }
    /// }
    /// ```
    pub async fn try_acquire(&self, key: &K) -> Result<()> {
        let mut buckets = self.buckets.write().await;
        let now = Instant::now();
        buckets.drop_unneeded(now, &self.config);
        let mut is_allowed = false;
        let tokens = buckets.update(key, &self.config, now, |tokens| {
            is_allowed = *tokens >= 1.0;
            if is_allowed {
                *tokens -= 1.0;
            }
        });
        drop(buckets);
        if is_allowed {
            Ok(())
        } else {
            let wait_time = (1.0 - tokens) / self.config.refill_rate;
            // Log without exposing the key to prevent information disclosure
            warn!("Rate limit exceeded: wait {:.1}s before retry", wait_time);
            bail!("Rate limit exceeded. Please wait {wait_time:.1} seconds before retrying.")
        }
    }

    /// Give back a token that [`Self::try_acquire`] took, for an operation that
    /// does not count in the end.
    pub async fn give_back(&self, key: &K) {
        let mut buckets = self.buckets.write().await;
        // Without a bucket, the key has all its tokens.
        if buckets.of_keys.contains_key(key) {
            buckets.update(key, &self.config, Instant::now(), |tokens| *tokens += 1.0);
        }
    }

    /// Check if a key is currently rate limited without consuming a token.
    ///
    /// This is useful for checking rate limit status without affecting the bucket.
    ///
    /// # Arguments
    ///
    /// * `key` - The key identifying the rate limit bucket
    ///
    /// # Returns
    ///
    /// `true` if the key is rate limited, `false` otherwise.
    pub async fn is_rate_limited(&self, key: &K) -> bool {
        let buckets = self.buckets.read().await;
        buckets
            .of_keys
            .get(key)
            .is_some_and(|bucket| bucket.tokens_at(Instant::now(), &self.config) < 1.0)
    }

    /// Get the current token count for a key.
    ///
    /// Returns `None` if the key has no bucket, because it was not used or is full again.
    ///
    /// # Arguments
    ///
    /// * `key` - The key identifying the rate limit bucket
    ///
    /// # Returns
    ///
    /// The current (estimated) token count, or `None` if no bucket exists.
    pub async fn get_tokens(&self, key: &K) -> Option<f64> {
        let buckets = self.buckets.read().await;
        buckets
            .of_keys
            .get(key)
            .map(|bucket| bucket.tokens_at(Instant::now(), &self.config))
    }

    /// Reset rate limit for a specific key.
    ///
    /// This removes the bucket for the key, allowing a fresh start.
    /// Useful for testing or administrative overrides.
    ///
    /// # Arguments
    ///
    /// * `key` - The key to reset
    pub async fn reset_key(&self, key: &K) {
        let mut buckets = self.buckets.write().await;
        buckets.remove(key);
    }

    /// Clear all rate limit data.
    ///
    /// This removes all buckets, resetting the rate limiter to initial state.
    pub async fn clear_all(&self) {
        let mut buckets = self.buckets.write().await;
        *buckets = Buckets::default();
    }

    /// Get the number of tracked keys.
    ///
    /// Returns the number of keys currently being rate limited.
    pub async fn tracked_key_count(&self) -> usize {
        let buckets = self.buckets.read().await;
        buckets.of_keys.len()
    }

    /// Get the rate limit configuration.
    pub fn config(&self) -> &RateLimitConfig {
        &self.config
    }
}

impl<K> Default for RateLimiter<K>
where
    K: Hash + Eq + Clone + Send + Sync + std::fmt::Display,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<K> Clone for RateLimiter<K>
where
    K: Hash + Eq + Clone + Send + Sync,
{
    fn clone(&self) -> Self {
        Self {
            buckets: Arc::clone(&self.buckets),
            config: self.config.clone(),
        }
    }
}

/// Type alias for connection rate limiting by hostname.
///
/// This is a convenience type for the common use case of rate limiting
/// connection attempts per hostname string.
pub type ConnectionRateLimiter = RateLimiter<String>;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_rate_limiter_allows_burst() {
        let limiter: RateLimiter<String> = RateLimiter::with_simple_config(3, 1.0);

        // Should allow 3 operations in burst
        assert!(limiter.try_acquire(&"test.com".to_string()).await.is_ok());
        assert!(limiter.try_acquire(&"test.com".to_string()).await.is_ok());
        assert!(limiter.try_acquire(&"test.com".to_string()).await.is_ok());

        // 4th should fail
        assert!(limiter.try_acquire(&"test.com".to_string()).await.is_err());
    }

    #[tokio::test]
    async fn operations_that_do_not_count_are_not_limited() {
        let limiter: RateLimiter<&str> = RateLimiter::with_simple_config(1, 0.001);
        for _ in 0..10 {
            limiter.try_acquire(&"test.com").await.unwrap();
            limiter.give_back(&"test.com").await;
        }
        limiter.try_acquire(&"test.com").await.unwrap();
        assert!(limiter.try_acquire(&"test.com").await.is_err());
    }

    #[tokio::test]
    async fn test_rate_limiter_refills() {
        let limiter: RateLimiter<String> = RateLimiter::with_simple_config(2, 10.0); // Fast refill for testing

        // Use up tokens
        assert!(limiter.try_acquire(&"test.com".to_string()).await.is_ok());
        assert!(limiter.try_acquire(&"test.com".to_string()).await.is_ok());
        assert!(limiter.try_acquire(&"test.com".to_string()).await.is_err());

        // Wait for refill
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Should have refilled
        assert!(limiter.try_acquire(&"test.com".to_string()).await.is_ok());
    }

    #[tokio::test]
    async fn test_rate_limiter_per_key() {
        let limiter: RateLimiter<String> = RateLimiter::with_simple_config(1, 1.0);

        // Different keys should have separate buckets
        assert!(limiter.try_acquire(&"host1.com".to_string()).await.is_ok());
        assert!(limiter.try_acquire(&"host2.com".to_string()).await.is_ok());

        // But same key should be limited
        assert!(limiter.try_acquire(&"host1.com".to_string()).await.is_err());
    }

    #[tokio::test]
    async fn test_rate_limiter_with_numeric_key() {
        // Test with numeric keys (e.g., user IDs)
        let limiter: RateLimiter<u64> = RateLimiter::with_simple_config(2, 1.0);

        assert!(limiter.try_acquire(&1).await.is_ok());
        assert!(limiter.try_acquire(&1).await.is_ok());
        assert!(limiter.try_acquire(&1).await.is_err());
        assert!(limiter.try_acquire(&2).await.is_ok()); // Different key
    }

    #[tokio::test]
    async fn test_is_rate_limited() {
        let limiter: RateLimiter<String> = RateLimiter::with_simple_config(1, 1.0);

        // Initially not limited
        assert!(!limiter.is_rate_limited(&"test".to_string()).await);

        // Use up tokens
        assert!(limiter.try_acquire(&"test".to_string()).await.is_ok());

        // Now limited
        assert!(limiter.is_rate_limited(&"test".to_string()).await);
    }

    #[tokio::test]
    async fn test_reset_key() {
        let limiter: RateLimiter<String> = RateLimiter::with_simple_config(1, 1.0);

        // Use up tokens
        assert!(limiter.try_acquire(&"test".to_string()).await.is_ok());
        assert!(limiter.try_acquire(&"test".to_string()).await.is_err());

        // Reset
        limiter.reset_key(&"test".to_string()).await;

        // Should work again
        assert!(limiter.try_acquire(&"test".to_string()).await.is_ok());
    }

    #[tokio::test]
    async fn test_clear_all() {
        let limiter: RateLimiter<String> = RateLimiter::with_simple_config(1, 1.0);

        // Use up tokens for multiple keys
        assert!(limiter.try_acquire(&"host1".to_string()).await.is_ok());
        assert!(limiter.try_acquire(&"host2".to_string()).await.is_ok());
        assert_eq!(limiter.tracked_key_count().await, 2);

        // Clear all
        limiter.clear_all().await;

        // Should be empty
        assert_eq!(limiter.tracked_key_count().await, 0);

        // All should work again
        assert!(limiter.try_acquire(&"host1".to_string()).await.is_ok());
        assert!(limiter.try_acquire(&"host2".to_string()).await.is_ok());
    }

    /// A bucket that is full again says no more than none.
    #[tokio::test]
    async fn full_buckets_are_dropped() {
        let limiter: RateLimiter<u32> = RateLimiter::with_simple_config(2, 1000.0);
        for key in 0..1000 {
            limiter.try_acquire(&key).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        for _ in 0..1000 {
            let _ = limiter.try_acquire(&1000).await;
        }
        assert_eq!(limiter.tracked_key_count().await, 1);
    }

    #[tokio::test]
    async fn unused_buckets_are_dropped_before_they_are_full() {
        let unused = Duration::from_millis(5);
        let limiter = RateLimiter::with_config(RateLimitConfig::new(1, 0.0, unused));
        limiter.try_acquire(&1).await.unwrap();
        tokio::time::sleep(unused).await;
        limiter.try_acquire(&1).await.unwrap();
        tokio::time::sleep(unused).await;
        limiter.try_acquire(&2).await.unwrap();
        assert_eq!(limiter.tracked_key_count().await, 1);
    }

    /// Many other keys neither reset a limit nor are refused themselves.
    #[tokio::test]
    async fn many_keys_have_no_effect_on_a_limited_one() {
        // So slow that no bucket gets full during the test.
        let limiter: RateLimiter<u32> = RateLimiter::with_simple_config(2, 0.0);
        for _ in 0..2 {
            limiter.try_acquire(&0).await.unwrap();
        }
        for key in 1..70_000 {
            limiter.try_acquire(&key).await.unwrap();
        }
        limiter.try_acquire(&0).await.unwrap_err();
        assert_eq!(limiter.tracked_key_count().await, MAX_BUCKETS);
    }
}
