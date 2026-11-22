//! Ephemeral key-value store abstraction for OTPs, rate limits, WeChat tokens, and QR tickets.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use redis::AsyncCommands;
use tokio::sync::RwLock;

#[async_trait]
pub trait EphemeralStore: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<String>, String>;
    async fn set_ex(&self, key: &str, value: &str, ttl_sec: u64) -> Result<(), String>;
    /// `SET key value NX EX ttl`. Returns whether this caller created the key.
    async fn set_nx_ex(&self, key: &str, value: &str, ttl_sec: u64) -> Result<bool, String>;
    async fn del(&self, key: &str) -> Result<(), String>;
    async fn incr_with_ttl(&self, key: &str, ttl_sec: u64) -> Result<i64, String>;
    async fn ping(&self) -> Result<(), String>;
}

/// In-memory TTL store used in unit/smoke tests and `redis_url = "memory://"`.
#[derive(Default)]
pub struct MemoryStore {
    inner: RwLock<HashMap<String, (String, Instant)>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl EphemeralStore for MemoryStore {
    async fn get(&self, key: &str) -> Result<Option<String>, String> {
        let now = Instant::now();
        let guard = self.inner.read().await;
        if let Some((val, exp)) = guard.get(key) {
            if *exp > now {
                return Ok(Some(val.clone()));
            }
        }
        drop(guard);
        let mut w = self.inner.write().await;
        if let Some((_, exp)) = w.get(key) {
            if *exp <= now {
                w.remove(key);
            }
        }
        Ok(None)
    }

    async fn set_ex(&self, key: &str, value: &str, ttl_sec: u64) -> Result<(), String> {
        let exp = Instant::now() + Duration::from_secs(ttl_sec.max(1));
        self.inner
            .write()
            .await
            .insert(key.to_string(), (value.to_string(), exp));
        Ok(())
    }

    async fn set_nx_ex(&self, key: &str, value: &str, ttl_sec: u64) -> Result<bool, String> {
        let now = Instant::now();
        let mut guard = self.inner.write().await;
        if let Some((_, exp)) = guard.get(key) {
            if *exp > now {
                return Ok(false);
            }
        }
        let exp = now + Duration::from_secs(ttl_sec.max(1));
        guard.insert(key.to_string(), (value.to_string(), exp));
        Ok(true)
    }

    async fn del(&self, key: &str) -> Result<(), String> {
        self.inner.write().await.remove(key);
        Ok(())
    }

    async fn incr_with_ttl(&self, key: &str, ttl_sec: u64) -> Result<i64, String> {
        let now = Instant::now();
        let mut guard = self.inner.write().await;
        let next = match guard.get(key) {
            Some((raw, exp)) if *exp > now => {
                let prev = raw.parse::<i64>().unwrap_or(0);
                let val = prev.saturating_add(1);
                let existing_exp = *exp;
                guard.insert(key.to_string(), (val.to_string(), existing_exp));
                return Ok(val);
            }
            _ => 1,
        };
        let exp = now + Duration::from_secs(ttl_sec.max(1));
        guard.insert(key.to_string(), (next.to_string(), exp));
        Ok(next)
    }

    async fn ping(&self) -> Result<(), String> {
        Ok(())
    }
}

/// Redis-backed ephemeral store for production & dockerized staging.
pub struct RedisStore {
    client: redis::Client,
}

impl RedisStore {
    pub fn new(redis_url: &str) -> Result<Self, String> {
        let client =
            redis::Client::open(redis_url).map_err(|e| format!("invalid REDIS_URL: {e}"))?;
        Ok(Self { client })
    }
}

#[async_trait]
impl EphemeralStore for RedisStore {
    async fn get(&self, key: &str) -> Result<Option<String>, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| format!("redis connect: {e}"))?;
        conn.get(key).await.map_err(|e| format!("redis get: {e}"))
    }

    async fn set_ex(&self, key: &str, value: &str, ttl_sec: u64) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| format!("redis connect: {e}"))?;
        conn.set_ex::<_, _, ()>(key, value, ttl_sec.max(1))
            .await
            .map_err(|e| format!("redis set_ex: {e}"))
    }

    async fn set_nx_ex(&self, key: &str, value: &str, ttl_sec: u64) -> Result<bool, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| format!("redis connect: {e}"))?;
        let ttl = i64::try_from(ttl_sec.max(1)).unwrap_or(1);
        // SET returns "OK" when the key is created and nil when NX loses the race.
        let reply: Option<String> = redis::cmd("SET")
            .arg(key)
            .arg(value)
            .arg("NX")
            .arg("EX")
            .arg(ttl)
            .query_async(&mut conn)
            .await
            .map_err(|e| format!("redis set_nx_ex: {e}"))?;
        Ok(reply.is_some())
    }

    async fn del(&self, key: &str) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| format!("redis connect: {e}"))?;
        conn.del::<_, ()>(key)
            .await
            .map_err(|e| format!("redis del: {e}"))
    }

    async fn incr_with_ttl(&self, key: &str, ttl_sec: u64) -> Result<i64, String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| format!("redis connect: {e}"))?;
        let count: i64 = conn
            .incr(key, 1)
            .await
            .map_err(|e| format!("redis incr: {e}"))?;
        if count == 1 {
            let _: bool = conn
                .expire(key, i64::try_from(ttl_sec.max(1)).unwrap_or(60))
                .await
                .map_err(|e| format!("redis expire: {e}"))?;
        }
        Ok(count)
    }

    async fn ping(&self) -> Result<(), String> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| format!("redis connect: {e}"))?;
        let pong: String = redis::cmd("PING")
            .query_async(&mut conn)
            .await
            .map_err(|e| format!("redis ping: {e}"))?;
        if pong == "PONG" {
            Ok(())
        } else {
            Err(format!("unexpected redis PING reply: {pong}"))
        }
    }
}

pub fn build_ephemeral_store(redis_url: &str) -> Result<Arc<dyn EphemeralStore>, String> {
    if redis_url == "memory://" {
        Ok(Arc::new(MemoryStore::new()))
    } else {
        Ok(Arc::new(RedisStore::new(redis_url)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_store_supports_set_get_del_and_incr() {
        let store = MemoryStore::new();
        assert_eq!(store.get("missing").await.unwrap(), None);

        store.set_ex("k1", "v1", 60).await.unwrap();
        assert_eq!(store.get("k1").await.unwrap(), Some("v1".to_string()));

        store.del("k1").await.unwrap();
        assert_eq!(store.get("k1").await.unwrap(), None);

        assert_eq!(store.incr_with_ttl("rl", 60).await.unwrap(), 1);
        assert_eq!(store.incr_with_ttl("rl", 60).await.unwrap(), 2);
        assert!(store.ping().await.is_ok());
    }

    #[tokio::test]
    async fn memory_store_set_nx_ex_is_exclusive() {
        let store = MemoryStore::new();
        assert!(store.set_nx_ex("cd", "1", 60).await.unwrap());
        assert!(!store.set_nx_ex("cd", "2", 60).await.unwrap());
        assert_eq!(store.get("cd").await.unwrap().as_deref(), Some("1"));

        // A zero TTL is clamped to at least one second, so the second claim still loses.
        assert!(store.set_nx_ex("min", "1", 0).await.unwrap());
        assert!(!store.set_nx_ex("min", "other", 0).await.unwrap());
    }
}
