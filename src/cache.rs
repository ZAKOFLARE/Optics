//! 响应缓存：TTL + 字节/条数双限额 LRU，供 proxy_cache / fastcgi_cache / uwsgi_cache / scgi_cache 共用。
//! 同时提供按 key 的 single-flight 锁（proxy_cache_lock）。

use crate::util::now_secs;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Clone)]
pub struct CacheEntry {
    pub status: StatusCode,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
    pub stored_at: u64,
    pub expires_at: u64,
    /// 写入时的 TTL（诊断/后续扩展用）
    #[allow(dead_code)]
    pub ttl: u64,
}

impl CacheEntry {
    pub fn size(&self) -> usize {
        self.body.len() + self.headers.iter().map(|(k, v)| k.as_str().len() + v.len() + 32).sum::<usize>() + 96
    }
}

struct Stored {
    entry: CacheEntry,
    last_used: Instant,
    size: usize,
}

pub struct Cache {
    pub name: String,
    pub max_bytes: usize,
    pub max_entries: usize,
    pub inactive_secs: u64,
    inner: Mutex<Inner>,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

struct Inner {
    map: HashMap<String, Stored>,
    bytes: usize,
}

impl Cache {
    pub fn new(name: &str, max_bytes: usize, max_entries: usize, inactive_secs: u64) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            max_bytes: max_bytes.max(1),
            max_entries: max_entries.max(1),
            inactive_secs: inactive_secs.max(1),
            inner: Mutex::new(Inner { map: HashMap::new(), bytes: 0 }),
            locks: Mutex::new(HashMap::new()),
        })
    }

    pub fn get(&self, key: &str) -> Option<CacheEntry> {
        let now = now_secs();
        let mut inner = self.inner.lock().unwrap();
        let expired = {
            let s = inner.map.get(key)?;
            now >= s.entry.expires_at || s.last_used.elapsed().as_secs() > self.inactive_secs
        };
        if expired {
            if let Some(s) = inner.map.remove(key) {
                inner.bytes = inner.bytes.saturating_sub(s.size);
            }
            return None;
        }
        let s = inner.map.get_mut(key)?;
        s.last_used = Instant::now();
        Some(s.entry.clone())
    }

    pub fn insert(&self, key: &str, entry: CacheEntry) {
        let size = entry.size();
        if size > self.max_bytes {
            return;
        }
        let mut inner = self.inner.lock().unwrap();
        if let Some(old) = inner.map.remove(key) {
            inner.bytes = inner.bytes.saturating_sub(old.size);
        }
        inner.map.insert(
            key.to_string(),
            Stored { entry, last_used: Instant::now(), size },
        );
        inner.bytes += size;
        // 淘汰：先清过期，再按最久未用淘汰到限额内
        let now = now_secs();
        let expired: Vec<String> = inner
            .map
            .iter()
            .filter(|(_, s)| now >= s.entry.expires_at || s.last_used.elapsed().as_secs() > self.inactive_secs)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            if let Some(s) = inner.map.remove(&k) {
                inner.bytes = inner.bytes.saturating_sub(s.size);
            }
        }
        while inner.map.len() > self.max_entries || inner.bytes > self.max_bytes {
            let oldest = inner
                .map
                .iter()
                .min_by_key(|(_, s)| s.last_used)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    if let Some(s) = inner.map.remove(&k) {
                        inner.bytes = inner.bytes.saturating_sub(s.size);
                    }
                }
                None => break,
            }
        }
    }

    pub fn remove(&self, key: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if let Some(s) = inner.map.remove(key) {
            inner.bytes = inner.bytes.saturating_sub(s.size);
            true
        } else {
            false
        }
    }

    /// 通配清除：删除所有以 prefix 开头的 key，返回删除条数
    pub fn remove_prefix(&self, prefix: &str) -> usize {
        let mut inner = self.inner.lock().unwrap();
        let keys: Vec<String> = inner.map.keys().filter(|k| k.starts_with(prefix)).cloned().collect();
        let mut n = 0;
        for k in keys {
            if let Some(s) = inner.map.remove(&k) {
                inner.bytes = inner.bytes.saturating_sub(s.size);
                n += 1;
            }
        }
        n
    }

    pub fn stats(&self) -> serde_json::Value {
        let inner = self.inner.lock().unwrap();
        serde_json::json!({
            "name": self.name,
            "entries": inner.map.len(),
            "bytes": inner.bytes,
            "max_entries": self.max_entries,
            "max_bytes": self.max_bytes,
        })
    }

    pub fn lock_for(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().unwrap();
        if locks.len() > 4096 {
            locks.retain(|_, v| Arc::strong_count(v) > 1);
        }
        locks.entry(key.to_string()).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone()
    }
}
