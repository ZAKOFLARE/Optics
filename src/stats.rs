//! 进程级计数器：stub_status / Control API / 日志用。

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

pub struct Stats {
    pub started: Instant,
    pub active_conns: AtomicI64,
    pub reading: AtomicI64,
    pub writing: AtomicI64,
    pub accepts: AtomicU64,
    pub handled: AtomicU64,
    pub requests: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub status_2xx: AtomicU64,
    pub status_3xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_5xx: AtomicU64,
    pub lim_rejected: AtomicU64,
    pub active_requests: AtomicI64,
}

impl Stats {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            active_conns: AtomicI64::new(0),
            reading: AtomicI64::new(0),
            writing: AtomicI64::new(0),
            accepts: AtomicU64::new(0),
            handled: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            lim_rejected: AtomicU64::new(0),
            active_requests: AtomicI64::new(0),
        }
    }

    pub fn on_accept(&self) {
        self.accepts.fetch_add(1, Ordering::Relaxed);
        self.active_conns.fetch_add(1, Ordering::Relaxed);
    }
    pub fn on_handled(&self) {
        self.handled.fetch_add(1, Ordering::Relaxed);
    }
    pub fn on_conn_close(&self) {
        self.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
    pub fn on_request_start(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.reading.fetch_add(1, Ordering::Relaxed);
        self.active_requests.fetch_add(1, Ordering::Relaxed);
    }
    pub fn on_request_end(&self, status: u16) {
        self.reading.fetch_sub(1, Ordering::Relaxed);
        self.active_requests.fetch_sub(1, Ordering::Relaxed);
        match status / 100 {
            2 => self.status_2xx.fetch_add(1, Ordering::Relaxed),
            3 => self.status_3xx.fetch_add(1, Ordering::Relaxed),
            4 => self.status_4xx.fetch_add(1, Ordering::Relaxed),
            5 => self.status_5xx.fetch_add(1, Ordering::Relaxed),
            _ => 0,
        };
    }
    pub fn add_in(&self, n: u64) {
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
    }
    pub fn add_out(&self, n: u64) {
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
    }
    pub fn cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }
    pub fn cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }
    pub fn lim_reject(&self) {
        self.lim_rejected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn stub_status(&self) -> String {
        let active = self.active_conns.load(Ordering::Relaxed).max(0);
        let reading = self.reading.load(Ordering::Relaxed).max(0);
        let writing = self.writing.load(Ordering::Relaxed).max(0);
        let waiting = (active - reading - writing).max(0);
        format!(
            "Active connections: {active} \nserver accepts handled requests\n {} {} {} \nReading: {reading} Writing: {writing} Waiting: {waiting} \n",
            self.accepts.load(Ordering::Relaxed),
            self.handled.load(Ordering::Relaxed),
            self.requests.load(Ordering::Relaxed),
        )
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "uptime_secs": self.started.elapsed().as_secs(),
            "active_connections": self.active_conns.load(Ordering::Relaxed),
            "reading": self.reading.load(Ordering::Relaxed),
            "writing": self.writing.load(Ordering::Relaxed),
            "accepts": self.accepts.load(Ordering::Relaxed),
            "handled": self.handled.load(Ordering::Relaxed),
            "requests": self.requests.load(Ordering::Relaxed),
            "bytes_in": self.bytes_in.load(Ordering::Relaxed),
            "bytes_out": self.bytes_out.load(Ordering::Relaxed),
            "cache_hits": self.cache_hits.load(Ordering::Relaxed),
            "cache_misses": self.cache_misses.load(Ordering::Relaxed),
            "status_2xx": self.status_2xx.load(Ordering::Relaxed),
            "status_3xx": self.status_3xx.load(Ordering::Relaxed),
            "status_4xx": self.status_4xx.load(Ordering::Relaxed),
            "status_5xx": self.status_5xx.load(Ordering::Relaxed),
            "limit_rejected": self.lim_rejected.load(Ordering::Relaxed),
        })
    }
}
