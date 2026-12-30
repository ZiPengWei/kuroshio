//! 实时流量速率采样与 60 点环形趋势缓冲。

use std::collections::VecDeque;
use std::time::Instant;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_POINTS: usize = 60;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficPoint {
    pub ts: i64,
    pub up_bps: u64,
    pub down_bps: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub active_connections: usize,
    pub ai_connections: usize,
    pub upload_total: u64,
    pub download_total: u64,
    pub up_bps: u64,
    pub down_bps: u64,
    pub history: Vec<TrafficPoint>,
}

struct Inner {
    last_at: Option<Instant>,
    last_up: u64,
    last_down: u64,
    snapshot: TrafficSnapshot,
    ring: VecDeque<TrafficPoint>,
}

pub struct TrafficSampler {
    inner: Mutex<Inner>,
}

impl Default for TrafficSampler {
    fn default() -> Self {
        Self::new()
    }
}

/// 纯函数计算字节增量速率（处理内核重启归零回绕，无下溢）。
pub fn compute_rate_delta(prev_total: u64, cur_total: u64, dt_secs: f64) -> u64 {
    if dt_secs <= 0.1 || cur_total < prev_total {
        return 0;
    }
    ((cur_total - prev_total) as f64 / dt_secs).round() as u64
}

fn is_ai_conn(item: &Value) -> bool {
    let host = item
        .get("metadata")
        .and_then(|m| m.get("host"))
        .and_then(|h| h.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ["googleapis.com", "openai.com", "anthropic.com", "claude.ai", "chatgpt.com"]
        .iter()
        .any(|k| host.contains(k))
    {
        return true;
    }
    item.get("chains")
        .and_then(|c| c.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .any(|s| s.contains("AI 服务") || s.contains("AI 零丢包"))
        })
        .unwrap_or(false)
}

impl TrafficSampler {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                last_at: None,
                last_up: 0,
                last_down: 0,
                snapshot: TrafficSnapshot::default(),
                ring: VecDeque::with_capacity(MAX_POINTS),
            }),
        }
    }

    pub fn record_connections_payload(&self, val: &Value, now: Instant, ts_sec: i64) {
        let up_total = val.get("uploadTotal").and_then(|v| v.as_u64()).unwrap_or(0);
        let down_total = val.get("downloadTotal").and_then(|v| v.as_u64()).unwrap_or(0);
        let conns = val.get("connections").and_then(|v| v.as_array());
        let active_connections = conns.map(|c| c.len()).unwrap_or(0);
        let ai_connections = conns
            .map(|c| c.iter().filter(|x| is_ai_conn(x)).count())
            .unwrap_or(0);

        let mut g = self.inner.lock();
        let (up_bps, down_bps) = if let Some(prev_at) = g.last_at {
            let dt = now.duration_since(prev_at).as_secs_f64();
            (
                compute_rate_delta(g.last_up, up_total, dt),
                compute_rate_delta(g.last_down, down_total, dt),
            )
        } else {
            (0, 0)
        };
        g.last_at = Some(now);
        g.last_up = up_total;
        g.last_down = down_total;

        if g.ring.len() >= MAX_POINTS {
            g.ring.pop_front();
        }
        g.ring.push_back(TrafficPoint {
            ts: ts_sec,
            up_bps,
            down_bps,
        });

        g.snapshot = TrafficSnapshot {
            active_connections,
            ai_connections,
            upload_total: up_total,
            download_total: down_total,
            up_bps,
            down_bps,
            history: g.ring.iter().cloned().collect(),
        };
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        self.inner.lock().snapshot.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    #[test]
    fn computes_rate_delta_handles_wraparound_and_caps_ring_at_60() {
        assert_eq!(compute_rate_delta(1000, 3000, 2.0), 1000);
        assert_eq!(compute_rate_delta(5000, 100, 1.0), 0);

        let sampler = TrafficSampler::new();
        let t0 = Instant::now();
        for i in 0..65u64 {
            sampler.record_connections_payload(
                &json!({
                    "uploadTotal": i * 100,
                    "downloadTotal": i * 500,
                    "connections": [
                        { "metadata": { "host": "api.openai.com" }, "chains": ["🤖 AI 服务"] }
                    ]
                }),
                t0 + Duration::from_secs(i),
                1700000000 + i as i64,
            );
        }
        let snap = sampler.snapshot();
        assert_eq!(snap.history.len(), 60);
        assert_eq!(snap.up_bps, 100);
        assert_eq!(snap.down_bps, 500);
        assert_eq!(snap.active_connections, 1);
        assert_eq!(snap.ai_connections, 1);
    }
}
