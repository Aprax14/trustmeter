use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::Instant;

/// Spaces out requests to a rate-limited API: at most one request per
/// `interval`, shared by every task that holds the limiter.
#[derive(Debug)]
pub struct RateLimiter {
    interval: Duration,
    next_slot: Mutex<Instant>,
}

impl RateLimiter {
    /// `requests` per `window`, with a 10 % safety margin so the server-side
    /// rolling window is never exceeded (e.g. NVD: 50 per 30 s).
    pub fn per_window(requests: u32, window: Duration) -> Self {
        RateLimiter {
            interval: window.mul_f64(1.1) / requests.max(1),
            next_slot: Mutex::new(Instant::now()),
        }
    }

    pub async fn wait(&self) {
        let mut next = self.next_slot.lock().await;
        let now = Instant::now();
        if *next > now {
            tokio::time::sleep_until(*next).await;
        }
        *next = Instant::now().max(*next) + self.interval;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn spaces_requests() {
        // NVD without a key: 5 per 30 s → one every 6.6 s with the margin.
        let limiter = RateLimiter::per_window(5, Duration::from_secs(30));
        let start = Instant::now();
        for _ in 0..3 {
            limiter.wait().await;
        }
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(13_200), "{elapsed:?}");
        assert!(elapsed < Duration::from_millis(13_300), "{elapsed:?}");
    }
}
