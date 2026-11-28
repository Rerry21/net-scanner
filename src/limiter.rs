use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

pub struct RateLimiter {
    per_second: Option<u32>,
    next_slot: Mutex<Instant>,
}

impl RateLimiter {
    pub fn new(per_second: Option<u32>) -> Self {
        RateLimiter {
            per_second: per_second.filter(|&n| n > 0),
            next_slot: Mutex::new(Instant::now()),
        }
    }

    pub fn per_second(&self) -> Option<u32> {
        self.per_second
    }

    pub async fn acquire(&self) {
        let Some(rate) = self.per_second else {
            return;
        };
        let interval = Duration::from_secs_f64(1.0 / f64::from(rate));

        let slot = {
            let mut next = self.next_slot.lock().unwrap();
            let slot = (*next).max(Instant::now());
            *next = slot + interval;
            slot
        };

        tokio::time::sleep_until(slot).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn paces_attempts_at_the_configured_rate() {
        let limiter = RateLimiter::new(Some(20));
        let started = std::time::Instant::now();

        for _ in 0..5 {
            limiter.acquire().await;
        }

        assert!(started.elapsed() >= Duration::from_millis(200));
    }

    #[tokio::test]
    async fn zero_or_missing_rate_means_unlimited() {
        assert_eq!(RateLimiter::new(None).per_second(), None);
        assert_eq!(RateLimiter::new(Some(0)).per_second(), None);

        let limiter = RateLimiter::new(None);
        for _ in 0..100 {
            limiter.acquire().await;
        }
    }
}