// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The idle lock (spec §8, CLI-TUI-0016, Fable U9): a deadline on a clock that keeps running across suspend (`CLOCK_BOOTTIME`
//! on Linux, the wall clock elsewhere), compared at each tick and at `SIGCONT`, never a count of ticks. A key press moves the
//! deadline; an SDK event never does. Past it, the App locks every seed and returns to the seed list. UNAUDITED.

use std::time::Duration;

/// Now on the idle clock.
pub fn now() -> Duration {
    #[cfg(target_os = "linux")]
    {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        Duration::new(
            t.tv_sec.max(0) as u64,
            t.tv_nsec.clamp(0, 999_999_999) as u32,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Idle {
    pub secs: u64,
    /// when the idle lock falls due; none after it fired, until the next key
    pub deadline: Option<Duration>,
    /// a key came since the last check: the next check moves the deadline
    pub touched: bool,
}

impl Default for Idle {
    fn default() -> Self {
        Idle::new(300)
    }
}

impl Idle {
    /// The start counts as a key.
    pub fn new(secs: u64) -> Idle {
        Idle {
            secs,
            deadline: None,
            touched: true,
        }
    }

    /// The check at `now`: whether the lock falls due (once, until the next key).
    pub fn due(&mut self, now: Duration) -> bool {
        if std::mem::take(&mut self.touched) {
            self.deadline = Some(now + Duration::from_secs(self.secs));
            return false;
        }
        match self.deadline {
            Some(d) if now >= d => {
                self.deadline = None;
                true
            }
            _ => false,
        }
    }
}
