//! Cầu dao gas (R55, GA 2.2#4) — một bộ mỗi lane, trong bộ nhớ (đặt lại khi khởi động). Thuần, không I/O:
//! runner nạp mẫu (base fee, số dư, phí đã trả) và hỏi `open()` trước khi nhận việc MỚI. Cầu dao không bao
//! giờ chặn indexing hay việc theo dõi/thay thế tx đã ký (SRS A§6.8) — runner chỉ hỏi ở cửa nhận việc.
use std::collections::VecDeque;

use tracing::warn;

use crate::config::BreakerCfg;

const HOUR: u64 = 3600;
/// Trung bình trượt cần ít mẫu này trước khi cầu dao spike có thể nhảy (vừa khởi động thì chưa biết "bình thường").
const MIN_SAMPLES: usize = 4;

/// How many of a lane's transactions are remembered as metered.
const MET_MAX: usize = 4096;

pub const NAMES: [&str; 3] = ["base_fee_spike", "gas_budget", "balance_floor"];

#[derive(Debug)]
pub struct Breaker {
    cfg: BreakerCfg,
    fees: VecDeque<(u64, u128)>,
    spiking: bool,
    window: u64,
    spent: u128,
    budget_warned: bool,
    balance: Option<u128>,
    fees_unread: u64,
    /// The transactions [`Self::spend_tx`] took, the latest [`MET_MAX`].
    met: VecDeque<String>,
}

impl Breaker {
    pub fn new(cfg: BreakerCfg) -> Self {
        Self {
            cfg,
            fees: VecDeque::new(),
            spiking: false,
            window: 0,
            spent: 0,
            budget_warned: false,
            balance: None,
            fees_unread: 0,
            met: VecDeque::new(),
        }
    }

    /// Mẫu `baseFeePerGas` (EVM). So với trung bình 1 h của các mẫu TRƯỚC nó.
    pub fn base_fee(&mut self, now: u64, fee: u128) {
        while self.fees.front().is_some_and(|(t, _)| t + HOUR < now) {
            self.fees.pop_front();
        }
        let n = self.fees.len();
        let floor = u128::from(self.cfg.spike_min_base_fee_gwei) * 1_000_000_000;
        self.spiking = self.cfg.spike_ratio > 0.0 && n >= MIN_SAMPLES && fee > floor && {
            let avg = self.fees.iter().map(|(_, f)| *f as f64).sum::<f64>() / n as f64;
            fee as f64 > self.cfg.spike_ratio * avg
        };
        self.fees.push_back((now, fee));
    }

    fn roll(&mut self, now: u64) {
        let w = now - now % HOUR;
        if w != self.window {
            self.window = w;
            self.spent = 0;
            self.budget_warned = false;
        }
    }

    /// Phí thực trả của một tx đã vào sổ, mined hay reverted (NODE-LANE-0013), cửa sổ giờ cố định.
    pub fn spend(&mut self, now: u64, amount: u128) {
        self.roll(now);
        self.spent = self.spent.saturating_add(amount);
        if let Some(b) = self.cfg.gas_budget_per_hour {
            if !self.budget_warned && self.spent.saturating_mul(10) >= b.saturating_mul(9) {
                self.budget_warned = true;
                warn!(spent = %self.spent, budget = %b, "gas budget of this hour at 90 %");
            }
        }
    }

    /// Whether [`Self::spend_tx`] took `tx`.
    pub fn has_met(&self, tx: &str) -> bool {
        self.met.iter().any(|t| t == tx)
    }

    /// [`Self::spend`] of transaction `tx`, once: its lane may look at it again, as an earlier send of a job claimed anew.
    pub fn spend_tx(&mut self, now: u64, tx: &str, amount: u128) {
        if self.has_met(tx) {
            return;
        }
        if self.met.len() == MET_MAX {
            self.met.pop_front();
        }
        self.met.push_back(tx.into());
        self.spend(now, amount);
    }

    /// A landed tx whose fee could not be read: the budget misses it, so it is counted (`scaas_fee_unread_total`).
    pub fn fee_unread(&mut self) {
        self.fees_unread += 1;
    }

    pub fn fees_unread(&self) -> u64 {
        self.fees_unread
    }

    /// Spent in the current window, as of the last `spend`.
    pub fn spent(&self) -> u128 {
        self.spent
    }

    /// The next read falls in a new window.
    #[cfg(test)]
    pub fn rewind(&mut self) {
        self.window = 0;
    }

    /// Số dư coin gas của lane. Dưới 120 % sàn ⇒ cảnh báo (R1-1); dưới sàn ⇒ lane ngưng nhận việc.
    pub fn balance(&mut self, balance: u128) {
        self.balance = Some(balance);
        if let Some(floor) = self.cfg.min_relayer_balance {
            if balance >= floor && balance.saturating_mul(5) < floor.saturating_mul(6) {
                warn!(%balance, %floor, "relayer balance within 20 % of the floor: top up");
            }
        }
    }

    /// The balance alert on the lane's own cost (NET-EVM-0016, chains-arweave T3): an EVM pool accepts a transaction only while
    /// the balance covers its gas limit × max fee per gas + value (Avalanche checks it at acceptance), so a balance below the
    /// in-flight transactions' sum `cost` (lane transactions carry no value) is alerted, whatever `min_relayer_balance` is.
    /// True when below. An alert only: the floor breaker stays the operator's `min_relayer_balance`.
    pub fn below_cost(&self, balance: u128, cost: u128) -> bool {
        let short = balance < cost;
        if short {
            warn!(%balance, %cost, "relayer balance below its in-flight cost (gas limit x max fee + value): top up");
        }
        short
    }

    pub fn last_balance(&self) -> Option<u128> {
        self.balance
    }

    /// Trạng thái từng cầu dao theo thứ tự `NAMES`.
    pub fn states(&mut self, now: u64) -> [bool; 3] {
        self.roll(now);
        let budget = self
            .cfg
            .gas_budget_per_hour
            .is_some_and(|b| self.spent >= b);
        let floor = match (self.cfg.min_relayer_balance, self.balance) {
            (Some(f), Some(b)) => b < f,
            _ => false,
        };
        [self.spiking, budget, floor]
    }

    /// The jobs of the `call` share (`ChainAdapter::in_call_share`) stop here, at `call_budget_pct` of the hour's budget; all others run to `gas_budget`.
    /// `reserved`: the fee exposure of the share's transactions still in flight (T21 L81, the EVM lane's cache parts; 0 elsewhere).
    pub fn calls_stopped(&mut self, now: u64, reserved: u128) -> bool {
        self.roll(now);
        let used = self.spent.saturating_add(reserved);
        self.cfg.gas_budget_per_hour.is_some_and(|b| {
            used.saturating_mul(100) >= b.saturating_mul(self.cfg.call_budget_pct.into())
        })
    }

    /// Tên cầu dao đầu tiên đang mở, hoặc `None` = được nhận việc mới.
    pub fn open(&mut self, now: u64) -> Option<&'static str> {
        self.states(now)
            .iter()
            .zip(NAMES)
            .find(|(on, _)| **on)
            .map(|(_, n)| n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(spike: f64, budget: Option<u128>, floor: Option<u128>) -> Breaker {
        Breaker::new(BreakerCfg {
            spike_ratio: spike,
            spike_min_base_fee_gwei: 0,
            gas_budget_per_hour: budget,
            min_relayer_balance: floor,
            ..BreakerCfg::default()
        })
    }

    #[test]
    fn spike_trips_against_the_hour_average_and_clears() {
        let mut k = b(3.0, None, None);
        let t = 7200;
        k.base_fee(t, 1000);
        assert_eq!(k.open(t), None, "no history yet");
        for i in 1..4 {
            k.base_fee(t + i, 100);
        }
        // avg of 4 samples = 325; 1000 > 3 × 325 but 900 is not
        k.base_fee(t + 10, 900);
        assert_eq!(k.open(t + 10), None);
        k.base_fee(t + 11, 5000);
        assert_eq!(k.open(t + 11), Some("base_fee_spike"));
        k.base_fee(t + 12, 300);
        assert_eq!(k.open(t + 12), None, "back under the ratio");
        // samples older than an hour drop out of the average
        let mut k = b(3.0, None, None);
        for i in 0..4 {
            k.base_fee(i, 10_000);
        }
        for i in 0..4 {
            k.base_fee(HOUR + 100 + i, 10);
        }
        k.base_fee(HOUR + 200, 100);
        assert_eq!(k.open(HOUR + 200), Some("base_fee_spike"));
        let mut off = b(0.0, None, None);
        for i in 0..5 {
            off.base_fee(i, 1);
        }
        off.base_fee(9, 1_000_000);
        assert_eq!(off.open(9), None, "ratio 0 disables");
        // below the absolute floor a ×1000 jump is noise (near-zero L2 fees)
        let mut l2 = Breaker::new(BreakerCfg {
            spike_min_base_fee_gwei: 1,
            ..BreakerCfg::default()
        });
        for i in 0..5 {
            l2.base_fee(i, 1_000);
        }
        l2.base_fee(9, 1_000_000);
        assert_eq!(l2.open(9), None);
        l2.base_fee(10, 50_000_000_000);
        assert_eq!(l2.open(10), Some("base_fee_spike"));
    }

    #[test]
    fn hourly_budget_warns_trips_and_rolls() {
        let mut k = b(0.0, Some(1000), None);
        let t = 10 * HOUR + 5;
        k.spend(t, 850);
        assert!(!k.budget_warned);
        k.spend(t + 1, 60);
        assert!(k.budget_warned, "90 %");
        assert_eq!(k.open(t + 2), None);
        k.spend(t + 3, 90);
        assert_eq!(k.open(t + 4), Some("gas_budget"));
        assert_eq!(k.open(11 * HOUR), None, "next window");
        assert!(!k.states(11 * HOUR)[1]);
    }

    #[test]
    fn balance_floor_per_lane() {
        let mut k = b(0.0, None, Some(1000));
        assert_eq!(k.open(1), None, "unknown balance does not trip");
        k.balance(1100);
        assert_eq!(k.open(1), None);
        k.balance(999);
        assert_eq!(k.open(1), Some("balance_floor"));
        assert_eq!(k.last_balance(), Some(999));
        k.balance(5000);
        assert_eq!(k.open(1), None);
    }

    /// The alert on the lane's in-flight cost: below it alerts; at it, or above, not (control); the floor breaker is untouched.
    #[test]
    fn balance_below_the_in_flight_cost_is_alerted() {
        let mut k = b(0.0, None, Some(1000));
        k.balance(5000);
        assert!(k.below_cost(5000, 5001));
        assert!(!k.below_cost(5000, 5000), "control");
        assert_eq!(k.open(1), None, "an alert, not the floor");
    }
}
