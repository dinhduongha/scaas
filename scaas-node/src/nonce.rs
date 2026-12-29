//! Cold start (`_USER-DECISIONS` §23.1 + ruling R18). Thuần: đầu vào là con số của chain
//! và journal của ExternalPull, đầu ra là việc phải làm.

#[derive(Debug, Clone)]
pub struct Inflight {
    pub job_id: i64,
    /// `None` khi job đã claim mà chưa ký (chưa có nonce vỏ).
    pub nonce: Option<u64>,
    pub state: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub next: u64,
    /// Nonce journal đã ghi mà chain không thấy (không trong block, không trong mempool).
    pub gap_fill: Vec<u64>,
    /// Job phải về `queued`: chưa ký.
    pub requeue: Vec<i64>,
    /// A signed job at a nonce of `gap_fill`: this endpoint does not show its transaction, another peer may still land it. It stays
    /// in flight beside the gap-filler until a receipt at the nonce settles it (review M-12), never re-signed.
    pub beside: Vec<i64>,
    /// Job đã ký với nonce < pending: tx có thật (block hoặc mempool) — theo dõi, KHÔNG ký lại.
    pub track: Vec<i64>,
}

pub fn plan(pending: u64, journal_max: Option<u64>, inflight: &[Inflight]) -> Plan {
    let signed = |j: &Inflight| j.nonce.filter(|_| j.state != "nonce_leased");
    let journal_max = journal_max.max(inflight.iter().filter_map(signed).max());
    let next = journal_max.map_or(pending, |j| pending.max(j.saturating_add(1)));
    let mut p = Plan {
        next,
        gap_fill: (pending..next).collect(),
        ..Default::default()
    };
    for job in inflight {
        match signed(job) {
            Some(n) if n < pending => p.track.push(job.job_id),
            Some(_) => p.beside.push(job.job_id),
            None => p.requeue.push(job.job_id),
        }
    }
    p
}

/// +25 % (SRS tích hợp §5.4), tối thiểu +1 wei, không vượt trần.
pub fn bump(fee: u128, cap: u128) -> u128 {
    (fee + fee / 4).max(fee + 1).min(cap)
}

/// Fix 2 (re-review minor 1): geth and Nethermind take a same-nonce replacement only when both its max fee and its
/// (effective) priority fee are at least 10 % above the pending one's; a clamped step below that would be refused, so it
/// counts as already at the cap. `(max fee, priority fee)`.
pub fn replaceable(old: (u128, u128), new: (u128, u128)) -> bool {
    let tip = |f: (u128, u128)| f.1.min(f.0);
    let up = |o: u128, n: u128| n.saturating_mul(10) >= o.saturating_mul(11);
    up(old.0, new.0) && up(tip(old), tip(new))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn j(id: i64, nonce: Option<u64>, state: &str) -> Inflight {
        Inflight {
            job_id: id,
            nonce,
            state: state.into(),
        }
    }

    #[test]
    fn clean_start_uses_pending() {
        let p = plan(5, None, &[]);
        assert_eq!((p.next, p.gap_fill.len()), (5, 0));
    }

    #[test]
    fn journal_ahead_of_pending_is_gap_filled_and_waited_for() {
        // a signed job's own nonce counts as journaled, whatever the journal's maximum says
        for max in [Some(7), None] {
            let p = plan(
                5,
                max,
                &[
                    j(1, Some(5), "broadcast"),
                    j(2, Some(6), "signed"),
                    j(3, Some(7), "broadcast"),
                    j(4, Some(8), "nonce_leased"),
                ],
            );
            assert_eq!(p.next, 8);
            assert_eq!(p.gap_fill, vec![5, 6, 7]);
            assert_eq!(p.beside, vec![1, 2, 3]);
            assert_eq!(p.requeue, vec![4], "never signed");
        }
    }

    #[test]
    fn jobs_below_pending_are_tracked_not_resent() {
        let p = plan(
            5,
            Some(4),
            &[j(1, Some(4), "broadcast"), j(9, None, "nonce_leased")],
        );
        assert_eq!(p.next, 5);
        assert_eq!(p.track, vec![1]);
        assert_eq!(p.requeue, vec![9]);
    }

    #[test]
    fn bump_is_a_quarter_and_capped() {
        assert_eq!(bump(100, 1_000), 125);
        assert_eq!(bump(900, 1_000), 1_000);
        assert_eq!(bump(0, 1_000), 1);
    }

    /// Fix 2 (re-review minor 1): a step under +10 % on either field is no replacement a mempool takes.
    #[test]
    fn a_replacement_below_ten_percent_is_not_one() {
        assert!(replaceable((100, 10), (125, 12)), "+25 % and +20 %");
        assert!(replaceable((100, 10), (110, 11)), "exactly +10 %");
        assert!(!replaceable((100, 10), (109, 12)), "max fee +9 %");
        assert!(!replaceable((100, 10), (125, 10)), "priority unchanged");
        assert!(!replaceable((100, 10), (100, 10)), "at the cap");
        assert!(
            replaceable((10, 50), (11, 60)),
            "the effective tip is min(tip, max fee)"
        );
        assert!(
            !replaceable((585, 146), (600, 183)),
            "the clamped last step to a ceiling of 600"
        );
    }
}
