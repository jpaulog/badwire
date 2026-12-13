// SPDX-License-Identifier: MIT OR Apache-2.0
//! The statistics of a probe run. Everything here is pure: it takes numbers in
//! and gives numbers out, so it is tested against hand-computed cases.

use serde::Serialize;

/// Nanoseconds in a millisecond, as a float, for reporting.
const NS_PER_MS: f64 = 1_000_000.0;

/// `a - b` for two timestamps, clamped to the range of `i64`. The values come
/// off the network, so a corrupt one must give a wrong number, not a panic.
pub(crate) fn diff_ns(a: u64, b: u64) -> i64 {
    let diff = i128::from(a) - i128::from(b);
    diff.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// Converts nanoseconds to milliseconds for the JSON output.
pub(crate) fn ns_to_ms(ns: i64) -> f64 {
    ns as f64 / NS_PER_MS
}

/// Highest sequence number the receiver tracks. It bounds the memory of the
/// seen-set to 32 MiB; a datagram past it is ignored.
pub(crate) const MAX_SEQ: u64 = 1 << 28;

/// Minimum, mean, median, 99th percentile and maximum of a set of samples, in
/// milliseconds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Summary {
    /// Number of samples.
    pub(crate) count: u64,
    /// Smallest sample.
    pub(crate) min: f64,
    /// Arithmetic mean.
    pub(crate) mean: f64,
    /// Median, by nearest rank.
    pub(crate) p50: f64,
    /// 99th percentile, by nearest rank.
    pub(crate) p99: f64,
    /// Largest sample.
    pub(crate) max: f64,
}

impl Summary {
    /// Summarises samples given in nanoseconds. Returns `None` for no samples.
    ///
    /// The percentile `p` is the nearest-rank one: the sample at 1-based rank
    /// `ceil(p / 100 * n)` of the sorted samples.
    pub(crate) fn from_ns(samples: &[i64]) -> Option<Self> {
        if samples.is_empty() {
            return None;
        }
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let n = sorted.len();
        let sum: i128 = sorted.iter().map(|&s| i128::from(s)).sum();
        Some(Self {
            count: n as u64,
            min: ns_to_ms(sorted[0]),
            mean: sum as f64 / n as f64 / NS_PER_MS,
            p50: ns_to_ms(nearest_rank(&sorted, 50)),
            p99: ns_to_ms(nearest_rank(&sorted, 99)),
            max: ns_to_ms(sorted[n - 1]),
        })
    }
}

/// The nearest-rank percentile of already sorted, non-empty samples.
fn nearest_rank(sorted: &[i64], percent: usize) -> i64 {
    let n = sorted.len();
    // ceil(percent * n / 100), at least rank 1.
    let rank = (percent * n).div_ceil(100).max(1);
    sorted[rank - 1]
}

/// One loss-burst length and how many bursts had it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct BurstBucket {
    /// Number of consecutive packets lost.
    pub(crate) length: u64,
    /// Number of bursts of exactly that length.
    pub(crate) count: u64,
}

/// Loss bursts: runs of consecutive lost sequence numbers.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct LossBursts {
    /// Number of bursts.
    pub(crate) count: u64,
    /// Length of the longest burst, 0 if there was none.
    pub(crate) max_length: u64,
    /// Mean burst length, `null` if there was no burst.
    pub(crate) mean_length: Option<f64>,
    /// Bursts by length, ascending.
    pub(crate) histogram: Vec<BurstBucket>,
}

/// Packet reordering, as RFC 4737 counts it with the displacement definition
/// of extent given in the field documentation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub(crate) struct Reordering {
    /// Packets that arrived after a packet with a higher sequence number.
    pub(crate) reordered: u64,
    /// `reordered` divided by the packets received, `null` if none arrived.
    pub(crate) reordered_ratio: Option<f64>,
    /// Largest extent of any reordered packet.
    pub(crate) max_extent: u64,
    /// Mean extent over the reordered packets, `null` if there were none.
    pub(crate) mean_extent: Option<f64>,
}

/// The finished analysis of a UDP receive run.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct UdpAnalysis {
    /// Packets the sender sent.
    pub(crate) sent: u64,
    /// Distinct sequence numbers received.
    pub(crate) received: u64,
    /// `sent - received`.
    pub(crate) lost: u64,
    /// `lost / sent`; `None` when the number sent is not known to be above 0.
    pub(crate) loss_rate: Option<f64>,
    /// Loss bursts.
    pub(crate) loss_bursts: LossBursts,
    /// Extra copies of an already received sequence number.
    pub(crate) duplicates: u64,
    /// Reordering.
    pub(crate) reordering: Reordering,
    /// One-way delay of the first copy of each packet.
    pub(crate) delay: Option<Summary>,
    /// Gap between consecutive first-copy arrivals.
    pub(crate) inter_arrival: Option<Summary>,
    /// RFC 3550 interarrival jitter at the end of the run, in milliseconds.
    pub(crate) jitter_ms: f64,
}

/// Accumulates arrivals one at a time, in arrival order.
#[derive(Debug, Default)]
pub(crate) struct UdpAnalyzer {
    /// Bit `s` is set once sequence number `s` has arrived.
    seen: Vec<u64>,
    unique: u64,
    duplicates: u64,
    /// Highest sequence number received so far.
    highest: Option<u64>,
    reordered: u64,
    extent_sum: u128,
    extent_max: u64,
    delays_ns: Vec<i64>,
    gaps_ns: Vec<i64>,
    /// Arrival time and delay of the previous first-copy arrival.
    previous: Option<(u64, i64)>,
    /// RFC 3550 jitter estimate, in nanoseconds.
    jitter_ns: f64,
}

impl UdpAnalyzer {
    /// Creates an empty analyzer.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Distinct sequence numbers received so far.
    pub(crate) fn unique(&self) -> u64 {
        self.unique
    }

    /// Records one arrival. `send_ns` is the sender's timestamp from the
    /// payload and `recv_ns` the receiver's, both from the shared clock of
    /// `crate::clock`. Returns `false` and records nothing if `seq` is past
    /// [`MAX_SEQ`].
    pub(crate) fn record(&mut self, seq: u64, send_ns: u64, recv_ns: u64) -> bool {
        if seq >= MAX_SEQ {
            return false;
        }
        let word = (seq / 64) as usize;
        let bit = 1u64 << (seq % 64);
        if self.seen.len() <= word {
            self.seen.resize(word + 1, 0);
        }
        if self.seen[word] & bit != 0 {
            // A copy of a packet already counted. It is not a second sample of
            // delay or arrival time and is never "reordered".
            self.duplicates += 1;
            return true;
        }
        self.seen[word] |= bit;
        self.unique += 1;

        match self.highest {
            Some(highest) if seq < highest => {
                // The extent is how many sequence numbers behind the highest
                // one seen the packet turned up.
                let extent = highest - seq;
                self.reordered += 1;
                self.extent_sum += u128::from(extent);
                self.extent_max = self.extent_max.max(extent);
            }
            _ => self.highest = Some(seq),
        }

        let delay = diff_ns(recv_ns, send_ns);
        if let Some((previous_recv, previous_delay)) = self.previous {
            self.gaps_ns.push(diff_ns(recv_ns, previous_recv));
            // RFC 3550, section 6.4.1: J += (|D| - J) / 16, where D is the
            // difference of the transit times of two consecutive packets.
            let d = delay.saturating_sub(previous_delay).unsigned_abs() as f64;
            self.jitter_ns += (d - self.jitter_ns) / 16.0;
        }
        self.previous = Some((recv_ns, delay));
        self.delays_ns.push(delay);
        true
    }

    /// Finishes the analysis. `announced_sent` is the number of packets the
    /// sender says it sent; it is raised to the highest sequence number seen
    /// plus one if the sender's figure is lower than that. A figure above
    /// [`MAX_SEQ`] is a corrupt one and is cut to it, which bounds the work.
    pub(crate) fn finish(self, announced_sent: u64) -> UdpAnalysis {
        let sent = announced_sent.min(MAX_SEQ).max(self.highest.map_or(0, |h| h + 1));
        let received = self.unique;
        let lost = sent - received;
        let loss_bursts = loss_bursts(&self.seen, sent);
        let reordering = Reordering {
            reordered: self.reordered,
            reordered_ratio: (received > 0).then(|| self.reordered as f64 / received as f64),
            max_extent: self.extent_max,
            mean_extent: (self.reordered > 0)
                .then(|| self.extent_sum as f64 / self.reordered as f64),
        };
        UdpAnalysis {
            sent,
            received,
            lost,
            loss_rate: (sent > 0).then(|| lost as f64 / sent as f64),
            loss_bursts,
            duplicates: self.duplicates,
            reordering,
            delay: Summary::from_ns(&self.delays_ns),
            inter_arrival: Summary::from_ns(&self.gaps_ns),
            jitter_ms: self.jitter_ns / NS_PER_MS,
        }
    }
}

/// Finds the runs of missing sequence numbers in `0..sent`.
fn loss_bursts(seen: &[u64], sent: u64) -> LossBursts {
    let is_seen = |seq: u64| {
        seen.get((seq / 64) as usize).is_some_and(|word| word & (1u64 << (seq % 64)) != 0)
    };
    let mut histogram: std::collections::BTreeMap<u64, u64> = std::collections::BTreeMap::new();
    let mut run = 0u64;
    let mut seq = 0u64;
    while seq < sent {
        // Whole words that are all received or all missing are skipped at once.
        if seq.is_multiple_of(64) && sent - seq >= 64 {
            let word = seen.get((seq / 64) as usize).copied().unwrap_or(0);
            if word == u64::MAX || word == 0 {
                if word == 0 {
                    run += 64;
                } else if run > 0 {
                    *histogram.entry(run).or_insert(0) += 1;
                    run = 0;
                }
                seq += 64;
                continue;
            }
        }
        if is_seen(seq) {
            if run > 0 {
                *histogram.entry(run).or_insert(0) += 1;
                run = 0;
            }
        } else {
            run += 1;
        }
        seq += 1;
    }
    if run > 0 {
        *histogram.entry(run).or_insert(0) += 1;
    }
    let count: u64 = histogram.values().sum();
    let lost: u64 = histogram.iter().map(|(length, n)| length * n).sum();
    LossBursts {
        count,
        max_length: histogram.keys().next_back().copied().unwrap_or(0),
        mean_length: (count > 0).then(|| lost as f64 / count as f64),
        histogram: histogram
            .into_iter()
            .map(|(length, count)| BurstBucket { length, count })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    /// Feeds `(seq, delay_ms)` pairs, one arrival every 10 ms.
    fn analyze(arrivals: &[(u64, u64)], sent: u64) -> UdpAnalysis {
        let mut analyzer = UdpAnalyzer::new();
        for (i, &(seq, delay_ms)) in arrivals.iter().enumerate() {
            let recv = 1_000 * MS + i as u64 * 10 * MS;
            assert!(analyzer.record(seq, recv - delay_ms * MS, recv));
        }
        analyzer.finish(sent)
    }

    fn bursts(analysis: &UdpAnalysis) -> Vec<(u64, u64)> {
        analysis.loss_bursts.histogram.iter().map(|b| (b.length, b.count)).collect()
    }

    #[test]
    fn clean_run_has_no_loss_reordering_or_duplicates() {
        let a = analyze(&[(0, 5), (1, 5), (2, 5), (3, 5)], 4);
        assert_eq!((a.sent, a.received, a.lost), (4, 4, 0));
        assert_eq!(a.loss_rate, Some(0.0));
        assert_eq!(a.loss_bursts.count, 0);
        assert_eq!(a.loss_bursts.mean_length, None);
        assert!(a.loss_bursts.histogram.is_empty());
        assert_eq!(a.duplicates, 0);
        assert_eq!(a.reordering.reordered, 0);
        assert_eq!(a.reordering.mean_extent, None);
        assert_eq!(a.jitter_ms, 0.0);
    }

    #[test]
    fn burst_histogram_counts_runs_including_head_and_tail() {
        // Sent 0..=14. Received: 2, 3, 6, 9, 10, 11. Missing:
        // 0-1 (2), 4-5 (2), 7-8 (2), 12-14 (3, the tail).
        let a = analyze(&[(2, 1), (3, 1), (6, 1), (9, 1), (10, 1), (11, 1)], 15);
        assert_eq!((a.sent, a.received, a.lost), (15, 6, 9));
        assert_eq!(a.loss_rate, Some(9.0 / 15.0));
        assert_eq!(bursts(&a), vec![(2, 3), (3, 1)]);
        assert_eq!(a.loss_bursts.count, 4);
        assert_eq!(a.loss_bursts.max_length, 3);
        assert_eq!(a.loss_bursts.mean_length, Some(9.0 / 4.0));
    }

    #[test]
    fn single_losses_and_one_long_burst() {
        // Sent 0..=9; received 0, 2, 4, 9. Missing 1, 3, 5-8.
        let a = analyze(&[(0, 1), (2, 1), (4, 1), (9, 1)], 10);
        assert_eq!(bursts(&a), vec![(1, 2), (4, 1)]);
        assert_eq!(a.loss_bursts.mean_length, Some(2.0));
    }

    #[test]
    fn a_late_packet_is_not_lost() {
        // Packet 1 arrives after 2 and 3: no loss, one reordered packet.
        let a = analyze(&[(0, 1), (2, 1), (3, 1), (1, 1)], 4);
        assert_eq!(a.lost, 0);
        assert!(a.loss_bursts.histogram.is_empty());
        assert_eq!(a.reordering.reordered, 1);
        assert_eq!(a.reordering.max_extent, 2);
        assert_eq!(a.reordering.mean_extent, Some(2.0));
        assert_eq!(a.reordering.reordered_ratio, Some(0.25));
    }

    #[test]
    fn reordering_extent_is_distance_behind_the_highest_seen() {
        // Arrival order 0 5 1 2 3 4: packets 1..=4 trail the highest (5) by
        // 4, 3, 2 and 1. Count 4, max 4, mean 10 / 4 = 2.5.
        let a = analyze(&[(0, 1), (5, 1), (1, 1), (2, 1), (3, 1), (4, 1)], 6);
        assert_eq!(a.lost, 0);
        assert_eq!(a.reordering.reordered, 4);
        assert_eq!(a.reordering.max_extent, 4);
        assert_eq!(a.reordering.mean_extent, Some(2.5));
    }

    #[test]
    fn a_swap_of_neighbours_has_extent_one() {
        let a = analyze(&[(0, 1), (2, 1), (1, 1), (3, 1)], 4);
        assert_eq!(a.reordering.reordered, 1);
        assert_eq!(a.reordering.max_extent, 1);
    }

    #[test]
    fn a_gap_is_not_reordering() {
        // 0 then 5: skipping ahead is loss, not reordering.
        let a = analyze(&[(0, 1), (5, 1)], 6);
        assert_eq!(a.reordering.reordered, 0);
        assert_eq!(a.lost, 4);
        assert_eq!(bursts(&a), vec![(4, 1)]);
    }

    #[test]
    fn duplicates_are_counted_once_and_not_as_reordering_or_delay_samples() {
        // Packet 1 arrives three times, the last time after packet 2.
        let a = analyze(&[(0, 1), (1, 1), (1, 1), (2, 1), (1, 1)], 3);
        assert_eq!(a.received, 3);
        assert_eq!(a.duplicates, 2);
        assert_eq!(a.reordering.reordered, 0);
        assert_eq!(a.delay.as_ref().map(|d| d.count), Some(3));
        assert_eq!(a.lost, 0);
    }

    #[test]
    fn sent_is_raised_to_the_highest_sequence_seen() {
        let a = analyze(&[(0, 1), (9, 1)], 3);
        assert_eq!(a.sent, 10);
        assert_eq!(a.lost, 8);
    }

    #[test]
    fn nothing_received() {
        let a = analyze(&[], 5);
        assert_eq!((a.sent, a.received, a.lost, a.loss_rate), (5, 0, 5, Some(1.0)));
        assert_eq!(bursts(&a), vec![(5, 1)]);
        assert_eq!(a.delay, None);
        assert_eq!(a.inter_arrival, None);
        assert_eq!(a.reordering.reordered_ratio, None);
    }

    #[test]
    fn nothing_sent() {
        let a = analyze(&[], 0);
        assert_eq!((a.sent, a.received, a.lost, a.loss_rate), (0, 0, 0, None));
        assert_eq!(a.loss_bursts.count, 0);
    }

    #[test]
    fn delay_summary_matches_hand_computation() {
        // Delays 1..=10 ms. Sorted: n = 10. Mean 5.5. p50 is rank
        // ceil(0.5 * 10) = 5, so 5 ms. p99 is rank ceil(9.9) = 10, so 10 ms.
        let arrivals: Vec<(u64, u64)> = (0..10).map(|i| (i, i + 1)).collect();
        let d = analyze(&arrivals, 10).delay.unwrap();
        assert_eq!(d.count, 10);
        assert_eq!((d.min, d.max), (1.0, 10.0));
        assert_eq!((d.mean, d.p50, d.p99), (5.5, 5.0, 10.0));
    }

    #[test]
    fn percentiles_of_one_hundred_samples_are_exact_ranks() {
        // 100 samples of 1..=100 ms: p50 is the 50th, p99 the 99th.
        let arrivals: Vec<(u64, u64)> = (0..100).map(|i| (i, i + 1)).collect();
        let d = analyze(&arrivals, 100).delay.unwrap();
        assert_eq!((d.p50, d.p99, d.max, d.mean), (50.0, 99.0, 100.0, 50.5));
    }

    #[test]
    fn single_sample_summary() {
        let d = Summary::from_ns(&[7_000_000]).unwrap();
        assert_eq!((d.count, d.min, d.mean, d.p50, d.p99, d.max), (1, 7.0, 7.0, 7.0, 7.0, 7.0));
    }

    #[test]
    fn negative_delays_are_kept() {
        // A clock anomaly shows up as a negative delay rather than being hidden.
        let d = Summary::from_ns(&[-2_000_000, 2_000_000]).unwrap();
        assert_eq!((d.min, d.mean, d.max), (-2.0, 0.0, 2.0));
    }

    #[test]
    fn inter_arrival_summary() {
        // Arrivals at 0, 10, 20, 30 ms from `analyze`: three 10 ms gaps.
        let a = analyze(&[(0, 1), (1, 1), (2, 1), (3, 1)], 4);
        let g = a.inter_arrival.unwrap();
        assert_eq!((g.count, g.min, g.mean, g.p50, g.max), (3, 10.0, 10.0, 10.0, 10.0));
    }

    #[test]
    fn jitter_follows_rfc_3550() {
        // Transit times 10, 26, 26 ns apart. Using the estimator directly with
        // nanosecond values: D1 = 16 gives J = 0 + (16 - 0) / 16 = 1;
        // D2 = 0 gives J = 1 + (0 - 1) / 16 = 0.9375.
        let mut analyzer = UdpAnalyzer::new();
        analyzer.record(0, 1_000, 1_010);
        analyzer.record(1, 2_000, 2_026);
        analyzer.record(2, 3_000, 3_026);
        let a = analyzer.finish(3);
        assert!((a.jitter_ms - 0.9375 / 1e6).abs() < 1e-15, "{}", a.jitter_ms);
    }

    #[test]
    fn constant_delay_has_zero_jitter_whatever_the_spacing() {
        let mut analyzer = UdpAnalyzer::new();
        for (i, gap) in [1u64, 50, 3, 700].iter().enumerate() {
            let recv = 10_000_000_000 + gap * 1_000_000 * (i as u64 + 1);
            analyzer.record(i as u64, recv - 4_000_000, recv);
        }
        assert_eq!(analyzer.finish(4).jitter_ms, 0.0);
    }

    #[test]
    fn sequence_numbers_past_the_limit_are_ignored() {
        let mut analyzer = UdpAnalyzer::new();
        assert!(!analyzer.record(MAX_SEQ, 0, 1));
        assert_eq!(analyzer.unique(), 0);
        assert!(analyzer.record(MAX_SEQ - 1, 0, 1));
        assert_eq!(analyzer.unique(), 1);
    }

    #[test]
    fn corrupt_timestamps_do_not_overflow() {
        // A bit-flipped timestamp can be anything; the figures are wrong but
        // the run goes on.
        let mut analyzer = UdpAnalyzer::new();
        analyzer.record(0, u64::MAX, 0);
        analyzer.record(1, 0, u64::MAX);
        analyzer.record(2, 5, 6);
        let a = analyzer.finish(3);
        assert_eq!(a.received, 3);
        assert!(a.delay.is_some() && a.inter_arrival.is_some());
        assert_eq!(diff_ns(0, u64::MAX), i64::MIN);
        assert_eq!(diff_ns(u64::MAX, 0), i64::MAX);
        assert_eq!(diff_ns(7, 5), 2);
        assert_eq!(diff_ns(5, 7), -2);
    }

    #[test]
    fn a_corrupt_sent_count_is_bounded() {
        // Without the bound this would walk 2^64 sequence numbers.
        let a = analyze(&[(0, 1)], u64::MAX).loss_bursts;
        assert_eq!(a.count, 1);
        assert_eq!(a.max_length, MAX_SEQ - 1);
    }

    #[test]
    fn works_across_bitmap_word_boundaries() {
        // 63, 64 and 65 sit in two words; 66..=127 are lost, then 128 arrives.
        let a = analyze(&[(63, 1), (64, 1), (65, 1), (128, 1)], 129);
        assert_eq!(a.received, 4);
        assert_eq!(bursts(&a), vec![(62, 1), (63, 1)]);
    }
}
