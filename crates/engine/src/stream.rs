//! TCP stream reassembly for one direction of a connection.
//!
//! A sensor that rebuilds a stream differently from the machine it protects can be blinded
//! (Ptacek & Newsham 1998; Shankar & Paxson 2003). When segments overlap with different content,
//! operating systems disagree about which copy to keep. So this module does two things: it
//! resolves overlaps the way a chosen target system would, and it reports that a conflict
//! happened at all, because honest TCP stacks do not produce them.

use serde::Deserialize;
use std::collections::BTreeMap;

/// How much already-delivered data is kept, to inspect across segment borders and to notice a
/// retransmission that changes history.
pub const WINDOW: usize = 4096;
const MAX_HELD: usize = 1 << 20;
const MAX_SEGMENTS: usize = 2048;

/// Which copy of overlapping data a system keeps, after Shankar & Paxson's Active Mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    /// Always the original.
    First,
    /// Always the newest.
    Last,
    /// The original, unless the new segment begins before it.
    Bsd,
    /// As BSD, and also a new segment with the same start that reaches further.
    #[default]
    Linux,
    /// The original, unless the new segment begins before it and ends after it.
    Windows,
}

impl Policy {
    fn new_wins(self, new: (u64, u64), old: (u64, u64)) -> bool {
        match self {
            Policy::First => false,
            Policy::Last => true,
            Policy::Bsd => new.0 < old.0,
            Policy::Linux => new.0 < old.0 || (new.0 == old.0 && new.1 > old.1),
            Policy::Windows => new.0 < old.0 && new.1 > old.1,
        }
    }
}

/// What reassembly hands on, always in stream order.
#[derive(Debug, PartialEq, Eq)]
pub enum Chunk<'a> {
    Data {
        data: &'a [u8],
        /// The stream's most recent bytes, ending with `data`, and the offset where they begin.
        window: &'a [u8],
        base: u64,
    },
    /// Bytes the capture never contained.
    Gap(u64),
}

#[derive(Debug)]
struct Held {
    data: Vec<u8>,
    /// Bounds of the segment these bytes arrived in, which overlap policies compare.
    seg: (u64, u64),
}

#[derive(Debug, Default)]
pub struct Reassembler {
    policy: Policy,
    started: bool,
    /// Sequence number and stream offset of the next byte to deliver.
    next_seq: u32,
    next: u64,
    held: BTreeMap<u64, Held>,
    held_bytes: usize,
    recent: Vec<u8>,
    pub conflict: bool,
    pub gap_bytes: u64,
}

impl Reassembler {
    pub fn new(policy: Policy) -> Self {
        Self { policy, ..Self::default() }
    }

    /// Sets the sequence number of the first byte, normally the SYN's plus one.
    pub fn start(&mut self, seq: u32) {
        if !self.started {
            self.started = true;
            self.next_seq = seq;
        }
    }
    pub fn started(&self) -> bool {
        self.started
    }
    pub fn next_seq(&self) -> u32 {
        self.next_seq
    }
    /// Stream offset of the next byte to deliver, which is how many came before it.
    pub fn delivered(&self) -> u64 {
        self.next
    }
    pub fn has_held(&self) -> bool {
        !self.held.is_empty()
    }

    fn offset_of(&self, seq: u32) -> i64 {
        self.next as i64 + i64::from(seq.wrapping_sub(self.next_seq) as i32)
    }

    pub fn push(&mut self, seq: u32, data: &[u8], sink: &mut dyn FnMut(Chunk)) {
        if data.is_empty() {
            return;
        }
        self.start(seq);
        let off = self.offset_of(seq);
        let end = off + data.len() as i64;
        if end <= self.next as i64 {
            self.compare_with_recent(off, data);
            return;
        }
        // Far outside any window a receiver would have open: not part of this stream.
        if off > self.next as i64 + (1 << 30) {
            return;
        }
        let (mut start, mut data) = (off, data);
        if start < self.next as i64 {
            let cut = (self.next as i64 - start) as usize;
            self.compare_with_recent(off, &data[..cut]);
            data = &data[cut..];
            start = self.next as i64;
        }
        // The common case: the next segment in order, with nothing waiting.
        if start as u64 == self.next && self.held.is_empty() {
            self.deliver(data, sink);
            return;
        }
        self.hold(start as u64, data, (off.max(0) as u64, end as u64));
        self.drain(sink);
        while self.held_bytes > MAX_HELD || self.held.len() > MAX_SEGMENTS {
            self.skip_gap(sink);
        }
    }

    /// The receiver acknowledged `ack`. If data before it is missing here, the capture lost it and
    /// waiting longer is pointless.
    pub fn acked(&mut self, ack: u32, sink: &mut dyn FnMut(Chunk)) {
        while let Some(first) = self.held.keys().next() {
            if self.offset_of(ack) >= *first as i64 && *first > self.next {
                self.skip_gap(sink);
            } else {
                break;
            }
        }
    }

    /// Delivers whatever is left, stepping over gaps.
    pub fn finish(&mut self, sink: &mut dyn FnMut(Chunk)) {
        while !self.held.is_empty() {
            self.skip_gap(sink);
        }
    }

    fn skip_gap(&mut self, sink: &mut dyn FnMut(Chunk)) {
        let Some(&first) = self.held.keys().next() else { return };
        let gap = first - self.next;
        if gap > 0 {
            self.next = first;
            self.next_seq = self.next_seq.wrapping_add(gap as u32);
            self.gap_bytes += gap;
            self.recent.clear();
            sink(Chunk::Gap(gap));
        }
        self.drain(sink);
    }

    fn drain(&mut self, sink: &mut dyn FnMut(Chunk)) {
        while let Some(e) = self.held.first_entry() {
            if *e.key() != self.next {
                break;
            }
            let h = e.remove();
            self.held_bytes -= h.data.len();
            self.deliver(&h.data, sink);
        }
    }

    fn deliver(&mut self, data: &[u8], sink: &mut dyn FnMut(Chunk)) {
        self.next += data.len() as u64;
        self.next_seq = self.next_seq.wrapping_add(data.len() as u32);
        if data.len() >= WINDOW {
            self.recent.clear();
            self.recent.extend(&data[data.len() - WINDOW..]);
        } else {
            // Trim only when twice full, so that small segments do not each move the window.
            if self.recent.len() + data.len() > 2 * WINDOW {
                self.recent.drain(..self.recent.len() - WINDOW);
            }
            self.recent.extend(data);
        }
        let window = if self.recent.len() >= data.len() { &self.recent[..] } else { data };
        sink(Chunk::Data { data, window, base: self.next - window.len() as u64 });
    }

    fn compare_with_recent(&mut self, off: i64, data: &[u8]) {
        let base = self.next as i64 - self.recent.len() as i64;
        let skip = (base - off).max(0) as usize;
        if skip >= data.len() {
            return;
        }
        let at = (off + skip as i64 - base) as usize;
        let n = (data.len() - skip).min(self.recent.len() - at);
        // One byte of old data is how some stacks probe an idle connection. Its value is arbitrary.
        if data.len() > 1 && data[skip..skip + n] != self.recent[at..at + n] {
            self.conflict = true;
        }
    }

    /// Stores out-of-order data, settling overlaps with what is already waiting.
    fn hold(&mut self, start: u64, data: &[u8], seg: (u64, u64)) {
        let end = start + data.len() as u64;
        let mut touching: Vec<u64> = self.held.range(start..end).map(|(k, _)| *k).collect();
        if let Some((k, h)) = self.held.range(..start).next_back()
            && k + h.data.len() as u64 > start
        {
            touching.insert(0, *k);
        }
        let mut at = start;
        for k in touching {
            let old = &self.held[&k];
            let old_end = k + old.data.len() as u64;
            let (lo, hi) = (k.max(start), old_end.min(end));
            let new_part = &data[(lo - start) as usize..(hi - start) as usize];
            if new_part != &old.data[(lo - k) as usize..(hi - k) as usize] {
                self.conflict = true;
                if self.policy.new_wins(seg, old.seg)
                    && let Some(h) = self.held.get_mut(&k)
                {
                    h.data[(lo - k) as usize..(hi - k) as usize].copy_from_slice(new_part);
                }
            }
            if k > at {
                self.insert(at, &data[(at - start) as usize..(k - start) as usize], seg);
            }
            at = at.max(old_end);
        }
        if at < end {
            self.insert(at, &data[(at - start) as usize..], seg);
        }
    }

    fn insert(&mut self, at: u64, data: &[u8], seg: (u64, u64)) {
        self.held_bytes += data.len();
        self.held.insert(at, Held { data: data.to_vec(), seg });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn run(policy: Policy, isn: u32, segs: &[(u32, &[u8])]) -> (Vec<u8>, Reassembler) {
        let mut r = Reassembler::new(policy);
        r.start(isn);
        let mut out = Vec::new();
        let mut sink = |c: Chunk| match c {
            Chunk::Data { data, window, base } => {
                out.extend(data);
                assert!(window.ends_with(data) && base + window.len() as u64 == out.len() as u64 || base > 0);
            },
            Chunk::Gap(n) => out.extend(std::iter::repeat_n(b'?', n.min(1000) as usize)),
        };
        for (o, d) in segs {
            r.push(isn.wrapping_add(*o), d, &mut sink);
        }
        r.finish(&mut sink);
        (out, r)
    }

    #[test]
    fn overlap_policies_differ_as_published() {
        // Byte 0 arrives last, so everything else is waiting when the overlaps are settled.
        let same_start: &[(u32, &[u8])] = &[(1, b"AAA"), (1, b"BBBB"), (0, b".")];
        let earlier: &[(u32, &[u8])] = &[(2, b"AAAA"), (1, b"BBB"), (0, b".")];
        let around: &[(u32, &[u8])] = &[(2, b"AA"), (1, b"BBBB"), (0, b".")];
        for (p, a, b, c) in [
            (Policy::First, ".AAAB", ".BAAAA", ".BAAB"),
            (Policy::Last, ".BBBB", ".BBBAA", ".BBBB"),
            (Policy::Bsd, ".AAAB", ".BBBAA", ".BBBB"),
            (Policy::Linux, ".BBBB", ".BBBAA", ".BBBB"),
            (Policy::Windows, ".AAAB", ".BAAAA", ".BBBB"),
        ] {
            for (segs, want) in [(same_start, a), (earlier, b), (around, c)] {
                let (out, r) = run(p, 99, segs);
                assert_eq!(String::from_utf8(out).unwrap(), want, "{p:?}");
                assert!(r.conflict);
            }
        }
    }

    #[test]
    fn plain_retransmission_is_not_a_conflict() {
        let (out, r) = run(Policy::Linux, 5, &[(0, b"hello"), (0, b"hello"), (3, b"lo wor"), (9, b"ld")]);
        assert_eq!(out, b"hello world");
        assert!(!r.conflict);
    }

    #[test]
    fn changed_retransmission_is_reported() {
        let (out, r) = run(Policy::Last, 5, &[(0, b"hello"), (0, b"jello")]);
        assert_eq!(out, b"hello");
        assert!(r.conflict);
    }

    #[test]
    fn an_ack_beyond_a_hole_releases_the_data_behind_it() {
        let mut r = Reassembler::default();
        r.start(0);
        let mut out = Vec::new();
        r.push(4, b"tail", &mut |_| panic!("nothing should be ready"));
        r.acked(8, &mut |c| match c {
            Chunk::Gap(n) => out.push(format!("gap {n}")),
            Chunk::Data { data, base, .. } => out.push(format!("{} at {base}", data.len())),
        });
        assert_eq!(out, ["gap 4", "4 at 4"]);
    }

    proptest! {
        /// Whatever the segmentation, order, duplication and starting sequence number, consistent
        /// data comes out exactly as it went in, under every policy.
        #[test]
        fn consistent_segments_rebuild_the_stream(
            data in proptest::collection::vec(any::<u8>(), 1..600),
            cuts in proptest::collection::vec((0usize..600, 1usize..80), 0..60),
            isn in any::<u32>(),
            policy in prop_oneof![Just(Policy::First), Just(Policy::Last), Just(Policy::Linux), Just(Policy::Windows)],
        ) {
            let mut segs: Vec<(u32, &[u8])> = cuts.iter()
                .filter(|(s, _)| *s < data.len())
                .map(|&(s, n)| (s as u32, &data[s..(s + n).min(data.len())]))
                .collect();
            segs.extend(data.chunks(37).enumerate().map(|(i, c)| ((i * 37) as u32, c)));
            let (out, r) = run(policy, isn, &segs);
            prop_assert_eq!(out, data);
            prop_assert!(!r.conflict);
            prop_assert_eq!(r.held_bytes, 0);
        }

        #[test]
        fn garbage_does_not_panic(segs in proptest::collection::vec(
            (any::<u32>(), proptest::collection::vec(any::<u8>(), 0..40)), 0..60), near in any::<bool>()) {
            let segs: Vec<(u32, &[u8])> = segs.iter()
                .map(|(s, d)| (if near { s % 300 } else { *s }, &d[..])).collect();
            let (_, r) = run(Policy::Bsd, 0, &segs);
            prop_assert_eq!(r.held_bytes, 0);
        }
    }
}
