use super::{Threshold, ThresholdKind};
use ahash::AHashMap;
use std::net::IpAddr;
use undertow_packet::Ts;
use undertow_packet::ts::SEC;

const MAX_TRACKED: usize = 100_000;

#[derive(Clone, Copy)]
struct Window {
    start: Ts,
    count: u32,
}

/// Counts rule hits per host. It runs after the workers, on hits in capture order, because a
/// count has to cover all of a host's flows.
#[derive(Default)]
pub struct Thresholds {
    windows: AHashMap<(u32, IpAddr), Window>,
}

impl Thresholds {
    /// Whether this hit should become an alert.
    pub fn allow(&mut self, rule: u32, t: Threshold, src: IpAddr, dst: IpAddr, ts: Ts) -> bool {
        let period = u64::from(t.secs) * SEC;
        if self.windows.len() >= MAX_TRACKED {
            self.windows.retain(|_, w| ts.since(w.start) < period);
            if self.windows.len() >= MAX_TRACKED {
                self.windows.clear();
            }
        }
        let key = (rule, if t.by_src { src } else { dst });
        let w = self.windows.entry(key).or_insert(Window { start: ts, count: 0 });
        if ts.since(w.start) >= period {
            *w = Window { start: ts, count: 0 };
        }
        w.count += 1;
        match t.kind {
            ThresholdKind::Limit => w.count <= t.count,
            ThresholdKind::Both => w.count == t.count,
            ThresholdKind::After => w.count > t.count,
            ThresholdKind::Every => {
                let hit = w.count >= t.count;
                if hit {
                    *w = Window { start: ts, count: 0 };
                }
                hit
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_of_threshold() {
        let ip = IpAddr::from([1, 1, 1, 1]);
        for (kind, want) in [
            (ThresholdKind::Limit, "xx....xx"),
            (ThresholdKind::Every, ".x.x.x.x"),
            (ThresholdKind::Both, ".x.....x"),
            (ThresholdKind::After, "..xxxx.."),
        ] {
            let mut t = Thresholds::default();
            let th = Threshold { kind, by_src: true, count: 2, secs: 10 };
            // Six hits in the first period, then two in the next.
            let got: String = [0, 1, 2, 3, 4, 5, 20, 21]
                .iter()
                .map(|s| if t.allow(1, th, ip, ip, Ts(s * SEC)) { 'x' } else { '.' })
                .collect();
            assert_eq!(got, want, "{kind:?}");
        }
    }
}
