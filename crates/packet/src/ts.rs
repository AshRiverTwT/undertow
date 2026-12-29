use serde::{Serialize, Serializer};
use std::fmt;

/// Nanoseconds since the Unix epoch.
///
/// The engine never reads the wall clock: every timeout and every detector is driven by packet
/// time, so replaying a capture gives the same answer as watching it live.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ts(pub u64);

pub const SEC: u64 = 1_000_000_000;

impl Ts {
    pub fn from_secs_f64(s: f64) -> Self {
        Ts((s.max(0.0) * 1e9) as u64)
    }
    pub fn secs(self) -> u64 {
        self.0 / SEC
    }
    pub fn as_secs_f64(self) -> f64 {
        self.0 as f64 / 1e9
    }
    /// Time since `earlier`, or zero if the capture's clock went backwards.
    pub fn since(self, earlier: Ts) -> u64 {
        self.0.saturating_sub(earlier.0)
    }
    pub fn secs_since(self, earlier: Ts) -> f64 {
        self.since(earlier) as f64 / 1e9
    }
    pub fn plus_secs(self, s: f64) -> Ts {
        Ts(self.0.saturating_add((s.max(0.0) * 1e9) as u64))
    }
}

/// Days since the epoch to (year, month, day), after Howard Hinnant's `civil_from_days`.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

impl fmt::Display for Ts {
    /// RFC 3339 in UTC with microseconds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.secs();
        let (y, m, d) = civil((s / 86_400) as i64);
        let t = s % 86_400;
        write!(
            f,
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:06}Z",
            t / 3600,
            t / 60 % 60,
            t % 60,
            self.0 % SEC / 1000
        )
    }
}

impl fmt::Debug for Ts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for Ts {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_dates() {
        assert_eq!(Ts(0).to_string(), "1970-01-01T00:00:00.000000Z");
        assert_eq!(Ts(951_782_400 * SEC).to_string(), "2000-02-29T00:00:00.000000Z");
        assert_eq!(Ts(1_700_000_000 * SEC + 123_456_789).to_string(), "2023-11-14T22:13:20.123456Z");
    }

    #[test]
    fn backwards_clock_is_zero_not_huge() {
        assert_eq!(Ts(5).since(Ts(9)), 0);
    }
}
