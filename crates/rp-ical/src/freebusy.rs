//! Free/busy arithmetic.

/// How busy a period is. The order is the priority when periods overlap.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Busy {
    Confirmed,
    Tentative,
    Unavailable,
}

impl Busy {
    fn rank(self) -> u8 {
        match self {
            Busy::Confirmed => 3,
            Busy::Unavailable => 2,
            Busy::Tentative => 1,
        }
    }

    /// The `FBTYPE` of a VFREEBUSY.
    pub fn fbtype(self) -> &'static str {
        match self {
            Busy::Confirmed => "BUSY",
            Busy::Tentative => "BUSY-TENTATIVE",
            Busy::Unavailable => "BUSY-UNAVAILABLE",
        }
    }
}

/// A busy period in UTC seconds, end exclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Period {
    pub start: i64,
    pub end: i64,
    pub busy: Busy,
}

/// Sorts, merges and splits so periods do not overlap; where they did,
/// Confirmed wins over Unavailable, which wins over Tentative. Adjacent
/// periods of the same kind become one; empty periods go.
pub fn merge(periods: Vec<Period>) -> Vec<Period> {
    let mut points: Vec<(i64, usize, i32)> = Vec::with_capacity(periods.len() * 2);
    for p in periods.iter().filter(|p| p.end > p.start) {
        let kind = usize::from(p.busy.rank() - 1);
        points.push((p.start, kind, 1));
        points.push((p.end, kind, -1));
    }
    points.sort_unstable();
    let mut counts = [0i32; 3];
    let mut out: Vec<Period> = Vec::new();
    let mut i = 0;
    while i < points.len() {
        let at = points[i].0;
        while i < points.len() && points[i].0 == at {
            counts[points[i].1] += points[i].2;
            i += 1;
        }
        let Some(&(next, _, _)) = points.get(i) else {
            break;
        };
        let top = (0..3).rev().find(|&k| counts[k] > 0);
        let Some(top) = top else { continue };
        let busy = match top {
            2 => Busy::Confirmed,
            1 => Busy::Unavailable,
            _ => Busy::Tentative,
        };
        match out.last_mut() {
            Some(last) if last.end == at && last.busy == busy => last.end = next,
            _ => out.push(Period {
                start: at,
                end: next,
                busy,
            }),
        }
    }
    out
}

/// Clips periods to `[from, to)`, dropping those outside.
pub fn clip(periods: Vec<Period>, from: i64, to: i64) -> Vec<Period> {
    periods
        .into_iter()
        .filter_map(|p| {
            let (start, end) = (p.start.max(from), p.end.min(to));
            (end > start).then_some(Period {
                start,
                end,
                busy: p.busy,
            })
        })
        .collect()
}
