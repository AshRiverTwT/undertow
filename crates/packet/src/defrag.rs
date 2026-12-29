//! IP fragment reassembly.
//!
//! Overlapping fragments have no legitimate use, but operating systems resolve them differently
//! (Ptacek & Newsham, 1998), so an attacker can make a sensor and its target read different
//! packets. Undertow keeps the first copy of every byte and reports the conflict.

use crate::decode::{Decoded, FragMeta, decode_reassembled};
use crate::ts::{SEC, Ts};
use ahash::AHashMap;
use std::net::IpAddr;

const MAX_DATAGRAMS: usize = 4096;
const MAX_PIECES: usize = 1024;
const TIMEOUT: u64 = 30 * SEC;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    src: IpAddr,
    dst: IpAddr,
    id: u32,
    proto: u8,
    vlan: u16,
}

struct Partial {
    /// Non-overlapping pieces, sorted by offset.
    pieces: Vec<(u32, Vec<u8>)>,
    total: Option<u32>,
    first: FragMeta,
    seen: Ts,
    conflict: bool,
}

#[derive(Default)]
pub struct Defragmenter {
    table: AHashMap<Key, Partial>,
    pub dropped: u64,
}

pub struct Datagram {
    /// The transport segment. Offsets in `decoded` refer to this buffer.
    pub data: Vec<u8>,
    pub decoded: Decoded,
    /// Two fragments carried different bytes for the same position.
    pub conflict: bool,
}

impl Defragmenter {
    pub fn push(&mut self, ts: Ts, f: &FragMeta, frame: &[u8]) -> Option<Datagram> {
        let data = frame.get(f.data.0 as usize..f.data.1 as usize)?;
        let end = f.offset + data.len() as u32;
        if data.is_empty() || end > 65_535 {
            self.dropped += 1;
            return None;
        }
        let key = Key { src: f.src, dst: f.dst, id: f.id, proto: f.proto, vlan: f.vlan };
        if self.table.len() >= MAX_DATAGRAMS && !self.table.contains_key(&key) {
            let before = self.table.len();
            self.table.retain(|_, p| ts.since(p.seen) < TIMEOUT);
            if self.table.len() == before {
                self.dropped += 1;
                return None;
            }
        }
        let p = self.table.entry(key).or_insert_with(|| Partial {
            pieces: Vec::new(),
            total: None,
            first: *f,
            seen: ts,
            conflict: false,
        });
        if ts.since(p.seen) >= TIMEOUT {
            *p = Partial { pieces: Vec::new(), total: None, first: *f, seen: ts, conflict: false };
        }
        p.seen = ts;
        if f.offset == 0 {
            p.first = *f;
        }
        if !f.more {
            p.total.get_or_insert(end);
        }
        if p.pieces.len() >= MAX_PIECES {
            self.table.remove(&key);
            self.dropped += 1;
            return None;
        }
        insert(p, f.offset, data);

        let total = p.total?;
        let mut next = 0;
        for (o, d) in &p.pieces {
            if *o != next {
                return None;
            }
            next += d.len() as u32;
        }
        if next < total {
            return None;
        }
        let p = self.table.remove(&key)?;
        let mut data = Vec::with_capacity(next as usize);
        p.pieces.iter().for_each(|(_, d)| data.extend(d));
        data.truncate(total as usize);
        let decoded = decode_reassembled(&data, &p.first);
        Some(Datagram { data, decoded, conflict: p.conflict })
    }
}

/// Adds the bytes that are not held yet, and notes whether the rest agree.
fn insert(p: &mut Partial, off: u32, data: &[u8]) {
    let mut fresh = Vec::new();
    let mut at = off;
    let end = off + data.len() as u32;
    for (o, d) in &p.pieces {
        let pe = o + d.len() as u32;
        if pe <= at {
            continue;
        }
        if *o >= end {
            break;
        }
        if *o > at {
            fresh.push((at, data[(at - off) as usize..(*o - off) as usize].to_vec()));
            at = *o;
        }
        let stop = pe.min(end);
        if data[(at - off) as usize..(stop - off) as usize] != d[(at - o) as usize..(stop - o) as usize] {
            p.conflict = true;
        }
        at = stop;
    }
    if at < end {
        fresh.push((at, data[(at - off) as usize..].to_vec()));
    }
    p.pieces.extend(fresh);
    p.pieces.sort_by_key(|x| x.0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::craft::{self, Endpoint};
    use crate::decode::{decode, link};
    use proptest::prelude::*;

    fn frames(payload: &[u8], size: usize) -> Vec<Vec<u8>> {
        let a = Endpoint::v4([2; 6], [10, 0, 0, 1], 1000);
        let b = Endpoint::v4([4; 6], [10, 0, 0, 2], 53);
        craft::fragment_v4(&craft::udp(&a, &b, payload), 77, size)
    }

    fn feed(d: &mut Defragmenter, f: &[u8]) -> Option<Datagram> {
        match decode(link::ETHERNET, f) {
            Decoded::Fragment(m) => d.push(Ts(0), &m, f),
            o => panic!("not a fragment: {o:?}"),
        }
    }

    #[test]
    fn overlap_keeps_first_and_reports() {
        let mut d = Defragmenter::default();
        let fs = frames(&[b'a'; 60], 24);
        assert!(feed(&mut d, &fs[0]).is_none());
        let mut evil = fs[0].clone();
        *evil.last_mut().unwrap() = b'Z';
        assert!(feed(&mut d, &evil).is_none());
        assert!(feed(&mut d, &fs[1]).is_none());
        let out = feed(&mut d, &fs[2]).unwrap();
        assert!(out.conflict);
        assert!(!out.data.contains(&b'Z'));
    }

    proptest! {
        #[test]
        fn any_order_gives_the_original(
            payload in proptest::collection::vec(any::<u8>(), 40..900),
            size in 8usize..40,
            seed in any::<u64>(),
        ) {
            let mut fs = frames(&payload, size);
            let mut s = seed;
            for i in (1..fs.len()).rev() {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                fs.swap(i, (s >> 33) as usize % (i + 1));
            }
            let mut d = Defragmenter::default();
            let mut out = None;
            for f in &fs {
                prop_assert!(out.is_none());
                out = feed(&mut d, f);
            }
            let out = out.unwrap();
            let Decoded::Ip(m) = out.decoded else { panic!() };
            prop_assert_eq!(m.payload(&out.data), &payload[..]);
            prop_assert!(!m.bad_checksum && !out.conflict);
        }
    }
}
