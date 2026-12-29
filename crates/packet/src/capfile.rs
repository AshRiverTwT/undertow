//! Reading pcap and pcapng files, and writing pcap.

use crate::ts::{SEC, Ts};
use std::io::{self, BufRead, Read, Write};

/// Larger than any real frame, including segmentation-offloaded ones.
const MAX_RECORD: usize = 1 << 20;
const MAX_BLOCK: usize = 16 << 20;

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[derive(Clone, Copy)]
struct Iface {
    link: u32,
    /// Ticks per second.
    ticks: u64,
    offset: i64,
    snap: u32,
}

enum Format {
    Pcap { nanos: bool, link: u32 },
    Ng { ifaces: Vec<Iface> },
}

/// Streams packets out of a capture file. Memory use does not depend on file size.
pub struct CaptureReader<R> {
    r: R,
    big: bool,
    format: Format,
    block: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub ts: Ts,
    pub link: u32,
    pub len: usize,
}

/// Fills `buf`, or returns false if the input ended cleanly first. A file cut off in the middle
/// of a record (a capture still being written) also counts as ended.
fn fill(r: &mut impl Read, buf: &mut [u8]) -> io::Result<bool> {
    match r.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

impl<R: BufRead> CaptureReader<R> {
    pub fn new(mut r: R) -> io::Result<Self> {
        let mut magic = [0; 4];
        if !fill(&mut r, &mut magic)? {
            return Err(bad("file is too short to be a capture"));
        }
        if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
            let mut me = Self { r, big: false, format: Format::Ng { ifaces: Vec::new() }, block: Vec::new() };
            me.section_header()?;
            return Ok(me);
        }
        let (big, nanos) = match u32::from_be_bytes(magic) {
            0xa1b2_c3d4 => (true, false),
            0xd4c3_b2a1 => (false, false),
            0xa1b2_3c4d => (true, true),
            0x4d3c_b2a1 => (false, true),
            _ => return Err(bad("not a pcap or pcapng file")),
        };
        let mut h = [0; 20];
        if !fill(&mut r, &mut h)? {
            return Err(bad("pcap header is cut short"));
        }
        // The upper bits of the link type carry unrelated frame check sequence information.
        let link = rd32(big, &h[16..]) & 0x0fff_ffff;
        Ok(Self { r, big, format: Format::Pcap { nanos, link }, block: Vec::new() })
    }

    /// Appends the next frame to `out`. Returns `None` at the end of the file.
    pub fn next_into(&mut self, out: &mut Vec<u8>) -> io::Result<Option<Record>> {
        if let Format::Pcap { nanos, link } = self.format {
            let mut h = [0; 16];
            if !fill(&mut self.r, &mut h)? {
                return Ok(None);
            }
            let len = rd32(self.big, &h[8..]) as usize;
            if len > MAX_RECORD {
                return Err(bad(format!("record of {len} bytes: file is damaged")));
            }
            let start = out.len();
            out.resize(start + len, 0);
            if !fill(&mut self.r, &mut out[start..])? {
                out.truncate(start);
                return Ok(None);
            }
            let frac = u64::from(rd32(self.big, &h[4..])) * if nanos { 1 } else { 1000 };
            let ts = Ts(u64::from(rd32(self.big, &h)) * SEC + frac);
            return Ok(Some(Record { ts, link, len }));
        }
        loop {
            let mut h = [0; 4];
            if !fill(&mut self.r, &mut h)? {
                return Ok(None);
            }
            if h == [0x0a, 0x0d, 0x0d, 0x0a] {
                self.section_header()?;
                continue;
            }
            let ty = rd32(self.big, &h);
            if !self.read_block()? {
                return Ok(None);
            }
            if let Some(rec) = self.ng_block(ty, out)? {
                return Ok(Some(rec));
            }
        }
    }

    fn section_header(&mut self) -> io::Result<()> {
        let mut h = [0; 8];
        if !fill(&mut self.r, &mut h)? {
            return Err(bad("pcapng section header is cut short"));
        }
        self.big = match h[4..8] {
            [0x1a, 0x2b, 0x3c, 0x4d] => true,
            [0x4d, 0x3c, 0x2b, 0x1a] => false,
            _ => return Err(bad("pcapng byte-order mark is wrong")),
        };
        let len = rd32(self.big, &h) as usize;
        if !(28..=MAX_BLOCK).contains(&len) {
            return Err(bad("pcapng section header has a bad length"));
        }
        io::copy(&mut self.r.by_ref().take(len as u64 - 12), &mut io::sink())?;
        self.format = Format::Ng { ifaces: Vec::new() };
        Ok(())
    }

    /// Reads the rest of a block into `self.block`, without its lengths.
    fn read_block(&mut self) -> io::Result<bool> {
        let mut h = [0; 4];
        if !fill(&mut self.r, &mut h)? {
            return Ok(false);
        }
        let len = rd32(self.big, &h) as usize;
        if !(12..=MAX_BLOCK).contains(&len) {
            return Err(bad(format!("pcapng block of {len} bytes: file is damaged")));
        }
        self.block.resize(len - 8, 0);
        if !fill(&mut self.r, &mut self.block)? {
            return Ok(false);
        }
        self.block.truncate(len - 12);
        Ok(true)
    }

    fn ng_block(&mut self, ty: u32, out: &mut Vec<u8>) -> io::Result<Option<Record>> {
        let Format::Ng { ifaces } = &mut self.format else { return Ok(None) };
        let (b, big) = (&self.block[..], self.big);
        match ty {
            // Interface description.
            1 if b.len() >= 8 => {
                let mut i = Iface {
                    link: u32::from(rd16(big, b)),
                    ticks: 1_000_000,
                    offset: 0,
                    snap: rd32(big, &b[4..]),
                };
                let mut o = &b[8..];
                while o.len() >= 4 {
                    let (code, len) = (rd16(big, o), rd16(big, &o[2..]) as usize);
                    let Some(v) = o.get(4..4 + len) else { break };
                    match (code, len) {
                        (0, _) => break,
                        (9, 1) => {
                            let e = u32::from(v[0] & 0x7f);
                            let t = if v[0] & 0x80 != 0 { 2u64.checked_pow(e) } else { 10u64.checked_pow(e) };
                            i.ticks = t.ok_or_else(|| bad("pcapng time resolution is out of range"))?;
                        }
                        (14, 8) => i.offset = rd64(big, v) as i64,
                        _ => {}
                    }
                    o = o.get(4 + len.next_multiple_of(4)..).unwrap_or(&[]);
                }
                ifaces.push(i);
                Ok(None)
            }
            // Enhanced packet, and the obsolete packet block that came before it.
            6 | 2 if b.len() >= 20 => {
                let id = if ty == 6 { rd32(big, b) as usize } else { rd16(big, b) as usize };
                let i = *ifaces.get(id).ok_or_else(|| bad("packet refers to an unknown interface"))?;
                let t = u64::from(rd32(big, &b[4..])) << 32 | u64::from(rd32(big, &b[8..]));
                let len = rd32(big, &b[12..]) as usize;
                let data = b[20..].get(..len).ok_or_else(|| bad("packet is longer than its block"))?;
                let ns = u128::from(t) * u128::from(SEC) / u128::from(i.ticks);
                let ns = ns as i128 + i128::from(i.offset) * i128::from(SEC);
                out.extend(data);
                Ok(Some(Record { ts: Ts(ns.clamp(0, u64::MAX as i128) as u64), link: i.link, len }))
            }
            // Simple packet: no timestamp at all.
            3 if b.len() >= 4 => {
                let i = *ifaces.first().ok_or_else(|| bad("packet comes before any interface"))?;
                let mut len = (rd32(big, b) as usize).min(b.len() - 4);
                if i.snap != 0 {
                    len = len.min(i.snap as usize);
                }
                out.extend(&b[4..4 + len]);
                Ok(Some(Record { ts: Ts(0), link: i.link, len }))
            }
            _ => Ok(None),
        }
    }
}

fn rd16(big: bool, b: &[u8]) -> u16 {
    let a = [b[0], b[1]];
    if big { u16::from_be_bytes(a) } else { u16::from_le_bytes(a) }
}
fn rd32(big: bool, b: &[u8]) -> u32 {
    let a = [b[0], b[1], b[2], b[3]];
    if big { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) }
}
fn rd64(big: bool, b: &[u8]) -> u64 {
    let (x, y) = (u64::from(rd32(big, b)), u64::from(rd32(big, &b[4..])));
    if big { x << 32 | y } else { y << 32 | x }
}

/// Writes nanosecond pcap files.
pub struct PcapWriter<W> {
    w: W,
}

impl<W: Write> PcapWriter<W> {
    pub fn new(mut w: W, link: u32) -> io::Result<Self> {
        w.write_all(&0xa1b2_3c4d_u32.to_le_bytes())?;
        w.write_all(&[2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
        w.write_all(&262_144u32.to_le_bytes())?;
        w.write_all(&link.to_le_bytes())?;
        Ok(Self { w })
    }
    pub fn write(&mut self, ts: Ts, frame: &[u8]) -> io::Result<()> {
        let len = frame.len() as u32;
        self.w.write_all(&(ts.secs() as u32).to_le_bytes())?;
        self.w.write_all(&((ts.0 % SEC) as u32).to_le_bytes())?;
        self.w.write_all(&len.to_le_bytes())?;
        self.w.write_all(&len.to_le_bytes())?;
        self.w.write_all(frame)
    }
    pub fn finish(mut self) -> io::Result<W> {
        self.w.flush()?;
        Ok(self.w)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn all(data: &[u8]) -> io::Result<Vec<(Ts, Vec<u8>)>> {
        let mut r = CaptureReader::new(data)?;
        let mut v = Vec::new();
        let mut buf = Vec::new();
        while let Some(rec) = r.next_into(&mut buf)? {
            v.push((rec.ts, std::mem::take(&mut buf)));
        }
        Ok(v)
    }

    #[test]
    fn pcapng_with_nanosecond_interface() {
        let mut f = Vec::new();
        let mut block = |ty: u32, body: &[u8]| {
            let len = body.len() as u32 + 12;
            f.extend(ty.to_le_bytes());
            f.extend(len.to_le_bytes());
            f.extend(body);
            f.extend(len.to_le_bytes());
        };
        block(0x0a0d0d0a, &[0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255]);
        block(1, &[1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
        let t = 1_700_000_000_123_456_789u64;
        let mut epb = vec![0, 0, 0, 0];
        epb.extend(((t >> 32) as u32).to_le_bytes());
        epb.extend((t as u32).to_le_bytes());
        epb.extend([3, 0, 0, 0, 3, 0, 0, 0, b'a', b'b', b'c', 0]);
        block(6, &epb);
        assert_eq!(all(&f).unwrap(), vec![(Ts(t), b"abc".to_vec())]);
    }

    proptest! {
        #[test]
        fn written_files_read_back(pkts in proptest::collection::vec(
            (0u64..4_000_000_000_000_000_000, proptest::collection::vec(any::<u8>(), 0..100)), 0..20)) {
            let mut w = PcapWriter::new(Vec::new(), 1).unwrap();
            for (t, d) in &pkts { w.write(Ts(*t), d).unwrap(); }
            let got = all(&w.finish().unwrap()).unwrap();
            prop_assert_eq!(got, pkts.into_iter().map(|(t, d)| (Ts(t), d)).collect::<Vec<_>>());
        }

        #[test]
        fn damaged_files_do_not_panic(kind in 0..3, data in proptest::collection::vec(any::<u8>(), 0..200)) {
            let mut f: Vec<u8> = match kind {
                0 => vec![0xd4, 0xc3, 0xb2, 0xa1],
                1 => vec![0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0,
                          0, 0, 0, 0, 0, 0, 0, 0, 28, 0, 0, 0, 1, 0, 0, 0, 20, 0, 0, 0],
                _ => vec![],
            };
            f.extend(data);
            let _ = all(&f);
        }
    }
}
