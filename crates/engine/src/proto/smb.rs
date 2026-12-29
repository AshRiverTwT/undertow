//! SMB 1, 2 and 3 over TCP: logons, share connections, file operations and the RPC calls that
//! travel through named pipes. SMB 3 encryption hides all of that except the negotiation.

use super::ntlm::{self, utf16le};
use super::rpc;
use crate::event::{AnomalyKind, Dir, Ntlm, Rpc, Smb, SmbOp, clean};
use ahash::AHashMap;
use undertow_packet::cursor::Cursor;

/// Bytes of one message that are kept. The rest of a large write is only skipped.
const KEEP: usize = 72 * 1024;
const MAX_PENDING: usize = 1024;

const MORE_PROCESSING: u32 = 0xc000_0016;
/// WRITE_DATA, APPEND_DATA, GENERIC_WRITE and GENERIC_ALL.
const WRITE_ACCESS: u32 = 0x5000_0006;

pub fn looks_like_smb(d: &[u8]) -> Option<bool> {
    if d.len() < 8 {
        return if d.first().is_none_or(|b| *b == 0) { None } else { Some(false) };
    }
    Some(d[0] == 0 && matches!(d[4], 0xfd..=0xff) && &d[5..8] == b"SMB")
}

enum Pending {
    Op(Smb),
    Logon(Ntlm),
}

#[derive(Default)]
struct Side {
    buf: Vec<u8>,
    skip: usize,
}

#[derive(Default)]
pub struct Parser {
    side: [Side; 2],
    pending: AHashMap<u64, Pending>,
    /// Share path by tree id.
    trees: AHashMap<u32, String>,
    pipes: rpc::Parser,
    pub encrypted: bool,
}

#[derive(Default)]
pub struct Found {
    pub smb: Vec<Smb>,
    pub rpc: Vec<Rpc>,
    pub ntlm: Vec<Ntlm>,
    pub anomalies: Vec<AnomalyKind>,
}

impl Parser {
    pub fn data(&mut self, dir: Dir, data: &[u8], out: &mut Found) -> Option<()> {
        let mut data = data;
        loop {
            let s = &mut self.side[dir.index()];
            let k = s.skip.min(data.len());
            s.skip -= k;
            data = &data[k..];
            if s.skip > 0 {
                return Some(());
            }
            let want = match s.buf.get(..4) {
                None => 4,
                Some(h) => {
                    // Session keep-alives and the old session set-up have other types and no body
                    // of interest, but the same framing.
                    let len = u32::from_be_bytes([0, h[1], h[2], h[3]]) as usize;
                    if h[0] > 0x8f || (h[0] == 0 && len > 16 << 20) {
                        return None;
                    }
                    let keep = 4 + len.min(KEEP);
                    if s.buf.len() >= keep {
                        s.skip = 4 + len - keep;
                        let m = std::mem::take(&mut s.buf);
                        self.message(dir, &m[4..], out);
                        continue;
                    }
                    keep
                }
            };
            let s = &mut self.side[dir.index()];
            let k = (want - s.buf.len()).min(data.len());
            if k == 0 {
                return Some(());
            }
            s.buf.extend(&data[..k]);
            data = &data[k..];
        }
    }

    pub fn finish(&mut self, out: &mut Found) {
        let mut rest: Vec<_> = self.pending.drain().collect();
        rest.sort_by_key(|p| p.0);
        for (_, p) in rest {
            match p {
                Pending::Op(s) => out.smb.push(s),
                Pending::Logon(n) => out.ntlm.push(n),
            }
        }
    }

    fn message(&mut self, dir: Dir, m: &[u8], out: &mut Found) -> Option<()> {
        match m.first()? {
            0xfe => {
                let mut rest = m;
                // Compounded requests are chained by an offset.
                for _ in 0..64 {
                    let next = Cursor::new(rest.get(20..24)?).u32le()? as usize;
                    let one = if next >= 64 { rest.get(..next)? } else { rest };
                    self.smb2(dir, one, out);
                    if next < 64 {
                        break;
                    }
                    rest = &rest[next..];
                }
            }
            0xff => {
                self.smb1(dir, m, out);
            }
            0xfd => self.encrypted = true,
            // Compression transform: the original size and the offset of the compressed part.
            // Their sum is what vulnerable servers allocate, and an overflow is the exploit.
            0xfc if m.get(1..4) == Some(b"SMB") => {
                let mut c = Cursor::new(m.get(4..)?);
                let (size, _alg, _flags, offset) = (c.u32le()?, c.u16le()?, c.u16le()?, c.u32le()?);
                if size.checked_add(offset).is_none() || offset as usize > m.len() {
                    out.anomalies.push(AnomalyKind::SmbCompressionOverflow);
                }
            }
            _ => {}
        }
        Some(())
    }

    fn answered(&mut self, id: u64, status: u32, tree: u32, out: &mut Found) {
        if status == MORE_PROCESSING || status == 0x103 {
            return;
        }
        match self.pending.remove(&id) {
            Some(Pending::Op(mut s)) => {
                s.status = Some(status);
                if s.op == SmbOp::TreeConnect && status == 0 && self.trees.len() < MAX_PENDING {
                    self.trees.insert(tree, s.path.clone());
                }
                out.smb.push(s);
            }
            Some(Pending::Logon(mut n)) => {
                n.success = Some(status == 0);
                out.ntlm.push(n);
            }
            None => {}
        }
    }

    fn wait(&mut self, id: u64, p: Pending) {
        if self.pending.len() < MAX_PENDING {
            self.pending.insert(id, p);
        }
    }

    fn pipe(&mut self, data: &[u8], out: &mut Found) {
        let mut f = rpc::Found::default();
        if data.starts_with(&[5, 0]) && self.pipes.message(data, &mut f).is_some() {
            out.rpc.extend(f.calls);
        }
    }

    fn op(&self, version: u8, op: SmbOp, path: String, tree: u32, write: bool) -> Pending {
        let share = self.trees.get(&tree).cloned().unwrap_or_default();
        Pending::Op(Smb { version, op, path, share, write, status: None })
    }

    fn smb2(&mut self, dir: Dir, m: &[u8], out: &mut Found) -> Option<()> {
        let mut c = Cursor::new(m);
        c.skip(8)?;
        let status = c.u32le()?;
        let cmd = c.u16le()?;
        c.skip(10)?;
        let id = c.u64le()?;
        c.skip(4)?;
        let tree = c.u32le()?;
        let b = m.get(64..)?;
        if dir == Dir::ToClient {
            self.answered(id, status, tree, out);
            return Some(());
        }
        let u16_at = |o: usize| Some(usize::from(u16::from_le_bytes([*b.get(o)?, *b.get(o + 1)?])));
        let u32_at = |o: usize| b.get(o..o + 4)?.try_into().ok().map(u32::from_le_bytes);
        let bytes = |off: usize, len: usize| m.get(off..off.checked_add(len)?);
        match cmd {
            1 => {
                if let Some(a) = ntlm::find_auth(m) {
                    self.wait(id, logon(a));
                }
            }
            3 => {
                let path = utf16le(bytes(u16_at(4)?, u16_at(6)?)?, 512);
                self.wait(id, self.op(2, SmbOp::TreeConnect, path, tree, false));
            }
            5 => {
                let access = u32_at(24)?;
                let path = utf16le(bytes(u16_at(44)?, u16_at(46)?)?, 1024);
                self.wait(id, self.op(2, SmbOp::Create, path, tree, access & WRITE_ACCESS != 0));
            }
            9 => {
                let (off, len) = (u16_at(2)?, u32_at(4)? as usize);
                self.pipe(m.get(off..)?.get(..len.min(m.len() - off))?, out);
            }
            // FSCTL_PIPE_TRANSCEIVE
            11 if u32_at(4)? == 0x0011_c017 => {
                self.pipe(bytes(u32_at(24)? as usize, u32_at(28)? as usize)?, out);
            }
            17 if b.get(2) == Some(&1) => {
                let info = bytes(u16_at(8)?, u32_at(4)? as usize)?;
                match b.get(3)? {
                    10 => {
                        let n = Cursor::new(info.get(16..)?).u32le()? as usize;
                        let path = utf16le(info.get(20..20 + n.min(4096))?, 1024);
                        self.wait(id, self.op(2, SmbOp::Rename, path, tree, true));
                    }
                    13 if info.first() == Some(&1) => {
                        self.wait(id, self.op(2, SmbOp::Delete, String::new(), tree, true));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Some(())
    }

    fn smb1(&mut self, dir: Dir, m: &[u8], out: &mut Found) -> Option<()> {
        let mut c = Cursor::new(m);
        c.skip(4)?;
        let mut cmd = c.u8()?;
        let status = c.u32le()?;
        c.skip(1)?;
        let unicode = c.u16le()? & 0x8000 != 0;
        c.skip(12)?;
        let tree = u32::from(c.u16le()?);
        c.skip(4)?;
        let id = u64::from(c.u16le()?);
        if dir == Dir::ToClient {
            self.answered(id, status, tree, out);
            return Some(());
        }
        let text = |b: &[u8], at: usize| {
            if unicode {
                // Unicode strings are aligned to two bytes from the start of the header.
                let b = b.get(at % 2..).unwrap_or(&[]);
                let end = b.chunks_exact(2).position(|c| c == [0, 0]).map_or(b.len(), |i| i * 2);
                utf16le(&b[..end], 1024)
            } else {
                clean(b.split(|x| *x == 0).next().unwrap_or(&[]), 1024)
            }
        };
        let mut at = 32;
        for _ in 0..8 {
            let words_len = usize::from(*m.get(at)?) * 2;
            let words = m.get(at + 1..at + 1 + words_len)?;
            let bytes_at = at + 3 + words_len;
            let bytes = m.get(bytes_at..)?;
            let w16 = |o: usize| Some(u16::from_le_bytes([*words.get(o)?, *words.get(o + 1)?]));
            match cmd {
                0x73 => {
                    if let Some(a) = ntlm::find_auth(bytes) {
                        self.wait(id, logon(a));
                    }
                }
                0x75 => {
                    let skip = usize::from(w16(6)?);
                    let path = text(bytes.get(skip..)?, bytes_at + skip);
                    self.wait(id, self.op(1, SmbOp::TreeConnect, path, tree, false));
                }
                0xa2 => {
                    let access = Cursor::new(words.get(15..19)?).u32le()?;
                    let path = text(bytes, bytes_at);
                    self.wait(id, self.op(1, SmbOp::Create, path, tree, access & WRITE_ACCESS != 0));
                }
                // Transaction on a named pipe, and a write that may go to one.
                0x25 => {
                    let (len, off) = (usize::from(w16(22)?), usize::from(w16(24)?));
                    self.pipe(m.get(off..off + len)?, out);
                }
                0x2f => {
                    let (len, off) = (usize::from(w16(20)?), usize::from(w16(22)?));
                    self.pipe(m.get(off..off + len)?, out);
                }
                0x06 => {
                    let path = text(bytes.get(1..)?, bytes_at + 1);
                    self.wait(id, self.op(1, SmbOp::Delete, path, tree, true));
                }
                0x07 => {
                    let path = text(bytes.get(1..)?, bytes_at + 1);
                    self.wait(id, self.op(1, SmbOp::Rename, path, tree, true));
                }
                _ => {}
            }
            // Several commands can share one message ("AndX").
            if !matches!(cmd, 0x73 | 0x75 | 0xa2 | 0x2f | 0x2e | 0x24) {
                break;
            }
            let (next, off) = (*words.first()?, usize::from(w16(2)?));
            if next == 0xff || off <= at {
                break;
            }
            (cmd, at) = (next, off);
        }
        Some(())
    }
}

fn logon(a: ntlm::Auth) -> Pending {
    let (domain, user, workstation) = (a.domain, a.user, a.workstation);
    Pending::Logon(Ntlm { domain, user, workstation, success: None, over: "smb" })
}

/// Encodes SMB 2 messages. Used by the tests and the traffic lab.
pub mod build {
    fn frame(cmd: u16, id: u64, tree: u32, status: u32, reply: bool, body: &[u8]) -> Vec<u8> {
        let mut m = b"\xfeSMB".to_vec();
        m.extend([64, 0, 1, 0]);
        m.extend(status.to_le_bytes());
        m.extend(cmd.to_le_bytes());
        m.extend([1, 0]);
        m.extend(u32::from(reply).to_le_bytes());
        m.extend([0; 4]);
        m.extend(id.to_le_bytes());
        m.extend([0; 4]);
        m.extend(tree.to_le_bytes());
        m.extend([0x55; 8]);
        m.extend([0; 16]);
        m.extend(body);
        let mut f = (m.len() as u32).to_be_bytes().to_vec();
        f.extend(m);
        f
    }
    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    /// A response, shaped as the command's response is when it succeeds.
    pub fn reply(cmd: u16, id: u64, tree: u32, status: u32) -> Vec<u8> {
        let mut b = vec![0u8; 8];
        b[0] = 9;
        if status == 0 || status == super::MORE_PROCESSING {
            match cmd {
                1 => b[4] = 72,
                3 => {
                    b = vec![0; 16];
                    b[0] = 16;
                    b[2] = 1;
                    b[12..16].copy_from_slice(&0x001f_01ffu32.to_le_bytes());
                }
                5 => {
                    b = vec![0; 89];
                    b[0] = 89;
                    b[4] = 1;
                    b[56] = 0x80;
                    b[64..80].copy_from_slice(&id.to_le_bytes().repeat(2));
                }
                9 => {
                    b = vec![0; 16];
                    b[0] = 17;
                }
                17 => b = vec![2, 0],
                _ => {}
            }
        } else {
            b.push(0);
        }
        frame(cmd, id, tree, status, true, &b)
    }
    pub fn session_setup(id: u64, blob: &[u8]) -> Vec<u8> {
        let mut b = vec![25, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 88, 0];
        b.extend((blob.len() as u16).to_le_bytes());
        b.extend([0; 8]);
        b.extend(blob);
        frame(1, id, 0, 0, false, &b)
    }
    pub fn tree_connect(id: u64, path: &str) -> Vec<u8> {
        let p = wide(path);
        let mut b = vec![9, 0, 0, 0, 72, 0];
        b.extend((p.len() as u16).to_le_bytes());
        b.extend(p);
        frame(3, id, 0, 0, false, &b)
    }
    pub fn create(id: u64, tree: u32, path: &str, write: bool) -> Vec<u8> {
        let p = wide(path);
        let mut b = vec![0; 56];
        b[0] = 57;
        b[4] = 2;
        b[32] = 7;
        b[36] = if write { 5 } else { 1 };
        b[24..28].copy_from_slice(&(if write { 0x0012_0196u32 } else { 0x0012_0089 }).to_le_bytes());
        b[44..46].copy_from_slice(&120u16.to_le_bytes());
        b[46..48].copy_from_slice(&(p.len() as u16).to_le_bytes());
        b.extend(p);
        frame(5, id, tree, 0, false, &b)
    }
    pub fn write(id: u64, tree: u32, data: &[u8]) -> Vec<u8> {
        let mut b = vec![0; 48];
        b[0] = 49;
        b[2..4].copy_from_slice(&112u16.to_le_bytes());
        b[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
        b.extend(data);
        frame(9, id, tree, 0, false, &b)
    }
    pub fn rename(id: u64, tree: u32, to: &str) -> Vec<u8> {
        let p = wide(to);
        let mut b = vec![33, 0, 1, 10];
        b.extend((20 + p.len() as u32).to_le_bytes());
        b.extend([96, 0, 0, 0, 0, 0, 0, 0]);
        b.extend([7; 16]);
        b.extend([0; 16]);
        b.extend((p.len() as u32).to_le_bytes());
        b.extend(p);
        frame(17, id, tree, 0, false, &b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn compressed(size: u32, offset: u32) -> Vec<u8> {
        let mut m = vec![0xfc, b'S', b'M', b'B'];
        m.extend(size.to_le_bytes());
        m.extend([1, 0, 0, 0]);
        m.extend(offset.to_le_bytes());
        m.extend([0x41; 40]);
        let mut framed = (m.len() as u32).to_be_bytes().to_vec();
        framed.extend(m);
        framed
    }

    #[test]
    fn notices_smbghost() {
        let mut p = Parser::default();
        let mut out = Found::default();
        p.data(Dir::ToServer, &compressed(4096, 0), &mut out);
        assert!(out.anomalies.is_empty());
        p.data(Dir::ToServer, &compressed(u32::MAX, 16), &mut out);
        assert_eq!(out.anomalies, [AnomalyKind::SmbCompressionOverflow]);
    }

    fn session() -> Vec<(Dir, Vec<u8>)> {
        use Dir::{ToClient as S, ToServer as C};
        vec![
            (C, build::session_setup(1, &ntlm::build_auth("CORP", "ana", "WS1"))),
            (S, build::reply(1, 1, 0, 0)),
            (C, build::tree_connect(2, r"\\DC1\ADMIN$")),
            (S, build::reply(3, 2, 5, 0)),
            (C, build::create(3, 5, r"evil.exe", true)),
            (S, build::reply(5, 3, 5, 0)),
            (C, build::write(4, 5, &rpc::build_bind("svcctl"))),
            (C, build::write(5, 5, &rpc::build_request(12, &[0; 64]))),
            (C, build::rename(6, 5, "x.locked")),
        ]
    }

    #[test]
    fn follows_a_psexec_like_session() {
        for step in [1, 50, 9999] {
            let (mut p, mut f) = (Parser::default(), Found::default());
            for (d, m) in session() {
                m.chunks(step).for_each(|c| p.data(d, c, &mut f).unwrap());
            }
            p.finish(&mut f);
            assert_eq!((f.ntlm[0].user.as_str(), f.ntlm[0].success), ("ana", Some(true)));
            assert_eq!(f.smb[0].path, r"\\DC1\ADMIN$");
            assert_eq!((f.smb[1].path.as_str(), f.smb[1].write), ("evil.exe", true));
            assert_eq!(f.smb[1].share, r"\\DC1\ADMIN$");
            assert_eq!((f.smb[2].op, f.smb[2].path.as_str()), (SmbOp::Rename, "x.locked"));
            assert_eq!(f.rpc[0].operation, "CreateServiceW");
        }
    }

    proptest! {
        #[test]
        fn never_panics(
            hits in proptest::collection::vec((0usize..9, 0usize..200, any::<u8>()), 0..12),
            one in any::<bool>(),
        ) {
            let mut s = session();
            for (i, j, b) in hits { if let Some(x) = s[i].1.get_mut(j) { *x = b; } }
            let (mut p, mut f) = (Parser::default(), Found::default());
            for (d, mut m) in s {
                if one { m[4] = 0xff; }
                if p.data(d, &m, &mut f).is_none() { break; }
            }
            p.finish(&mut f);
        }
    }
}
