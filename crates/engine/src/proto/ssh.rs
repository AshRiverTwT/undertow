//! SSH before encryption starts: the banner and the key exchange proposal, which gives the
//! HASSH fingerprint.

use crate::event::{Dir, Ssh, clean, hex};
use md5::{Digest, Md5};
use undertow_packet::cursor::Cursor;

const MAX_BUF: usize = 40_000;

#[derive(Default)]
struct Side {
    buf: Vec<u8>,
    banner: bool,
    done: bool,
}

#[derive(Default)]
pub struct Parser {
    side: [Side; 2],
    pub info: Ssh,
    reported: bool,
}

fn fingerprint(kex: &[u8], server: bool) -> Option<String> {
    let mut c = Cursor::new(kex);
    (c.u8()? == 20).then_some(())?;
    c.skip(16)?;
    let mut lists = [&[][..]; 8];
    for l in &mut lists {
        let n = c.u32()? as usize;
        *l = c.take(n)?;
    }
    // Key exchange, encryption, MAC, compression. The lists for the two directions alternate.
    let s = usize::from(server);
    let j = [lists[0], lists[2 + s], lists[4 + s], lists[6 + s]].join(&b';');
    Some(hex(&Md5::digest(j)))
}

impl Parser {
    pub fn data(&mut self, dir: Dir, data: &[u8]) -> Option<()> {
        let server = dir == Dir::ToClient;
        let s = &mut self.side[dir.index()];
        if s.done {
            return Some(());
        }
        s.buf.extend(data);
        if s.buf.len() > MAX_BUF {
            return None;
        }
        if !s.banner {
            // RFC 4253 lets a server send other lines before its version.
            while let Some(nl) = s.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = s.buf.drain(..=nl).collect();
                if line.starts_with(b"SSH-") {
                    let t = Some(clean(line.trim_ascii_end(), 255));
                    if server {
                        self.info.server = t
                    } else {
                        self.info.client = t
                    }
                    s.banner = true;
                    break;
                }
            }
            if !s.banner {
                return Some(());
            }
        }
        let mut c = Cursor::new(&s.buf);
        let Some((len, pad)) = c.u32().zip(c.u8()) else { return Some(()) };
        let len = len as usize;
        if !(12..=35_000).contains(&len) {
            s.done = true;
            return Some(());
        }
        if let Some(body) = c.take(len - 1) {
            let h = fingerprint(&body[..body.len().saturating_sub(pad.into())], server);
            if server {
                self.info.hassh_server = h
            } else {
                self.info.hassh = h
            }
            s.done = true;
            s.buf = Vec::new();
        }
        Some(())
    }

    /// The session, once both sides have introduced themselves or (`end`) nothing more is coming.
    pub fn take(&mut self, end: bool) -> Option<Ssh> {
        let ready = self.side.iter().all(|s| s.done) || end;
        if self.reported || !ready || (self.info.client.is_none() && self.info.server.is_none()) {
            return None;
        }
        self.reported = true;
        Some(self.info.clone())
    }
}
