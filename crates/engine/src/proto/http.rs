//! HTTP/1.x.
//!
//! Bodies are kept up to a limit for inspection and only counted beyond that, so a large
//! download costs no memory.

use crate::event::{Dir, Http, clean};
use std::collections::VecDeque;
use std::io::Read;

const HEAD_MAX: usize = 64 * 1024;
const INFLATED_MAX: u64 = 256 * 1024;
const PIPELINE_MAX: usize = 256;

const METHODS: [&str; 24] = [
    "GET",
    "POST",
    "HEAD",
    "PUT",
    "DELETE",
    "OPTIONS",
    "CONNECT",
    "PATCH",
    "TRACE",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
    "SEARCH",
    "REPORT",
    "DEBUG",
    "TRACK",
    "SUBSCRIBE",
    "NOTIFY",
    "M-SEARCH",
    "INVOKE",
];

/// Whether `d` is the beginning of a request. `None` means that more bytes are needed.
pub fn looks_like_request(d: &[u8]) -> Option<bool> {
    let word = d.split(|b| *b == b' ').next().unwrap_or(d);
    let whole = word.len() < d.len();
    let hit = METHODS.iter().any(|m| {
        let m = m.as_bytes();
        if whole { m == word } else { m.starts_with(word) }
    });
    if whole || !hit { Some(hit) } else { None }
}

#[derive(Clone, Debug, Default)]
pub struct Message {
    /// First line without its line ending.
    pub line: Vec<u8>,
    pub method: Vec<u8>,
    pub uri_raw: Vec<u8>,
    pub uri: Vec<u8>,
    pub version: Vec<u8>,
    pub status: Vec<u8>,
    pub reason: Vec<u8>,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Header lines exactly as sent, with their line endings.
    pub raw_headers: Vec<u8>,
    pub body: Vec<u8>,
    pub body_len: u64,
}

impl Message {
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes())).map(|(_, v)| &v[..])
    }
    /// Header lines as rules see them. Cookies have a buffer of their own.
    pub fn header_block(&self) -> Vec<u8> {
        let mut o = Vec::new();
        for (n, v) in &self.headers {
            if n.eq_ignore_ascii_case(b"cookie") || n.eq_ignore_ascii_case(b"set-cookie") {
                continue;
            }
            o.extend(n);
            o.extend(b": ");
            o.extend(v);
            o.extend(b"\r\n");
        }
        o
    }
    pub fn cookie(&self) -> Option<&[u8]> {
        self.header("cookie").or_else(|| self.header("set-cookie"))
    }
    /// The host without a port, in lower case. A CONNECT request without a Host header names
    /// its destination in the request line instead.
    pub fn host(&self) -> Vec<u8> {
        let connect = self.method == b"CONNECT";
        let given = self.header("host").or(if connect { Some(&self.uri_raw[..]) } else { None });
        let mut h = given.unwrap_or(b"").to_ascii_lowercase();
        if !h.starts_with(b"[")
            && let Some(i) = h.iter().rposition(|b| *b == b':')
        {
            h.truncate(i);
        }
        h
    }
    fn text(&self, name: &str, max: usize) -> String {
        clean(self.header(name).unwrap_or(b""), max)
    }
    fn chunked(&self) -> bool {
        self.header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().ends_with(b"chunked"))
    }
    fn content_length(&self) -> Option<u64> {
        std::str::from_utf8(self.header("content-length")?).ok()?.trim().parse().ok()
    }
    /// The body with gzip or deflate removed. Output is limited, so a decompression bomb is only
    /// a small body.
    fn inflate(&mut self) {
        let enc = self.header("content-encoding").unwrap_or(b"").to_ascii_lowercase();
        let mut out = Vec::new();
        // A read error after some output means that the body was cut short. What came out is good.
        let _ = match &enc[..] {
            b"gzip" | b"x-gzip" => {
                flate2::read::MultiGzDecoder::new(&self.body[..]).take(INFLATED_MAX).read_to_end(&mut out)
            }
            b"deflate" if self.body.first().is_some_and(|b| b & 0x0f == 8) => {
                flate2::read::ZlibDecoder::new(&self.body[..]).take(INFLATED_MAX).read_to_end(&mut out)
            }
            b"deflate" => {
                flate2::read::DeflateDecoder::new(&self.body[..]).take(INFLATED_MAX).read_to_end(&mut out)
            }
            _ => return,
        };
        if !out.is_empty() {
            self.body = out;
        }
    }
}

/// Percent-decodes a path, then removes `//`, `/./` and `/../`, as servers do before using it.
/// The query stays as sent.
pub fn normalize_uri(raw: &[u8]) -> Vec<u8> {
    let q = raw.iter().position(|b| *b == b'?').unwrap_or(raw.len());
    let path = percent_decode(&raw[..q]);
    if !path.starts_with(b"/") && !path.starts_with(b"\\") {
        return [&path[..], &raw[q..]].concat();
    }
    let mut parts: Vec<&[u8]> = Vec::new();
    let segs: Vec<&[u8]> = path.split(|b| *b == b'/' || *b == b'\\').collect();
    for s in &segs {
        match *s {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    let mut out = Vec::with_capacity(raw.len());
    for p in &parts {
        out.push(b'/');
        out.extend(*p);
    }
    if out.is_empty() || matches!(segs.last(), Some(&(b"" | b"." | b".."))) {
        out.push(b'/');
    }
    out.extend(&raw[q..]);
    out
}

pub fn percent_decode(s: &[u8]) -> Vec<u8> {
    let val = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%'
            && let (Some(h), Some(l)) =
                (s.get(i + 1).copied().and_then(val), s.get(i + 2).copied().and_then(val))
        {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

pub fn magic(b: &[u8]) -> Option<&'static str> {
    const M: [(&[u8], &str); 14] = [
        (b"MZ", "windows-executable"),
        (b"\x7fELF", "linux-executable"),
        (b"\xcf\xfa\xed\xfe", "macos-executable"),
        (b"%PDF", "pdf"),
        (b"PK\x03\x04", "zip"),
        (b"\xd0\xcf\x11\xe0", "ole-document"),
        (b"Rar!", "rar"),
        (b"7z\xbc\xaf", "7z"),
        (b"\x1f\x8b", "gzip"),
        (b"\xca\xfe\xba\xbe", "java-class"),
        (b"#!", "script"),
        (b"\x89PNG", "png"),
        (b"\xff\xd8\xff", "jpeg"),
        (b"GIF8", "gif"),
    ];
    M.iter().find(|(p, _)| b.starts_with(p)).map(|(_, n)| *n)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum State {
    #[default]
    Line,
    Headers,
    Length(u64),
    ChunkSize,
    Chunk(u64),
    ChunkEnd,
    Trailer,
    UntilClose,
    /// Lost its place because of a gap. Waits for something that looks like a new message.
    Lost,
}

#[derive(Default)]
struct Side {
    state: State,
    buf: Vec<u8>,
    msg: Message,
    limit: usize,
}

pub enum Out {
    Request(Box<Message>),
    Response(Box<Message>),
    /// Both halves are known, or the connection ended without an answer.
    Done(Box<Http>),
    /// The connection now carries another protocol (CONNECT, or an upgrade). Holds whatever
    /// that protocol already sent.
    Switched(Vec<u8>),
}

#[derive(Default)]
pub struct Parser {
    side: [Side; 2],
    waiting: VecDeque<Box<Http>>,
}

impl Parser {
    /// Keeps up to this many bytes of request and response bodies.
    pub fn new(limits: [usize; 2]) -> Self {
        let mut p = Self::default();
        p.side[0].limit = limits[0];
        p.side[1].limit = limits[1];
        p
    }

    /// The client sends something that is not HTTP, but the server answers in HTTP. Skip to the
    /// next request.
    pub fn client_lost(&mut self) {
        self.side[0].state = State::Lost;
    }

    /// Returns `None` if this is not HTTP after all.
    pub fn data(&mut self, dir: Dir, data: &[u8], out: &mut Vec<Out>) -> Option<()> {
        let mut data = data;
        while !data.is_empty() {
            let s = &mut self.side[dir.index()];
            match s.state {
                State::Lost => {
                    let ok = match dir {
                        Dir::ToServer => looks_like_request(data) == Some(true),
                        Dir::ToClient => data.starts_with(b"HTTP/1."),
                    };
                    if !ok {
                        return Some(());
                    }
                    s.state = State::Line;
                }
                State::Length(n) | State::Chunk(n) => {
                    let k = n.min(data.len() as u64) as usize;
                    s.keep(&data[..k]);
                    data = &data[k..];
                    let left = n - k as u64;
                    let chunk = matches!(s.state, State::Chunk(_));
                    s.state = if chunk { State::Chunk(left) } else { State::Length(left) };
                    if left == 0 {
                        if chunk {
                            s.state = State::ChunkEnd;
                        } else {
                            self.complete(dir, out);
                        }
                    }
                }
                State::UntilClose => {
                    s.keep(data);
                    return Some(());
                }
                _ => {
                    let nl = data.iter().position(|b| *b == b'\n');
                    let k = nl.map_or(data.len(), |i| i + 1);
                    s.buf.extend(&data[..k]);
                    data = &data[k..];
                    if s.buf.len() > HEAD_MAX {
                        return None;
                    }
                    if nl.is_some() {
                        let mut line = std::mem::take(&mut s.buf);
                        line.pop();
                        if line.last() == Some(&b'\r') {
                            line.pop();
                        }
                        if self.line(dir, line, out)? {
                            out.push(Out::Switched(data.to_vec()));
                            return Some(());
                        }
                    }
                }
            }
        }
        Some(())
    }

    pub fn gap(&mut self, dir: Dir, n: u64) {
        let s = &mut self.side[dir.index()];
        s.state = match s.state {
            State::Length(l) if l > n => State::Length(l - n),
            State::Chunk(l) if l > n => State::Chunk(l - n),
            State::UntilClose => State::UntilClose,
            _ => State::Lost,
        };
        s.msg.body_len += n;
        if s.state == State::Lost {
            s.buf.clear();
            s.msg = Message::default();
        }
    }

    pub fn finish(&mut self, out: &mut Vec<Out>) {
        for dir in [Dir::ToServer, Dir::ToClient] {
            // Headers cut off by the end of the connection still count: an attacker can close
            // early on purpose.
            if matches!(
                self.side[dir.index()].state,
                State::Headers
                    | State::Length(_)
                    | State::UntilClose
                    | State::Chunk(_)
                    | State::ChunkSize
                    | State::ChunkEnd
            ) {
                self.complete(dir, out);
            }
        }
        out.extend(self.waiting.drain(..).map(Out::Done));
    }

    /// Handles one line. True means that the protocol has been switched.
    fn line(&mut self, dir: Dir, line: Vec<u8>, out: &mut Vec<Out>) -> Option<bool> {
        let s = &mut self.side[dir.index()];
        match s.state {
            State::Line => {
                if line.is_empty() {
                    return Some(false);
                }
                s.msg = Message::default();
                match dir {
                    Dir::ToServer => s.msg.request_line(line)?,
                    Dir::ToClient => s.msg.status_line(line)?,
                }
                s.state = State::Headers;
            }
            State::Headers if line.is_empty() => return self.headers_done(dir, out),
            State::Headers => {
                if s.msg.raw_headers.len() < HEAD_MAX {
                    s.msg.raw_headers.extend(&line);
                    s.msg.raw_headers.extend(b"\r\n");
                }
                // A folded line continues the header before it.
                if matches!(line[0], b' ' | b'\t')
                    && let Some((_, v)) = s.msg.headers.last_mut()
                {
                    v.push(b' ');
                    v.extend(line.trim_ascii());
                } else {
                    let i = line.iter().position(|b| *b == b':').unwrap_or(line.len());
                    let value = line.get(i + 1..).unwrap_or(&[]).trim_ascii().to_vec();
                    s.msg.headers.push((line[..i].trim_ascii_end().to_vec(), value));
                }
            }
            State::ChunkSize => {
                let hex = line.split(|b| *b == b';').next().unwrap_or(&[]).trim_ascii();
                let n = std::str::from_utf8(hex).ok().and_then(|h| u64::from_str_radix(h, 16).ok())?;
                s.state = if n == 0 { State::Trailer } else { State::Chunk(n) };
            }
            State::ChunkEnd => s.state = State::ChunkSize,
            State::Trailer if line.is_empty() => self.complete(dir, out),
            _ => {}
        }
        Some(false)
    }

    fn headers_done(&mut self, dir: Dir, out: &mut Vec<Out>) -> Option<bool> {
        let method = self.waiting.front().map(|t| t.method.clone()).unwrap_or_default();
        let s = &mut self.side[dir.index()];
        let status = s.msg.status_code();
        let mut switched = false;
        s.state = match dir {
            Dir::ToClient if (100..200).contains(&status) && status != 101 => {
                // An interim answer. The real one follows.
                s.state = State::Line;
                return Some(false);
            }
            Dir::ToClient if status == 101 || (method == "CONNECT" && status / 100 == 2) => {
                switched = true;
                State::Length(0)
            }
            Dir::ToClient if method == "HEAD" || status == 204 || status == 304 => State::Length(0),
            _ if s.msg.chunked() => State::ChunkSize,
            Dir::ToServer => State::Length(s.msg.content_length().unwrap_or(0)),
            Dir::ToClient => s.msg.content_length().map_or(State::UntilClose, State::Length),
        };
        if s.state == State::Length(0) {
            self.complete(dir, out);
        }
        Some(switched)
    }

    fn complete(&mut self, dir: Dir, out: &mut Vec<Out>) {
        let s = &mut self.side[dir.index()];
        s.state = State::Line;
        let mut m = Box::new(std::mem::take(&mut s.msg));
        m.inflate();
        match dir {
            Dir::ToServer => {
                if self.waiting.len() >= PIPELINE_MAX
                    && let Some(t) = self.waiting.pop_front()
                {
                    out.push(Out::Done(t));
                }
                self.waiting.push_back(Box::new(Http {
                    method: clean(&m.method, 32),
                    host: clean(&m.host(), 255),
                    uri: clean(&m.uri_raw, 2048),
                    user_agent: m.text("user-agent", 512),
                    version: clean(&m.version, 16),
                    request_type: m.text("content-type", 128),
                    request_len: m.body_len,
                    auth_user: basic_user(m.header("authorization").unwrap_or(b"")),
                    ..Http::default()
                }));
                out.push(Out::Request(m));
            }
            Dir::ToClient => {
                let mut t = self.waiting.pop_front().unwrap_or_default();
                t.status = Some(m.status_code());
                t.response_type = m.text("content-type", 128);
                t.response_len = m.body_len;
                t.file_magic = magic(&m.body);
                out.push(Out::Response(m));
                out.push(Out::Done(t));
            }
        }
    }
}

impl Side {
    fn keep(&mut self, d: &[u8]) {
        self.msg.body_len += d.len() as u64;
        let room = self.limit.saturating_sub(self.msg.body.len()).min(d.len());
        self.msg.body.extend(&d[..room]);
    }
}

impl Message {
    fn request_line(&mut self, line: Vec<u8>) -> Option<()> {
        let a = line.iter().position(|b| *b == b' ')?;
        // The URI may contain spaces if a sloppy client sent it, so the version is the last word.
        let tail = &line[a + 1..];
        let (uri, ver) = match tail.iter().rposition(|b| *b == b' ') {
            Some(b) if tail[b + 1..].starts_with(b"HTTP/") => (&tail[..b], &tail[b + 1..]),
            _ => (tail, &b""[..]),
        };
        self.method = line[..a].to_vec();
        self.uri_raw = uri.to_vec();
        self.uri = normalize_uri(uri);
        self.version = ver.to_vec();
        self.line = line;
        Some(())
    }
    fn status_line(&mut self, line: Vec<u8>) -> Option<()> {
        if !line.starts_with(b"HTTP/") {
            return None;
        }
        let mut w = line.splitn(3, |b| *b == b' ');
        self.version = w.next()?.to_vec();
        self.status = w.next()?.to_vec();
        self.reason = w.next().unwrap_or(b"").to_vec();
        self.line = line;
        Some(())
    }
    pub fn status_code(&self) -> u16 {
        std::str::from_utf8(&self.status).ok().and_then(|s| s.parse().ok()).unwrap_or(0)
    }
}

/// The user name from a Basic authorization header. The password is never kept.
fn basic_user(v: &[u8]) -> Option<String> {
    let b64 = v.strip_prefix(b"Basic ").or_else(|| v.strip_prefix(b"basic "))?;
    let (mut acc, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in b64 {
        let d = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => break,
        };
        acc = (acc << 6 | u32::from(d)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            match (acc >> bits) as u8 {
                b':' => return Some(clean(&out, 128)),
                b => out.push(b),
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Write;

    fn run(req: &[u8], resp: &[u8], step: usize) -> Vec<Out> {
        let mut p = Parser::new([1000; 2]);
        let mut out = Vec::new();
        for c in req.chunks(step) {
            p.data(Dir::ToServer, c, &mut out).unwrap();
        }
        for c in resp.chunks(step) {
            p.data(Dir::ToClient, c, &mut out).unwrap();
        }
        p.finish(&mut out);
        out
    }
    fn done(o: &[Out]) -> Vec<&Http> {
        o.iter().filter_map(|x| if let Out::Done(h) = x { Some(&**h) } else { None }).collect()
    }

    #[test]
    fn pipelined_chunked_and_compressed() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"MZ this is a program").unwrap();
        let gz = gz.finish().unwrap();
        let req = b"GET /a HTTP/1.1\r\nHost: Ex.com:80\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n\
                    POST /b HTTP/1.1\r\nHost: ex.com\r\nContent-Length: 3\r\n\r\nxyz";
        let mut resp =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
        for c in gz.chunks(9) {
            resp.extend(format!("{:x}\r\n", c.len()).bytes());
            resp.extend(c);
            resp.extend(b"\r\n");
        }
        resp.extend(b"0\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        for step in [1, 7, 4096] {
            let out = run(req, &resp, step);
            let d = done(&out);
            assert_eq!(d.len(), 2);
            assert_eq!((d[0].host.as_str(), d[0].status), ("ex.com", Some(200)));
            assert_eq!(d[0].auth_user.as_deref(), Some("user"));
            assert_eq!(d[0].file_magic, Some("windows-executable"));
            assert_eq!((d[1].request_len, d[1].status), (3, Some(404)));
        }
    }

    #[test]
    fn connect_hands_over_to_the_next_protocol() {
        let out = run(b"CONNECT a:443 HTTP/1.1\r\n\r\n", b"HTTP/1.1 200 OK\r\n\r\nrest", 4096);
        assert!(out.iter().any(|o| matches!(o, Out::Switched(d) if d == b"rest")));
    }

    #[test]
    fn uri_normalization() {
        for (raw, want) in [
            ("/a/%2e%2e/b//c?x=%41", "/b/c?x=%41"),
            ("/../../etc/passwd", "/etc/passwd"),
            ("/dir/", "/dir/"),
            ("*", "*"),
            ("/%zz", "/%zz"),
        ] {
            assert_eq!(String::from_utf8(normalize_uri(raw.as_bytes())).unwrap(), want);
        }
    }

    #[test]
    fn a_decompression_bomb_stays_small() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&vec![0; 50_000_000]).unwrap();
        let mut m = Message {
            headers: vec![(b"Content-Encoding".to_vec(), b"gzip".to_vec())],
            body: gz.finish().unwrap(),
            ..Message::default()
        };
        m.inflate();
        assert_eq!(m.body.len() as u64, INFLATED_MAX);
    }

    proptest! {
        #[test]
        fn never_panics(d in "(GET|HTTP/1.1|[ \r\n:/%a-f0-9]|Content-Length|Transfer-Encoding: chunked){0,40}",
                        step in 1usize..20, gap in 0u64..9) {
            let mut p = Parser::default();
            let mut out = Vec::new();
            for c in d.as_bytes().chunks(step) {
                for dir in [Dir::ToServer, Dir::ToClient] {
                    let _ = p.data(dir, c, &mut out);
                    if gap == 0 { p.gap(dir, 5); }
                }
            }
            p.finish(&mut out);
        }
    }
}
