//! Signature matching.
//!
//! Testing thousands of rules against every byte would be hopeless, so each rule nominates its
//! most telling string, and one Aho-Corasick automaton per buffer looks for all of them in a
//! single pass. Only rules whose string was found are evaluated in full.

pub mod expr;
pub mod parse;
mod threshold;

use crate::event::Dir;
use crate::proto::http;
use ahash::AHashMap;
use aho_corasick::{AhoCorasick, Input, MatchKind};
use expr::{Addrs, Ports, Set};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use undertow_packet::{L4, Meta};

pub use threshold::Thresholds;

const MAX_VARS: usize = 8;
/// Matching steps allowed per rule and buffer, so that no input can make a rule expensive.
const STEP_LIMIT: u32 = 3000;

/// A part of the traffic that a match can be aimed at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Buf {
    Payload,
    HttpMethod,
    HttpUri,
    HttpUriRaw,
    HttpHeader,
    HttpHeaderRaw,
    HttpHeaderNames,
    HttpCookie,
    HttpUserAgent,
    HttpHost,
    HttpRequestBody,
    HttpRequestLine,
    HttpProtocol,
    HttpContentType,
    HttpContentLen,
    HttpReferer,
    HttpAccept,
    HttpAcceptEnc,
    HttpAcceptLang,
    HttpConnection,
    HttpResponseBody,
    HttpResponseLine,
    HttpStatus,
    HttpReason,
    HttpServer,
    HttpLocation,
    DnsQuery,
    TlsSni,
    TlsSubject,
    TlsIssuer,
    Ja3,
    Ja3s,
    Ja4,
    SshProto,
    SshSoftware,
    Hassh,
    HasshServer,
    KrbClient,
    KrbService,
}

impl Buf {
    fn app(self) -> Option<&'static str> {
        use Buf::*;
        Some(match self {
            Payload => return None,
            DnsQuery => "dns",
            TlsSni | TlsSubject | TlsIssuer | Ja3 | Ja3s | Ja4 => "tls",
            SshProto | SshSoftware | Hassh | HasshServer => "ssh",
            KrbClient | KrbService => "krb5",
            _ => "http",
        })
    }
    /// The only direction in which this buffer exists, if there is just one.
    fn dir(self) -> Option<Dir> {
        use Buf::*;
        match self {
            HttpMethod | HttpUri | HttpUriRaw | HttpUserAgent | HttpHost | HttpRequestBody
            | HttpRequestLine | HttpReferer | HttpAccept | HttpAcceptEnc | HttpAcceptLang | DnsQuery
            | TlsSni | Ja3 | Ja4 | Hassh => Some(Dir::ToServer),
            HttpResponseBody | HttpResponseLine | HttpStatus | HttpReason | HttpServer | HttpLocation
            | TlsSubject | TlsIssuer | Ja3s | HasshServer => Some(Dir::ToClient),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Num {
    Lit(i64),
    Var(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmp {
    Eq(u64),
    Ne(u64),
    Lt(u64),
    Gt(u64),
    Le(u64),
    Ge(u64),
    /// Exclusive at both ends, like Suricata's `<>`.
    Between(u64, u64),
}

impl Cmp {
    fn test(self, v: u64) -> bool {
        match self {
            Cmp::Eq(n) => v == n,
            Cmp::Ne(n) => v != n,
            Cmp::Lt(n) => v < n,
            Cmp::Gt(n) => v > n,
            Cmp::Le(n) => v <= n,
            Cmp::Ge(n) => v >= n,
            Cmp::Between(a, b) => v > a && v < b,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Content {
    pub bytes: Vec<u8>,
    pub nocase: bool,
    pub negated: bool,
    pub offset: Option<Num>,
    pub depth: Option<Num>,
    pub distance: Option<Num>,
    pub within: Option<Num>,
    pub endswith: bool,
    /// The rule's author chose this content for the first pass.
    pub fast: bool,
}

#[derive(Clone, Debug)]
pub enum Matcher {
    Content(Content),
    Pcre {
        regex: regex::bytes::Regex,
        negated: bool,
        relative: bool,
        anchored: bool,
    },
    IsDataAt {
        at: Num,
        negated: bool,
        relative: bool,
    },
    Size(Cmp),
    ByteTest {
        len: u8,
        op: char,
        negated: bool,
        value: Num,
        offset: Num,
        relative: bool,
        little: bool,
        base: Option<u32>,
    },
    ByteJump {
        len: u8,
        offset: Num,
        relative: bool,
        little: bool,
        base: Option<u32>,
        mult: i64,
        align: bool,
        from_beginning: bool,
        from_end: bool,
        post: Num,
    },
    ByteExtract {
        len: u8,
        offset: Num,
        var: u8,
        relative: bool,
        little: bool,
        base: Option<u32>,
        mult: i64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transform {
    DotPrefix,
    Lower,
    Upper,
    StripWhitespace,
    CompressWhitespace,
    UrlDecode,
}

impl Transform {
    fn apply(self, d: &[u8]) -> Vec<u8> {
        match self {
            Transform::DotPrefix => [b".", d].concat(),
            Transform::Lower => d.to_ascii_lowercase(),
            Transform::Upper => d.to_ascii_uppercase(),
            Transform::StripWhitespace => d.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect(),
            Transform::CompressWhitespace => {
                let mut o: Vec<u8> = Vec::with_capacity(d.len());
                for b in d {
                    if b.is_ascii_whitespace() {
                        if o.last() != Some(&b' ') {
                            o.push(b' ');
                        }
                    } else {
                        o.push(*b);
                    }
                }
                o
            }
            Transform::UrlDecode => {
                let d: Vec<u8> = d.iter().map(|b| if *b == b'+' { b' ' } else { *b }).collect();
                http::percent_decode(&d)
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum PacketCheck {
    PayloadLen(Cmp),
    Ttl(Cmp),
    IpId(Cmp),
    IcmpType(Cmp),
    IcmpCode(Cmp),
    Window(Cmp),
    Seq(Cmp),
    Ack(Cmp),
    TcpFlags { want: u8, ignore: u8, mode: Option<char> },
    Proto(Cmp),
    SameIp,
}

impl PacketCheck {
    fn test(self, m: &Meta) -> bool {
        let tcp = m.tcp();
        let icmp = if let L4::Icmp { ty, code } = m.l4 { Some((ty, code)) } else { None };
        match self {
            Self::PayloadLen(c) => c.test(u64::from(m.payload.1 - m.payload.0)),
            Self::Ttl(c) => c.test(m.ttl.into()),
            Self::IpId(c) => c.test(m.ip_id.into()),
            Self::IcmpType(c) => icmp.is_some_and(|i| c.test(i.0.into())),
            Self::IcmpCode(c) => icmp.is_some_and(|i| c.test(i.1.into())),
            Self::Window(c) => tcp.is_some_and(|t| c.test(t.window.into())),
            Self::Seq(c) => tcp.is_some_and(|t| c.test(t.seq.into())),
            Self::Ack(c) => tcp.is_some_and(|t| c.test(t.ack.into())),
            Self::TcpFlags { want, ignore, mode } => tcp.is_some_and(|t| {
                let f = t.flags & !ignore;
                match mode {
                    Some('+') => f & want == want,
                    Some('*') => f & want != 0,
                    Some('!') => f & want == 0,
                    _ => f == want,
                }
            }),
            Self::Proto(c) => c.test(m.proto.into()),
            Self::SameIp => m.src == m.dst,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThresholdKind {
    /// The first `count` hits per period.
    Limit,
    /// Every `count`-th hit.
    Every,
    /// Once per period, when `count` is reached.
    Both,
    /// All hits after the first `count` (`detection_filter`).
    After,
}

#[derive(Clone, Copy, Debug)]
pub struct Threshold {
    pub kind: ThresholdKind,
    pub by_src: bool,
    pub count: u32,
    pub secs: u32,
}

/// Whether a payload rule looks at packets, at the reassembled stream, or at both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Relevance {
    #[default]
    Both,
    Packet,
    Stream,
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub sid: u32,
    pub rev: u32,
    pub msg: String,
    pub classtype: String,
    pub priority: u8,
    pub references: Vec<String>,
    pub metadata: Vec<(String, String)>,
    pub noalert: bool,
    pub threshold: Option<Threshold>,

    src: Addrs,
    dst: Addrs,
    sport: Ports,
    dport: Ports,
    l4: Option<u8>,
    app: Option<&'static str>,
    both_ways: bool,
    dir: Option<Dir>,
    established: Option<bool>,
    relevance: Relevance,
    buffers: Vec<(Buf, Vec<Transform>, Vec<Matcher>)>,
    packet: Vec<PacketCheck>,
    bits_need: Vec<(String, bool)>,
    bits_set: Vec<String>,
    bits_clear: Vec<String>,
    need_ids: Vec<(u32, bool)>,
    set_ids: Vec<u32>,
    clear_ids: Vec<u32>,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            sid: 0,
            rev: 0,
            msg: String::new(),
            classtype: String::new(),
            priority: 3,
            references: Vec::new(),
            metadata: Vec::new(),
            noalert: false,
            threshold: None,
            src: Set::Any,
            dst: Set::Any,
            sport: Set::Any,
            dport: Set::Any,
            l4: None,
            app: None,
            both_ways: false,
            dir: None,
            established: None,
            relevance: Relevance::Both,
            buffers: Vec::new(),
            packet: Vec::new(),
            bits_need: Vec::new(),
            bits_set: Vec::new(),
            bits_clear: Vec::new(),
            need_ids: Vec::new(),
            set_ids: Vec::new(),
            clear_ids: Vec::new(),
        }
    }
}

impl Rule {
    fn app_layer(&self) -> bool {
        self.buffers.iter().any(|b| b.0 != Buf::Payload)
    }
    /// Values of a metadata key, such as the ATT&CK technique.
    pub fn meta<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> {
        self.metadata.iter().filter(move |(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    fn header_matches(&self, cx: &Ctx) -> bool {
        let (src, dst, sp, dp) = match cx.dir {
            Dir::ToServer => (cx.client.0, cx.server.0, cx.client.1, cx.server.1),
            Dir::ToClient => (cx.server.0, cx.client.0, cx.server.1, cx.client.1),
        };
        let one = |src: IpAddr, dst: IpAddr, sp: u16, dp: u16| {
            let port = |set: &Ports, p: u16| set.matches(&|(a, b)| (*a..=*b).contains(&p));
            port(&self.dport, dp)
                && port(&self.sport, sp)
                && self.dst.matches(&|n| n.contains(dst))
                && self.src.matches(&|n| n.contains(src))
        };
        self.l4.is_none_or(|p| p == cx.proto || (p == 1 && cx.proto == 58))
            && self.dir.is_none_or(|d| d == cx.dir)
            && self.established.is_none_or(|e| e == cx.established)
            && self.app.is_none_or(|a| a == cx.app)
            && self.need_ids.iter().all(|(b, want)| cx.bits.contains(b) == *want)
            && (one(src, dst, sp, dp) || (self.both_ways && one(dst, src, dp, sp)))
    }
}

/// What the matcher needs to know about the flow.
pub struct Ctx<'a> {
    pub client: (IpAddr, u16),
    pub server: (IpAddr, u16),
    pub proto: u8,
    pub dir: Dir,
    pub established: bool,
    pub app: &'static str,
    pub bits: &'a mut Vec<u32>,
    /// Rules that matched, in order.
    pub hits: &'a mut Vec<u32>,
}

/// Gives access to the buffers of one protocol message.
pub trait View {
    fn get(&self, b: Buf) -> Option<Cow<'_, [u8]>>;
}

/// The strings nominated for one buffer.
struct Filter {
    buf: Buf,
    transforms: Vec<Transform>,
    automaton: AhoCorasick,
    /// Rules by pattern number.
    rules: Vec<Vec<u32>>,
    longest: usize,
}

#[derive(Default)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    filters: Vec<Filter>,
    /// Rules without a usable string, which have to be tried every time.
    always_packet: Vec<u32>,
    always_message: Vec<u32>,
}

#[derive(Clone, Debug)]
pub struct Rejected {
    pub file: String,
    pub line: usize,
    pub sid: Option<u32>,
    pub reason: String,
}

impl RuleSet {
    /// Compiles rule files given as (name, text).
    pub fn load(files: &[(String, String)], vars: &HashMap<String, String>) -> (Self, Vec<Rejected>) {
        let (mut rules, mut bad) = (Vec::new(), Vec::new());
        let mut seen = AHashMap::new();
        for (file, text) in files {
            for (line, l) in parse::logical_lines(text) {
                let sid = l
                    .split("sid:")
                    .nth(1)
                    .and_then(|s| s.trim_start().split(|c: char| !c.is_ascii_digit()).next()?.parse().ok());
                let reason = match parse::rule(&l, vars) {
                    Ok(r) if seen.insert(r.sid, ()).is_none() => {
                        rules.push(r);
                        continue;
                    }
                    Ok(r) => format!("sid {} is already in use", r.sid),
                    Err(e) => e,
                };
                bad.push(Rejected { file: file.clone(), line, sid, reason });
            }
        }
        (Self::compile(rules), bad)
    }

    fn compile(mut rules: Vec<Rule>) -> Self {
        let mut ids: AHashMap<String, u32> = AHashMap::new();
        let mut id = |n: &String| {
            let next = ids.len() as u32;
            *ids.entry(n.clone()).or_insert(next)
        };
        for r in &mut rules {
            r.need_ids = r.bits_need.iter().map(|(n, w)| (id(n), *w)).collect();
            r.set_ids = r.bits_set.iter().map(&mut id).collect();
            r.clear_ids = r.bits_clear.iter().map(&mut id).collect();
        }
        // Candidates are evaluated in this order, so a rule that sets a flowbit comes before the
        // rules that need it.
        rules.sort_by_key(|r| (!r.bits_need.is_empty(), r.bits_set.is_empty(), r.sid));

        type Group = (Vec<Vec<u8>>, Vec<Vec<u32>>);
        let mut groups: Vec<((Buf, Vec<Transform>), Group)> = Vec::new();
        let mut set = RuleSet::default();
        for (i, r) in rules.iter().enumerate() {
            let best = r
                .buffers
                .iter()
                .flat_map(|(b, t, ms)| ms.iter().map(move |m| (b, t, m)))
                .filter_map(|(b, t, m)| match m {
                    Matcher::Content(c) if !c.negated => Some((b, t, c)),
                    _ => None,
                })
                .max_by_key(|(b, _, c)| (c.fast, **b != Buf::Payload, c.bytes.len()));
            let Some((b, t, c)) = best else {
                if r.app_layer() || (r.app.is_some() && r.buffers.is_empty()) {
                    set.always_message.push(i as u32);
                } else {
                    set.always_packet.push(i as u32);
                }
                continue;
            };
            let key = (*b, t.clone());
            let g = match groups.iter().position(|g| g.0 == key) {
                Some(p) => &mut groups[p].1,
                None => {
                    groups.push((key, Group::default()));
                    &mut groups.last_mut().expect("just added").1
                }
            };
            // The automaton ignores case. Full evaluation settles it.
            let pat = c.bytes.to_ascii_lowercase();
            match g.0.iter().position(|p| *p == pat) {
                Some(p) => g.1[p].push(i as u32),
                None => {
                    g.0.push(pat);
                    g.1.push(vec![i as u32]);
                }
            }
        }
        for ((buf, transforms), (pats, map)) in groups {
            let longest = pats.iter().map(Vec::len).max().unwrap_or(0);
            let automaton = AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&pats)
                .expect("patterns are limited by the length of a rule");
            set.filters.push(Filter { buf, transforms, automaton, rules: map, longest });
        }
        set.rules = rules;
        set
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    fn sort_unique(c: &mut Vec<u32>) {
        c.sort_unstable();
        c.dedup();
    }

    /// Tests payload rules. `data` is a datagram or one segment's worth of stream. For TCP,
    /// `window` is the recent stream including `data` at its end, with the stream offset at which
    /// the window begins.
    pub fn inspect_payload(
        &self,
        cx: &mut Ctx,
        meta: Option<&Meta>,
        data: &[u8],
        window: Option<(&[u8], u64)>,
    ) {
        let mut found: Vec<u32> = Vec::new();
        if !data.is_empty() {
            for f in self.filters.iter().filter(|f| f.buf == Buf::Payload) {
                if !f.transforms.is_empty() {
                    f.collect(&transform(data.into(), &f.transforms), 0, &mut found);
                    continue;
                }
                // Look at the new bytes, and enough before them to see a string that began there.
                let (hay, from) = match window {
                    Some((w, _)) => (w, (w.len() - data.len()).saturating_sub(f.longest.saturating_sub(1))),
                    None => (data, 0),
                };
                f.collect(hay, from, &mut found);
            }
        }
        found.extend(&self.always_packet);
        Self::sort_unique(&mut found);
        for i in found {
            let r = &self.rules[i as usize];
            if r.app_layer() || (data.is_empty() && !r.buffers.is_empty()) || !r.header_matches(cx) {
                continue;
            }
            let on = |d: &[u8], base: u64| {
                r.buffers.iter().all(|(_, t, ms)| evaluate(ms, &transform(d.into(), t), base as usize))
            };
            let packet_ok = || r.packet.iter().all(|p| meta.is_some_and(|m| p.test(m)));
            // A rule for both looks at the stream only where it holds more than this packet.
            let stream = |(w, base): (&[u8], u64)| {
                (r.relevance == Relevance::Stream || w.len() > data.len()) && on(w, base)
            };
            let hit = (r.relevance != Relevance::Stream && packet_ok() && on(data, 0))
                || (r.relevance != Relevance::Packet && packet_ok() && window.is_some_and(stream));
            if hit {
                fire(r, i, cx);
            }
        }
    }

    /// Tests rules on a parsed protocol message.
    pub fn inspect_message(&self, cx: &mut Ctx, view: &dyn View) {
        let mut found: Vec<u32> = Vec::new();
        for f in self.filters.iter().filter(|f| f.buf.app().is_some()) {
            if let Some(d) = view.get(f.buf) {
                f.collect(&transform(d, &f.transforms), 0, &mut found);
            }
        }
        // A rule on payload and protocol buffers may have nominated its payload string.
        if let Some(d) = view.get(Buf::Payload) {
            for f in self.filters.iter().filter(|f| f.buf == Buf::Payload && f.transforms.is_empty()) {
                f.collect(&d, 0, &mut found);
            }
        }
        found.extend(&self.always_message);
        Self::sort_unique(&mut found);
        let mut made: Vec<(Buf, Option<Cow<'_, [u8]>>)> = Vec::new();
        for i in found {
            let r = &self.rules[i as usize];
            let message_rule = r.app_layer() || (r.app.is_some() && r.buffers.is_empty());
            if message_rule
                && r.header_matches(cx)
                && r.buffers.iter().all(|(b, t, ms)| {
                    // Some buffers are put together on request, such as HTTP's header block.
                    // Each is made once per message, however many rules look at it.
                    let k = match made.iter().position(|(x, _)| x == b) {
                        Some(k) => k,
                        None => {
                            made.push((*b, view.get(*b)));
                            made.len() - 1
                        }
                    };
                    made[k].1.as_deref().is_some_and(|d| evaluate(ms, &transform(Cow::Borrowed(d), t), 0))
                })
            {
                fire(r, i, cx);
            }
        }
    }
}

fn fire(r: &Rule, i: u32, cx: &mut Ctx) {
    for b in &r.set_ids {
        if !cx.bits.contains(b) {
            cx.bits.push(*b);
        }
    }
    cx.bits.retain(|b| !r.clear_ids.contains(b));
    if !r.noalert {
        cx.hits.push(i);
    }
}

fn transform<'a>(d: Cow<'a, [u8]>, t: &[Transform]) -> Cow<'a, [u8]> {
    t.iter().fold(d, |d, t| Cow::Owned(t.apply(&d)))
}

impl Filter {
    fn collect(&self, hay: &[u8], from: usize, out: &mut Vec<u32>) {
        for m in self.automaton.find_overlapping_iter(Input::new(hay).range(from..)) {
            out.extend(&self.rules[m.pattern().as_usize()]);
        }
    }
}

struct Eval<'a> {
    ms: &'a [Matcher],
    buf: &'a [u8],
    /// Stream offset of `buf[0]`. Absolute positions in rules count from the stream's start.
    base: i64,
    steps: u32,
    vars: [i64; MAX_VARS],
}

fn evaluate(ms: &[Matcher], buf: &[u8], base: usize) -> bool {
    Eval { ms, buf, base: base as i64, steps: STEP_LIMIT, vars: [0; MAX_VARS] }.run(0, 0)
}

fn find(hay: &[u8], needle: &[u8], nocase: bool) -> Option<usize> {
    if needle.len() > hay.len() {
        return None;
    }
    if nocase {
        hay.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle))
    } else {
        let first = needle[0];
        hay.windows(needle.len()).position(|w| w[0] == first && w == needle)
    }
}

impl Eval<'_> {
    fn num(&self, n: Num) -> i64 {
        match n {
            Num::Lit(v) => v,
            Num::Var(i) => self.vars[usize::from(i)],
        }
    }

    /// Whether matchers from `i` on succeed, with the previous match ending at `prev`.
    ///
    /// If a string occurs several times, a later matcher may only fit one of the occurrences, so
    /// each is tried in turn.
    fn run(&mut self, i: usize, prev: usize) -> bool {
        let Some(m) = self.ms.get(i) else { return true };
        if self.steps == 0 {
            return false;
        }
        self.steps -= 1;
        let len = self.buf.len() as i64;
        match m {
            Matcher::Content(c) => {
                let (mut lo, mut hi) = (0i64, len);
                if c.offset.is_some() || c.depth.is_some() {
                    lo = c.offset.map_or(0, |o| self.num(o)) - self.base;
                    if let Some(d) = c.depth {
                        hi = hi.min(lo + self.num(d));
                    }
                }
                if c.distance.is_some() || c.within.is_some() {
                    let from = prev as i64 + c.distance.map_or(0, |d| self.num(d));
                    lo = lo.max(from);
                    if let Some(w) = c.within {
                        hi = hi.min(from + self.num(w));
                    }
                }
                lo = lo.max(0);
                if c.endswith {
                    // Without a lower bound of its own this is the only place it can be.
                    lo = lo.max(len - c.bytes.len() as i64);
                }
                let range = if hi >= lo { self.buf.get(lo as usize..hi as usize) } else { None };
                let mut hay = range.unwrap_or(&[]);
                if c.endswith && hi != len {
                    hay = &[];
                }
                if c.negated {
                    return find(hay, &c.bytes, c.nocase).is_none() && self.run(i + 1, prev);
                }
                let mut at = lo as usize;
                while let Some(p) = find(hay, &c.bytes, c.nocase) {
                    at += p;
                    if self.run(i + 1, at + c.bytes.len()) {
                        return true;
                    }
                    if self.steps == 0 {
                        return false;
                    }
                    hay = &hay[p + 1..];
                    at += 1;
                }
                false
            }
            Matcher::Pcre { regex, negated, relative, anchored } => {
                let start = if *relative { prev.min(self.buf.len()) } else { 0 };
                let hay = &self.buf[start..];
                let ok = |m: &regex::bytes::Match| !anchored || m.start() == 0;
                if *negated {
                    return regex.find(hay).filter(ok).is_none() && self.run(i + 1, prev);
                }
                let last = i + 1 == self.ms.len();
                let mut from = 0;
                while let Some(m) = regex.find_at(hay, from).filter(ok) {
                    if last || self.run(i + 1, start + m.end()) {
                        return true;
                    }
                    from = m.start() + 1;
                    if self.steps == 0 || from > hay.len() {
                        return false;
                    }
                }
                false
            }
            Matcher::IsDataAt { at, negated, relative } => {
                let at = self.num(*at);
                let has = if *relative { prev as i64 + at <= len } else { at - self.base < len };
                has != *negated && self.run(i + 1, prev)
            }
            Matcher::Size(c) => c.test(len as u64) && self.run(i + 1, prev),
            Matcher::ByteTest { len, op, negated, value, offset, relative, little, base } => {
                let at = self.num(*offset) + if *relative { prev as i64 } else { -self.base };
                let Some((v, _)) = self.read(at, *len, *little, *base) else { return false };
                let w = self.num(*value) as u64;
                let hit = match op {
                    '<' => v < w,
                    '>' => v > w,
                    'l' => v <= w,
                    'g' => v >= w,
                    '&' => v & w != 0,
                    '^' => v ^ w != 0,
                    _ => v == w,
                };
                hit != *negated && self.run(i + 1, prev)
            }
            Matcher::ByteJump {
                len: n,
                offset,
                relative,
                little,
                base,
                mult,
                align,
                from_beginning,
                from_end,
                post,
            } => {
                let at = self.num(*offset) + if *relative { prev as i64 } else { -self.base };
                let Some((v, after)) = self.read(at, *n, *little, *base) else { return false };
                let mut v = (v as i64).saturating_mul(*mult);
                if *align {
                    v = v.saturating_add(3) & !3;
                }
                let origin = if *from_beginning {
                    0
                } else if *from_end {
                    len
                } else {
                    after as i64
                };
                let to = origin.saturating_add(v).saturating_add(self.num(*post));
                (0..=len).contains(&to) && self.run(i + 1, to as usize)
            }
            Matcher::ByteExtract { len, offset, var, relative, little, base, mult } => {
                let at = self.num(*offset) + if *relative { prev as i64 } else { -self.base };
                let Some((v, after)) = self.read(at, *len, *little, *base) else { return false };
                self.vars[usize::from(*var)] = (v as i64).saturating_mul(*mult);
                self.run(i + 1, after)
            }
        }
    }

    /// Reads a number, as binary or as text in the given base. Returns it with its end.
    fn read(&self, at: i64, len: u8, little: bool, base: Option<u32>) -> Option<(u64, usize)> {
        let at = usize::try_from(at).ok()?;
        let end = at.checked_add(len.into())?;
        let b = self.buf.get(at..end)?;
        let v = match base {
            Some(base) => {
                let s = std::str::from_utf8(b).ok()?.trim_start();
                let s = if base == 16 { s.trim_start_matches("0x") } else { s };
                let n = s.find(|c: char| !c.is_digit(base)).unwrap_or(s.len());
                u64::from_str_radix(&s[..n], base).ok()?
            }
            None if little => b.iter().rev().fold(0, |a, b| a << 8 | u64::from(*b)),
            None => b.iter().fold(0, |a, b| a << 8 | u64::from(*b)),
        };
        Some((v, end))
    }
}

#[cfg(test)]
mod tests;
