//! The rule language: a large subset of Suricata's.
//!
//! A rule that uses anything outside the subset is refused with a reason. Loading it anyway and
//! ignoring the unknown part would make it match too much, or never, without anyone noticing.

use super::expr;
use super::{
    Buf, Cmp, Content, Matcher, Num, PacketCheck, Relevance, Rule, Threshold, ThresholdKind, Transform,
};
use crate::event::Dir;
use regex::bytes::RegexBuilder;
use std::collections::HashMap;

type Res<T> = Result<T, String>;

/// Joins lines that end in a backslash. Yields the number of the first line with the text.
pub fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut open = false;
    for (i, l) in text.lines().enumerate() {
        let t = l.trim();
        let (body, more) = t.strip_suffix('\\').map_or((t, false), |b| (b, true));
        match out.last_mut() {
            Some((_, s)) if open => s.push_str(body),
            _ if t.is_empty() || t.starts_with('#') => continue,
            _ => out.push((i + 1, body.to_owned())),
        }
        open = more;
    }
    out
}

/// Splits `key:value; key; ...`, minding quotes and escaped semicolons.
fn options(s: &str) -> Res<Vec<(String, String)>> {
    let (mut out, mut cur, mut quoted, mut esc) = (Vec::new(), String::new(), false, false);
    for c in s.chars() {
        if esc {
            cur.push('\\');
            cur.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' => esc = true,
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            ';' if !quoted => {
                let o = cur.trim();
                if !o.is_empty() {
                    let (k, v) = o.split_once(':').unwrap_or((o, ""));
                    out.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
                }
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() || quoted {
        return Err("the last option is not finished with ';'".into());
    }
    Ok(out)
}

fn unquote(v: &str) -> Res<(bool, &str)> {
    let (neg, v) = v.strip_prefix('!').map_or((false, v), |r| (true, r.trim_start()));
    let v = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).ok_or("missing quotes")?;
    Ok((neg, v))
}

/// Content syntax: text with `|0d 0a|` hex parts and backslash escapes.
fn content_bytes(s: &str) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    let mut it = s.bytes();
    while let Some(b) = it.next() {
        match b {
            b'|' => {
                let hex: Vec<u8> =
                    it.by_ref().take_while(|b| *b != b'|').filter(|b| !b.is_ascii_whitespace()).collect();
                if !hex.len().is_multiple_of(2) {
                    return Err("odd number of hex digits in content".into());
                }
                for p in hex.chunks(2) {
                    let p = std::str::from_utf8(p).map_err(|_| "bad hex in content")?;
                    out.push(u8::from_str_radix(p, 16).map_err(|_| "bad hex in content")?);
                }
            }
            b'\\' => out.push(it.next().ok_or("content ends in a backslash")?),
            b => out.push(b),
        }
    }
    if out.is_empty() { Err("empty content".into()) } else { Ok(out) }
}

struct Builder {
    rule: Rule,
    /// The sticky buffer that following matches belong to, with its transformations.
    current: (Buf, Vec<Transform>),
    /// Where the most recent content went, for the modifiers that follow it.
    last: Option<(usize, usize)>,
    vars: Vec<String>,
    app: Option<&'static str>,
    dir: Option<Dir>,
}

impl Builder {
    fn slot(&mut self) -> usize {
        let key = &self.current;
        if let Some(i) = self.rule.buffers.iter().position(|b| (b.0, &b.1) == (key.0, &key.1)) {
            return i;
        }
        self.rule.buffers.push((key.0, key.1.clone(), Vec::new()));
        self.rule.buffers.len() - 1
    }
    fn push(&mut self, m: Matcher) {
        let s = self.slot();
        let is_content = matches!(m, Matcher::Content(_));
        self.rule.buffers[s].2.push(m);
        self.last = is_content.then(|| (s, self.rule.buffers[s].2.len() - 1));
    }
    fn content(&mut self) -> Res<&mut Content> {
        let (s, i) = self.last.ok_or("modifier without a content before it")?;
        match &mut self.rule.buffers[s].2[i] {
            Matcher::Content(c) => Ok(c),
            _ => Err("modifier without a content before it".into()),
        }
    }
    /// Old style, where the buffer is named after the content: moves the content there.
    fn move_last(&mut self, to: Buf) -> Res<()> {
        let (s, i) = self.last.ok_or("modifier without a content before it")?;
        let m = self.rule.buffers[s].2.remove(i);
        if self.rule.buffers[s].2.is_empty() {
            self.rule.buffers.remove(s);
        }
        let keep = std::mem::replace(&mut self.current, (to, Vec::new()));
        self.push(m);
        self.current = keep;
        Ok(())
    }
    fn num(&self, s: &str) -> Res<Num> {
        let s = s.trim();
        if let Some(i) = self.vars.iter().position(|v| v == s) {
            return Ok(Num::Var(i as u8));
        }
        let (neg, d) = s.strip_prefix('-').map_or((false, s), |d| (true, d));
        let v = match d.strip_prefix("0x") {
            Some(h) => i64::from_str_radix(h, 16),
            None => d.parse(),
        }
        .map_err(|_| format!("bad number '{s}'"))?;
        Ok(Num::Lit(if neg { -v } else { v }))
    }
}

fn legacy_buffer(k: &str) -> Option<Buf> {
    Some(match k {
        "http_method" => Buf::HttpMethod,
        "http_uri" => Buf::HttpUri,
        "http_raw_uri" => Buf::HttpUriRaw,
        "http_header" => Buf::HttpHeader,
        "http_raw_header" => Buf::HttpHeaderRaw,
        "http_cookie" => Buf::HttpCookie,
        "http_user_agent" => Buf::HttpUserAgent,
        "http_host" | "http_raw_host" => Buf::HttpHost,
        "http_client_body" => Buf::HttpRequestBody,
        "http_server_body" => Buf::HttpResponseBody,
        "http_stat_code" => Buf::HttpStatus,
        "http_stat_msg" => Buf::HttpReason,
        _ => return None,
    })
}

fn sticky_buffer(k: &str) -> Option<Buf> {
    Some(match k {
        "pkt_data" | "pkt.data" => Buf::Payload,
        "http.method" => Buf::HttpMethod,
        "http.uri" => Buf::HttpUri,
        "http.uri.raw" => Buf::HttpUriRaw,
        "http.header" => Buf::HttpHeader,
        "http.header.raw" => Buf::HttpHeaderRaw,
        "http.cookie" => Buf::HttpCookie,
        "http.user_agent" => Buf::HttpUserAgent,
        "http.host" | "http.host.raw" => Buf::HttpHost,
        "http.request_body" => Buf::HttpRequestBody,
        "http.response_body" | "file_data" | "file.data" => Buf::HttpResponseBody,
        "http.request_line" | "http_request_line" => Buf::HttpRequestLine,
        "http.response_line" | "http_response_line" => Buf::HttpResponseLine,
        "http.stat_code" => Buf::HttpStatus,
        "http.stat_msg" => Buf::HttpReason,
        "http.protocol" | "http_protocol" => Buf::HttpProtocol,
        "http.content_type" | "http_content_type" => Buf::HttpContentType,
        "http.content_len" | "http_content_len" => Buf::HttpContentLen,
        "http.referer" | "http_referer" => Buf::HttpReferer,
        "http.accept" | "http_accept" => Buf::HttpAccept,
        "http.accept_enc" | "http_accept_enc" => Buf::HttpAcceptEnc,
        "http.accept_lang" | "http_accept_lang" => Buf::HttpAcceptLang,
        "http.connection" | "http_connection" => Buf::HttpConnection,
        "http.server" => Buf::HttpServer,
        "http.location" => Buf::HttpLocation,
        "http.header_names" | "http_header_names" => Buf::HttpHeaderNames,
        "dns.query" | "dns_query" => Buf::DnsQuery,
        "tls.sni" | "tls_sni" => Buf::TlsSni,
        "tls.cert_subject" | "tls_cert_subject" => Buf::TlsSubject,
        "tls.cert_issuer" | "tls_cert_issuer" => Buf::TlsIssuer,
        "ja3.hash" | "ja3_hash" => Buf::Ja3,
        "ja3s.hash" => Buf::Ja3s,
        "ja4.hash" => Buf::Ja4,
        "ssh.proto" | "ssh_proto" => Buf::SshProto,
        "ssh.software" | "ssh_software" => Buf::SshSoftware,
        "ssh.hassh" => Buf::Hassh,
        "ssh.hassh.server" => Buf::HasshServer,
        "krb5.cname" | "krb5_cname" => Buf::KrbClient,
        "krb5.sname" | "krb5_sname" => Buf::KrbService,
        _ => return None,
    })
}

fn cmp(s: &str) -> Res<Cmp> {
    let s = s.trim();
    let n = |x: &str| x.trim().parse::<u64>().map_err(|_| format!("bad comparison '{s}'"));
    if let Some((a, b)) = s.split_once("<>") {
        return Ok(Cmp::Between(n(a)?, n(b)?));
    }
    for (p, f) in
        [(">=", Cmp::Ge as fn(u64) -> Cmp), ("<=", Cmp::Le), (">", Cmp::Gt), ("<", Cmp::Lt), ("!", Cmp::Ne)]
    {
        if let Some(r) = s.strip_prefix(p) {
            return n(r).map(f);
        }
    }
    n(s.strip_prefix('=').unwrap_or(s)).map(Cmp::Eq)
}

fn pcre(b: &mut Builder, v: &str) -> Res<()> {
    let (negated, v) = unquote(v)?;
    let body = v.strip_prefix('/').ok_or("pcre must begin with '/'")?;
    let end = body.rfind('/').ok_or("pcre has no closing '/'")?;
    let (pat, fl) = (&body[..end], &body[end + 1..]);
    let mut re = RegexBuilder::new(pat);
    re.unicode(false).size_limit(4 << 20).dfa_size_limit(4 << 20);
    let (mut relative, mut anchored, mut to) = (false, false, None);
    for f in fl.chars() {
        match f {
            'i' => drop(re.case_insensitive(true)),
            's' => drop(re.dot_matches_new_line(true)),
            'm' => drop(re.multi_line(true)),
            'x' => drop(re.ignore_whitespace(true)),
            'G' => drop(re.swap_greed(true)),
            'A' => anchored = true,
            'R' => relative = true,
            'O' | 'B' => {}
            'U' => to = Some(Buf::HttpUri),
            'I' => to = Some(Buf::HttpUriRaw),
            'P' => to = Some(Buf::HttpRequestBody),
            'Q' => to = Some(Buf::HttpResponseBody),
            'H' | 'D' => to = Some(Buf::HttpHeader),
            'M' => to = Some(Buf::HttpMethod),
            'C' => to = Some(Buf::HttpCookie),
            'S' => to = Some(Buf::HttpStatus),
            'Y' => to = Some(Buf::HttpReason),
            'V' => to = Some(Buf::HttpUserAgent),
            'W' | 'Z' => to = Some(Buf::HttpHost),
            _ => return Err(format!("pcre flag '{f}' is not supported")),
        }
    }
    let regex = re.build().map_err(|e| match e {
        regex::Error::CompiledTooBig(_) => "pcre is too large".to_owned(),
        // The engine never backtracks, so an attacker cannot make a pattern slow. The price is
        // that look-around and back-references do not exist.
        _ => "pcre uses syntax that the linear-time engine does not support".to_owned(),
    })?;
    let m = Matcher::Pcre { regex, negated, relative, anchored };
    match to {
        Some(t) if b.current.0 == Buf::Payload => {
            let keep = std::mem::replace(&mut b.current, (t, Vec::new()));
            b.push(m);
            b.current = keep;
        }
        _ => b.push(m),
    }
    Ok(())
}

/// Reads the shared options of `byte_test`, `byte_jump` and `byte_extract`.
struct ByteOpts {
    relative: bool,
    little: bool,
    base: Option<u32>,
    mult: i64,
    align: bool,
    from_beginning: bool,
    from_end: bool,
    post: Num,
}

fn byte_opts(b: &Builder, rest: &[&str]) -> Res<ByteOpts> {
    let mut o = ByteOpts {
        relative: false,
        little: false,
        base: None,
        mult: 1,
        align: false,
        from_beginning: false,
        from_end: false,
        post: Num::Lit(0),
    };
    for w in rest {
        let (k, v) = w.trim().split_once(' ').unwrap_or((w.trim(), ""));
        match k {
            "relative" => o.relative = true,
            "big" => o.little = false,
            "little" => o.little = true,
            "string" => o.base = o.base.or(Some(10)),
            "hex" => o.base = Some(16),
            "dec" => o.base = Some(10),
            "oct" => o.base = Some(8),
            "align" => o.align = true,
            "from_beginning" => o.from_beginning = true,
            "from_end" => o.from_end = true,
            "multiplier" => o.mult = v.trim().parse().map_err(|_| "bad multiplier")?,
            "post_offset" => o.post = b.num(v)?,
            _ => return Err(format!("byte option '{k}' is not supported")),
        }
    }
    Ok(o)
}

fn threshold(v: &str, filter: bool) -> Res<Threshold> {
    let (mut kind, mut by_src, mut count, mut secs) = (None, None, None, None);
    for p in v.split(',') {
        let (k, v) = p.trim().split_once(' ').ok_or("bad threshold")?;
        let v = v.trim();
        match k {
            "type" => {
                kind = Some(match v {
                    "limit" => ThresholdKind::Limit,
                    "threshold" => ThresholdKind::Every,
                    "both" => ThresholdKind::Both,
                    _ => return Err(format!("threshold type '{v}' is not supported")),
                });
            }
            "track" => {
                by_src = Some(match v {
                    "by_src" => true,
                    "by_dst" => false,
                    _ => return Err(format!("tracking '{v}' is not supported")),
                });
            }
            "count" => count = v.parse().ok(),
            "seconds" => secs = v.parse().ok(),
            _ => return Err(format!("threshold option '{k}' is not supported")),
        }
    }
    let kind = if filter { ThresholdKind::After } else { kind.ok_or("threshold has no type")? };
    Ok(Threshold {
        kind,
        by_src: by_src.ok_or("threshold has no track")?,
        count: count.ok_or("threshold has no count")?,
        secs: secs.ok_or("threshold has no seconds")?,
    })
}

fn tcp_flags(v: &str) -> Res<PacketCheck> {
    let (spec, ignore) = v.split_once(',').unwrap_or((v, ""));
    let bits = |s: &str| -> Res<u8> {
        s.chars().try_fold(0, |a, c| {
            Ok(a | match c.to_ascii_uppercase() {
                'F' => 1,
                'S' => 2,
                'R' => 4,
                'P' => 8,
                'A' => 16,
                'U' => 32,
                'E' | '2' => 64,
                'C' | '1' => 128,
                '0' | ' ' => 0,
                _ => return Err(format!("bad TCP flag '{c}'")),
            })
        })
    };
    let spec = spec.trim();
    let mode = spec.chars().next().filter(|c| "+*!".contains(*c));
    let want = bits(spec.trim_start_matches(['+', '*', '!']))?;
    Ok(PacketCheck::TcpFlags { want, ignore: bits(ignore)?, mode })
}

pub fn rule(text: &str, vars: &HashMap<String, String>) -> Res<Rule> {
    let open = text.find('(').ok_or("no options in brackets")?;
    let opts = text[open + 1..].trim_end().strip_suffix(')').ok_or("missing ')' at the end")?;
    // Groups in the header may contain spaces, so join them before splitting it into words.
    let (mut head, mut level) = (String::new(), 0);
    for c in text[..open].chars() {
        match c {
            '[' => level += 1,
            ']' => level -= 1,
            c if c.is_whitespace() && level > 0 => continue,
            _ => {}
        }
        head.push(c);
    }
    let w: Vec<&str> = head.split_whitespace().collect();
    let [action, proto, src, sport, arrow, dst, dport] = w[..] else {
        return Err("the header needs seven words".into());
    };
    match action {
        "alert" => {}
        "drop" | "reject" | "pass" => return Err(format!("action '{action}' is not supported")),
        _ => return Err(format!("unknown action '{action}'")),
    }
    let (l4, app, relevance): (Option<u8>, Option<&'static str>, Relevance) = match proto {
        "ip" | "pkthdr" => (None, None, Relevance::Both),
        "tcp" => (Some(6), None, Relevance::Both),
        "tcp-pkt" => (Some(6), None, Relevance::Packet),
        "tcp-stream" => (Some(6), None, Relevance::Stream),
        "udp" => (Some(17), None, Relevance::Both),
        "icmp" => (Some(1), None, Relevance::Both),
        "http" | "http1" => (Some(6), Some("http"), Relevance::Both),
        "tls" | "ssl" => (Some(6), Some("tls"), Relevance::Both),
        "ssh" => (Some(6), Some("ssh"), Relevance::Both),
        "smb" => (Some(6), Some("smb"), Relevance::Both),
        "dns" => (None, Some("dns"), Relevance::Both),
        "quic" => (Some(17), Some("quic"), Relevance::Both),
        "krb5" => (None, Some("krb5"), Relevance::Both),
        "dcerpc" => (Some(6), Some("dcerpc"), Relevance::Both),
        _ => return Err(format!("protocol '{proto}' is not supported")),
    };
    let both_ways = match arrow {
        "->" => false,
        "<>" => true,
        _ => return Err(format!("bad direction '{arrow}'")),
    };
    let mut b = Builder {
        rule: Rule {
            src: expr::addrs(src, vars)?,
            sport: expr::ports(sport, vars)?,
            dst: expr::addrs(dst, vars)?,
            dport: expr::ports(dport, vars)?,
            l4,
            both_ways,
            relevance,
            priority: 3,
            ..Rule::default()
        },
        current: (Buf::Payload, Vec::new()),
        last: None,
        vars: Vec::new(),
        app,
        dir: None,
    };
    for (k, v) in options(opts)? {
        option(&mut b, &k, &v).map_err(|e| format!("{k}: {e}"))?;
    }
    finish(b)
}

fn option(b: &mut Builder, k: &str, v: &str) -> Res<()> {
    if let Some(buf) = sticky_buffer(k).filter(|_| v.is_empty()) {
        b.current = (buf, Vec::new());
        b.last = None;
        return Ok(());
    }
    if let Some(buf) = legacy_buffer(k).filter(|_| v.is_empty()) {
        return b.move_last(buf);
    }
    let r = &mut b.rule;
    let int = |s: &str| s.trim().parse::<u32>().map_err(|_| format!("bad number '{s}'"));
    match k {
        "msg" => {
            let raw = unquote(v)?.1;
            r.msg = String::from_utf8_lossy(&content_bytes(&raw.replace('|', "\\|"))?).into_owned();
        }
        "sid" => r.sid = int(v)?,
        "rev" => r.rev = int(v)?,
        "gid" | "target" | "rawbytes" => {}
        "priority" => r.priority = int(v)?.clamp(1, 255) as u8,
        "classtype" => {
            r.classtype = v.to_owned();
            r.priority = class_priority(v);
        }
        "reference" => r.references.push(v.to_owned()),
        "metadata" => {
            for p in v.split(',') {
                let (k, v) = p.trim().split_once(' ').unwrap_or((p.trim(), ""));
                r.metadata.push((k.to_owned(), v.trim().to_owned()));
            }
        }
        "noalert" => r.noalert = true,
        "flow" => {
            for f in v.split(',') {
                match f.trim() {
                    "to_server" | "from_client" => b.dir = Some(Dir::ToServer),
                    "to_client" | "from_server" => b.dir = Some(Dir::ToClient),
                    "established" => r.established = Some(true),
                    "not_established" => r.established = Some(false),
                    "stateless" => {}
                    "only_stream" => r.relevance = Relevance::Stream,
                    "no_stream" => r.relevance = Relevance::Packet,
                    f => return Err(format!("'{f}' is not supported")),
                }
            }
        }
        "flowbits" => {
            let (op, name) = v.split_once(',').unwrap_or((v, ""));
            let name = name.trim().to_owned();
            if name.contains('|') {
                return Err("alternatives are not supported".into());
            }
            match op.trim() {
                "noalert" => r.noalert = true,
                "set" => r.bits_set.push(name),
                "unset" => r.bits_clear.push(name),
                "isset" => r.bits_need.push((name, true)),
                "isnotset" => r.bits_need.push((name, false)),
                o => return Err(format!("'{o}' is not supported")),
            }
        }
        "threshold" => r.threshold = Some(threshold(v, false)?),
        "detection_filter" => r.threshold = Some(threshold(v, true)?),
        "app-layer-protocol" => {
            b.app = Some(match v {
                "http" => "http",
                "tls" => "tls",
                "ssh" => "ssh",
                "smb" => "smb",
                "dns" => "dns",
                "quic" => "quic",
                "krb5" => "krb5",
                _ => return Err(format!("'{v}' is not supported")),
            });
        }

        "content" | "uricontent" => {
            let (negated, s) = unquote(v)?;
            let c = Content { bytes: content_bytes(s)?, negated, ..Content::default() };
            b.push(Matcher::Content(c));
            if k == "uricontent" {
                b.move_last(Buf::HttpUri)?;
            }
        }
        "nocase" => b.content()?.nocase = true,
        "offset" => {
            let n = b.num(v)?;
            b.content()?.offset = Some(n);
        }
        "depth" => {
            let n = b.num(v)?;
            b.content()?.depth = Some(n);
        }
        "distance" => {
            let n = b.num(v)?;
            b.content()?.distance = Some(n);
        }
        "within" => {
            let n = b.num(v)?;
            b.content()?.within = Some(n);
        }
        "startswith" => {
            let c = b.content()?;
            c.offset = Some(Num::Lit(0));
            c.depth = Some(Num::Lit(c.bytes.len() as i64));
        }
        "endswith" => b.content()?.endswith = true,
        "fast_pattern" => b.content()?.fast = true,
        "pcre" => pcre(b, v)?,
        "isdataat" => {
            let (negated, v) = v.strip_prefix('!').map_or((false, v), |v| (true, v));
            let mut p = v.split(',').map(str::trim);
            let at = b.num(p.next().unwrap_or(""))?;
            let relative = p.any(|x| x == "relative");
            b.push(Matcher::IsDataAt { at, negated, relative });
        }
        "bsize" => {
            let c = cmp(v)?;
            b.push(Matcher::Size(c));
        }
        "urilen" => {
            let (n, raw) = v.split_once(',').unwrap_or((v, "raw"));
            let c = cmp(n)?;
            let buf = if raw.trim() == "norm" { Buf::HttpUri } else { Buf::HttpUriRaw };
            let keep = std::mem::replace(&mut b.current, (buf, Vec::new()));
            b.push(Matcher::Size(c));
            b.current = keep;
        }
        "byte_test" => {
            let p: Vec<&str> = v.split(',').map(str::trim).collect();
            let [n, op, value, offset, rest @ ..] = &p[..] else { return Err("needs four values".into()) };
            let (negated, op) = op.strip_prefix('!').map_or((false, *op), |o| (true, o.trim()));
            let o = byte_opts(b, rest)?;
            let op = match op {
                "" if negated => '=',
                "<" | ">" | "=" | "&" | "^" => op.chars().next().unwrap_or('='),
                "<=" => 'l',
                ">=" => 'g',
                _ => return Err(format!("operator '{op}' is not supported")),
            };
            let m = Matcher::ByteTest {
                len: num_len(n, o.base)?,
                op,
                negated,
                value: b.num(value)?,
                offset: b.num(offset)?,
                relative: o.relative,
                little: o.little,
                base: o.base,
            };
            b.push(m);
        }
        "byte_jump" => {
            let p: Vec<&str> = v.split(',').map(str::trim).collect();
            let [n, offset, rest @ ..] = &p[..] else { return Err("needs two values".into()) };
            let o = byte_opts(b, rest)?;
            let m = Matcher::ByteJump {
                len: num_len(n, o.base)?,
                offset: b.num(offset)?,
                relative: o.relative,
                little: o.little,
                base: o.base,
                mult: o.mult,
                align: o.align,
                from_beginning: o.from_beginning,
                from_end: o.from_end,
                post: o.post,
            };
            b.push(m);
        }
        "byte_extract" => {
            let p: Vec<&str> = v.split(',').map(str::trim).collect();
            let [n, offset, name, rest @ ..] = &p[..] else { return Err("needs three values".into()) };
            let o = byte_opts(b, rest)?;
            if b.vars.len() >= super::MAX_VARS {
                return Err("too many variables".into());
            }
            let m = Matcher::ByteExtract {
                len: num_len(n, o.base)?,
                offset: b.num(offset)?,
                var: b.vars.len() as u8,
                relative: o.relative,
                little: o.little,
                base: o.base,
                mult: o.mult,
            };
            b.push(m);
            b.vars.push((*name).to_owned());
        }
        "dotprefix" => b.current.1.push(Transform::DotPrefix),
        "to_lowercase" => b.current.1.push(Transform::Lower),
        "to_uppercase" => b.current.1.push(Transform::Upper),
        "strip_whitespace" => b.current.1.push(Transform::StripWhitespace),
        "compress_whitespace" => b.current.1.push(Transform::CompressWhitespace),
        "url_decode" => b.current.1.push(Transform::UrlDecode),

        "dsize" => r.packet.push(PacketCheck::PayloadLen(cmp(v)?)),
        "ttl" => r.packet.push(PacketCheck::Ttl(cmp(v)?)),
        "id" => r.packet.push(PacketCheck::IpId(cmp(v)?)),
        "itype" => r.packet.push(PacketCheck::IcmpType(cmp(v)?)),
        "icode" => r.packet.push(PacketCheck::IcmpCode(cmp(v)?)),
        "window" | "tcp.window" => r.packet.push(PacketCheck::Window(cmp(v)?)),
        "seq" | "tcp.seq" => r.packet.push(PacketCheck::Seq(cmp(v)?)),
        "ack" | "tcp.ack" => r.packet.push(PacketCheck::Ack(cmp(v)?)),
        "flags" | "tcp.flags" => r.packet.push(tcp_flags(v)?),
        "ip_proto" => r.packet.push(PacketCheck::Proto(cmp(v)?)),
        "sameip" => r.packet.push(PacketCheck::SameIp),
        _ => return Err("keyword is not supported".into()),
    }
    Ok(())
}

fn num_len(s: &str, base: Option<u32>) -> Res<u8> {
    let n: u8 = s.parse().map_err(|_| format!("bad byte count '{s}'"))?;
    let max = if base.is_some() { 23 } else { 8 };
    if n == 0 || n > max { Err(format!("byte count {n} is out of range")) } else { Ok(n) }
}

fn finish(b: Builder) -> Res<Rule> {
    let mut r = b.rule;
    if r.sid == 0 {
        return Err("no sid".into());
    }
    if r.buffers.iter().any(|(_, t, m)| m.is_empty() && !t.is_empty()) {
        return Err("a transformation has nothing to work on".into());
    }
    r.app = b.app;
    r.dir = b.dir;
    for (buf, _, ms) in &mut r.buffers {
        if let Some(app) = buf.app() {
            // JA3 and JA4 exist for both TLS and QUIC.
            let quic = app == "tls" && r.app == Some("quic");
            if !quic && r.app.replace(app).is_some_and(|a| a != app) {
                return Err("buffers of different protocols in one rule".into());
            }
        }
        if let Some(d) = buf.dir() {
            if r.dir.is_some_and(|x| x != d) {
                return Err(format!("{buf:?} never travels in the direction given by 'flow'"));
            }
            r.dir = Some(d);
        }
        // Exactly one content is searched for in advance, so it should be the rarest one.
        let mut best: Option<(bool, usize, usize)> = None;
        for (i, m) in ms.iter().enumerate() {
            if let Matcher::Content(c) = m
                && !c.negated
                && best.is_none_or(|(f, n, _)| (c.fast, c.bytes.len()) > (f, n))
            {
                best = Some((c.fast, c.bytes.len(), i));
            }
        }
        for (i, m) in ms.iter_mut().enumerate() {
            if let Matcher::Content(c) = m {
                c.fast = best.is_some_and(|b| b.0 && b.2 == i);
            }
        }
    }
    if r.packet.iter().any(|p| !matches!(p, PacketCheck::Proto(_) | PacketCheck::SameIp)) {
        if r.relevance == Relevance::Stream {
            return Err("packet keywords cannot be used on a stream".into());
        }
        r.relevance = Relevance::Packet;
    }
    if r.app_layer() && r.relevance == Relevance::Packet && !r.packet.is_empty() {
        return Err("packet keywords cannot be combined with protocol buffers".into());
    }
    Ok(r)
}

/// Priorities from the classification file that ships with Snort and Suricata.
fn class_priority(c: &str) -> u8 {
    match c {
        "attempted-admin"
        | "attempted-user"
        | "successful-admin"
        | "successful-user"
        | "trojan-activity"
        | "unsuccessful-user"
        | "web-application-attack"
        | "shellcode-detect"
        | "command-and-control"
        | "domain-c2"
        | "credential-theft"
        | "exploit-kit"
        | "targeted-activity"
        | "inappropriate-content"
        | "policy-violation"
        | "social-engineering"
        | "coin-mining" => 1,
        "attempted-dos"
        | "attempted-recon"
        | "bad-unknown"
        | "default-login-attempt"
        | "denial-of-service"
        | "misc-attack"
        | "non-standard-protocol"
        | "rpc-portmap-decode"
        | "successful-dos"
        | "successful-recon-largescale"
        | "successful-recon-limited"
        | "suspicious-filename-detect"
        | "suspicious-login"
        | "system-call-detect"
        | "unusual-client-port-connection"
        | "web-application-activity"
        | "pup-activity"
        | "external-ip-check" => 2,
        _ => 3,
    }
}
