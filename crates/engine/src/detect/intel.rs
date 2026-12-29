//! Known indicators: addresses, domains and fingerprints from a threat feed.

use super::{Finding, Severity, Tactic};
use crate::config::Config;
use crate::event::{Body, Event, FlowKey};
use ahash::AHashMap;

#[derive(Clone, Debug)]
struct Indicator {
    description: String,
    confidence: u8,
}

/// Indicators by kind (`ip`, `domain`, `ja3`, `ja4`, `cert`) and value.
#[derive(Clone, Debug, Default)]
pub struct Intel {
    by_kind: AHashMap<(String, String), Indicator>,
}

/// Splits one CSV line. Quoted fields may contain commas and doubled quotes.
fn csv(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut quoted) = (Vec::new(), String::new(), false);
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' if quoted && it.peek() == Some(&'"') => {
                cur.push('"');
                it.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

impl Intel {
    /// Reads CSV with a header. Needs `kind` and `value`. `confidence`, `description` and
    /// `verdict` are optional, and rows whose verdict is not `malicious` are skipped.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#'));
        let head = csv(lines.next().ok_or("the indicator file is empty")?);
        let col = |n: &str| head.iter().position(|h| h.trim() == n);
        let (kind, value) =
            col("kind").zip(col("value")).ok_or("the indicator file needs the columns 'kind' and 'value'")?;
        let (conf, desc, verdict) = (col("confidence"), col("description"), col("verdict"));
        let mut me = Self::default();
        for l in lines {
            let f = csv(l);
            let get = |i: Option<usize>| i.and_then(|i| f.get(i)).map_or("", |s| s.trim());
            if !get(verdict).is_empty() && get(verdict) != "malicious" {
                continue;
            }
            let i =
                Indicator { description: get(desc).to_owned(), confidence: get(conf).parse().unwrap_or(75) };
            let key = (get(Some(kind)).to_ascii_lowercase(), get(Some(value)).to_ascii_lowercase());
            me.by_kind.insert(key, i);
        }
        Ok(me)
    }

    pub fn from_config(cfg: &Config) -> Self {
        cfg.indicators.clone()
    }
    pub fn len(&self) -> usize {
        self.by_kind.len()
    }
    pub fn is_empty(&self) -> bool {
        self.by_kind.is_empty()
    }

    fn lookup(&self, kind: &str, value: &str) -> Option<&Indicator> {
        self.by_kind.get(&(kind.to_owned(), value.to_ascii_lowercase()))
    }

    /// A domain matches if it or any parent is listed.
    fn domain(&self, name: &str) -> Option<(&Indicator, String)> {
        let mut rest = name;
        loop {
            if let Some(i) = self.lookup("domain", rest) {
                return Some((i, rest.to_owned()));
            }
            rest = rest.split_once('.')?.1;
        }
    }

    pub fn event(&self, cfg: &Config, e: &Event, out: &mut Vec<Finding>) {
        let Some(f) = e.flow.as_ref().filter(|_| !self.is_empty()) else { return };
        let mut hit = |what: &str, value: &str, i: &Indicator| out.push(finding(cfg, f, what, value, i));
        match &e.body {
            Body::Attempt(_) | Body::Flow(_) => {
                let other = if cfg.is_home(f.src) { f.dst } else { f.src };
                let v = other.to_string();
                if let Some(i) = self.lookup("ip", &v) {
                    hit("address", &v, i);
                }
            }
            Body::Dns(d) if !d.response => {
                if let Some((i, v)) = self.domain(&d.query) {
                    hit("domain", &v, i);
                }
            }
            Body::Http(h) => {
                if let Some((i, v)) = self.domain(&h.host) {
                    hit("domain", &v, i);
                }
            }
            Body::Tls(t) => {
                if let Some((i, v)) = t.sni.as_ref().and_then(|s| self.domain(s)) {
                    hit("domain", &v, i);
                }
                let cert = t.cert.as_ref().map(|c| c.sha256.clone());
                for (k, v) in [("ja3", &t.ja3), ("ja4", &t.ja4), ("cert", &cert)] {
                    if let Some((v, i)) = v.as_ref().and_then(|v| Some((v, self.lookup(k, v)?))) {
                        hit(k, v, i);
                    }
                }
            }
            _ => {}
        }
    }
}

fn finding(cfg: &Config, f: &FlowKey, what: &str, value: &str, i: &Indicator) -> Finding {
    let severity = if i.confidence >= 80 { Severity::High } else { Severity::Medium };
    let (actor, target) = if cfg.is_home(f.src) { (f.src, f.dst) } else { (f.dst, f.src) };
    let x = Finding::new("intel", severity, Tactic::CommandAndControl, "T1071", actor)
        .title(format!("Contact with a known malicious {what}: {value}"))
        .detail(if i.description.is_empty() {
            "Listed in a threat feed.".into()
        } else {
            i.description.clone()
        })
        .key(value)
        .flow(f)
        .with("indicator", value)
        .with("confidence", i.confidence);
    // The other end of a DNS lookup is only the resolver.
    if f.dport == 53 { x } else { x.target(target) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_quoted_csv_and_matches_parent_domains() {
        let i = Intel::parse(
            "kind,value,verdict,confidence,description\n\
             domain,Evil.example,malicious,90,\"C2, \"\"second\"\" wave\"\n\
             ip,1.2.3.4,benign,90,ok\n",
        )
        .unwrap();
        assert_eq!(i.len(), 1);
        assert_eq!(i.domain("a.b.evil.example").unwrap().0.description, "C2, \"second\" wave");
        assert!(i.domain("notevil.example").is_none());
    }
}
