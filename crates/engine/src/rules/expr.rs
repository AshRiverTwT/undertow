//! Address and port expressions from rule headers, such as `[$HOME_NET,!10.0.0.5]`.

use std::collections::HashMap;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    bits: u8,
}

impl Net {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                let shift = 32 - u32::from(self.bits);
                shift == 32 || (u32::from(n) ^ u32::from(i)) >> shift == 0
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                let shift = 128 - u32::from(self.bits);
                shift == 128 || (u128::from(n) ^ u128::from(i)) >> shift == 0
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

impl std::str::FromStr for Net {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (a, b) = s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b)));
        let addr: IpAddr = a.trim().parse().map_err(|_| format!("bad address '{s}'"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match b {
            None => max,
            Some(b) if b.contains('.') => {
                let m: std::net::Ipv4Addr = b.parse().map_err(|_| format!("bad netmask '{s}'"))?;
                u32::from(m).leading_ones() as u8
            }
            Some(b) => b.trim().parse().ok().filter(|b| *b <= max).ok_or(format!("bad prefix '{s}'"))?,
        };
        Ok(Self { addr, bits })
    }
}

impl<'de> serde::Deserialize<'de> for Net {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

/// A set written as single items, groups and negations. A group matches if any of its plain
/// members does (or it has none) and none of its negated members does.
#[derive(Clone, Debug, PartialEq)]
pub enum Set<T> {
    Any,
    One(T),
    Not(Box<Set<T>>),
    Group(Vec<Set<T>>),
}

impl<T> Set<T> {
    pub fn matches(&self, hit: &impl Fn(&T) -> bool) -> bool {
        match self {
            Set::Any => true,
            Set::One(t) => hit(t),
            Set::Not(s) => !s.matches(hit),
            Set::Group(v) => {
                let (mut plain, mut found) = (false, false);
                for s in v {
                    if let Set::Not(_) = s {
                        if !s.matches(hit) {
                            return false;
                        }
                    } else {
                        plain = true;
                        found = found || s.matches(hit);
                    }
                }
                found || !plain
            }
        }
    }

    fn parse(
        s: &str,
        vars: &HashMap<String, String>,
        depth: u8,
        one: &impl Fn(&str) -> Result<T, String>,
    ) -> Result<Self, String> {
        let s = s.trim();
        if depth > 16 {
            return Err("variables or groups are nested too deeply".into());
        }
        if s.is_empty() {
            return Err("empty address or port".into());
        }
        if let Some(rest) = s.strip_prefix('!') {
            return match Self::parse(rest, vars, depth + 1, one)? {
                Set::Any => Err("'!any' never matches".into()),
                x => Ok(Set::Not(Box::new(x))),
            };
        }
        if let Some(name) = s.strip_prefix('$') {
            let v = vars.get(name).ok_or_else(|| format!("unknown variable ${name}"))?;
            return Self::parse(v, vars, depth + 1, one);
        }
        if let Some(inner) = s.strip_prefix('[') {
            let inner = inner.strip_suffix(']').ok_or("missing ']'")?;
            let (mut items, mut level, mut start) = (Vec::new(), 0i32, 0);
            for (i, c) in inner.char_indices() {
                match c {
                    '[' => level += 1,
                    ']' => level -= 1,
                    ',' if level == 0 => {
                        items.push(Self::parse(&inner[start..i], vars, depth + 1, one)?);
                        start = i + 1;
                    }
                    _ => {}
                }
            }
            items.push(Self::parse(&inner[start..], vars, depth + 1, one)?);
            return Ok(Set::Group(items));
        }
        if s.eq_ignore_ascii_case("any") { Ok(Set::Any) } else { one(s).map(Set::One) }
    }
}

pub type Addrs = Set<Net>;
pub type Ports = Set<(u16, u16)>;

pub fn addrs(s: &str, vars: &HashMap<String, String>) -> Result<Addrs, String> {
    Set::parse(s, vars, 0, &|x| x.parse())
}

pub fn ports(s: &str, vars: &HashMap<String, String>) -> Result<Ports, String> {
    let num = |x: &str| x.trim().parse::<u16>().map_err(|_| format!("bad port '{x}'"));
    Set::parse(s, vars, 0, &|x| match x.split_once(':') {
        None => num(x).map(|p| (p, p)),
        Some((a, b)) => {
            Ok((if a.is_empty() { 0 } else { num(a)? }, if b.is_empty() { u16::MAX } else { num(b)? }))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_variables_and_negation() {
        let vars = HashMap::from([
            ("HOME".to_owned(), "[10.0.0.0/8,192.168.0.0/16]".to_owned()),
            ("EXT".to_owned(), "!$HOME".to_owned()),
        ]);
        let has = |e: &str, ip: &str| {
            let ip = ip.parse().unwrap();
            addrs(e, &vars).unwrap().matches(&|n: &Net| n.contains(ip))
        };
        assert!(has("$HOME", "10.9.9.9") && !has("$HOME", "8.8.8.8"));
        assert!(has("$EXT", "8.8.8.8") && !has("$EXT", "192.168.1.1"));
        assert!(has("[$HOME,!10.0.0.5]", "10.0.0.6") && !has("[$HOME,!10.0.0.5]", "10.0.0.5"));
        assert!(has("![1.1.1.1,2.2.2.2]", "3.3.3.3") && !has("![1.1.1.1,2.2.2.2]", "2.2.2.2"));
        assert!(has("2001:db8::/32", "2001:db8::1") && !has("0.0.0.0/0", "::1"));
        assert!(addrs("$NOPE", &vars).is_err());
    }

    #[test]
    fn port_ranges() {
        let has = |e: &str, p: u16| {
            ports(e, &HashMap::new()).unwrap().matches(&|(a, b): &(u16, u16)| (*a..=*b).contains(&p))
        };
        assert!(has("[80,8000:8100,!8080]", 8001) && !has("[80,8000:8100,!8080]", 8080));
        assert!(has("1024:", 65535) && !has(":1023", 1024));
    }
}
