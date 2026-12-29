//! Reasoning about domain names.

#[path = "domain_model.rs"]
mod model;

/// Second-level labels under which registries sell names, as in `example.co.uk`.
const SECOND_LEVEL: [&str; 9] = ["co", "com", "net", "org", "gov", "ac", "edu", "or", "ne"];

/// The registrable part of a name: `a.b.example.co.uk` gives `example.co.uk`.
///
/// This is an approximation. The full Public Suffix List would be exact, but it changes weekly.
pub fn registered(name: &str) -> &str {
    let name = name.trim_end_matches('.');
    let mut dots = name.rmatch_indices('.').map(|(i, _)| i);
    let (Some(last), second) = (dots.next(), dots.next()) else { return name };
    let Some(second) = second else { return name };
    let tld = &name[last + 1..];
    if tld.len() == 2 && SECOND_LEVEL.contains(&&name[second + 1..last]) {
        return dots.next().map_or(name, |third| &name[third + 1..]);
    }
    &name[second + 1..]
}

/// How unlike a real name the owner-chosen label is. Real names score around -1, and random
/// letters above 0.
pub fn gibberish(domain: &str) -> f64 {
    let label = domain.split('.').next().unwrap_or("");
    let index = |b: u8| model::SYMBOLS.iter().position(|s| *s == b.to_ascii_lowercase());
    let edge = model::SYMBOLS.len() - 1;
    let (mut prev, mut sum, mut n) = (edge, 0i64, 0);
    for i in label.bytes().filter_map(index).chain([edge]) {
        sum += i64::from(model::TABLE[prev][i]);
        n += 1;
        prev = i;
    }
    -(sum as f64) / 100.0 / f64::from(n.max(1))
}

/// Names that never leave the local network, or are only looked up by machinery.
pub fn is_infrastructure(name: &str) -> bool {
    let tld = name.rsplit('.').next().unwrap_or("");
    matches!(tld, "arpa" | "local" | "lan" | "internal" | "localdomain" | "home" | "corp")
        || !name.contains('.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_part() {
        for (n, want) in [
            ("a.b.example.com", "example.com"),
            ("www.example.co.uk", "example.co.uk"),
            ("example.co.uk", "example.co.uk"),
            ("example.com", "example.com"),
            ("host", "host"),
            ("x.t.co", "t.co"),
        ] {
            assert_eq!(registered(n), want);
        }
    }

    #[test]
    fn generated_names_stand_out() {
        for real in ["wikipedia.org", "microsoft.com", "stackoverflow.com", "cloudfront.net"] {
            assert!(gibberish(real) < -0.4, "{real} {}", gibberish(real));
        }
        for fake in ["xkqjzvwpbf.com", "qzjtxwkvhg.net", "wvjxqpzktrb.info"] {
            assert!(gibberish(fake) > 0.5, "{fake} {}", gibberish(fake));
        }
    }
}
