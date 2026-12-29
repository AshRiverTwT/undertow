use crate::event::clean;
use undertow_packet::cursor::Cursor;

pub const SIGNATURE: &[u8] = b"NTLMSSP\0";

pub struct Auth {
    pub domain: String,
    pub user: String,
    pub workstation: String,
}

pub fn utf16le(b: &[u8], max: usize) -> String {
    let u: Vec<u16> = b.chunks_exact(2).take(max).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let s = String::from_utf16_lossy(&u);
    clean(s.trim_end_matches('\0').as_bytes(), max)
}

/// Finds an NTLM AUTHENTICATE message anywhere in `b`, because several protocols wrap it.
pub fn find_auth(b: &[u8]) -> Option<Auth> {
    let at = b.windows(SIGNATURE.len()).position(|w| w == SIGNATURE)?;
    let m = &b[at..];
    let mut c = Cursor::new(m);
    c.skip(8)?;
    (c.u32le()? == 3).then_some(())?;
    c.skip(16)?;
    let mut fields = [&[][..]; 3];
    for f in &mut fields {
        let len = c.u16le()? as usize;
        c.skip(2)?;
        let off = c.u32le()? as usize;
        *f = m.get(off..off.checked_add(len)?)?;
    }
    let unicode = m.get(60).is_none_or(|f| f & 1 != 0);
    let text = |f: &[u8]| if unicode { utf16le(f, 128) } else { clean(f, 128) };
    Some(Auth { domain: text(fields[0]), user: text(fields[1]), workstation: text(fields[2]) })
}

/// Encodes an AUTHENTICATE message. Used by the tests and the traffic lab.
pub fn build_auth(domain: &str, user: &str, workstation: &str) -> Vec<u8> {
    let f: Vec<Vec<u8>> = [domain, user, workstation]
        .iter()
        .map(|s| s.encode_utf16().flat_map(u16::to_le_bytes).collect())
        .collect();
    let mut m = SIGNATURE.to_vec();
    m.extend(3u32.to_le_bytes());
    let mut off = 64;
    let mut field = |m: &mut Vec<u8>, len: usize| {
        m.extend((len as u16).to_le_bytes());
        m.extend((len as u16).to_le_bytes());
        m.extend((off as u32).to_le_bytes());
        off += len;
    };
    field(&mut m, 0);
    field(&mut m, 0);
    f.iter().for_each(|x| field(&mut m, x.len()));
    field(&mut m, 0);
    m.extend(1u32.to_le_bytes());
    f.iter().for_each(|x| m.extend(x));
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_a_wrapped_message() {
        let mut b = vec![0xaa; 13];
        b.extend(build_auth("CORP", "ana", "WS1"));
        let a = find_auth(&b).unwrap();
        assert_eq!((a.domain.as_str(), a.user.as_str(), a.workstation.as_str()), ("CORP", "ana", "WS1"));
        assert!(find_auth(&b[..40]).is_none());
    }
}
