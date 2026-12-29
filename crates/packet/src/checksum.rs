use std::net::IpAddr;

/// Running ones' complement sum (RFC 1071).
#[derive(Default, Clone, Copy)]
pub struct Sum(u64);

impl Sum {
    pub fn add(mut self, data: &[u8]) -> Self {
        let mut chunks = data.chunks_exact(4);
        for c in &mut chunks {
            self.0 += u64::from(u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
        }
        match *chunks.remainder() {
            [a] => self.0 += u64::from(u32::from_be_bytes([a, 0, 0, 0])),
            [a, b] => self.0 += u64::from(u32::from_be_bytes([a, b, 0, 0])),
            [a, b, c] => self.0 += u64::from(u32::from_be_bytes([a, b, c, 0])),
            _ => {}
        }
        self
    }
    pub fn finish(self) -> u16 {
        let mut s = self.0;
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        !(s as u16)
    }
}

/// Checksum of a TCP, UDP or ICMPv6 segment including the pseudo-header. Zero if the segment
/// already carries a correct checksum.
pub fn transport(src: IpAddr, dst: IpAddr, proto: u8, segment: &[u8]) -> u16 {
    let len = segment.len() as u32;
    let s = match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => Sum::default().add(&a.octets()).add(&b.octets()),
        (IpAddr::V6(a), IpAddr::V6(b)) => Sum::default().add(&a.octets()).add(&b.octets()),
        _ => return 0,
    };
    s.add(&len.to_be_bytes()).add(&[0, 0, 0, proto]).add(segment).finish()
}

pub fn ip(header: &[u8]) -> u16 {
    Sum::default().add(header).finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        let d = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(ip(&d), !0xddf2);
    }

    #[test]
    fn odd_lengths_pad_with_zero() {
        assert_eq!(ip(&[1, 2, 3]), ip(&[1, 2, 3, 0]));
        assert_eq!(ip(&[1, 2, 3, 4, 5]), ip(&[1, 2, 3, 4, 5, 0]));
    }
}
