//! Just enough DER to read certificates and Kerberos messages.

use undertow_packet::cursor::Cursor;

#[derive(Clone, Copy)]
pub struct Der<'a>(Cursor<'a>);

#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub body: &'a [u8],
    /// The element with its tag and length.
    pub whole: &'a [u8],
}

pub const INTEGER: u8 = 0x02;
pub const SEQUENCE: u8 = 0x30;

impl<'a> Der<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self(Cursor::new(b))
    }
    pub fn next(&mut self) -> Option<Tlv<'a>> {
        let (start, from) = (self.0.rest(), self.0.pos());
        let tag = self.0.u8()?;
        let len = match self.0.u8()? {
            n @ 0..=0x7f => n as usize,
            n @ 0x81..=0x84 => {
                self.0.take(usize::from(n & 0x7f))?.iter().fold(0, |a, b| a << 8 | *b as usize)
            }
            _ => return None,
        };
        let body = self.0.take(len)?;
        Some(Tlv { tag, body, whole: &start[..self.0.pos() - from] })
    }
    pub fn expect(&mut self, tag: u8) -> Option<Tlv<'a>> {
        self.next().filter(|t| t.tag == tag)
    }
    /// The next element, if it has this tag. Otherwise the position does not change.
    pub fn optional(&mut self, tag: u8) -> Option<Tlv<'a>> {
        let before = *self;
        let t = self.expect(tag);
        if t.is_none() {
            *self = before;
        }
        t
    }
}

impl<'a> Tlv<'a> {
    pub fn inner(&self) -> Der<'a> {
        Der::new(self.body)
    }
    pub fn int(&self) -> Option<i64> {
        if self.tag != INTEGER || self.body.is_empty() || self.body.len() > 8 {
            return None;
        }
        let neg = self.body[0] & 0x80 != 0;
        Some(self.body.iter().fold(if neg { -1 } else { 0 }, |a, b| a << 8 | i64::from(*b)))
    }
}

/// Encodes one element. Used by the tests and the traffic lab.
pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    match body.len() {
        n @ 0..=0x7f => o.push(n as u8),
        n @ 0x80..=0xff => o.extend([0x81, n as u8]),
        n => o.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    o.extend(body);
    o
}
