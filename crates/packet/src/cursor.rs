/// A bounds-checked big-endian reader over untrusted bytes.
///
/// Every method returns `None` at the end of input, so a parser written with `?` cannot read
/// out of bounds whatever a length field claims.
#[derive(Clone, Copy, Debug)]
pub struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }
    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }
    pub fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|a| a[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
    pub fn u24(&mut self) -> Option<u32> {
        self.array::<3>().map(|a| u32::from_be_bytes([0, a[0], a[1], a[2]]))
    }
    pub fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }
    pub fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }
    pub fn u16le(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }
    pub fn u32le(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }
    pub fn u64le(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }
    /// A sub-cursor over a field prefixed with its own one-byte length.
    pub fn vec8(&mut self) -> Option<Cursor<'a>> {
        let n = self.u8()? as usize;
        self.take(n).map(Cursor::new)
    }
    pub fn vec16(&mut self) -> Option<Cursor<'a>> {
        let n = self.u16()? as usize;
        self.take(n).map(Cursor::new)
    }
    pub fn vec24(&mut self) -> Option<Cursor<'a>> {
        let n = self.u24()? as usize;
        self.take(n).map(Cursor::new)
    }
}
