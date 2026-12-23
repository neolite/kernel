pub const CAPACITY: usize = 256 * 1024;

pub struct ConsoleRing {
    bytes: [u8; CAPACITY],
    next: usize,
    len: usize,
}

impl ConsoleRing {
    pub const fn new() -> Self {
        Self {
            bytes: [0; CAPACITY],
            next: 0,
            len: 0,
        }
    }

    pub fn push(&mut self, byte: u8) {
        self.bytes[self.next] = byte;
        self.next = (self.next + 1) % CAPACITY;
        self.len = (self.len + 1).min(CAPACITY);
    }

    pub fn copy_into(&self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.len);
        let start = (self.next + CAPACITY - self.len) % CAPACITY;
        let first = n.min(CAPACITY - start);
        out[..first].copy_from_slice(&self.bytes[start..start + first]);
        out[first..n].copy_from_slice(&self.bytes[..n - first]);
        n
    }
}
