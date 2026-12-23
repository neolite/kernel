// Read-only ZIP32 view of Android APEX and CAPEX payloads.
use super::{
    dcache::Dcache, ensure_mount_directory, ext4::Ext4FileSystem, fs::FileSystem, inode::InodeOps,
};
use crate::{
    devices::{Device, DeviceClass, DeviceId},
    error::{code, Error},
};
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use embedded_io::ErrorKind;

const PAYLOAD: &[u8; 16] = b"apex_payload.img";
const SECTOR: usize = 512;

fn le16(buf: &[u8], i: usize) -> usize {
    u16::from_le_bytes([buf[i], buf[i + 1]]) as usize
}

fn le32(buf: &[u8], i: usize) -> usize {
    le16(buf, i) | (le16(buf, i + 2) << 16)
}

fn read_exact(file: &dyn InodeOps, offset: usize, buf: &mut [u8]) -> Result<(), Error> {
    if file.read_at(offset, buf, false)? != buf.len() {
        return Err(code::EIO);
    }
    Ok(())
}

struct Entry {
    start: usize,
    compressed: usize,
    size: usize,
    method: usize,
}

impl Entry {
    fn payload(&self) -> Result<(usize, usize), Error> {
        if self.method != 0 || self.size % SECTOR != 0 {
            return Err(code::EINVAL);
        }
        Ok((self.start, self.size))
    }
}

fn find_entry<const N: usize>(
    size: usize,
    wanted: &[u8; N],
    read: impl Fn(usize, &mut [u8]) -> Result<(), Error>,
) -> Result<Entry, Error> {
    // The EOCD may be followed by up to 65535 bytes of ZIP comment.
    let tail_len = size.min(22 + u16::MAX as usize);
    let mut tail = alloc::vec![0; tail_len];
    read(size - tail_len, &mut tail)?;
    let end = (0..=tail_len.checked_sub(22).ok_or(code::EINVAL)?)
        .rev()
        .find(|&i| le32(&tail, i) == 0x06054b50 && i + 22 + le16(&tail, i + 20) == tail_len)
        .ok_or(code::EINVAL)?;
    let eocd = &tail[end..];
    let mut pos = le32(eocd, 16);
    let limit = size - tail_len + end;
    if le32(eocd, 4) != 0 || le16(eocd, 8) != le16(eocd, 10) || pos + le32(eocd, 12) != limit {
        return Err(code::EINVAL);
    }

    // Walk local headers by their central-directory offsets. This skips variable
    // length data descriptors (even on preceding entries) and APK signing blocks.
    let directory = pos;
    for _ in 0..le16(eocd, 10) {
        let mut entry = [0; 46];
        if pos + entry.len() > limit {
            return Err(code::EINVAL);
        }
        read(pos, &mut entry)?;
        let name_len = le16(&entry, 28);
        let name_pos = pos + entry.len();
        pos = name_pos + name_len + le16(&entry, 30) + le16(&entry, 32);
        if le32(&entry, 0) != 0x02014b50 || pos > limit {
            return Err(code::EINVAL);
        }
        if name_len != N {
            continue;
        }
        let mut name = [0; N];
        read(name_pos, &mut name)?;
        if &name != wanted {
            continue;
        }

        let header = le32(&entry, 42);
        let mut local = [0; 30];
        read(header, &mut local)?;
        let flags = le16(&local, 6);
        let method = le16(&entry, 10);
        if le32(&local, 0) != 0x04034b50
            || le16(&local, 26) != name_len
            || flags != le16(&entry, 8)
            || flags & 1 != 0
            || le16(&local, 8) != method
            || !matches!(method, 0 | 8)
            || le16(&entry, 34) != 0
        {
            return Err(code::EINVAL);
        }
        read(header + local.len(), &mut name)?;
        let start = header + local.len() + name_len + le16(&local, 28);
        // Bit 3 defers both local sizes to a trailing descriptor.
        let compressed = le32(&entry, 20);
        let size = le32(&entry, 24);
        if &name != wanted
            || compressed == 0
            || size == 0
            || start + compressed > directory
            || (method == 0 && size != compressed)
            || (flags & 8 == 0 && (le32(&local, 18) != compressed || le32(&local, 22) != size))
        {
            return Err(code::EINVAL);
        }
        return Ok(Entry {
            start,
            compressed,
            size,
            method,
        });
    }
    Err(code::ENOENT)
}

// RFC 1951 packs fields least significant bit first, but sends each
// canonical Huffman code starting with its most significant bit.
struct Bits<'a> {
    input: &'a [u8],
    bit: usize,
}

impl Bits<'_> {
    fn take(&mut self, n: usize) -> Result<usize, Error> {
        let mut value = 0;
        for shift in 0..n {
            let byte = *self.input.get(self.bit / 8).ok_or(code::EINVAL)?;
            value |= usize::from((byte >> (self.bit % 8)) & 1) << shift;
            self.bit += 1;
        }
        Ok(value)
    }
}

// Symbols sorted by (code length, symbol number). The first code of each
// length follows directly from the count of shorter codes.
struct Huffman {
    counts: [usize; 16],
    symbols: [u16; 288],
}

impl Huffman {
    fn new(lengths: &[u8], require_complete: bool) -> Result<Self, Error> {
        let mut tree = Self {
            counts: [0; 16],
            symbols: [0; 288],
        };
        for &len in lengths {
            tree.counts[len as usize] += 1;
        }
        let mut free = 1usize;
        let mut offsets = [0; 16];
        let mut total = 0;
        for (len, offset) in offsets.iter_mut().enumerate().skip(1) {
            free = (2 * free)
                .checked_sub(tree.counts[len])
                .ok_or(code::EINVAL)?;
            *offset = total;
            total += tree.counts[len];
        }
        // A single one-bit symbol or an unused distance alphabet is valid.
        if free != 0 && (require_complete || total != tree.counts[1]) {
            return Err(code::EINVAL);
        }
        for (symbol, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let next = &mut offsets[len as usize];
                tree.symbols[*next] = symbol as u16;
                *next += 1;
            }
        }
        Ok(tree)
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Result<usize, Error> {
        let mut index = 0;
        let mut base = 0;
        for &count in &self.counts[1..] {
            index = (index << 1) | bits.take(1)?;
            if index < count {
                return Ok(self.symbols[base + index] as usize);
            }
            index -= count;
            base += count;
        }
        Err(code::EINVAL)
    }
}

fn trees(bits: &mut Bits<'_>, dynamic: bool) -> Result<(Huffman, Huffman), Error> {
    if !dynamic {
        let mut lengths = [8; 288];
        lengths[144..256].fill(9);
        lengths[256..280].fill(7);
        return Ok((Huffman::new(&lengths, true)?, Huffman::new(&[5; 32], true)?));
    }

    let literals = bits.take(5)? + 257;
    let distances = bits.take(5)? + 1;
    let codes = bits.take(4)? + 4;
    if literals > 286 {
        return Err(code::EINVAL);
    }
    let order = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let mut alphabet = [0; 19];
    for &i in &order[..codes] {
        alphabet[i] = bits.take(3)? as u8;
    }
    let lengths_tree = Huffman::new(&alphabet, true)?;
    let mut lengths = [0; 286 + 32];
    let lengths = &mut lengths[..literals + distances];
    let mut i = 0;
    while i < lengths.len() {
        let (value, repeat) = match lengths_tree.decode(bits)? {
            n @ 0..=15 => (n as u8, 1),
            16 if i != 0 => (lengths[i - 1], bits.take(2)? + 3),
            17 => (0, bits.take(3)? + 3),
            18 => (0, bits.take(7)? + 11),
            _ => return Err(code::EINVAL),
        };
        lengths
            .get_mut(i..i + repeat)
            .ok_or(code::EINVAL)?
            .fill(value);
        i += repeat;
    }
    if lengths[256] == 0 {
        return Err(code::EINVAL);
    }
    Ok((
        Huffman::new(&lengths[..literals], false)?,
        Huffman::new(&lengths[literals..], false)?,
    ))
}

fn compressed_block(
    bits: &mut Bits<'_>,
    dynamic: bool,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<(), Error> {
    const LENGTH: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    let (literal, distance) = trees(bits, dynamic)?;
    loop {
        match literal.decode(bits)? {
            n @ 0..=255 if out.len() < limit => out.push(n as u8),
            256 => return Ok(()),
            n @ 257..=285 => {
                let i = n - 257;
                let extra = if i == 28 {
                    0
                } else {
                    (i / 4).saturating_sub(1)
                };
                let len = LENGTH[i] + bits.take(extra)?;
                let d = distance.decode(bits)?;
                let back = match d {
                    0..=3 => d + 1,
                    4..=29 => {
                        let extra = d / 2 - 1;
                        1 + ((2 + d % 2) << extra) + bits.take(extra)?
                    }
                    _ => return Err(code::EINVAL),
                };
                if back > out.len() || len > limit - out.len() {
                    return Err(code::EINVAL);
                }
                // Overlapping matches repeat the bytes just written.
                for _ in 0..len {
                    out.push(out[out.len() - back]);
                }
            }
            _ => return Err(code::EINVAL),
        }
    }
}

fn buffer(size: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).map_err(|_| code::ENOMEM)?;
    Ok(bytes)
}

fn inflate(input: &[u8], size: usize) -> Result<Vec<u8>, Error> {
    let mut bits = Bits { input, bit: 0 };
    let mut out = buffer(size)?;
    loop {
        let last = bits.take(1)?;
        match bits.take(2)? {
            0 => {
                bits.bit = bits.bit.next_multiple_of(8);
                let len = bits.take(16)?;
                if bits.take(16)? != (len ^ 0xffff) || len > size - out.len() {
                    return Err(code::EINVAL);
                }
                let start = bits.bit / 8;
                out.extend_from_slice(input.get(start..start + len).ok_or(code::EINVAL)?);
                bits.bit += len * 8;
            }
            kind @ 1..=2 => compressed_block(&mut bits, kind == 2, &mut out, size)?,
            _ => return Err(code::EINVAL),
        }
        if last != 0 {
            if out.len() != size || bits.bit.div_ceil(8) != input.len() {
                return Err(code::EINVAL);
            }
            return Ok(out);
        }
    }
}

enum Payload {
    File {
        file: Arc<dyn InodeOps>,
        start: usize,
        len: usize,
    },
    Ram(Box<[u8]>),
}

impl Payload {
    fn open(file: Arc<dyn InodeOps>, capex: bool) -> Result<Self, Error> {
        let read = |offset, buf: &mut [u8]| read_exact(file.as_ref(), offset, buf);
        if !capex {
            let (start, len) = find_entry(file.size(), PAYLOAD, read)?.payload()?;
            return Ok(Self::File { file, start, len });
        }

        let entry = find_entry(file.size(), b"original_apex", read)?;
        let mut original = {
            let mut data = buffer(entry.compressed)?;
            data.resize(entry.compressed, 0);
            read(entry.start, &mut data)?;
            if entry.method == 8 {
                inflate(&data, entry.size)?
            } else {
                data
            }
        };
        let (start, len) = find_entry(original.len(), PAYLOAD, |offset, buf| {
            let bytes = original
                .get(offset..offset + buf.len())
                .ok_or(code::EINVAL)?;
            buf.copy_from_slice(bytes);
            Ok(())
        })?
        .payload()?;
        // Reuse the inflated allocation instead of holding two full images.
        original.copy_within(start..start + len, 0);
        original.truncate(len);
        Ok(Self::Ram(original.into_boxed_slice()))
    }

    fn len(&self) -> usize {
        match self {
            Self::File { len, .. } => *len,
            Self::Ram(data) => data.len(),
        }
    }
}

impl Device for Payload {
    fn name(&self) -> String {
        String::from("apex_payload.img")
    }

    fn class(&self) -> DeviceClass {
        DeviceClass::Block
    }

    fn id(&self) -> DeviceId {
        DeviceId::new(0, 0)
    }

    fn sector_size(&self) -> Result<u16, ErrorKind> {
        Ok(SECTOR as u16)
    }

    fn capacity(&self) -> Result<u64, ErrorKind> {
        Ok((self.len() / SECTOR) as u64)
    }

    fn read(&self, pos: u64, buf: &mut [u8], _: bool) -> Result<usize, ErrorKind> {
        let pos = usize::try_from(pos).map_err(|_| ErrorKind::InvalidInput)?;
        if pos > self.len() || buf.len() > self.len() - pos {
            return Err(ErrorKind::InvalidInput);
        }
        match self {
            Self::File { file, start, .. } => file
                .read_at(*start + pos, buf, false)
                .map_err(|_| ErrorKind::Other),
            Self::Ram(data) => {
                buf.copy_from_slice(&data[pos..pos + buf.len()]);
                Ok(buf.len())
            }
        }
    }

    fn write(&self, _: u64, _: &[u8], _: bool) -> Result<usize, ErrorKind> {
        Err(ErrorKind::Unsupported)
    }

    fn sync(&self) -> Result<(), ErrorKind> {
        Ok(())
    }
}

pub(super) fn mount_apex_ext4(
    root: &Arc<Dcache>,
    apex_dir: &Arc<Dcache>,
    name: &str,
    path: &str,
) -> Result<(), Error> {
    let entry = path
        .trim_start_matches('/')
        .split('/')
        .try_fold(root.clone(), |dir, part| dir.lookup(part))?;
    let file = entry.inode().clone();
    let payload = Payload::open(file, path.ends_with(".capex"))?;
    let fs = Ext4FileSystem::mount_device(
        Arc::new(payload),
        rsext4::MountOptions::read_only_no_journal_replay(),
    )?;
    ensure_mount_directory(apex_dir, name)?;
    Dcache::new(fs.root_inode(), String::from(name), apex_dir.get_weak_ref()).mount(fs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use blueos_test_macro::test;

    #[test]
    fn inflate_raw_blocks() {
        // Non-final stored block followed by a fixed block with overlapping copies.
        let mixed = [0, 3, 0, 252, 255, 97, 98, 99, 75, 76, 74, 78, 196, 141, 0];
        assert_eq!(inflate(&mixed, 33).unwrap(), b"abc".repeat(11));

        // Raw zlib output for 2000 repeats of "abc", using a dynamic tree.
        let dynamic = [
            237, 194, 65, 17, 0, 0, 12, 2, 160, 172, 106, 255, 14, 11, 177, 47, 28, 233, 162, 170,
            170, 170, 170, 170, 254, 30,
        ];
        assert_eq!(inflate(&dynamic, 6000).unwrap(), b"abc".repeat(2000));
        assert!(inflate(&dynamic[..25], 6000).is_err());
        assert!(inflate(&dynamic, 5999).is_err());
        assert!(inflate(&dynamic, 6001).is_err());
        assert!(inflate(&[1, 0, 0, 0, 0], 0).is_err());
        assert!(inflate(&[7], 0).is_err());
    }
}
