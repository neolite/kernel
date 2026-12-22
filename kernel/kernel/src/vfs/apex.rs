// Read-only ZIP32 view of an uncompressed Android APEX payload.
use super::{
    dcache::Dcache, ensure_mount_directory, ext4::Ext4FileSystem, fs::FileSystem, inode::InodeOps,
};
use crate::{
    devices::{Device, DeviceClass, DeviceId},
    error::{code, Error},
};
use alloc::{string::String, sync::Arc};
use embedded_io::ErrorKind;

const PAYLOAD: &[u8] = b"apex_payload.img";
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

fn payload_range(file: &dyn InodeOps) -> Result<(usize, usize), Error> {
    // The EOCD may be followed by up to 65535 bytes of ZIP comment.
    let size = file.size();
    let tail_len = size.min(22 + u16::MAX as usize);
    let mut tail = alloc::vec![0; tail_len];
    read_exact(file, size - tail_len, &mut tail)?;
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
        read_exact(file, pos, &mut entry)?;
        let name_len = le16(&entry, 28);
        let name_pos = pos + entry.len();
        pos = name_pos + name_len + le16(&entry, 30) + le16(&entry, 32);
        if le32(&entry, 0) != 0x02014b50 || pos > limit {
            return Err(code::EINVAL);
        }
        if name_len != PAYLOAD.len() {
            continue;
        }
        let mut name = [0; PAYLOAD.len()];
        read_exact(file, name_pos, &mut name)?;
        if &name[..] != PAYLOAD {
            continue;
        }

        let header = le32(&entry, 42);
        let mut local = [0; 30];
        read_exact(file, header, &mut local)?;
        let flags = le16(&local, 6);
        if le32(&local, 0) != 0x04034b50
            || le16(&local, 26) != name_len
            || flags != le16(&entry, 8)
            || flags & 1 != 0
            || le16(&local, 8) != 0
            || le16(&entry, 10) != 0
        {
            return Err(code::EINVAL);
        }
        read_exact(file, header + local.len(), &mut name)?;
        let start = header + local.len() + name_len + le16(&local, 28);
        // Bit 3 defers both local sizes to a trailing descriptor.
        let len = if flags & 8 != 0 {
            le32(&entry, 20)
        } else {
            let stored = le32(&local, 18);
            if stored != le32(&local, 22) || stored != le32(&entry, 20) {
                return Err(code::EINVAL);
            }
            stored
        };
        if &name[..] != PAYLOAD
            || len == 0
            || len % SECTOR != 0
            || start + len > directory
            || le32(&entry, 24) != len
        {
            return Err(code::EINVAL);
        }
        return Ok((start, len));
    }
    Err(code::ENOENT)
}

struct Payload {
    file: Arc<dyn InodeOps>,
    start: usize,
    len: usize,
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
        Ok((self.len / SECTOR) as u64)
    }

    fn read(&self, pos: u64, buf: &mut [u8], _: bool) -> Result<usize, ErrorKind> {
        let pos = usize::try_from(pos).map_err(|_| ErrorKind::InvalidInput)?;
        if pos > self.len || buf.len() > self.len - pos {
            return Err(ErrorKind::InvalidInput);
        }
        self.file
            .read_at(self.start + pos, buf, false)
            .map_err(|_| ErrorKind::Other)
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
    let (start, len) = payload_range(file.as_ref())?;
    let fs = Ext4FileSystem::mount_device(
        Arc::new(Payload { file, start, len }),
        rsext4::MountOptions::read_only_no_journal_replay(),
    )?;
    ensure_mount_directory(apex_dir, name)?;
    Dcache::new(fs.root_inode(), String::from(name), apex_dir.get_weak_ref()).mount(fs)
}
