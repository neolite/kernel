// Boot-image payload extraction for sdm660_jason.
//
// The Android boot ramdisk slot carries a small manifest (magic "BLUPAY01")
// followed by file entries. The bootloader loads it at PAYLOAD_PHYS, which is
// carved out of the frame allocator as a reserved region (see config.rs).
//
// Entries with kind=0 are copied into the tmpfs root (small files such as
// /bin/astra_aid). Entries with kind=1 stay in place and are exposed as device
// inodes whose read() serves bytes straight from the payload DRAM — this is
// how the ~400 MiB GGUF model reaches userspace with zero heap cost.

use crate::{
    devices::{Device, DeviceClass, DeviceId},
    mm::{kernel_phys_to_virt, PhysicalAddress},
    vfs::{
        dcache::Dcache,
        get_root_dir,
        inode_mode::{InodeFileType, InodeMode},
    },
};
use alloc::{string::String, sync::Arc, vec::Vec};
use embedded_io::ErrorKind;
use spin::Once;

/// Physical base of the boot ramdisk payload (must match pack_boot.py).
pub const PAYLOAD_PHYS: usize = 0xb100_0000;
/// Reserved payload window size (must match the MemoryBank::Reserved range).
pub const PAYLOAD_WINDOW: usize = 0x1c0_0000; // 448 MiB

const MAGIC: &[u8; 8] = b"BLUPAY01";
const MAGIC_U64: u64 = u64::from_le_bytes(*MAGIC);
const VERSION: u32 = 1;
const MAX_FILES: usize = 16;
const MAX_PATH: usize = 200;

const KIND_COPY: u8 = 0;
const KIND_DEVICE: u8 = 1;

static DONE: Once<()> = Once::new();

/// Device backed directly by payload DRAM: pread() copies out of the
/// bootloader-loaded region, so large files never touch the kernel heap.
struct PayloadDevice {
    phys: usize,
    size: u64,
}

impl Device for PayloadDevice {
    fn name(&self) -> String {
        String::from("payload")
    }
    fn class(&self) -> DeviceClass {
        DeviceClass::Char
    }
    fn id(&self) -> DeviceId {
        DeviceId::new(1, 250)
    }
    fn read(&self, pos: u64, buf: &mut [u8], _nonblock: bool) -> Result<usize, ErrorKind> {
        if pos >= self.size {
            return Ok(0);
        }
        let n = ((self.size - pos) as usize).min(buf.len());
        let src = kernel_phys_to_virt(PhysicalAddress::new(self.phys + pos as usize));
        // SAFETY: `src` is inside the reserved payload window, which is mapped
        // for the kernel direct map; `n` bytes are in bounds by construction.
        unsafe {
            core::ptr::copy_nonoverlapping(src.into_raw() as *const u8, buf.as_mut_ptr(), n);
        }
        Ok(n)
    }
    fn write(&self, _pos: u64, _buf: &[u8], _nonblock: bool) -> Result<usize, ErrorKind> {
        Err(ErrorKind::Unsupported)
    }
    fn capacity(&self) -> Result<u64, ErrorKind> {
        Ok(self.size)
    }
}

struct PayloadFile {
    kind: u8,
    path: String,
    mode: u32,
    size: u64,
    data_off: u64,
}

fn read_u32(p: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *p.get(off)?,
        *p.get(off + 1)?,
        *p.get(off + 2)?,
        *p.get(off + 3)?,
    ]))
}

fn read_u64(p: &[u8], off: usize) -> Option<u64> {
    let mut b = [0u8; 8];
    b.copy_from_slice(p.get(off..off + 8)?);
    Some(u64::from_le_bytes(b))
}

fn manifest_head(base: usize) -> &'static [u8] {
    // SAFETY: `base` is either PAYLOAD_PHYS or a scan hit inside a declared RAM
    // bank; both are mapped in the kernel direct map. The header is tiny.
    unsafe {
        core::slice::from_raw_parts(
            kernel_phys_to_virt(PhysicalAddress::new(base)).into_raw() as *const u8,
            16,
        )
    }
}

fn has_magic(base: usize) -> bool {
    manifest_head(base)[0..8] == *MAGIC
}

fn parse_manifest(base: usize) -> Option<Vec<PayloadFile>> {
    // The header region is small; bound the read so a corrupt count cannot
    // run away. Entries are at most ~220 bytes each.
    let hdr = unsafe {
        core::slice::from_raw_parts(
            kernel_phys_to_virt(PhysicalAddress::new(base)).into_raw() as *const u8,
            MAX_FILES * (22 + MAX_PATH) + 16,
        )
    };
    if hdr.len() < 16 || u64::from_le_bytes(hdr[0..8].try_into().ok()?) != MAGIC_U64 {
        return None;
    }
    if read_u32(hdr, 8)? != VERSION {
        return None;
    }
    let count = read_u32(hdr, 12)? as usize;
    if count == 0 || count > MAX_FILES {
        return None;
    }
    let mut files = Vec::new();
    let mut off = 16usize;
    for _ in 0..count {
        if off + 22 > hdr.len() {
            return None;
        }
        let kind = hdr[off];
        let path_len = hdr[off + 1] as usize;
        if path_len == 0 || path_len > MAX_PATH || off + 22 + path_len > hdr.len() {
            return None;
        }
        let mode = read_u32(hdr, off + 2)?;
        let size = read_u64(hdr, off + 6)?;
        let data_off = read_u64(hdr, off + 14)?;
        let path_bytes = &hdr[off + 22..off + 22 + path_len];
        let path = String::from_utf8(path_bytes.to_vec()).ok()?;
        if path.contains("..") || path.starts_with('/') {
            return None;
        }
        // Sanity: data must live inside the payload window.
        if data_off.checked_add(size)? > PAYLOAD_WINDOW as u64 {
            return None;
        }
        files.push(PayloadFile {
            kind,
            path,
            mode,
            size,
            data_off,
        });
        off += 22 + path_len;
    }
    Some(files)
}

fn payload_slice(base: usize, off: u64, len: u64) -> &'static [u8] {
    let phys = base + off as usize;
    // SAFETY: callers bounds-check against PAYLOAD_WINDOW; the region is
    // reserved normal memory mapped in the kernel direct map.
    unsafe {
        core::slice::from_raw_parts(
            kernel_phys_to_virt(PhysicalAddress::new(phys)).into_raw() as *const u8,
            len as usize,
        )
    }
}

fn resolve_parent(root: &Arc<Dcache>, path: &str) -> Option<(Arc<Dcache>, String)> {
    let mut comps = path.split('/').peekable();
    let mut dir = root.clone();
    while let Some(c) = comps.next() {
        if comps.peek().is_none() {
            return Some((dir, String::from(c)));
        }
        dir = dir.lookup(c).ok()?;
    }
    None
}

fn install_file(root: &Arc<Dcache>, base: usize, f: &PayloadFile) -> bool {
    let Some((dir, name)) = resolve_parent(root, &f.path) else {
        crate::kearly_println!("[PAYLOAD] bad path: {}", f.path);
        return false;
    };
    let res = match f.kind {
        KIND_COPY => {
            let data = payload_slice(base, f.data_off, f.size);
            dir.new_child(&name, InodeFileType::Regular, InodeMode::from(f.mode), || None)
                .and_then(|node| node.inode().write_at(0, data, false).map(|_| ()))
        }
        KIND_DEVICE => {
            let dev = Arc::new(PayloadDevice {
                phys: base + f.data_off as usize,
                size: f.size,
            });
            dir.create_device(&name, InodeMode::from(f.mode), dev).map(|_| ())
        }
        _ => {
            crate::kearly_println!("[PAYLOAD] unknown kind {} for {}", f.kind, f.path);
            return false;
        }
    };
    match res {
        Ok(()) => {
            crate::kearly_println!(
                "[PAYLOAD] installed {} kind={} size={} mode={:#o}",
                f.path, f.kind, f.size, f.mode
            );
            true
        }
        Err(e) => {
            crate::kearly_println!("[PAYLOAD] install {} failed: {:?}", f.path, e);
            false
        }
    }
}

fn scan_for_magic() -> Option<usize> {
    // Fallback: the bootloader may have ignored ramdisk_addr. Scan the two
    // declared RAM banks for the manifest magic.
    const BANKS: [(usize, usize); 2] = [(0x8000_0000, 0x8560_0000), (0xb040_0000, 0x1_b040_0000)];
    for (start, end) in BANKS {
        let mut pa = start;
        while pa + 8 <= end {
            let p = kernel_phys_to_virt(PhysicalAddress::new(pa)).into_raw() as *const u64;
            // SAFETY: pa..pa+8 is inside a declared, mapped RAM bank.
            if unsafe { p.read_unaligned() } == MAGIC_U64 {
                return Some(pa);
            }
            pa += 8;
        }
    }
    None
}

pub fn extract() {
    DONE.call_once(|| {
        let mut base = PAYLOAD_PHYS;
        if !has_magic(base) {
            crate::kearly_println!("[PAYLOAD] no manifest at {:#x}, scanning RAM...", base);
            match scan_for_magic() {
                Some(found) if has_magic(found) => {
                    crate::kearly_println!("[PAYLOAD] manifest found at {:#x}", found);
                    base = found;
                }
                _ => {
                    crate::kearly_println!("[PAYLOAD] no manifest found, skipping");
                    return;
                }
            }
        }
        let Some(files) = parse_manifest(base) else {
            crate::kearly_println!("[PAYLOAD] manifest parse failed");
            return;
        };
        let root = get_root_dir().clone();
        let mut ok = 0usize;
        for f in &files {
            if install_file(&root, base, f) {
                ok += 1;
            }
        }
        crate::kearly_println!("[PAYLOAD] extracted {}/{} files", ok, files.len());
    });
}
