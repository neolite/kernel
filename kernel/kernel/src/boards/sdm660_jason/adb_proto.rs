//! Allocation-free legacy ADB framing. Shared with the host verifier.
pub const A_CNXN: u32 = u32::from_le_bytes(*b"CNXN");
pub const A_OPEN: u32 = u32::from_le_bytes(*b"OPEN");
pub const A_OKAY: u32 = u32::from_le_bytes(*b"OKAY");
pub const A_CLSE: u32 = u32::from_le_bytes(*b"CLSE");
pub const A_WRTE: u32 = u32::from_le_bytes(*b"WRTE");
pub const ADB_VERSION: u32 = 0x0100_0000;
pub const MAX_PAYLOAD: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct AdbHeader {
    pub command: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub data_length: u32,
    pub data_check: u32,
    pub magic: u32,
}
pub fn checksum(data: &[u8]) -> u32 {
    data.iter().fold(0u32, |s, &b| s.wrapping_add(b as u32))
}
impl AdbHeader {
    pub fn new(command: u32, arg0: u32, arg1: u32, data: &[u8]) -> Self {
        Self {
            command,
            arg0,
            arg1,
            data_length: data.len() as u32,
            data_check: checksum(data),
            magic: !command,
        }
    }
    pub fn parse(buf: &[u8; 24]) -> Option<Self> {
        let word = |i: usize| u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
        let h = Self {
            command: word(0),
            arg0: word(4),
            arg1: word(8),
            data_length: word(12),
            data_check: word(16),
            magic: word(20),
        };
        (h.magic == !h.command && h.data_length <= MAX_PAYLOAD as u32).then_some(h)
    }
    pub fn encode(&self) -> [u8; 24] {
        let mut out = [0; 24];
        for (i, v) in [
            self.command,
            self.arg0,
            self.arg1,
            self.data_length,
            self.data_check,
            self.magic,
        ]
        .into_iter()
        .enumerate()
        {
            out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        out
    }
    pub fn validate_payload(&self, data: &[u8]) -> bool {
        data.len() <= MAX_PAYLOAD
            && self.data_length as usize == data.len()
            && self.data_check == checksum(data)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdbService {
    RebootBootloader,
    RebootNormal,
    ShellLog,
    ShellDmesg,
    ShellStatus,
    Framebuffer,
    ShellHelp,
}
pub fn parse_service(mut dest: &[u8]) -> AdbService {
    use AdbService::*;
    while let Some((&last, rest)) = dest.split_last() {
        if last != 0 && !last.is_ascii_whitespace() {
            break;
        }
        dest = rest;
    }
    match dest {
        b"reboot:bootloader" | b"reboot:fastboot" => RebootBootloader,
        b"reboot:" | b"reboot" => RebootNormal,
        b"shell:dmesg" => ShellDmesg,
        b"shell:status" => ShellStatus,
        b"framebuffer:" | b"shell:fb" | b"exec:screencap" => Framebuffer,
        s if s.starts_with(b"shell:") => ShellLog,
        _ => ShellHelp,
    }
}
