// Copyright (c) 2026 vivo Mobile Communication Co., Ltd.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//       http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![no_std]
#![no_main]

// Keep the kernel crate in the link. The linker entry is forced to `_start` in
// BUILD.gn, which is provided by `blueos` when `use_kernel_boot` is enabled.
extern crate blueos;

#[global_allocator]
static ALLOCATOR: blueos::allocator::KernelAllocator = blueos::allocator::KernelAllocator;

struct RawPanicUart;

impl core::fmt::Write for RawPanicUart {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let base = 0xffffff80_0900_0000usize as *mut u32;
            let fr = base.add(0x18 / 4); // PL011 UARTFR
            for &b in s.as_bytes() {
                if b == b'\n' {
                    while core::ptr::read_volatile(fr) & (1 << 5) != 0 {}
                    core::ptr::write_volatile(base, b'\r' as u32);
                }
                while core::ptr::read_volatile(fr) & (1 << 5) != 0 {}
                core::ptr::write_volatile(base, b as u32);
            }
        }
        Ok(())
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    use core::fmt::Write;
    #[cfg(target_board = "sdm660_jason")]
    {
        struct Buf {
            data: [u8; 340],
            len: usize,
        }
        impl core::fmt::Write for Buf {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let n = s.len().min(self.data.len() - self.len);
                self.data[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
                self.len += n;
                Ok(())
            }
        }
        let mut buf = Buf { data: [0; 340], len: 0 };
        let _ = write!(buf, "KERNEL PANIC: {}", info);
        if let Ok(msg) = core::str::from_utf8(&buf.data[..buf.len]) {
            blueos::boards::panic_write_line(msg);
        }
    }
    #[cfg(not(target_board = "sdm660_jason"))]
    {
        let _ = writeln!(RawPanicUart, "\nKERNEL PANIC: {}", info);
    }
    loop {
        core::hint::spin_loop();
    }
}
