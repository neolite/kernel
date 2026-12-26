// Linux ABI filesystem syscalls (openat, faccessat, newfstatat, fstat, pread64).

use crate::sync::SpinLock;
use crate::syscall_handlers::{vfs_syscalls, Context};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;
use libc::{c_char, c_int, mode_t};

static FD_PATHS: SpinLock<BTreeMap<(u32, i32), String>> = SpinLock::new(BTreeMap::new());
static PATH_OWNERS: SpinLock<BTreeMap<String, (u32, u32)>> = SpinLock::new(BTreeMap::new());
static XATTRS: SpinLock<BTreeMap<(String, String), Vec<u8>>> = SpinLock::new(BTreeMap::new());

pub(super) fn resolve_dirfd_path(dirfd: i32, path: &str) -> Option<String> {
    if path.starts_with('/') {
        Some(String::from(path))
    } else if dirfd != AT_FDCWD {
        let base = lookup_fd_path(dirfd)?;
        if path.is_empty() {
            Some(base)
        } else {
            Some(alloc::format!("{}/{}", base.trim_end_matches('/'), path))
        }
    } else {
        None
    }
}

fn set_path_owner(path: &str, uid: u32, gid: u32) {
    let mut map = PATH_OWNERS.irqsave_lock();
    let entry = map.entry(String::from(path)).or_insert((0, 0));
    if uid != u32::MAX {
        entry.0 = uid;
    }
    if gid != u32::MAX {
        entry.1 = gid;
    }
}

fn lookup_path_owner(path: &str) -> Option<(u32, u32)> {
    PATH_OWNERS.irqsave_lock().get(path).copied()
}

fn current_fs_pid() -> u32 {
    #[cfg(enable_process)]
    {
        crate::process::current_process()
            .map(|p| p.pid().0 as u32)
            .unwrap_or(1)
    }
    #[cfg(not(enable_process))]
    {
        1
    }
}

pub fn record_fd_path(fd: i32, path: &str) {
    if fd >= 0 && path.starts_with('/') {
        FD_PATHS
            .irqsave_lock()
            .insert((current_fs_pid(), fd), String::from(path));
    }
}

pub fn lookup_fd_path(fd: i32) -> Option<String> {
    FD_PATHS.irqsave_lock().get(&(current_fs_pid(), fd)).cloned()
}

pub fn remove_fd_path(fd: i32) {
    let removed = FD_PATHS.irqsave_lock().remove(&(current_fs_pid(), fd));
    #[cfg(android_compat)]
    sys_bpf::on_fd_closed(fd);
    #[cfg(target_board = "sdm660_jason")]
    if let Some(path) = removed {
        static CACHE_CLOSE_COUNT: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0);
        if path.starts_with("/data/resource-cache/") || path.starts_with("/cache_rw/") {
            crate::vfs::sync_cache_rw();
        } else if path.starts_with("/data/system/package_cache/") {
            let n = CACHE_CLOSE_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if n % 32 == 31 {
                crate::vfs::sync_cache_rw();
            }
        }
    }
}

const AT_FDCWD: i32 = -100;
const AT_EMPTY_PATH: i32 = 0x1000;

const LINUX_ENOENT: isize = -2;
const LINUX_EBADF: isize = -9;
const LINUX_EFAULT: isize = -14;
const LINUX_EINVAL: isize = -22;

fn write_synthetic_dev_file(dev_path: &[u8], content: &[u8]) -> Option<i32> {
    let wfd = vfs_syscalls::open(
        dev_path.as_ptr() as *const c_char,
        libc::O_CREAT | libc::O_RDWR | libc::O_TRUNC,
        0o644,
    );
    if wfd < 0 {
        return None;
    }
    let _ = vfs_syscalls::write(wfd, content.as_ptr(), content.len());
    let _ = vfs_syscalls::lseek(wfd, 0, libc::SEEK_SET);
    Some(wfd)
}

#[cfg(target_board = "sdm660_jason")]
fn open_selinux_class(path: &str) -> Option<i32> {
    let (class, entry) = path.split_once('/')?;
    let (prefix, index) = match class {
        "service_manager" => ("sm", b"1"),
        "hwservice_manager" => ("hsm", b"2"),
        _ => return None,
    };
    if entry == "index" {
        let file = alloc::format!("/tmp/.selinux_cls_{}_index\0", prefix);
        return write_synthetic_dev_file(file.as_bytes(), index);
    }

    // libselinux enumerates perms before opening each permission by name.
    let dir = alloc::format!("/tmp/.selinux_cls_{}_perms", prefix);
    let nul = alloc::format!("{}\0", dir);
    let _ = vfs_syscalls::mkdir(nul.as_ptr() as *const c_char, 0o755);
    let enumerate = entry.trim_end_matches('/') == "perms";
    for (name, value) in [("add", b"1"), ("find", b"2"), ("list", b"3")] {
        if !enumerate && entry.strip_prefix("perms/") != Some(name) {
            continue;
        }
        let file = alloc::format!("{}/{}\0", dir, name);
        let fd = write_synthetic_dev_file(file.as_bytes(), value)?;
        if !enumerate {
            return Some(fd);
        }
        let _ = vfs_syscalls::close(fd);
    }
    if !enumerate {
        return None;
    }
    let fd = vfs_syscalls::open(nul.as_ptr() as *const c_char, libc::O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    record_fd_path(fd, &dir);
    Some(fd)
}

fn try_open_synthetic_proc(path: &str) -> Option<i32> {
    #[cfg(target_board = "sdm660_jason")]
    if let Some(class) = path.strip_prefix("/sys/fs/selinux/class/") {
        return open_selinux_class(class);
    }
    match path {
        "/proc/self/maps" | "/proc/1/maps" => {
            #[cfg(paging)]
            let maps = crate::scheduler::current_thread()
                .process()
                .map(|p| p.address_space().format_proc_maps())
                .unwrap_or_default();
            #[cfg(not(paging))]
            let maps = alloc::string::String::new();
            write_synthetic_dev_file(b"/tmp/.proc_maps\0", maps.as_bytes())
        }
        "/proc/cpuinfo" => {
            let info = b"processor\t: 0\nFeatures\t: fp asimd evtstrm crc32\nCPU architecture: 8\n\nprocessor\t: 1\nFeatures\t: fp asimd evtstrm crc32\nCPU architecture: 8\n\nprocessor\t: 2\nFeatures\t: fp asimd evtstrm crc32\nCPU architecture: 8\n\nprocessor\t: 3\nFeatures\t: fp asimd evtstrm crc32\nCPU architecture: 8\n\nprocessor\t: 4\nFeatures\t: fp asimd evtstrm crc32\nCPU architecture: 8\n\nprocessor\t: 5\nFeatures\t: fp asimd evtstrm crc32\nCPU architecture: 8\n\nprocessor\t: 6\nFeatures\t: fp asimd evtstrm crc32\nCPU architecture: 8\n\nprocessor\t: 7\nFeatures\t: fp asimd evtstrm crc32\nCPU architecture: 8\n\n";
            write_synthetic_dev_file(b"/tmp/.proc_cpuinfo\0", info)
        }
        "/proc/meminfo" => {
            #[cfg(paging)]
            let (total_kb, free_kb, peak_mb) = {
                if let Some(st) =
                    crate::mm::paging::first_fit::FirstFitFrameAllocator::instance().frame_stats()
                {
                    (
                        (st.total as u64) * 4,
                        (st.free as u64) * 4,
                        (st.peak_allocated as u64) * 4 / 1024,
                    )
                } else {
                    (
                        (crate::boards::PHYS_DRAM_SIZE as u64) / 1024,
                        (crate::boards::PHYS_DRAM_SIZE as u64) / 2048,
                        0,
                    )
                }
            };
            #[cfg(not(paging))]
            let (total_kb, free_kb, peak_mb) = (
                (crate::boards::PHYS_DRAM_SIZE as u64) / 1024,
                (crate::boards::PHYS_DRAM_SIZE as u64) / 2048,
                0u64,
            );
            static MEMINFO_LOG_COUNT: core::sync::atomic::AtomicU32 =
                core::sync::atomic::AtomicU32::new(0);
            let n = MEMINFO_LOG_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if n < 5 || n % 25 == 0 {
                log::info!(
                    "[mem-prof] /proc/meminfo #{}: total={} MiB free={} MiB peak_used={} MiB",
                    n,
                    total_kb / 1024,
                    free_kb / 1024,
                    peak_mb
                );
            }
            let text = alloc::format!(
                "MemTotal:       {:>8} kB\nMemFree:        {:>8} kB\nMemAvailable:   {:>8} kB\nBuffers:           32768 kB\nCached:           131072 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n",
                total_kb, free_kb, free_kb
            );
            write_synthetic_dev_file(b"/tmp/.proc_meminfo\0", text.as_bytes())
        }
        "/proc/version" => {
            let info = b"Linux version 6.12.0-blueos (rust@blueos) (Vivo BlueOS Rust Kernel, aarch64) #1 SMP PREEMPT Mon Dec 21 2026\n";
            write_synthetic_dev_file(b"/tmp/.proc_version\0", info)
        }
        "/proc/net/psched" => {
            // t2ns=1000, ns2t=64, clock_res=1_000_000, ticks_per_sec=1_000_000_000 (TcUtils kTickInUsec=15.625)
            write_synthetic_dev_file(
                b"/tmp/.proc_net_psched\0",
                b"000003e8 00000040 000f4240 3b9aca00\n",
            )
        }
        "/sys/fs/selinux/enforce" => {
            write_synthetic_dev_file(b"/tmp/.selinux_enforce\0", b"0")
        }
        "/sys/fs/selinux/status" => {
            let mut page = [0u8; 4096];
            page[0..4].copy_from_slice(&1u32.to_le_bytes()); // SELINUX_KERNEL_STATUS_VERSION = 1, enforcing = 0
            write_synthetic_dev_file(b"/tmp/.selinux_status\0", &page)
        }
        "/sys/fs/selinux/mls" => write_synthetic_dev_file(b"/tmp/.selinux_mls\0", b"1"),
        "/sys/fs/selinux/deny_unknown" => {
            write_synthetic_dev_file(b"/tmp/.selinux_deny_unk\0", b"0")
        }
        "/sys/fs/selinux/policyvers" => {
            write_synthetic_dev_file(b"/tmp/.selinux_policyvers\0", b"33")
        }
        "/sys/fs/selinux/checkreqprot" => {
            write_synthetic_dev_file(b"/tmp/.selinux_checkreq\0", b"0")
        }
        "/sys/fs/selinux/access" => {
            let fd = write_synthetic_dev_file(b"/tmp/.selinux_access\0", b"")?;
            record_fd_path(fd, "/sys/fs/selinux/access");
            Some(fd)
        }
        "/sys/fs/selinux/context" => {
            let fd = write_synthetic_dev_file(b"/tmp/.selinux_context\0", b"")?;
            record_fd_path(fd, "/sys/fs/selinux/context");
            Some(fd)
        }
        "/proc/self/mounts" | "/proc/mounts" => {
            let info = b"/dev/vda / ext4 rw,relatime 0 0\n/dev/vda /data ext4 rw,relatime 0 0\ntmpfs /dev tmpfs rw,nosuid 0 0\nproc /proc proc rw 0 0\nsysfs /sys sysfs rw 0 0\nselinuxfs /sys/fs/selinux selinuxfs rw,relatime 0 0\n";
            write_synthetic_dev_file(b"/tmp/.proc_mounts\0", info)
        }
        "/proc/filesystems" => {
            let info = b"nodev\tsysfs\nnodev\tproc\nnodev\ttmpfs\nnodev\tselinuxfs\n\text4\n";
            write_synthetic_dev_file(b"/tmp/.proc_filesystems\0", info)
        }
        "/proc/sys/kernel/random/boot_id" => {
            write_synthetic_dev_file(
                b"/tmp/.proc_boot_id\0",
                b"00000000-0000-4000-8000-000000000001\n",
            )
        }
        "/proc/self/task" => {
            let dir = b"/tmp/.proc_self_task\0";
            let tid1 = b"/tmp/.proc_self_task/1\0";
            let _ = vfs_syscalls::mkdir(dir.as_ptr() as *const c_char, 0o755);
            let _ = vfs_syscalls::mkdir(tid1.as_ptr() as *const c_char, 0o755);
            let fd = vfs_syscalls::open(dir.as_ptr() as *const c_char, libc::O_RDONLY, 0);
            if fd >= 0 {
                Some(fd)
            } else {
                None
            }
        }
        "/proc/self/fd" => {
            let dir = b"/tmp/.proc_self_fd\0";
            let _ = vfs_syscalls::mkdir(dir.as_ptr() as *const c_char, 0o755);
            let fd = vfs_syscalls::open(dir.as_ptr() as *const c_char, libc::O_RDONLY, 0);
            if fd >= 0 {
                Some(fd)
            } else {
                None
            }
        }
        "/proc/self/stat" | "/proc/1/stat" => {
            let info = b"1 (dalvikvm64) R 0 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0 18446744073709551615 0 0 549755813888 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n";
            write_synthetic_dev_file(b"/tmp/.proc_stat\0", info)
        }
        "/proc/self/cmdline" | "/proc/1/cmdline" => {
            write_synthetic_dev_file(b"/tmp/.proc_cmdline\0", b"dalvikvm64\0")
        }
        _ => {
            // Dynamic /proc/<pid>/{stat,status,cmdline,oom_score_adj,comm} and /proc/self/*
            // Required by Android ActivityManagerService.isProcessAliveLocked() & Process.getUidForPid().
            if let Some(rest) = path.strip_prefix("/proc/") {
                if let Some((pid_part, leaf)) = rest.split_once('/') {
                    let (linux_pid, kernel_pid) = if pid_part == "self" || pid_part == "thread-self" {
                        #[cfg(enable_process)]
                        let kp = crate::process::current_process()
                            .map(|p| p.pid().0 as u32)
                            .unwrap_or(1);
                        #[cfg(not(enable_process))]
                        let kp = 1u32;
                        let lp = if kp > 1 { kp - 1 } else { kp };
                        (lp, kp)
                    } else if let Ok(lp) = pid_part.parse::<u32>() {
                        // In BlueOS, user PID 1 is kernel ProcessId 2, so kernel_pid = lp + 1.
                        (lp, lp.saturating_add(1))
                    } else {
                        return None;
                    };
                    match leaf {
                        "attr/current" => {
                            return write_synthetic_dev_file(
                                b"/tmp/.proc_attr_cur\0",
                                b"u:r:zygote:s0\0",
                            );
                        }
                        "stat" => {
                            let info = alloc::format!(
                                "{} (android) S 1 {} {} 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 1048576 256 18446744073709551615 0 0 549755813888 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
                                linux_pid, linux_pid, linux_pid
                            );
                            let dev_path = alloc::format!("/tmp/.proc_stat_{}\0", linux_pid);
                            return write_synthetic_dev_file(dev_path.as_bytes(), info.as_bytes());
                        }
                        "status" => {
                            let c = super::sys_basic::creds_of_pid(kernel_pid);
                            let info = alloc::format!(
                                "Name:\tandroid\nState:\tS (sleeping)\nTgid:\t{}\nPid:\t{}\nPPid:\t1\nThreads:\t1\nUid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\n",
                                linux_pid, linux_pid,
                                c.uid, c.euid, c.suid, c.euid,
                                c.gid, c.egid, c.sgid, c.egid
                            );
                            let dev_path = alloc::format!("/tmp/.proc_status_{}\0", linux_pid);
                            return write_synthetic_dev_file(dev_path.as_bytes(), info.as_bytes());
                        }
                        "cmdline" => {
                            let dev_path = alloc::format!("/tmp/.proc_cmdline_{}\0", linux_pid);
                            return write_synthetic_dev_file(dev_path.as_bytes(), b"android\0");
                        }
                        "comm" => {
                            let dev_path = alloc::format!("/tmp/.proc_comm_{}\0", linux_pid);
                            return write_synthetic_dev_file(dev_path.as_bytes(), b"android\n");
                        }
                        "oom_score_adj" => {
                            let dev_path = alloc::format!("/tmp/.proc_oom_{}\0", linux_pid);
                            return write_synthetic_dev_file(dev_path.as_bytes(), b"0\n");
                        }
                        _ if leaf.starts_with("task/") && leaf.ends_with("/stat") => {
                            let info = alloc::format!(
                                "{} (android) S 1 {} {} 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 1048576 256 18446744073709551615 0 0 549755813888 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
                                linux_pid, linux_pid, linux_pid
                            );
                            let dev_path = alloc::format!("/tmp/.proc_tstat_{}\0", linux_pid);
                            return write_synthetic_dev_file(dev_path.as_bytes(), info.as_bytes());
                        }
                        _ if leaf.starts_with("task/") && leaf.ends_with("/comm") => {
                            let dev_path = alloc::format!("/tmp/.proc_tcomm_{}\0", linux_pid);
                            return write_synthetic_dev_file(dev_path.as_bytes(), b"android\n");
                        }
                        _ => {}
                    }
                }
            }
            None
        }
    }
}

// Linux AArch64 asm-generic struct stat (128 bytes).
#[repr(C)]
#[derive(Default)]
struct LinuxStat {
    st_dev: u64,
    st_ino: u64,
    st_mode: u32,
    st_nlink: u32,
    st_uid: u32,
    st_gid: u32,
    st_rdev: u64,
    __pad1: u64,
    st_size: i64,
    st_blksize: i32,
    __pad2: i32,
    st_blocks: i64,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    __unused: [u32; 2],
}

fn fill_linux_stat_from_blueos(src: &vfs_syscalls::Stat) -> LinuxStat {
    LinuxStat {
        st_dev: if src.st_dev == 0 { 1 } else { src.st_dev as u64 },
        st_ino: src.st_ino as u64,
        st_mode: src.st_mode as u32,
        st_nlink: src.st_nlink as u32,
        st_uid: src.st_uid as u32,
        st_gid: src.st_gid as u32,
        st_rdev: src.st_rdev as u64,
        __pad1: 0,
        st_size: src.st_size as i64,
        st_blksize: src.st_blksize as i32,
        __pad2: 0,
        st_blocks: src.st_blocks as i64,
        st_atime: src.st_atim.tv_sec as i64,
        st_atime_nsec: src.st_atim.tv_nsec as i64,
        st_mtime: src.st_mtim.tv_sec as i64,
        st_mtime_nsec: src.st_mtim.tv_nsec as i64,
        st_ctime: src.st_ctim.tv_sec as i64,
        st_ctime_nsec: src.st_ctim.tv_nsec as i64,
        __unused: [0; 2],
    }
}

fn translate_linux_open_flags(linux_flags: i32) -> c_int {
    let mut out: c_int = 0;
    match linux_flags & 0x3 {
        0 => out |= libc::O_RDONLY,
        1 => out |= libc::O_WRONLY,
        2 => out |= libc::O_RDWR,
        _ => {}
    }
    // Linux AArch64 O_* constants:
    if (linux_flags & 0o100) != 0 {
        out |= libc::O_CREAT;
    }
    if (linux_flags & 0o200) != 0 {
        out |= libc::O_EXCL;
    }
    if (linux_flags & 0o1000) != 0 {
        out |= libc::O_TRUNC;
    }
    if (linux_flags & 0o2000) != 0 {
        out |= libc::O_APPEND;
    }
    if (linux_flags & 0o4000) != 0 {
        out |= libc::O_NONBLOCK;
    }
    out
}

// Bionic probes the property area with stat before opening it. Keep access,
// stat and open consistent even when the Android partitions are read-only.
#[cfg(target_board = "sdm660_jason")]
fn android_backing_file(path: &str) -> Option<&'static CStr> {
    match path {
        "/vendor/lib64/hw/hwcomposer.blueos.so"
        | "/system/lib64/hw/hwcomposer.blueos.so"
        | "/odm/lib64/hw/hwcomposer.blueos.so"
        | "/vendor/lib64/hw/hwcomposer.default.so"
        | "/system/lib64/hw/hwcomposer.default.so"
        | "/vendor/lib64/hw/hwcomposer.pastel.so" => Some(c"/tmp/hwcomposer.blueos.so"),
        "/vendor/lib64/hw/vulkan.pastel.so"
        | "/system/lib64/hw/vulkan.pastel.so" => Some(c"/tmp/vulkan.pastel.so"),
        "/dev/__properties__" | "/dev/__properties__/properties_serial" => {
            Some(c"/tmp/android_properties.bin")
        }
        _ if path.strip_prefix("/dev/__properties__/u:object_r:")
            .is_some_and(|name| !name.is_empty() && !name.contains('/')) => {
            Some(c"/tmp/android_properties.bin")
        }
        _ => None,
    }
}

#[cfg(not(target_board = "sdm660_jason"))]
fn android_backing_file(path: &str) -> Option<&'static CStr> {
    (path == "/dev/__properties__").then_some(c"/system/etc/android_properties.bin")
}

pub mod sys_openat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            dirfd,
            i32,
            pathname,
            *const c_char,
            flags,
            i32,
            mode,
            mode_t
        );
        if pathname.is_null() {
            return LINUX_EFAULT as usize;
        }
        let path_str = match unsafe { CStr::from_ptr(pathname).to_str() } {
            Ok(s) => s,
            Err(_) => return LINUX_EINVAL as usize,
        };
        if path_str == "/proc/self/exe" {
            let exe = super::super::sys_android::get_current_exe_path();
            let nul = alloc::format!("{}\0", exe);
            let fd = vfs_syscalls::open(nul.as_ptr() as *const c_char, libc::O_RDONLY, 0);
            if fd >= 0 {
                record_fd_path(fd, &exe);
            }
            return fd as usize;
        }
        if path_str == "/dev/ashmem" {
            static ASHMEM_SEQ: core::sync::atomic::AtomicUsize =
                core::sync::atomic::AtomicUsize::new(1);
            let id = ASHMEM_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            let name = alloc::format!("/tmp/.ashmem_{}", id);
            let name_nul = alloc::format!("{}\0", name);
            let fd = vfs_syscalls::open(
                name_nul.as_ptr() as *const c_char,
                libc::O_CREAT | libc::O_RDWR,
                0o666,
            );
            if fd < 0 {
                return fd as usize;
            }
            record_fd_path(fd, &name);
            return fd as usize;
        }
        if let Some(real) = android_backing_file(path_str) {
            let fd = vfs_syscalls::open(real.as_ptr() as *const c_char, libc::O_RDONLY, 0);
            if fd < 0 {
                return fd as usize;
            }
            record_fd_path(fd, path_str);
            return fd as usize;
        }
        if let Some(fd) = try_open_synthetic_proc(path_str) {
            return fd as usize;
        }
        let bk_flags = translate_linux_open_flags(flags);
        let fd = if dirfd != AT_FDCWD && !path_str.starts_with('/') {
            if let Some(full) = resolve_dirfd_path(dirfd, path_str) {
                let nul = alloc::format!("{}\0", full);
                let fd = vfs_syscalls::open(nul.as_ptr() as *const c_char, bk_flags, mode);
                if fd >= 0 {
                    record_fd_path(fd, &full);
                }
                return fd as usize;
            }
            return LINUX_ENOENT as usize;
        } else {
            vfs_syscalls::open(pathname, bk_flags, mode)
        };
        if path_str.contains("ld.config") || path_str.contains("framework-res__jason") || path_str.contains("idmap") {
            log::info!("linux_abi: openat({}, flags={:#x}) -> fd={}", path_str, flags, fd);
        }
        if fd < 0 {
            // VFS already returns a negative errno. File.createNewFile() relies on
            // EEXIST for O_EXCL to distinguish an existing file from an I/O error.
            if fd == -libc::EEXIST && (bk_flags & libc::O_EXCL) != 0 {
                log::debug!("linux_abi: exclusive create found existing file");
            } else if path_str.contains("public.libraries")
                || path_str.ends_with(".jar")
                || path_str.contains("libadbconnection")
                || path_str.contains("libjavacore")
                || path_str.contains("libopenjdk")
            {
                log::info!("linux_abi: open failed: {} errno={}", path_str, fd);
            }
            return fd as usize;
        }
        record_fd_path(fd, path_str);
        fd as usize
    }
}

#[inline]
fn is_readonly_android_path(p: &str) -> bool {
    p.starts_with("/apex/")
        || p.starts_with("/system/")
        || p.starts_with("/system_ro/")
        || p.starts_with("/vendor/")
        || p.starts_with("/product/")
        || p.starts_with("/system_ext/")
}

pub mod sys_faccessat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, dirfd, i32, pathname, *const c_char, mode, i32);
        if pathname.is_null() {
            return LINUX_EFAULT as usize;
        }
        let path_str = match unsafe { CStr::from_ptr(pathname).to_str() } {
            Ok(s) => s,
            Err(_) => return LINUX_EINVAL as usize,
        };
        if (mode & 2) != 0 && is_readonly_android_path(path_str) {
            // W_OK on read-only system/apex partitions must return EACCES so Android 15 ART
            // does not reject APKs with "Writable dex file ... is not allowed".
            return (-13isize) as usize; // EACCES
        }
        if path_str == "/proc/self/exe" || path_str == "/init" || path_str == "/dev/ashmem" {
            return 0;
        }
        if let Some(real) = android_backing_file(path_str) {
            let mut bk_stat = unsafe { core::mem::zeroed::<vfs_syscalls::Stat>() };
            if vfs_syscalls::stat(real.as_ptr() as *const c_char, &mut bk_stat) < 0 {
                return LINUX_ENOENT as usize;
            }
            return 0;
        }
        if dirfd != AT_FDCWD && !path_str.starts_with('/') {
            return LINUX_ENOENT as usize;
        }
        let mut bk_stat = unsafe { core::mem::zeroed::<vfs_syscalls::Stat>() };
        if vfs_syscalls::stat(pathname, &mut bk_stat) < 0 {
            log::debug!("linux_abi: faccessat missing: {}", path_str);
            return LINUX_ENOENT as usize;
        }
        0
    }
}

pub mod sys_fstat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, statbuf, *mut LinuxStat);
        if statbuf.is_null() {
            return LINUX_EFAULT as usize;
        }
        if super::super::sys_unix_sock::is_unix_fd(fd) {
            let mut linux_stat = unsafe { core::mem::zeroed::<LinuxStat>() };
            linux_stat.st_mode = 0o010666; // S_IFIFO | 0666 (pipe / unix stream)
            linux_stat.st_nlink = 1;
            linux_stat.st_blksize = 4096;
            unsafe {
                core::ptr::write(statbuf, linux_stat);
            }
            return 0;
        }
        let mut bk_stat = unsafe { core::mem::zeroed::<vfs_syscalls::Stat>() };
        if vfs_syscalls::fstat(fd, &mut bk_stat) < 0 {
            return LINUX_EBADF as usize;
        }
        let mut linux_stat = fill_linux_stat_from_blueos(&bk_stat);
        if let Some(p) = lookup_fd_path(fd) {
            if p.starts_with("/dev/.memfd_") || p.starts_with("/tmp/.memfd_") || p.starts_with("/tmp/.ashmem_") {
                if let Some(sz) = crate::syscall_handlers::linux_abi::sys_memfd::sys_memfd_create::get_memfd_size(&p) {
                    linux_stat.st_size = sz as i64;
                }
            }
            if p.starts_with("/tmp/.ashmem_") {
                linux_stat.st_mode = 0o020666; // S_IFCHR | 0666 for AOSP ashmem_validate_stat
                linux_stat.st_rdev = (10 << 8) | 55;
            }
            if is_readonly_android_path(&p) {
                linux_stat.st_mode &= !0o222;
            }
            if let Some((uid, gid)) = lookup_path_owner(&p) {
                linux_stat.st_uid = uid;
                linux_stat.st_gid = gid;
            }
            if p.contains("ld.config") {
                log::info!(
                    "linux_abi: fstat({}) -> size={} mode={:#o} uid={}",
                    p,
                    linux_stat.st_size,
                    linux_stat.st_mode,
                    linux_stat.st_uid
                );
            }
        }
        unsafe {
            core::ptr::write(statbuf, linux_stat);
        }
        0
    }
}

fn copy_xattr_out(data: &[u8], value: *mut u8, size: usize) -> usize {
    if size == 0 {
        return data.len();
    }
    if value.is_null() {
        return LINUX_EFAULT as usize;
    }
    if size < data.len() {
        return (-34isize) as usize; // ERANGE
    }
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr(), value, data.len());
    }
    data.len()
}

fn default_selinux_label(path_str: &str) -> Option<&'static [u8]> {
    if path_str == "/apex/com.android.tethering/bin/for-system" {
        Some(b"u:object_r:system_file:s0\0")
    } else if path_str == "/apex/com.android.tethering/bin/for-system/clatd" {
        Some(b"u:object_r:clatd_exec:s0\0")
    } else if path_str == "/sys/fs/bpf" {
        Some(b"u:object_r:fs_bpf:s0\0")
    } else if path_str == "/sys/fs/bpf/net_shared"
        || path_str.starts_with("/sys/fs/bpf/net_shared/")
    {
        Some(b"u:object_r:fs_bpf_net_shared:s0\0")
    } else if path_str.starts_with("/data/data/")
        || path_str.starts_with("/data/user/")
        || path_str.starts_with("/data/user_de/")
    {
        Some(b"u:object_r:app_data_file:s0\0")
    } else if path_str == "/data" || path_str.starts_with("/data/") {
        Some(b"u:object_r:system_data_file:s0\0")
    } else {
        None
    }
}

fn store_xattr(path_str: &str, attr_str: &str, value: *const u8, size: usize) -> usize {
    if size > 512 || (size > 0 && value.is_null()) {
        return LINUX_EFAULT as usize;
    }
    let mut val = Vec::with_capacity(size);
    if size > 0 {
        val.resize(size, 0);
        unsafe {
            core::ptr::copy_nonoverlapping(value, val.as_mut_ptr(), size);
        }
    }
    XATTRS
        .irqsave_lock()
        .insert((String::from(path_str), String::from(attr_str)), val);
    0
}

fn fetch_xattr(path_str: &str, attr_str: &str, value: *mut u8, size: usize) -> usize {
    const LINUX_ENODATA: isize = -61;
    if let Some(stored) = XATTRS
        .irqsave_lock()
        .get(&(String::from(path_str), String::from(attr_str)))
        .cloned()
    {
        return copy_xattr_out(&stored, value, size);
    }
    if attr_str == "security.selinux" {
        if let Some(label) = default_selinux_label(path_str) {
            return copy_xattr_out(label, value, size);
        }
    }
    LINUX_ENODATA as usize
}

pub mod sys_lsetxattr {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            pathname,
            *const c_char,
            name,
            *const c_char,
            value,
            *const u8,
            size,
            usize
        );
        if pathname.is_null() || name.is_null() {
            return LINUX_EFAULT as usize;
        }
        let Ok(path_str) = (unsafe { CStr::from_ptr(pathname) }).to_str() else {
            return 0;
        };
        let Ok(attr_str) = (unsafe { CStr::from_ptr(name) }).to_str() else {
            return 0;
        };
        store_xattr(path_str, attr_str, value, size)
    }
}

pub mod sys_fsetxattr {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            fd,
            i32,
            name,
            *const c_char,
            value,
            *const u8,
            size,
            usize
        );
        if name.is_null() {
            return LINUX_EFAULT as usize;
        }
        let Some(path_str) = lookup_fd_path(fd) else {
            return 0;
        };
        let Ok(attr_str) = (unsafe { CStr::from_ptr(name) }).to_str() else {
            return 0;
        };
        store_xattr(&path_str, attr_str, value, size)
    }
}

pub mod sys_fgetxattr {
    use super::*;

    const LINUX_ENODATA: isize = -61;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            fd,
            i32,
            name,
            *const c_char,
            value,
            *mut u8,
            size,
            usize
        );
        if name.is_null() {
            return LINUX_EFAULT as usize;
        }
        let Some(path_str) = lookup_fd_path(fd) else {
            return LINUX_ENODATA as usize;
        };
        let Ok(attr_str) = (unsafe { CStr::from_ptr(name) }).to_str() else {
            return LINUX_ENODATA as usize;
        };
        fetch_xattr(&path_str, attr_str, value, size)
    }
}

pub mod sys_lgetxattr {
    use super::*;

    const LINUX_ENODATA: isize = -61;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            pathname,
            *const c_char,
            name,
            *const c_char,
            value,
            *mut u8,
            size,
            usize
        );
        if pathname.is_null() || name.is_null() {
            return LINUX_EFAULT as usize;
        }
        let Ok(path_str) = (unsafe { CStr::from_ptr(pathname) }).to_str() else {
            return LINUX_ENODATA as usize;
        };
        let Ok(attr_str) = (unsafe { CStr::from_ptr(name) }).to_str() else {
            return LINUX_ENODATA as usize;
        };
        fetch_xattr(path_str, attr_str, value, size)
    }
}

#[cfg(android_compat)]
pub mod sys_bpf {
    use super::*;

    const BPF_MAP_LOOKUP_ELEM: usize = 1;
    const BPF_MAP_UPDATE_ELEM: usize = 2;
    const BPF_MAP_DELETE_ELEM: usize = 3;
    const BPF_MAP_GET_NEXT_KEY: usize = 4;
    const BPF_OBJ_GET: usize = 7;
    const BPF_OBJ_GET_INFO_BY_FD: usize = 15;

    const BPF_NOEXIST: u64 = 1;
    const BPF_EXIST: u64 = 2;

    const BPF_MAP_TYPE_HASH: u32 = 1;
    const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;

    const LINUX_ENOENT: isize = -2;
    const LINUX_EBADF: isize = -9;
    const LINUX_EFAULT: isize = -14;
    const LINUX_EEXIST: isize = -17;
    const LINUX_EINVAL: isize = -22;
    const LINUX_ENOSYS: isize = -38;

    #[derive(Clone)]
    enum BpfObject {
        Map {
            id: u32,
            name: String,
            map_type: u32,
            key_size: u32,
            value_size: u32,
            max_entries: u32,
            entries: BTreeMap<Vec<u8>, Vec<u8>>,
        },
        Prog {
            id: u32,
            name: String,
            prog_type: u32,
        },
    }

    struct BpfState {
        next_id: u32,
        objects: BTreeMap<String, BpfObject>,
        fds: BTreeMap<(u32, i32), String>,
    }

    impl BpfState {
        const fn new() -> Self {
            Self {
                next_id: 1,
                objects: BTreeMap::new(),
                fds: BTreeMap::new(),
            }
        }
    }

    static BPF_STATE: SpinLock<BpfState> = SpinLock::new(BpfState::new());

    fn is_supported_bpf_path(path: &str) -> bool {
        if path.starts_with("/sys/fs/bpf/memevents/") || path == "/sys/fs/bpf/memevents" {
            return false;
        }
        path.starts_with("/sys/fs/bpf/net_shared/")
            || path.starts_with("/sys/fs/bpf/netd_shared/")
            || path.starts_with("/sys/fs/bpf/net_private/")
            || path.starts_with("/sys/fs/bpf/tethering/")
    }

    fn map_spec_for_path(path: &str) -> (u32, u32, u32, u32) {
        // (map_type, key_size, value_size, max_entries) verified against LineageOS 22.2 (Android 15)
        // Connectivity bpf/progs/{netd,clatd,dscpPolicy,offload,test}.{c,h}
        const ARRAY: u32 = 2;
        const PERCPU_ARRAY: u32 = 6;
        const DEVMAP_HASH: u32 = 25;
        const RINGBUF: u32 = 27;
        let base = path.rsplit('/').next().unwrap_or(path);
        match base {
            // /sys/fs/bpf/netd_shared/
            "map_netd_configuration_map" => (ARRAY, 4, 4, 2),
            "map_netd_uid_owner_map" => (BPF_MAP_TYPE_HASH, 4, 8, 20000),
            "map_netd_uid_permission_map" => (BPF_MAP_TYPE_HASH, 4, 1, 20000),
            "map_netd_cookie_tag_map" => (BPF_MAP_TYPE_HASH, 8, 8, 10000),
            "map_netd_uid_counterset_map" => (BPF_MAP_TYPE_HASH, 4, 1, 20000),
            "map_netd_app_uid_stats_map" => (BPF_MAP_TYPE_HASH, 4, 32, 10000),
            "map_netd_stats_map_A" | "map_netd_stats_map_B" => (BPF_MAP_TYPE_HASH, 16, 32, 5000),
            "map_netd_iface_stats_map" => (BPF_MAP_TYPE_HASH, 4, 32, 1000),
            "map_netd_iface_index_name_map" => (BPF_MAP_TYPE_HASH, 4, 16, 1000),
            "map_netd_data_saver_enabled_map" => (ARRAY, 4, 1, 1),
            "map_netd_ingress_discard_map" => (BPF_MAP_TYPE_HASH, 16, 8, 100),
            "map_netd_blocked_ports_map" => (ARRAY, 4, 8, 1024),
            "map_netd_packet_trace_enabled_map" => (ARRAY, 4, 1, 1),
            "map_netd_packet_trace_ringbuf" => (RINGBUF, 0, 0, 32768),
            "map_netd_lock_array_test_map" => (ARRAY, 4, 1, 1),
            "map_netd_lock_hash_test_map" => (BPF_MAP_TYPE_HASH, 4, 1, 1),
            // /sys/fs/bpf/net_shared/
            "map_clatd_clat_egress4_map" => (BPF_MAP_TYPE_HASH, 8, 56, 16),
            "map_clatd_clat_ingress6_map" => (BPF_MAP_TYPE_HASH, 36, 24, 16),
            "map_dscpPolicy_ipv4_dscp_policies_map"
            | "map_dscpPolicy_ipv6_dscp_policies_map" => (ARRAY, 4, 48, 16),
            "map_dscpPolicy_socket_policy_cache_map" => (PERCPU_ARRAY, 4, 44, 32),
            // /sys/fs/bpf/tethering/
            "map_offload_tether_error_map" => (ARRAY, 4, 4, 26),
            "map_offload_tether_stats_map" => (BPF_MAP_TYPE_HASH, 4, 48, 16),
            "map_offload_tether_limit_map" => (BPF_MAP_TYPE_HASH, 4, 8, 16),
            "map_offload_tether_downstream6_map" => (BPF_MAP_TYPE_HASH, 28, 20, 64),
            "map_offload_tether_downstream64_map" => (BPF_MAP_TYPE_HASH, 48, 40, 1024),
            "map_offload_tether_upstream6_map" => (BPF_MAP_TYPE_HASH, 24, 20, 64),
            "map_offload_tether_downstream4_map"
            | "map_offload_tether_upstream4_map" => (BPF_MAP_TYPE_HASH, 24, 64, 1024),
            "map_offload_tether_dev_map" => (DEVMAP_HASH, 4, 4, 64),
            // test maps
            "map_test_tether_downstream6_map"
            | "map_test_tether2_downstream6_map"
            | "map_test_tether3_downstream6_map" => (BPF_MAP_TYPE_HASH, 28, 20, 16),
            "map_test_bitmap" => (ARRAY, 4, 8, 2),
            _ => {
                log::warn!("[bpf] unknown map spec for {} -> default HASH 4/4/64", path);
                (BPF_MAP_TYPE_HASH, 4, 4, 64)
            }
        }
    }

    fn short_obj_name(path: &str) -> String {
        let base = path.rsplit('/').next().unwrap_or(path);
        String::from(&base[..base.len().min(15)])
    }

    pub fn on_fd_closed(fd: i32) {
        let pid = current_fs_pid();
        BPF_STATE.irqsave_lock().fds.remove(&(pid, fd));
    }

    unsafe fn read_u32_at(ptr: *const u8, off: usize) -> u32 {
        unsafe { core::ptr::read_unaligned(ptr.add(off) as *const u32) }
    }

    unsafe fn read_u64_at(ptr: *const u8, off: usize) -> u64 {
        unsafe { core::ptr::read_unaligned(ptr.add(off) as *const u64) }
    }

    unsafe fn write_u32_at(ptr: *mut u8, off: usize, val: u32) {
        unsafe { core::ptr::write_unaligned(ptr.add(off) as *mut u32, val) };
    }

    fn read_user_key(key_ptr: u64, key_size: u32) -> Result<Vec<u8>, isize> {
        if key_ptr == 0 {
            return Err(LINUX_EFAULT);
        }
        if key_size == 0 || key_size > 256 {
            return Err(LINUX_EINVAL);
        }
        let mut key = Vec::new();
        key.resize(key_size as usize, 0);
        unsafe {
            core::ptr::copy_nonoverlapping(key_ptr as *const u8, key.as_mut_ptr(), key.len());
        }
        Ok(key)
    }

    fn read_user_val(val_ptr: u64, val_size: u32) -> Result<Vec<u8>, isize> {
        if val_ptr == 0 {
            return Err(LINUX_EFAULT);
        }
        if val_size == 0 || val_size > 512 {
            return Err(LINUX_EINVAL);
        }
        let mut val = Vec::new();
        val.resize(val_size as usize, 0);
        unsafe {
            core::ptr::copy_nonoverlapping(val_ptr as *const u8, val.as_mut_ptr(), val.len());
        }
        Ok(val)
    }

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        let cmd = ctx.args[0];
        let attr_ptr = ctx.args[1] as *const u8;
        let attr_size = ctx.args[2];
        if attr_ptr.is_null() || attr_size < 4 {
            return LINUX_EINVAL as usize;
        }
        let pid = current_fs_pid();
        match cmd {
            BPF_OBJ_GET => {
                if attr_size < 8 {
                    return LINUX_EINVAL as usize;
                }
                let path_ptr = unsafe { read_u64_at(attr_ptr, 0) } as *const c_char;
                if path_ptr.is_null() {
                    return LINUX_EFAULT as usize;
                }
                let Ok(path_str) = (unsafe { CStr::from_ptr(path_ptr) }).to_str() else {
                    return LINUX_EINVAL as usize;
                };
                if !is_supported_bpf_path(path_str) {
                    log::info!("[bpf] OBJ_GET {} -> -ENOSYS", path_str);
                    return LINUX_ENOSYS as usize;
                }
                let fd = vfs_syscalls::open(b"/dev/null\0".as_ptr() as *const c_char, libc::O_RDWR, 0);
                if fd < 0 {
                    return fd as usize;
                }
                let mut state = BPF_STATE.irqsave_lock();
                if !state.objects.contains_key(path_str) {
                    let id = state.next_id;
                    state.next_id = state.next_id.wrapping_add(1).max(1);
                    let short = short_obj_name(path_str);
                    let obj = if path_str.rsplit('/').next().unwrap_or("").starts_with("prog_") {
                        BpfObject::Prog {
                            id,
                            name: short,
                            prog_type: BPF_PROG_TYPE_SCHED_CLS,
                        }
                    } else {
                        let (map_type, key_size, value_size, max_entries) =
                            map_spec_for_path(path_str);
                        BpfObject::Map {
                            id,
                            name: short,
                            map_type,
                            key_size,
                            value_size,
                            max_entries,
                            entries: BTreeMap::new(),
                        }
                    };
                    state.objects.insert(String::from(path_str), obj);
                }
                state.fds.insert((pid, fd), String::from(path_str));
                drop(state);
                log::info!("[bpf] OBJ_GET {} -> fd={}", path_str, fd);
                fd as usize
            }
            BPF_OBJ_GET_INFO_BY_FD => {
                if attr_size < 16 {
                    return LINUX_EINVAL as usize;
                }
                let bpf_fd = unsafe { read_u32_at(attr_ptr, 0) } as i32;
                let info_len = unsafe { read_u32_at(attr_ptr, 4) } as usize;
                let info_ptr = unsafe { read_u64_at(attr_ptr, 8) } as *mut u8;
                if info_ptr.is_null() {
                    return LINUX_EFAULT as usize;
                }
                let state = BPF_STATE.irqsave_lock();
                let Some(path) = state.fds.get(&(pid, bpf_fd)) else {
                    return LINUX_EBADF as usize;
                };
                let Some(obj) = state.objects.get(path) else {
                    return LINUX_EBADF as usize;
                };
                unsafe {
                    core::ptr::write_bytes(info_ptr, 0, info_len);
                }
                match obj {
                    BpfObject::Map {
                        id,
                        name,
                        map_type,
                        key_size,
                        value_size,
                        max_entries,
                        ..
                    } => {
                        log::info!(
                            "[bpf] INFO fd={} {} type={} k={} v={} max={} info_len={}",
                            bpf_fd,
                            path,
                            map_type,
                            key_size,
                            value_size,
                            max_entries,
                            info_len
                        );
                        unsafe {
                            if info_len >= 4 {
                                write_u32_at(info_ptr, 0, *map_type);
                            }
                            if info_len >= 8 {
                                write_u32_at(info_ptr, 4, *id);
                            }
                            if info_len >= 12 {
                                write_u32_at(info_ptr, 8, *key_size);
                            }
                            if info_len >= 16 {
                                write_u32_at(info_ptr, 12, *value_size);
                            }
                            if info_len >= 20 {
                                write_u32_at(info_ptr, 16, *max_entries);
                            }
                            if info_len >= 24 + 16 {
                                let bytes = name.as_bytes();
                                let n = bytes.len().min(15);
                                core::ptr::copy_nonoverlapping(bytes.as_ptr(), info_ptr.add(24), n);
                            }
                        }
                        0
                    }
                    BpfObject::Prog { id, prog_type, .. } => {
                        unsafe {
                            if info_len >= 4 {
                                write_u32_at(info_ptr, 0, *prog_type);
                            }
                            if info_len >= 8 {
                                write_u32_at(info_ptr, 4, *id);
                            }
                        }
                        0
                    }
                }
            }
            BPF_MAP_LOOKUP_ELEM => {
                if attr_size < 24 {
                    return LINUX_EINVAL as usize;
                }
                let map_fd = unsafe { read_u32_at(attr_ptr, 0) } as i32;
                let key_ptr = unsafe { read_u64_at(attr_ptr, 8) };
                let val_ptr = unsafe { read_u64_at(attr_ptr, 16) };
                let state = BPF_STATE.irqsave_lock();
                let Some(path) = state.fds.get(&(pid, map_fd)) else {
                    return LINUX_EBADF as usize;
                };
                let Some(BpfObject::Map {
                    map_type,
                    key_size,
                    value_size,
                    max_entries,
                    entries,
                    ..
                }) = state.objects.get(path)
                else {
                    return LINUX_EINVAL as usize;
                };
                let key = match read_user_key(key_ptr, *key_size) {
                    Ok(k) => k,
                    Err(e) => return e as usize,
                };
                if val_ptr == 0 {
                    return LINUX_EFAULT as usize;
                }
                if *map_type == 2 {
                    // BPF_MAP_TYPE_ARRAY: indices 0..max_entries always exist, zero-initialized.
                    let idx = u32::from_le_bytes(key[..4].try_into().unwrap_or([0; 4]));
                    if idx >= *max_entries {
                        return LINUX_ENOENT as usize;
                    }
                    if let Some(val) = entries.get(&key) {
                        let n = val.len().min(*value_size as usize);
                        unsafe {
                            core::ptr::copy_nonoverlapping(val.as_ptr(), val_ptr as *mut u8, n);
                        }
                    } else {
                        unsafe {
                            core::ptr::write_bytes(val_ptr as *mut u8, 0, *value_size as usize);
                        }
                    }
                    return 0;
                }
                let Some(val) = entries.get(&key) else {
                    return LINUX_ENOENT as usize;
                };
                let n = val.len().min(*value_size as usize);
                unsafe {
                    core::ptr::copy_nonoverlapping(val.as_ptr(), val_ptr as *mut u8, n);
                }
                0
            }
            BPF_MAP_UPDATE_ELEM => {
                if attr_size < 32 {
                    return LINUX_EINVAL as usize;
                }
                let map_fd = unsafe { read_u32_at(attr_ptr, 0) } as i32;
                let key_ptr = unsafe { read_u64_at(attr_ptr, 8) };
                let val_ptr = unsafe { read_u64_at(attr_ptr, 16) };
                let flags = unsafe { read_u64_at(attr_ptr, 24) };
                let mut state = BPF_STATE.irqsave_lock();
                let Some(path) = state.fds.get(&(pid, map_fd)).cloned() else {
                    return LINUX_EBADF as usize;
                };
                let Some(BpfObject::Map {
                    map_type,
                    key_size,
                    value_size,
                    max_entries,
                    entries,
                    ..
                }) = state.objects.get_mut(&path)
                else {
                    return LINUX_EINVAL as usize;
                };
                let key = match read_user_key(key_ptr, *key_size) {
                    Ok(k) => k,
                    Err(e) => return e as usize,
                };
                let val = match read_user_val(val_ptr, *value_size) {
                    Ok(v) => v,
                    Err(e) => return e as usize,
                };
                if *map_type == 2 {
                    let idx = u32::from_le_bytes(key[..4].try_into().unwrap_or([0; 4]));
                    if idx >= *max_entries {
                        return (-7isize) as usize; // E2BIG
                    }
                    if (flags & BPF_NOEXIST) != 0 {
                        return LINUX_EEXIST as usize;
                    }
                    entries.insert(key, val);
                    return 0;
                }
                let exists = entries.contains_key(&key);
                if (flags & BPF_NOEXIST) != 0 && exists {
                    return LINUX_EEXIST as usize;
                }
                if (flags & BPF_EXIST) != 0 && !exists {
                    return LINUX_ENOENT as usize;
                }
                if !exists && entries.len() >= *max_entries as usize {
                    return (-7isize) as usize; // E2BIG
                }
                entries.insert(key, val);
                0
            }
            BPF_MAP_DELETE_ELEM => {
                if attr_size < 16 {
                    return LINUX_EINVAL as usize;
                }
                let map_fd = unsafe { read_u32_at(attr_ptr, 0) } as i32;
                let key_ptr = unsafe { read_u64_at(attr_ptr, 8) };
                let mut state = BPF_STATE.irqsave_lock();
                let Some(path) = state.fds.get(&(pid, map_fd)).cloned() else {
                    return LINUX_EBADF as usize;
                };
                let Some(BpfObject::Map {
                    map_type,
                    key_size,
                    entries,
                    ..
                }) = state.objects.get_mut(&path)
                else {
                    return LINUX_EINVAL as usize;
                };
                if *map_type == 2 {
                    return LINUX_EINVAL as usize;
                }
                let key = match read_user_key(key_ptr, *key_size) {
                    Ok(k) => k,
                    Err(e) => return e as usize,
                };
                if entries.remove(&key).is_none() {
                    return LINUX_ENOENT as usize;
                }
                0
            }
            BPF_MAP_GET_NEXT_KEY => {
                if attr_size < 24 {
                    return LINUX_EINVAL as usize;
                }
                let map_fd = unsafe { read_u32_at(attr_ptr, 0) } as i32;
                let key_ptr = unsafe { read_u64_at(attr_ptr, 8) };
                let next_key_ptr = unsafe { read_u64_at(attr_ptr, 16) };
                if next_key_ptr == 0 {
                    return LINUX_EFAULT as usize;
                }
                let state = BPF_STATE.irqsave_lock();
                let Some(path) = state.fds.get(&(pid, map_fd)) else {
                    return LINUX_EBADF as usize;
                };
                let Some(BpfObject::Map {
                    map_type,
                    key_size,
                    max_entries,
                    entries,
                    ..
                }) = state.objects.get(path)
                else {
                    return LINUX_EINVAL as usize;
                };
                if *map_type == 2 && *key_size == 4 {
                    let next_idx = if key_ptr == 0 {
                        0u32
                    } else {
                        let key = match read_user_key(key_ptr, *key_size) {
                            Ok(k) => k,
                            Err(e) => return e as usize,
                        };
                        let idx = u32::from_le_bytes(key[..4].try_into().unwrap_or([0; 4]));
                        if idx >= *max_entries {
                            0
                        } else {
                            idx + 1
                        }
                    };
                    if next_idx >= *max_entries {
                        return LINUX_ENOENT as usize;
                    }
                    let b = next_idx.to_le_bytes();
                    unsafe {
                        core::ptr::copy_nonoverlapping(b.as_ptr(), next_key_ptr as *mut u8, 4);
                    }
                    return 0;
                }
                let next = if key_ptr == 0 {
                    entries.keys().next()
                } else {
                    let key = match read_user_key(key_ptr, *key_size) {
                        Ok(k) => k,
                        Err(e) => return e as usize,
                    };
                    if entries.contains_key(&key) {
                        entries
                            .range::<Vec<u8>, _>((
                                core::ops::Bound::Excluded(&key),
                                core::ops::Bound::Unbounded,
                            ))
                            .next()
                            .map(|(k, _)| k)
                    } else {
                        entries.keys().next()
                    }
                };
                let Some(next_key) = next else {
                    return LINUX_ENOENT as usize;
                };
                let n = next_key.len().min(*key_size as usize);
                unsafe {
                    core::ptr::copy_nonoverlapping(next_key.as_ptr(), next_key_ptr as *mut u8, n);
                }
                0
            }
            8 => {
                // BPF_PROG_ATTACH: accept cleanly for cgroup/netd attachment.
                0
            }
            _ => {
                log::info!("[bpf] unhandled cmd={} size={} -> -ENOSYS", cmd, attr_size);
                LINUX_ENOSYS as usize
            }
        }
    }
}

pub mod sys_newfstatat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            dirfd,
            i32,
            pathname,
            *const c_char,
            statbuf,
            *mut LinuxStat,
            flags,
            i32
        );
        if statbuf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let mut bk_stat = unsafe { core::mem::zeroed::<vfs_syscalls::Stat>() };
        let path_str = if pathname.is_null() {
            ""
        } else {
            match unsafe { CStr::from_ptr(pathname).to_str() } {
                Ok(s) => s,
                Err(_) => return LINUX_EINVAL as usize,
            }
        };
        if path_str == "/dev/ashmem" {
            let mut linux_stat = LinuxStat::default();
            linux_stat.st_mode = 0o020666; // S_IFCHR | 0666
            linux_stat.st_rdev = (10 << 8) | 55;
            linux_stat.st_nlink = 1;
            linux_stat.st_blksize = 4096;
            unsafe { *statbuf = linux_stat };
            return 0;
        }
        if path_str == "/sys/fs/bpf" || path_str == "/sys/fs/bpf/net_shared" {
            let mut linux_stat = LinuxStat::default();
            linux_stat.st_mode = 0o041777; // S_IFDIR | 1777
            linux_stat.st_nlink = 2;
            linux_stat.st_uid = 0;
            linux_stat.st_gid = 0;
            linux_stat.st_blksize = 4096;
            unsafe { *statbuf = linux_stat };
            return 0;
        }
        if let Some(name) = path_str.strip_prefix("/sys/fs/bpf/net_shared/") {
            let mut linux_stat = LinuxStat::default();
            linux_stat.st_mode = if name.starts_with("prog_") { 0o100440 } else { 0o100660 };
            linux_stat.st_nlink = 1;
            linux_stat.st_uid = 0;
            linux_stat.st_gid = 1000;
            linux_stat.st_blksize = 4096;
            unsafe { *statbuf = linux_stat };
            return 0;
        }
        if path_str.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            if vfs_syscalls::fstat(dirfd, &mut bk_stat) < 0 {
                return LINUX_EBADF as usize;
            }
            let mut linux_stat = fill_linux_stat_from_blueos(&bk_stat);
            if let Some(p) = lookup_fd_path(dirfd) {
                if p.starts_with("/tmp/.ashmem_") {
                    linux_stat.st_mode = 0o020666;
                    linux_stat.st_rdev = (10 << 8) | 55;
                }
            }
            unsafe { *statbuf = linux_stat };
            return 0;
        } else if path_str == "/proc/self/exe" || path_str == "/init" {
            let mut exe = super::super::sys_android::get_current_exe_path();
            exe.push('\0');
            if vfs_syscalls::stat(exe.as_ptr() as *const c_char, &mut bk_stat) < 0 {
                return LINUX_ENOENT as usize;
            }
        } else if let Some(real) = android_backing_file(path_str) {
            if vfs_syscalls::stat(real.as_ptr() as *const c_char, &mut bk_stat) < 0 {
                return LINUX_ENOENT as usize;
            }
        } else if path_str == "/proc/self/task" {
            let dir = b"/tmp/.proc_self_task\0";
            let tid1 = b"/tmp/.proc_self_task/1\0";
            let _ = vfs_syscalls::mkdir(dir.as_ptr() as *const c_char, 0o755);
            let _ = vfs_syscalls::mkdir(tid1.as_ptr() as *const c_char, 0o755);
            if vfs_syscalls::stat(dir.as_ptr() as *const c_char, &mut bk_stat) < 0 {
                return LINUX_ENOENT as usize;
            }
        } else if path_str == "/proc/self/fd" {
            let dir = b"/tmp/.proc_self_fd\0";
            let _ = vfs_syscalls::mkdir(dir.as_ptr() as *const c_char, 0o755);
            if vfs_syscalls::stat(dir.as_ptr() as *const c_char, &mut bk_stat) < 0 {
                return LINUX_ENOENT as usize;
            }
        } else {
            if dirfd != AT_FDCWD && !path_str.starts_with('/') {
                if let Some(full) = resolve_dirfd_path(dirfd, path_str) {
                    let nul = alloc::format!("{}\0", full);
                    if vfs_syscalls::stat(nul.as_ptr() as *const c_char, &mut bk_stat) < 0 {
                        return LINUX_ENOENT as usize;
                    }
                    let mut linux_stat = fill_linux_stat_from_blueos(&bk_stat);
                    if let Some((uid, gid)) = lookup_path_owner(&full) {
                        linux_stat.st_uid = uid;
                        linux_stat.st_gid = gid;
                    }
                    unsafe { *statbuf = linux_stat };
                    return 0;
                }
                return LINUX_ENOENT as usize;
            }
            if vfs_syscalls::stat(pathname, &mut bk_stat) < 0 {
                return LINUX_ENOENT as usize;
            }
        }
        let mut linux_stat = fill_linux_stat_from_blueos(&bk_stat);
        let owner_path = if path_str.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            lookup_fd_path(dirfd)
        } else {
            resolve_dirfd_path(dirfd, path_str)
        };
        if let Some(ref p) = owner_path {
            if let Some((uid, gid)) = lookup_path_owner(p) {
                linux_stat.st_uid = uid;
                linux_stat.st_gid = gid;
            }
        }
        if path_str.contains("ld.config") || path_str.contains("framework-res__jason") || path_str.contains("idmap") {
            log::info!(
                "linux_abi: fstatat({}) -> size={} mode={:#o} uid={}",
                path_str,
                linux_stat.st_size,
                linux_stat.st_mode,
                linux_stat.st_uid
            );
        }
        unsafe {
            core::ptr::write(statbuf, linux_stat);
        }
        0
    }
}

pub mod sys_pread64 {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            fd,
            i32,
            buf,
            *mut u8,
            count,
            usize,
            offset,
            i64
        );
        if buf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let saved = vfs_syscalls::lseek(fd, 0, libc::SEEK_CUR);
        if vfs_syscalls::lseek(fd, offset, libc::SEEK_SET) < 0 {
            return LINUX_EINVAL as usize;
        }
        let n = vfs_syscalls::read(fd, buf, count);
        if saved >= 0 {
            let _ = vfs_syscalls::lseek(fd, saved, libc::SEEK_SET);
        }
        n as usize
    }
}

pub mod sys_pwrite64 {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            fd,
            i32,
            buf,
            *const u8,
            count,
            usize,
            offset,
            i64
        );
        if buf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let saved = vfs_syscalls::lseek(fd, 0, libc::SEEK_CUR);
        if vfs_syscalls::lseek(fd, offset, libc::SEEK_SET) < 0 {
            return LINUX_EINVAL as usize;
        }
        let n = vfs_syscalls::write(fd, buf, count);
        if saved >= 0 {
            let _ = vfs_syscalls::lseek(fd, saved, libc::SEEK_SET);
        }
        n as usize
    }
}

pub mod sys_getdents64 {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, dirp, *mut u8, count, usize);
        if dirp.is_null() {
            return LINUX_EFAULT as usize;
        }
        if count < 24 {
            return LINUX_EINVAL as usize;
        }
        let mut kbuf = alloc::vec![0u8; count.min(4096)];
        let name_off = crate::vfs::dirent::Dirent::NAME_OFFSET;
        let fd_path = lookup_fd_path(fd);
        let is_selinux_cls = fd_path
            .as_deref()
            .is_some_and(|p| p.starts_with("/tmp/.selinux_cls_"));
        #[cfg(android_compat)]
        let is_product_apps = fd_path.as_deref().is_some_and(|p| {
            let trimmed = p.trim_end_matches('/');
            trimmed.ends_with("/product/priv-app") || trimmed.ends_with("/product/app")
        });
        #[cfg(android_compat)]
        let is_product_perms = fd_path.as_deref().is_some_and(|p| {
            p.trim_end_matches('/').ends_with("/product/etc/permissions")
        });
        loop {
            let n = vfs_syscalls::getdents(fd, kbuf.as_mut_ptr(), kbuf.len());
            if n <= 0 {
                if n == 0 {
                    return 0;
                }
                return LINUX_EBADF as usize;
            }
            let total = n as usize;
            let mut src_off = 0usize;
            let mut dst_off = 0usize;
            while src_off + name_off <= total {
                let d_ino = unsafe {
                    core::ptr::read_unaligned(kbuf.as_ptr().add(src_off) as *const libc::ino_t)
                } as u64;
                let d_off = unsafe {
                    core::ptr::read_unaligned(
                        kbuf.as_ptr()
                            .add(src_off + core::mem::offset_of!(libc::dirent, d_off))
                            as *const libc::off_t,
                    )
                } as i64;
                let bk_reclen = unsafe {
                    core::ptr::read_unaligned(
                        kbuf.as_ptr()
                            .add(src_off + core::mem::offset_of!(libc::dirent, d_reclen))
                            as *const u16,
                    )
                } as usize;
                let d_type = unsafe {
                    *kbuf
                        .as_ptr()
                        .add(src_off + core::mem::offset_of!(libc::dirent, d_type))
                };
                if bk_reclen == 0 || src_off + bk_reclen > total {
                    break;
                }
                let name_slice = &kbuf[src_off + name_off..src_off + bk_reclen];
                let name_len = name_slice
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_slice.len());
                let linux_reclen = (19 + name_len + 1 + 7) & !7;
                if dst_off + linux_reclen > count {
                    break;
                }
                let name_bytes = &name_slice[..name_len];
                if is_selinux_cls && (name_bytes == b"." || name_bytes == b"..") {
                    src_off += bk_reclen;
                    continue;
                }
                #[cfg(android_compat)]
                if (is_product_apps
                    && matches!(
                        name_bytes,
                        b"SetupWizardPrebuilt"
                            | b"PrebuiltGmsCore"
                            | b"Phonesky"
                            | b"Velvet"
                            | b"AndroidSystemIntelligence"
                            | b"WebViewGoogle-Stub"
                            | b"TrichromeLibrary-Stub"
                            | b"GoogleRestorePrebuilt"
                            | b"PartnerSetupPrebuilt"
                    ))
                    || (is_product_perms
                        && matches!(
                            name_bytes,
                            b"NikGapps-split-permissions-google.xml"
                                | b"split-permissions-google.xml"
                        ))
                {
                    src_off += bk_reclen;
                    continue;
                }
                let linux_d_type = if name_bytes == b"." || name_bytes == b".." {
                    4 // DT_DIR
                } else if d_type != 0 {
                    d_type
                } else {
                    8 // DT_REG fallback for synthetic tmpfs entries
                };
                unsafe {
                    let p = dirp.add(dst_off);
                    core::ptr::write_bytes(p, 0, linux_reclen);
                    core::ptr::write_unaligned(p as *mut u64, d_ino);
                    core::ptr::write_unaligned(p.add(8) as *mut i64, d_off);
                    core::ptr::write_unaligned(p.add(16) as *mut u16, linux_reclen as u16);
                    *p.add(18) = linux_d_type;
                    core::ptr::copy_nonoverlapping(name_slice.as_ptr(), p.add(19), name_len);
                    *p.add(19 + name_len) = 0;
                }
                dst_off += linux_reclen;
                src_off += bk_reclen;
            }
            if dst_off > 0 {
                return dst_off;
            }
        }
    }
}

pub mod sys_statx {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            dirfd,
            i32,
            pathname,
            *const c_char,
            flags,
            i32,
            _mask,
            u32,
            statxbuf,
            *mut u8
        );
        if statxbuf.is_null() {
            return LINUX_EFAULT as usize;
        }
        let mut bk_stat = unsafe { core::mem::zeroed::<vfs_syscalls::Stat>() };
        let empty_path = !pathname.is_null() && unsafe { *pathname } == 0;
        let ok = if (flags & AT_EMPTY_PATH) != 0 && empty_path {
            vfs_syscalls::fstat(dirfd, &mut bk_stat) == 0
        } else if !pathname.is_null() {
            vfs_syscalls::stat(pathname, &mut bk_stat) == 0
        } else {
            false
        };
        if !ok {
            return LINUX_ENOENT as usize;
        }
        unsafe {
            core::ptr::write_bytes(statxbuf, 0, 256);
            // stx_mask (offset 0) = STATX_BASIC_STATS (0x7ff)
            core::ptr::write_unaligned(statxbuf.add(0) as *mut u32, 0x7ff);
            // stx_blksize (offset 4)
            core::ptr::write_unaligned(statxbuf.add(4) as *mut u32, bk_stat.st_blksize as u32);
            // stx_nlink (offset 16)
            core::ptr::write_unaligned(statxbuf.add(16) as *mut u32, bk_stat.st_nlink as u32);
            // stx_uid (offset 20), stx_gid (offset 24)
            let owner_path = if (flags & AT_EMPTY_PATH) != 0 && empty_path {
                lookup_fd_path(dirfd)
            } else if !pathname.is_null() {
                CStr::from_ptr(pathname)
                    .to_str()
                    .ok()
                    .and_then(|s| resolve_dirfd_path(dirfd, s))
            } else {
                None
            };
            let (stx_uid, stx_gid) = owner_path
                .and_then(|p| lookup_path_owner(&p))
                .unwrap_or((bk_stat.st_uid as u32, bk_stat.st_gid as u32));
            core::ptr::write_unaligned(statxbuf.add(20) as *mut u32, stx_uid);
            core::ptr::write_unaligned(statxbuf.add(24) as *mut u32, stx_gid);
            // stx_mode (offset 28)
            core::ptr::write_unaligned(statxbuf.add(28) as *mut u16, bk_stat.st_mode as u16);
            // stx_ino (offset 32)
            core::ptr::write_unaligned(statxbuf.add(32) as *mut u64, bk_stat.st_ino as u64);
            // stx_size (offset 40)
            core::ptr::write_unaligned(statxbuf.add(40) as *mut u64, bk_stat.st_size as u64);
            // stx_blocks (offset 48)
            core::ptr::write_unaligned(statxbuf.add(48) as *mut u64, bk_stat.st_blocks as u64);
            // stx_atime (offset 64), stx_ctime (offset 96), stx_mtime (offset 112)
            core::ptr::write_unaligned(statxbuf.add(64) as *mut i64, bk_stat.st_atim.tv_sec as i64);
            core::ptr::write_unaligned(statxbuf.add(72) as *mut u32, bk_stat.st_atim.tv_nsec as u32);
            core::ptr::write_unaligned(statxbuf.add(96) as *mut i64, bk_stat.st_ctim.tv_sec as i64);
            core::ptr::write_unaligned(statxbuf.add(104) as *mut u32, bk_stat.st_ctim.tv_nsec as u32);
            core::ptr::write_unaligned(statxbuf.add(112) as *mut i64, bk_stat.st_mtim.tv_sec as i64);
            core::ptr::write_unaligned(statxbuf.add(120) as *mut u32, bk_stat.st_mtim.tv_nsec as u32);
        }
        0
    }
}

pub mod sys_fchownat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            dirfd,
            i32,
            pathname,
            *const c_char,
            uid,
            u32,
            gid,
            u32,
            flags,
            i32
        );
        let path_str = if pathname.is_null() {
            ""
        } else {
            match unsafe { CStr::from_ptr(pathname).to_str() } {
                Ok(s) => s,
                Err(_) => return 0,
            }
        };
        let resolved = if path_str.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            lookup_fd_path(dirfd)
        } else {
            resolve_dirfd_path(dirfd, path_str)
        };
        if let Some(p) = resolved {
            set_path_owner(&p, uid, gid);
        }
        0
    }
}

pub mod sys_fchown {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32, uid, u32, gid, u32);
        if let Some(p) = lookup_fd_path(fd) {
            set_path_owner(&p, uid, gid);
        }
        0
    }
}

pub mod sys_renameat2 {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(
            ctx.args,
            0,
            olddirfd,
            i32,
            oldpath,
            *const c_char,
            newdirfd,
            i32,
            newpath,
            *const c_char
        );
        if oldpath.is_null() || newpath.is_null() {
            return LINUX_EFAULT as usize;
        }
        let mut old_cstr = alloc::vec::Vec::new();
        let old_ptr = if let Ok(s) = unsafe { core::ffi::CStr::from_ptr(oldpath) }.to_str() {
            if let Some(resolved) = resolve_dirfd_path(olddirfd, s) {
                old_cstr.extend_from_slice(resolved.as_bytes());
                old_cstr.push(0);
                old_cstr.as_ptr() as *const c_char
            } else {
                oldpath
            }
        } else {
            oldpath
        };
        let mut new_cstr = alloc::vec::Vec::new();
        let new_ptr = if let Ok(s) = unsafe { core::ffi::CStr::from_ptr(newpath) }.to_str() {
            if let Some(resolved) = resolve_dirfd_path(newdirfd, s) {
                new_cstr.extend_from_slice(resolved.as_bytes());
                new_cstr.push(0);
                new_cstr.as_ptr() as *const c_char
            } else {
                newpath
            }
        } else {
            newpath
        };
        let flags = if ctx.nr == 276 { ctx.args[4] as u32 } else { 0 };
        if (flags & 1) != 0 {
            // RENAME_NOREPLACE
            let mut st = unsafe { core::mem::zeroed::<vfs_syscalls::Stat>() };
            if vfs_syscalls::stat(new_ptr, &mut st) == 0 {
                return (-17isize) as usize; // EEXIST
            }
        }
        if vfs_syscalls::rename(old_ptr, new_ptr) < 0 {
            return LINUX_ENOENT as usize;
        }
        0
    }
}

pub mod sys_symlinkat {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, target, *const c_char, newdirfd, i32, linkpath, *const c_char);
        if target.is_null() || linkpath.is_null() {
            return (-14isize) as usize; // EFAULT
        }
        let Ok(target_str) = (unsafe { CStr::from_ptr(target) }).to_str() else {
            return LINUX_EINVAL as usize;
        };
        let Ok(link_str) = (unsafe { CStr::from_ptr(linkpath) }).to_str() else {
            return LINUX_EINVAL as usize;
        };
        let Some(full_link) = resolve_dirfd_path(newdirfd, link_str) else {
            return LINUX_ENOENT as usize;
        };
        let Some((parent, name)) = crate::vfs::path::find_parent_and_name(&full_link) else {
            return LINUX_ENOENT as usize;
        };
        match parent.new_symlink(name, target_str) {
            Ok(_) => 0,
            Err(e) if e == crate::error::code::EEXIST => {
                // Single-namespace Android Zygote mount isolation expects /data/user/<id>
                // symlink creation to succeed after a no-op private mount().
                if full_link.starts_with("/data/user/") {
                    0
                } else {
                    (-17isize) as usize // EEXIST
                }
            }
            Err(_) => LINUX_EINVAL as usize,
        }
    }
}

pub mod sys_fsync {
    use super::*;

    #[inline]
    pub fn handle_context(ctx: &Context) -> usize {
        map_args!(ctx.args, 0, fd, i32);
        if fd < 0 {
            return LINUX_EBADF as usize;
        }
        // Only flush the full ext4 block cache for critical persistent XML state
        // (packages.xml, overlays.xml, settings_*.xml) so bulk installd/cache writes
        // don't stall boot on QEMU virtio-blk.
        let should_flush = lookup_fd_path(fd)
            .map(|p| p.ends_with(".xml") || p.ends_with("packages.list"))
            .unwrap_or(false);
        if should_flush {
            #[cfg(all(enable_process, enable_vfs))]
            if let Some(proc) = crate::process::current_process() {
                let file = proc.fd_manager().irqsave_lock().get_file_ops(fd);
                if let Some(file) = file {
                    let _ = file.flush();
                }
            }
        }
        0
    }
}
