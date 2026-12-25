// Copyright (c) 2025 vivo Mobile Communication Co., Ltd.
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

use crate::{
    error::Error,
    vfs::{
        dcache::Dcache,
        fs::FileSystem,
        inode_mode::{InodeFileType, InodeMode},
        mount::get_mount_manager,
        tmpfs::TmpFileSystem,
    },
};
use log::debug;

#[cfg(all(target_board = "sdm660_jason", android_compat))]
mod apex;
pub(crate) mod dcache;
mod devfs;
pub mod dirent;
#[cfg(any(rootfs_ext4, target_board = "sdm660_jason"))]
mod ext4;
#[cfg(fatfs)]
mod fatfs;
pub mod fd_manager;
pub(crate) mod file;
mod fs;
pub(crate) mod inode;
pub(crate) mod inode_mode;
mod mount;
pub mod path;
#[cfg(procfs)]
mod procfs;
#[cfg(procfs)]
pub use procfs::{trace_thread_close, trace_thread_create};
mod root;
pub(crate) use root::get_root_dir;
#[cfg(enable_net)]
mod sockfs;
pub mod syscalls;
mod tmpfs;
mod utils;
use alloc::string::String;
pub use file::{AccessMode, File, FileOps};
pub use path::open_path;
#[cfg(enable_net)]
pub use sockfs::{alloc_sock_fd, free_sock_fd, get_sock_by_fd, sock_attach_to_fd};

#[cfg(fatfs)]
fn should_skip_fatfs_mount(policy: crate::boards::BlockStoragePolicy, error: Error) -> bool {
    policy.allows_missing() && error == crate::error::code::ENODEV
}

fn ensure_mount_directory(parent: &alloc::sync::Arc<Dcache>, name: &str) -> Result<(), Error> {
    ensure_directory(parent, name, InodeMode::from(0o555))
}

fn ensure_directory(
    parent: &alloc::sync::Arc<Dcache>,
    name: &str,
    mode: InodeMode,
) -> Result<(), Error> {
    match parent.lookup(name) {
        Ok(entry) if entry.type_() == InodeFileType::Directory => Ok(()),
        Ok(_) => Err(crate::error::code::ENOTDIR),
        Err(error) if error == crate::error::code::ENOENT => {
            parent.new_child(name, InodeFileType::Directory, mode, || None)?;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_board = "sdm660_jason")]
static CACHE_RW_FS: crate::sync::SpinLock<Option<alloc::sync::Arc<ext4::Ext4FileSystem>>> =
    crate::sync::SpinLock::new(None);

#[cfg(target_board = "sdm660_jason")]
pub fn sync_cache_rw() {
    let fs = CACHE_RW_FS.irqsave_lock().clone();
    if let Some(fs) = fs {
        let _ = fs.sync();
    }
}

#[cfg(target_board = "sdm660_jason")]
pub fn unmount_cache_rw_for_reboot() {
    use crate::boards::sdhci::append_log;
    let fs = CACHE_RW_FS.irqsave_lock().take();
    if let Some(fs) = fs {
        let s = fs.sync();
        let u = fs.unmount();
        append_log(format_args!(
            "[cache-rw] reboot flush: sync={:?} unmount={:?}",
            s, u
        ));
    }
}

#[cfg(all(target_board = "sdm660_jason", not(android_compat)))]
pub(crate) fn mount_system_ro(_vendor_registered: bool) -> Result<(), Error> {
    use crate::boards::sdhci::append_log;

    let root = root::get_root_dir();
    for (name, mode) in [("bin", 0o755), ("data", 0o777), ("tmp", 0o777)] {
        let _ = ensure_directory(root, name, InodeMode::from(mode));
    }
    append_log(format_args!(
        "[astra-boot] clean BlueOS rootfs ready (android_compat=off)"
    ));
    Ok(())
}

#[cfg(all(target_board = "sdm660_jason", android_compat))]
pub(crate) fn mount_system_ro(vendor_registered: bool) -> Result<(), Error> {
    use crate::boards::sdhci::append_log;

    let root = root::get_root_dir();
    let mount = |device: &str, name: &str| -> Result<_, Error> {
        let fs = ext4::Ext4FileSystem::new_read_only(device)?;
        ensure_mount_directory(root, name)?;
        let point = Dcache::new(fs.root_inode(), String::from(name), root.get_weak_ref());
        point.mount(fs.clone())?;
        append_log(format_args!(
            "[{}] mounted {} read-only at /{}",
            name, device, name
        ));
        Ok(fs)
    };
    let fs = mount("emmc-system", "system_ro")?;
    if vendor_registered {
        if let Err(err) = mount("emmc-vendor", "vendor") {
            append_log(format_args!("[vendor] mount failed: {:?}", err));
        }
    }
    // Mount dedicated `cache` partition RW at /cache_rw (STRICTLY isolated to GPT `cache`, never `cust`/`vendor`).
    // All BlueOS persistent caches live under /cache_rw/blueos_cache/; stock recovery/backup dirs are untouched.
    let mut cache_rw_ready = false;
    match ext4::Ext4FileSystem::new_rw_secondary("emmc-cache") {
        Ok(cache_fs) => {
            if let Err(err) = ensure_directory(root, "cache_rw", InodeMode::from(0o755)) {
                append_log(format_args!("[cache-rw] mkdir /cache_rw failed: {:?}", err));
            } else {
                let point = Dcache::new(cache_fs.root_inode(), String::from("cache_rw"), root.get_weak_ref());
                if let Err(err) = point.mount(cache_fs.clone()) {
                    append_log(format_args!("[cache-rw] mount /cache_rw failed: {:?}", err));
                } else {
                    let info = cache_fs.fs_info();
                    append_log(format_args!(
                        "[cache-rw] mounted emmc-cache RW at /cache_rw (free={} MiB)",
                        (info.bavail as u64 * info.bsize as u64) / (1024 * 1024)
                    ));
                    match root.lookup("cache_rw") {
                        Ok(cache_rw) => {
                            if let Err(err) = ensure_directory(&cache_rw, "blueos_cache", InodeMode::from(0o777)) {
                                append_log(format_args!("[cache-rw] mkdir blueos_cache failed: {:?}", err));
                            }
                            match cache_rw.lookup("blueos_cache") {
                                Ok(bc) => {
                                    let rc_res = ensure_directory(&bc, "resource-cache", InodeMode::from(0o777));
                                    let pc_res = ensure_directory(&bc, "package_cache", InodeMode::from(0o775));
                                    let rc_ok = rc_res.is_ok();
                                    let pc_ok = pc_res.is_ok();
                                    cache_rw_ready = rc_ok && pc_ok;
                                    let _ = cache_fs.sync();
                                    let rc_n = bc
                                        .lookup("resource-cache")
                                        .map(|d| cache_fs.count_dir_entries(d.inode()))
                                        .unwrap_or(0);
                                    let pc_n = bc
                                        .lookup("package_cache")
                                        .map(|d| cache_fs.count_dir_entries(d.inode()))
                                        .unwrap_or(0);
                                    *CACHE_RW_FS.irqsave_lock() = Some(cache_fs.clone());
                                    append_log(format_args!(
                                        "[cache-rw] blueos_cache ready: resource-cache={:?} ({} entries) package_cache={:?} ({} entries)",
                                        rc_res, rc_n, pc_res, pc_n
                                    ));
                                }
                                Err(err) => append_log(format_args!("[cache-rw] lookup blueos_cache failed: {:?}", err)),
                            }
                        }
                        Err(err) => append_log(format_args!("[cache-rw] lookup /cache_rw failed: {:?}", err)),
                    }
                }
            }
        }
        Err(err) => {
            append_log(format_args!("[cache-rw] ext4 RW mount failed (fallback to RAM): {:?}", err));
        }
    }
    if let Ok(data_dir) = root.lookup("data") {
        if cache_rw_ready {
            let _ = data_dir.new_symlink("resource-cache", "/cache_rw/blueos_cache/resource-cache");
            if let Ok(sys_dir) = data_dir.lookup("system") {
                let _ = sys_dir.new_symlink("package_cache", "/cache_rw/blueos_cache/package_cache");
            }
            append_log(format_args!("[cache-rw] linked /data/resource-cache & /data/system/package_cache -> /cache_rw/blueos_cache"));
        } else {
            let _ = ensure_directory(&data_dir, "resource-cache", InodeMode::from(0o777));
        }
    }
    // Probe LineageOS framework jar locations for SYSTEMSERVERCLASSPATH.
    for p in [
        "system/framework/org.lineageos.platform.jar",
        "system/framework/org.lineageos.platform.internal.jar",
        "system/system_ext/framework/org.lineageos.platform.jar",
        "system/system_ext/framework/org.lineageos.platform.internal.jar",
        "system/system_ext/framework/lineage-framework.jar",
    ] {
        let mut cur = fs.root_inode();
        let mut ok = true;
        for part in p.split('/') {
            match cur.lookup(part) {
                Ok(next) => cur = next,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            append_log(format_args!("[lineage-jar] FOUND /system_ro/{}", p));
        }
    }

    for (name, target) in [
        ("system", "/system_ro/system"),
        ("etc", "/system_ro/system/etc"),
        ("bootstrap-apex", "/system_ro/bootstrap-apex"),
        ("product", "/system_ro/system/product"),
        ("system_ext", "/system_ro/system/system_ext"),
        ("lib64", "/system_ro/system/lib64"),
    ] {
        if let Err(err) = root.new_symlink(name, target) {
            if err != crate::error::code::EEXIST {
                append_log(format_args!("[root] symlink /{} failed: {:?}", name, err));
            }
        }
    }
    for (name, mode) in [
        ("data", 0o777),
        ("tmp", 0o777),
        ("linkerconfig", 0o755),
        ("apex", 0o755),
    ] {
        if let Err(err) = ensure_directory(root, name, InodeMode::from(mode)) {
            append_log(format_args!("[root] mkdir /{} failed: {:?}", name, err));
        }
    }
    // Wire Android 10+ bootstrap runtime APEX symlinks so /system/bin/linker64 and
    // /system/lib64/libc.so resolve directly to /system/bin/bootstrap & /system/lib64/bootstrap.
    if let Ok(apex_dir) = root.lookup("apex") {
        if ensure_directory(&apex_dir, "com.android.runtime", InodeMode::from(0o755)).is_ok() {
            if let Ok(rt_dir) = apex_dir.lookup("com.android.runtime") {
                let _ = rt_dir.new_symlink("bin", "/system_ro/system/bin/bootstrap");
                if ensure_directory(&rt_dir, "lib64", InodeMode::from(0o755)).is_ok() {
                    if let Ok(lib64_dir) = rt_dir.lookup("lib64") {
                        let _ = lib64_dir.new_symlink("bionic", "/system_ro/system/lib64/bootstrap");
                    }
                }
            }
        }
        for (name, extension) in [
            ("com.android.i18n", "apex"),
            ("com.android.os.statsd", "apex"),
            ("com.android.tzdata", "apex"),
            ("com.android.sdkext", "apex"),
            ("com.android.btservices", "apex"),
            ("com.android.art", "capex"),
            ("com.android.adbd", "capex"),
            ("com.android.conscrypt", "capex"),
            ("com.android.configinfrastructure", "capex"),
            ("com.android.permission", "capex"),
            ("com.android.scheduling", "capex"),
            ("com.android.ipsec", "capex"),
            ("com.android.appsearch", "capex"),
            ("com.android.media", "capex"),
            ("com.android.mediaprovider", "capex"),
            ("com.android.wifi", "capex"),
            ("com.android.tethering", "capex"),
            ("com.android.adservices", "capex"),
            ("com.android.ondevicepersonalization", "capex"),
            ("com.android.uwb", "capex"),
            ("com.android.healthfitness", "capex"),
            ("com.android.devicelock", "capex"),
            ("com.android.profiling", "capex"),
            ("com.android.nfcservices", "capex"),
            ("com.android.rkpd", "capex"),
            ("com.android.virt", "capex"),
            ("com.android.graphics.pdf", "capex"),
            ("com.android.resolv", "capex"),
            ("com.android.extservices", "capex"),
            ("com.android.crashrecovery", "capex"),
        ] {
            let path = alloc::format!("/system_ro/system/apex/{}.{}", name, extension);
            match apex::mount_apex_ext4(root, &apex_dir, name, &path) {
                Ok(()) => append_log(format_args!("[apex] mounted /apex/{} read-only", name)),
                Err(_) if extension == "capex" => {
                    let alt = alloc::format!("/system_ro/system/apex/{}.apex", name);
                    if apex::mount_apex_ext4(root, &apex_dir, name, &alt).is_ok() {
                        append_log(format_args!("[apex] mounted /apex/{} read-only", name));
                    }
                }
                Err(err) => append_log(format_args!("[apex] {} mount failed: {:?}", name, err)),
            }
        }
    }

    fs.log_root_entries();

    // Resolve through the mounted dcache, including the system-as-root layout.
    for path in ["system/build.prop", "build.prop"] {
        let mut buf = [0u8; 4096];
        let result = root
            .lookup("system_ro")
            .and_then(|dir| path.split('/').try_fold(dir, |dir, name| dir.lookup(name)));
        let result = result.and_then(|entry| entry.inode().read_at(0, &mut buf, false));
        match result {
            Err(err) => append_log(format_args!("[system_ro] {} failed: {:?}", path, err)),
            Ok(0) => append_log(format_args!("[system_ro] {} empty", path)),
            Ok(n) => {
                append_log(format_args!("[system_ro] {} read {} bytes", path, n));
                for bytes in buf[..n].split(|b| *b == b'\n') {
                    if let Ok(line) = core::str::from_utf8(bytes) {
                        if line.starts_with("ro.build.version.release=")
                            || line.starts_with("ro.product.model=")
                            || line.starts_with("ro.build.fingerprint=")
                            || line.starts_with("ro.product.system.model=")
                            || line.starts_with("ro.system.build.fingerprint=")
                            || line.starts_with("ro.system.build.version.release=")
                        {
                            append_log(format_args!("{}", line));
                        }
                    }
                }
                break;
            }
        }
    }
    // Log BOOTCLASSPATH/SYSTEMSERVERCLASSPATH from init.environ.rc for exact ROM parity.
    if let Ok(entry) = root.lookup("system_ro").and_then(|d| d.lookup("init.environ.rc")) {
        let mut ebuf = [0u8; 4096];
        if let Ok(n) = entry.inode().read_at(0, &mut ebuf, false) {
            if let Ok(s) = core::str::from_utf8(&ebuf[..n]) {
                for line in s.lines() {
                    let t = line.trim();
                    if t.contains("CLASSPATH") || t.contains("STANDALONE_SYSTEMSERVER") {
                        crate::kearly_println!("[ENVIRON] {}", t);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Initialize the virtual file system
pub fn vfs_init() -> Result<(), Error> {
    debug!("Initializing VFS...");
    root::init()?;
    let cwd = path::get_working_dir();

    // /dev is a temporary filesystem
    let dev_name = String::from("dev");
    let devfs = TmpFileSystem::new();
    // create the directory /dev
    ensure_mount_directory(&cwd, dev_name.as_str())?;
    let devfs_mount_point = Dcache::new(devfs.root_inode(), dev_name, cwd.get_weak_ref());
    devfs_mount_point.mount(devfs)?;
    debug!("Mounted devfs at '/dev'");
    let _ = crate::devices::init();
    devfs::init()?;

    #[cfg(not(enable_process))]
    fd_manager::SHARED_FDS.try_call_once(|| -> Result<_, Error> {
        let mut table = fd_manager::FdManager::new();
        table.init_stdio()?;
        Ok(crate::sync::SpinLock::new(table))
    })?;

    #[cfg(fatfs)]
    {
        use crate::{
            boards::{BLOCK_STORAGE_DEVICE_NAME, BLOCK_STORAGE_MOUNT_POINT, BLOCK_STORAGE_POLICY},
            vfs::{fatfs::FatFileSystem, fs::FileSystem},
        };
        use alloc::string::String;

        debug!("init fatfs");
        match FatFileSystem::new(BLOCK_STORAGE_DEVICE_NAME) {
            Ok(fatfs) => {
                let fat_name = String::from(BLOCK_STORAGE_MOUNT_POINT);
                ensure_mount_directory(&cwd, fat_name.as_str())?;
                let fatfs_mount_point =
                    Dcache::new(fatfs.root_inode(), fat_name, cwd.get_weak_ref());
                fatfs_mount_point.mount(fatfs)?;
                debug!("Mounted fatfs at '/{}'", BLOCK_STORAGE_MOUNT_POINT);
            }
            Err(error) if should_skip_fatfs_mount(BLOCK_STORAGE_POLICY, error) => {}
            Err(error) => return Err(error),
        }
    }

    #[cfg(procfs)]
    {
        let proc_name = String::from("proc");
        let procfs = procfs::get_procfs();
        ensure_mount_directory(&cwd, proc_name.as_str())?;
        let procfs_mount_point = Dcache::new(procfs.root_inode(), proc_name, cwd.get_weak_ref());
        procfs_mount_point.mount(procfs.clone())?;
        debug!("Mounted procfs at '/proc'");
    }

    debug!("VFS initialized successfully");
    Ok(())
}
