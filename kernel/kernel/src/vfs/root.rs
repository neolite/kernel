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

#[cfg(rootfs_tmpfs)]
use crate::vfs::tmpfs::TmpFileSystem;
#[cfg(rootfs_ext4)]
use crate::{boards::BLOCK_STORAGE_DEVICE_NAME, vfs::ext4::Ext4FileSystem};
use crate::{
    error::Error,
    vfs::{dcache::Dcache, fs::FileSystem, mount::get_mount_manager},
};
use alloc::{string::String, sync::Arc};
use spin::Once;

static ROOT_DIR: Once<Arc<Dcache>> = Once::new();
pub fn init() -> Result<(), Error> {
    ROOT_DIR.try_call_once(|| -> Result<Arc<Dcache>, Error> {
        #[cfg(rootfs_tmpfs)]
        let rootfs = TmpFileSystem::new();
        #[cfg(all(
            rootfs_tmpfs,
            target_board = "sdm660_jason",
            syscall_mode = "linux_abi"
        ))]
        {
            use crate::vfs::inode_mode::{InodeFileType, InodeMode};
            static JASON_INIT_ELF: &[u8] = include_bytes!("/tmp/jason_init.elf");
            static BUSYBOX_ELF: &[u8] = include_bytes!("/tmp/busybox_aarch64");
            let root_inode = rootfs.root_inode();
            let sbin = root_inode.create("sbin", InodeFileType::Directory, InodeMode::from(0o755))?;
            let bin = root_inode.create("bin", InodeFileType::Directory, InodeMode::from(0o755))?;
            let tmp = root_inode.create("tmp", InodeFileType::Directory, InodeMode::from(0o777))?;
            static PROPERTIES: &[u8; 128 * 1024] = include_bytes!("/tmp/android_properties.bin");
            static COMPOSER: &[u8] = include_bytes!("/tmp/hwcomposer.blueos.so");
            static VULKAN_PASTEL: &[u8] = include_bytes!("/tmp/vulkan.pastel.so");
            for (name, mode, data) in [
                ("android_properties.bin", 0o644, &PROPERTIES[..]),
                ("hwcomposer.blueos.so", 0o755, COMPOSER),
                ("vulkan.pastel.so", 0o755, VULKAN_PASTEL),
            ] {
                let file = tmp.create(name, InodeFileType::Regular, InodeMode::from(mode))?;
                file.write_at(0, data, false)?;
            }
            let init_file = sbin.create("init", InodeFileType::Regular, InodeMode::from(0o755))?;
            init_file.write_at(0, JASON_INIT_ELF, false)?;
            let bb_file = bin.create("busybox", InodeFileType::Regular, InodeMode::from(0o755))?;
            bb_file.write_at(0, BUSYBOX_ELF, false)?;
            let _ = bin.create_symlink("sh", "/bin/busybox", InodeMode::from(0o777));
            // Writable RAM-only /data and Android runtime directories (eMMC userdata is never touched).
            let data = root_inode.create("data", InodeFileType::Directory, InodeMode::from(0o771))?;
            for sub in ["system", "app", "data", "misc", "anr", "tombstones"] {
                let _ = data.create(sub, InodeFileType::Directory, InodeMode::from(0o775));
            }
            if let Ok(dc) = data.create("dalvik-cache", InodeFileType::Directory, InodeMode::from(0o771)) {
                let _ = dc.create("arm64", InodeFileType::Directory, InodeMode::from(0o771));
            }
            if let Ok(u) = data.create("user", InodeFileType::Directory, InodeMode::from(0o771)) {
                let _ = u.create("0", InodeFileType::Directory, InodeMode::from(0o771));
            }
            if let Ok(ud) = data.create("user_de", InodeFileType::Directory, InodeMode::from(0o771)) {
                let _ = ud.create("0", InodeFileType::Directory, InodeMode::from(0o771));
            }
            if let Ok(loc) = data.create("local", InodeFileType::Directory, InodeMode::from(0o751)) {
                let _ = loc.create("tmp", InodeFileType::Directory, InodeMode::from(0o777));
            }
            let _ = root_inode.create("storage", InodeFileType::Directory, InodeMode::from(0o755));
            if let Ok(mnt) = root_inode.create("mnt", InodeFileType::Directory, InodeMode::from(0o755)) {
                let _ = mnt.create("asec", InodeFileType::Directory, InodeMode::from(0o755));
            }
            let _ = root_inode.create("sdcard", InodeFileType::Directory, InodeMode::from(0o777));
            if let Ok(lc) = root_inode.create("linkerconfig", InodeFileType::Directory, InodeMode::from(0o755)) {
                const LD_CONFIG: &[u8] = concat!(
                    "dir.system = /system/bin\n",
                    "dir.system = /system_ro/system/bin\n",
                    "dir.system = /system/xbin\n",
                    "dir.system = /vendor/bin\n",
                    "dir.system = /apex/com.android.art/bin\n",
                    "\n",
                    "[system]\n",
                    "additional.namespaces = system,sphal,vndk,runtime,art\n",
                    "namespace.default.isolated = false\n",
                    "namespace.default.links = system,sphal,vndk,runtime,art\n",
                    "namespace.default.link.system.allow_all_shared_libs = true\n",
                    "namespace.default.link.sphal.allow_all_shared_libs = true\n",
                    "namespace.default.link.vndk.allow_all_shared_libs = true\n",
                    "namespace.default.link.runtime.allow_all_shared_libs = true\n",
                    "namespace.default.link.art.allow_all_shared_libs = true\n",
                    "namespace.default.search.paths = /system/lib64:/system/lib64/bootstrap:/vendor/lib64:/vendor/lib64/egl:/vendor/lib64/hw:/system_ext/lib64:/product/lib64:/apex/com.android.art/lib64:/apex/com.android.adbd/lib64:/apex/com.android.i18n/lib64:/apex/com.android.os.statsd/lib64:/apex/com.android.conscrypt/lib64:/tmp\n",
                    "namespace.system.isolated = false\n",
                    "namespace.system.visible = true\n",
                    "namespace.system.search.paths = /system/lib64:/system/lib64/bootstrap:/vendor/lib64:/vendor/lib64/egl:/vendor/lib64/hw:/system_ext/lib64:/product/lib64:/apex/com.android.art/lib64:/apex/com.android.adbd/lib64:/apex/com.android.i18n/lib64:/apex/com.android.os.statsd/lib64:/apex/com.android.conscrypt/lib64:/tmp\n",
                    "namespace.sphal.isolated = false\n",
                    "namespace.sphal.visible = true\n",
                    "namespace.sphal.search.paths = /vendor/lib64:/vendor/lib64/egl:/vendor/lib64/hw:/system/lib64:/tmp\n",
                    "namespace.vndk.isolated = false\n",
                    "namespace.vndk.visible = true\n",
                    "namespace.vndk.search.paths = /system/lib64:/vendor/lib64:/tmp\n",
                    "namespace.runtime.isolated = false\n",
                    "namespace.runtime.visible = true\n",
                    "namespace.runtime.search.paths = /apex/com.android.runtime/lib64/bionic:/system/lib64/bootstrap:/system/lib64\n",
                    "namespace.art.isolated = false\n",
                    "namespace.art.visible = true\n",
                    "namespace.art.search.paths = /apex/com.android.art/lib64:/apex/com.android.adbd/lib64:/apex/com.android.i18n/lib64:/system/lib64\n",
                ).as_bytes();
                if let Ok(f) = lc.create("ld.config.txt", InodeFileType::Regular, InodeMode::from(0o644)) {
                    let _ = f.write_at(0, LD_CONFIG, false);
                }
            }
            crate::kearly_println!(
                "[INITRAMFS] POPULATED /sbin/init ({}B) + /bin/busybox ({}B) + RAM /data IN TMPFS",
                JASON_INIT_ELF.len(),
                BUSYBOX_ELF.len()
            );
        }
        #[cfg(rootfs_ext4)]
        let rootfs = Ext4FileSystem::new(BLOCK_STORAGE_DEVICE_NAME)?;
        let root = Dcache::new_root(rootfs.root_inode());
        get_mount_manager().add_mount(&String::from("/"), root.clone(), rootfs.clone())?;
        Ok(root)
    })?;
    Ok(())
}

pub fn get_root_dir() -> &'static Arc<Dcache> {
    ROOT_DIR.get().unwrap()
}
