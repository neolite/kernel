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
            let _ = &tmp;
            #[cfg(android_compat)]
            {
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
            }
            let init_file = sbin.create("init", InodeFileType::Regular, InodeMode::from(0o755))?;
            init_file.write_at(0, JASON_INIT_ELF, false)?;
            let bb_file = bin.create("busybox", InodeFileType::Regular, InodeMode::from(0o755))?;
            bb_file.write_at(0, BUSYBOX_ELF, false)?;
            let _ = bin.create_symlink("sh", "/bin/busybox", InodeMode::from(0o777));
            // Writable RAM-only /data (eMMC userdata is never touched).
            let data = root_inode.create("data", InodeFileType::Directory, InodeMode::from(0o771))?;
            let _ = &data;
            #[cfg(android_compat)]
            {
                for sub in ["app", "anr", "tombstones", "cache", "vendor"] {
                let _ = data.create(sub, InodeFileType::Directory, InodeMode::from(0o775));
            }
            if let Ok(sys) = data.create("system", InodeFileType::Directory, InodeMode::from(0o775)) {
                if let Ok(users) = sys.create("users", InodeFileType::Directory, InodeMode::from(0o775)) {
                    let _ = users.create("0", InodeFileType::Directory, InodeMode::from(0o775));
                }
            }
            if let Ok(misc) = data.create("misc", InodeFileType::Directory, InodeMode::from(0o775)) {
                for sub in ["installd", "apexdata", "user", "keystore", "vold"] {
                    let _ = misc.create(sub, InodeFileType::Directory, InodeMode::from(0o775));
                }
                if let Ok(prof) = misc.create("profiles", InodeFileType::Directory, InodeMode::from(0o775)) {
                    let _ = prof.create("ref", InodeFileType::Directory, InodeMode::from(0o775));
                    if let Ok(cur) = prof.create("cur", InodeFileType::Directory, InodeMode::from(0o775)) {
                        let _ = cur.create("0", InodeFileType::Directory, InodeMode::from(0o775));
                    }
                }
            }
            if let Ok(dc) = data.create("dalvik-cache", InodeFileType::Directory, InodeMode::from(0o771)) {
                let _ = dc.create("arm64", InodeFileType::Directory, InodeMode::from(0o771));
            }
            for per_user in ["user", "user_de", "system_ce", "system_de", "vendor_ce", "vendor_de", "misc_ce", "misc_de", "media"] {
                if let Ok(d) = data.create(per_user, InodeFileType::Directory, InodeMode::from(0o771)) {
                    if let Ok(u0) = d.create("0", InodeFileType::Directory, InodeMode::from(0o771)) {
                        if per_user == "user_de" {
                            if let Ok(sp) = u0.create("com.android.providers.settings", InodeFileType::Directory, InodeMode::from(0o771)) {
                                let _ = sp.create("databases", InodeFileType::Directory, InodeMode::from(0o771));
                            }
                        }
                    }
                }
            }
            let _ = data.create_symlink("data", "/data/user/0", InodeMode::from(0o777));
            if let Ok(loc) = data.create("local", InodeFileType::Directory, InodeMode::from(0o751)) {
                let _ = loc.create("tmp", InodeFileType::Directory, InodeMode::from(0o777));
            }
            if let Ok(storage) = root_inode.create("storage", InodeFileType::Directory, InodeMode::from(0o755)) {
                if let Ok(self_dir) = storage.create("self", InodeFileType::Directory, InodeMode::from(0o755)) {
                    let _ = self_dir.create_symlink("primary", "/storage/emulated/0", InodeMode::from(0o777));
                }
                if let Ok(em) = storage.create("emulated", InodeFileType::Directory, InodeMode::from(0o755)) {
                    let _ = em.create("0", InodeFileType::Directory, InodeMode::from(0o777));
                }
            }
            if let Ok(mnt) = root_inode.create("mnt", InodeFileType::Directory, InodeMode::from(0o755)) {
                let _ = mnt.create("asec", InodeFileType::Directory, InodeMode::from(0o755));
                let _ = mnt.create("expand", InodeFileType::Directory, InodeMode::from(0o755));
                for msub in ["user", "pass_through", "installer", "androidwritable"] {
                    if let Ok(d) = mnt.create(msub, InodeFileType::Directory, InodeMode::from(0o755)) {
                        let _ = d.create("0", InodeFileType::Directory, InodeMode::from(0o755));
                    }
                }
                if let Ok(rt) = mnt.create("runtime", InodeFileType::Directory, InodeMode::from(0o755)) {
                    for mode_dir in ["default", "read", "write", "full"] {
                        if let Ok(md) = rt.create(mode_dir, InodeFileType::Directory, InodeMode::from(0o755)) {
                            if let Ok(em) = md.create("emulated", InodeFileType::Directory, InodeMode::from(0o755)) {
                                let _ = em.create("0", InodeFileType::Directory, InodeMode::from(0o777));
                            }
                        }
                    }
                }
            }
            let _ = root_inode.create("sdcard", InodeFileType::Directory, InodeMode::from(0o777));
            if let Ok(dm) = root_inode.create("data_mirror", InodeFileType::Directory, InodeMode::from(0o755)) {
                for sub in ["data_ce", "data_de", "misc_ce", "misc_de"] {
                    if let Ok(d) = dm.create(sub, InodeFileType::Directory, InodeMode::from(0o755)) {
                        if let Ok(n) = d.create("null", InodeFileType::Directory, InodeMode::from(0o755)) {
                            let _ = n.create("0", InodeFileType::Directory, InodeMode::from(0o771));
                        }
                    }
                }
                if let Ok(cp) = dm.create("cur_profiles", InodeFileType::Directory, InodeMode::from(0o755)) {
                    let _ = cp.create("0", InodeFileType::Directory, InodeMode::from(0o771));
                }
                let _ = dm.create("ref_profiles", InodeFileType::Directory, InodeMode::from(0o755));
            }
            if let Ok(lc) = root_inode.create("linkerconfig", InodeFileType::Directory, InodeMode::from(0o755)) {
                static LD_CONFIG: &[u8] = include_bytes!("/tmp/ld.config.txt");
                if let Ok(f) = lc.create("ld.config.txt", InodeFileType::Regular, InodeMode::from(0o644)) {
                    let _ = f.write_at(0, LD_CONFIG, false);
                }
            }
            } // #[cfg(android_compat)]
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
