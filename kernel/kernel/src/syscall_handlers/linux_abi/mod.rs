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

pub(super) mod sys_basic;
pub(super) mod sys_brk;
pub(super) mod sys_fs;
pub(super) mod sys_mmap;
pub(super) mod sys_munmap;

pub(super) use sys_basic::{
    sys_exit, sys_getpid, sys_getppid, sys_getrandom, sys_gettid, sys_getuid, sys_prlimit64,
    sys_rseq, sys_set_robust_list, sys_set_tid_address, sys_uname, sys_write, sys_writev,
};
pub(super) use sys_fs::{sys_faccessat, sys_fstat, sys_newfstatat, sys_openat, sys_pread64};
pub(super) use sys_mmap::sys_mprotect;
