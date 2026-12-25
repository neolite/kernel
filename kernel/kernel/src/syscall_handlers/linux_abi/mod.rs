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

pub(crate) mod sys_android;
pub(crate) mod sys_basic;
pub(super) mod sys_brk;
pub(crate) mod sys_fs;
pub(crate) mod sys_memfd;
pub(super) mod sys_mmap;
pub(super) mod sys_munmap;
pub(crate) mod sys_unix_sock;
pub(crate) mod sys_uring;
mod wait4;

pub(super) use sys_android::{
    sys_capget, sys_clock_getres, sys_clock_gettime, sys_dup, sys_dup3, sys_enodata,
    sys_epoll_create1, sys_epoll_ctl,
    sys_epoll_pwait, sys_eventfd2, sys_fcntl_linux, sys_fstatfs, sys_ftruncate, sys_futex,
    sys_getrlimit,
    sys_getrusage, sys_gettimeofday, sys_ioctl_linux, sys_kill,
    sys_madvise, sys_mkdirat, sys_msync, sys_noop_one, sys_noop_zero, sys_pipe2, sys_ppoll,
    sys_prctl, sys_process_vm_readv,
    sys_readlinkat, sys_rt_tgsigqueueinfo, sys_sched_get_priority_max, sys_sched_get_priority_min,
    sys_sched_getaffinity, sys_sched_getparam, sys_sched_getscheduler, sys_sigaltstack, sys_statfs,
    sys_sysinfo, sys_tgkill,
    sys_timerfd_create, sys_timerfd_gettime, sys_timerfd_settime, sys_unlinkat,
};
pub(super) use sys_basic::{
    sys_clock_nanosleep, sys_clone, sys_close_linux, sys_exit, sys_getegid, sys_geteuid,
    sys_getgid, sys_getpgid, sys_getpid, sys_getppid, sys_getrandom, sys_gettid, sys_getuid,
    sys_nanosleep, sys_prlimit64, sys_read_linux, sys_reboot, sys_rseq, sys_rt_sigaction,
    sys_rt_sigprocmask, sys_rt_sigreturn, sys_rt_sigtimedwait, sys_set_robust_list,
    sys_set_tid_address, sys_setgid, sys_setpgid, sys_setregid, sys_setresgid, sys_setresuid,
    sys_setreuid, sys_setsid, sys_setuid, sys_umask, sys_uname, sys_wait4, sys_write, sys_writev,
};
#[cfg(android_compat)]
pub(super) use sys_fs::sys_bpf;
pub(super) use sys_fs::{
    sys_faccessat, sys_fchown, sys_fchownat, sys_fgetxattr, sys_fsetxattr, sys_fstat,
    sys_fsync, sys_getdents64, sys_lgetxattr, sys_lsetxattr, sys_newfstatat, sys_openat,
    sys_pread64, sys_pwrite64, sys_renameat2, sys_statx, sys_symlinkat,
};
pub(super) use sys_memfd::sys_memfd_create;
pub(super) use sys_mmap::{sys_mprotect, sys_mremap};
pub(super) use sys_unix_sock::{
    sys_accept4, sys_bind, sys_connect, sys_getsockname, sys_getsockopt, sys_listen, sys_recvfrom,
    sys_recvmsg, sys_sendmsg, sys_sendto, sys_socket, sys_socketpair, sys_sockopt_noop,
};
