// BlueOS a3322d6 #[repr(C)] mirrors. Use fixed-width fields for AArch64
// Linux LP64 pointers and longs so the native host test checks the same ABI.
// The UAPI expectations below come from Linux's asm-generic/stat.h and
// linux/{eventpoll,utsname,time_types,uio,android/binder,input}.h.

const LinuxStat = extern struct {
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
    __unused: [2]u32,
};

const LinuxEpollEvent = extern struct {
    events: u32,
    _pad: u32,
    data: u64,
};

const UtsName = extern struct {
    sysname: [65]u8,
    nodename: [65]u8,
    release: [65]u8,
    version: [65]u8,
    machine: [65]u8,
    domainname: [65]u8,
};

const LinuxTimespec = extern struct {
    tv_sec: i64,
    tv_nsec: i64,
};

const LinuxIovec = extern struct {
    iov_base: u64,
    iov_len: u64,
};

const BinderTransactionData = extern struct {
    target_handle: u64,
    cookie: u64,
    code: u32,
    flags: u32,
    sender_pid: i32,
    sender_euid: u32,
    data_size: u64,
    offsets_size: u64,
    data_buffer: u64,
    offsets_buffer: u64,
};

const LinuxInputEvent = extern struct {
    tv_sec: i64,
    tv_usec: i64,
    type_: u16,
    code: u16,
    value: i32,
};

const Field = struct { name: []const u8, offset: usize };

fn checkLayout(comptime T: type, comptime size: usize, comptime alignment: usize, comptime fields: []const Field) void {
    comptime {
        if (@sizeOf(T) != size) @compileError(@typeName(T) ++ " has the wrong UAPI size");
        if (@alignOf(T) != alignment) @compileError(@typeName(T) ++ " has the wrong UAPI alignment");
        for (fields) |field| {
            if (@offsetOf(T, field.name) != field.offset) {
                @compileError(@typeName(T) ++ "." ++ field.name ++ " has the wrong UAPI offset");
            }
        }
    }
}

test "stat" {
    // The kernel groups Linux's two trailing u32 fields into one array.
    checkLayout(LinuxStat, 128, 8, &.{
        .{ .name = "st_dev", .offset = 0 },
        .{ .name = "st_ino", .offset = 8 },
        .{ .name = "st_mode", .offset = 16 },
        .{ .name = "st_nlink", .offset = 20 },
        .{ .name = "st_uid", .offset = 24 },
        .{ .name = "st_gid", .offset = 28 },
        .{ .name = "st_rdev", .offset = 32 },
        .{ .name = "__pad1", .offset = 40 },
        .{ .name = "st_size", .offset = 48 },
        .{ .name = "st_blksize", .offset = 56 },
        .{ .name = "__pad2", .offset = 60 },
        .{ .name = "st_blocks", .offset = 64 },
        .{ .name = "st_atime", .offset = 72 },
        .{ .name = "st_atime_nsec", .offset = 80 },
        .{ .name = "st_mtime", .offset = 88 },
        .{ .name = "st_mtime_nsec", .offset = 96 },
        .{ .name = "st_ctime", .offset = 104 },
        .{ .name = "st_ctime_nsec", .offset = 112 },
        .{ .name = "__unused", .offset = 120 },
    });
    comptime {
        if (@offsetOf(LinuxStat, "__unused") + @sizeOf(u32) != 124)
            @compileError("stat.__unused5 has the wrong UAPI offset");
    }
}

test "epoll_event" {
    // The explicit kernel pad is implicit on AArch64 Linux.
    checkLayout(LinuxEpollEvent, 16, 8, &.{
        .{ .name = "events", .offset = 0 },
        .{ .name = "_pad", .offset = 4 },
        .{ .name = "data", .offset = 8 },
    });
}

test "utsname" {
    checkLayout(UtsName, 390, 1, &.{
        .{ .name = "sysname", .offset = 0 },
        .{ .name = "nodename", .offset = 65 },
        .{ .name = "release", .offset = 130 },
        .{ .name = "version", .offset = 195 },
        .{ .name = "machine", .offset = 260 },
        .{ .name = "domainname", .offset = 325 },
    });
}

test "timespec" {
    checkLayout(LinuxTimespec, 16, 8, &.{
        .{ .name = "tv_sec", .offset = 0 },
        .{ .name = "tv_nsec", .offset = 8 },
    });
}

test "iovec" {
    checkLayout(LinuxIovec, 16, 8, &.{
        .{ .name = "iov_base", .offset = 0 },
        .{ .name = "iov_len", .offset = 8 },
    });
}

test "binder_transaction_data" {
    // UAPI target is a handle/pointer union. The two tail words are data.ptr.
    checkLayout(BinderTransactionData, 64, 8, &.{
        .{ .name = "target_handle", .offset = 0 },
        .{ .name = "cookie", .offset = 8 },
        .{ .name = "code", .offset = 16 },
        .{ .name = "flags", .offset = 20 },
        .{ .name = "sender_pid", .offset = 24 },
        .{ .name = "sender_euid", .offset = 28 },
        .{ .name = "data_size", .offset = 32 },
        .{ .name = "offsets_size", .offset = 40 },
        .{ .name = "data_buffer", .offset = 48 },
        .{ .name = "offsets_buffer", .offset = 56 },
    });
}

test "input_event" {
    // UAPI nests sec/usec in timeval on LP64 userspace.
    checkLayout(LinuxInputEvent, 24, 8, &.{
        .{ .name = "tv_sec", .offset = 0 },
        .{ .name = "tv_usec", .offset = 8 },
        .{ .name = "type_", .offset = 16 },
        .{ .name = "code", .offset = 18 },
        .{ .name = "value", .offset = 20 },
    });
}
