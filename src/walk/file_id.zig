//! Device ID and inode for open files.
//!
//! This is how each platform obtains the same identity across filesystems:
//! - Linux uses `dev_major` / `dev_minor` / `ino` from `statx` (direct syscall, no libc).
//! - Darwin uses `dev` / `ino` from `fstat` (`libSystem`).
//! - WASI uses `dev` / `ino` from `std.os.wasi.fd_filestat_get` (no libc).
//! - Other POSIX platforms use `fstat` when `builtin.link_libc` is true, and return
//!   `error.Unexpected` cleanly without referencing libc when `builtin.link_libc` is false.
//! - Windows queries `NtQueryInformationFile(.Id)` first (supporting both NTFS 64-bit IDs
//!   and ReFS 128-bit `FILE_ID_128` object IDs alongside the 64-bit `VolumeSerialNumber`
//!   in a single syscall), falling back to `.Internal` + `.Volume` on legacy filesystems.

const builtin = @import("builtin");
const std = @import("std");

pub const Id = struct {
    dev: u64,
    ino: u64,
    /// Upper 64 bits of a 128-bit file identifier (e.g. Windows ReFS `FILE_ID_128`).
    /// Always `0` on 64-bit inode platforms (POSIX, Linux, NTFS).
    ino_hi: u64 = 0,

    pub fn eql(self: Id, other: Id) bool {
        return self.dev == other.dev and self.ino == other.ino and self.ino_hi == other.ino_hi;
    }

    pub fn isZero(self: Id) bool {
        return self.dev == 0 and self.ino == 0 and self.ino_hi == 0;
    }
};

pub const Error = error{Unexpected} || std.Io.File.StatError;

pub fn fromDir(dir: std.Io.Dir) Error!Id {
    return fromHandle(dir.handle);
}

pub fn fromFile(io: std.Io, file: std.Io.File) Error!Id {
    _ = io;
    return fromHandle(file.handle);
}

fn fromHandle(handle: std.posix.fd_t) Error!Id {
    switch (comptime builtin.os.tag) {
        .linux => return linuxId(handle),
        .windows => return windowsId(handle),
        .wasi => return wasiId(handle),
        .macos, .ios, .tvos, .watchos, .visionos, .maccatalyst => return posixId(handle),
        else => {
            if (comptime builtin.link_libc and @TypeOf(std.c.Stat) != void) {
                return posixId(handle);
            }
            return error.Unexpected;
        },
    }
}

const WindowsFileIdInformation = extern struct {
    VolumeSerialNumber: u64,
    FileId: [16]u8,
};

fn windowsId(handle: std.os.windows.HANDLE) Error!Id {
    const windows = std.os.windows;
    var io_status_block: windows.IO_STATUS_BLOCK = undefined;

    // Prefer `FileIdInformation` (class 59, Windows 8+): retrieves the 64-bit
    // VolumeSerialNumber and full 128-bit FileId (handling both NTFS 64-bit MFT
    // reference numbers and ReFS 128-bit object IDs) in a single syscall.
    var id_info: WindowsFileIdInformation = undefined;
    if (windows.ntdll.NtQueryInformationFile(
        handle,
        &io_status_block,
        &id_info,
        @sizeOf(WindowsFileIdInformation),
        .Id,
    ) == .SUCCESS) {
        const lo = std.mem.readInt(u64, id_info.FileId[0..8], .little);
        const hi = std.mem.readInt(u64, id_info.FileId[8..16], .little);
        if (lo != 0 or hi != 0) {
            return .{
                .dev = id_info.VolumeSerialNumber,
                .ino = lo,
                .ino_hi = hi,
            };
        }
    }

    // Fallback for legacy filesystems / redirectors that do not implement FileIdInformation.
    var info: windows.FILE.INTERNAL_INFORMATION = undefined;
    switch (windows.ntdll.NtQueryInformationFile(
        handle,
        &io_status_block,
        &info,
        @sizeOf(windows.FILE.INTERNAL_INFORMATION),
        .Internal,
    )) {
        .SUCCESS => {},
        else => return error.Unexpected,
    }
    var vol_dev: u64 = 0;
    var vol_buf: [@sizeOf(windows.FILE.FS_VOLUME_INFORMATION) + 128]u8 align(@alignOf(windows.FILE.FS_VOLUME_INFORMATION)) = undefined;
    switch (windows.ntdll.NtQueryVolumeInformationFile(
        handle,
        &io_status_block,
        &vol_buf,
        vol_buf.len,
        .Volume,
    )) {
        .SUCCESS, .BUFFER_OVERFLOW => {
            const vol: *const windows.FILE.FS_VOLUME_INFORMATION = @ptrCast(&vol_buf);
            vol_dev = vol.VolumeSerialNumber;
        },
        else => {},
    }
    return .{
        .dev = vol_dev,
        .ino = toU64(info.IndexNumber),
    };
}

fn wasiId(handle: std.os.wasi.fd_t) Error!Id {
    var st: std.os.wasi.filestat_t = undefined;
    if (std.os.wasi.fd_filestat_get(handle, &st) != .SUCCESS) return error.Unexpected;
    return .{
        .dev = st.dev,
        .ino = st.ino,
    };
}

fn linuxId(handle: std.posix.fd_t) Error!Id {
    var stx = std.mem.zeroes(std.os.linux.Statx);
    const rc = std.os.linux.statx(handle, "", std.os.linux.AT.EMPTY_PATH, std.os.linux.STATX.BASIC_STATS, &stx);
    switch (std.os.linux.errno(rc)) {
        .SUCCESS => {},
        else => return error.Unexpected,
    }
    const dev = (@as(u64, stx.dev_major) << 32) | @as(u64, stx.dev_minor);
    return .{ .dev = dev, .ino = stx.ino };
}

fn posixId(handle: std.posix.fd_t) Error!Id {
    var st: std.c.Stat = undefined;
    if (std.c.fstat(handle, &st) != 0) return error.Unexpected;
    return .{
        .dev = toU64(st.dev),
        .ino = toU64(st.ino),
    };
}

fn toU64(value: anytype) u64 {
    const info = @typeInfo(@TypeOf(value)).int;
    if (info.signedness == .unsigned) return @intCast(value);
    const unsigned = @Int(.unsigned, info.bits);
    return unsigned: {
        const bits: unsigned = @bitCast(value);
        break :unsigned @intCast(bits);
    };
}

test "opening the same file twice yields the same identity" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "a.txt", .data = "a" });
    const first = try tmp.dir.openFile(std.testing.io, "a.txt", .{});
    defer first.close(std.testing.io);
    const second = try tmp.dir.openFile(std.testing.io, "a.txt", .{});
    defer second.close(std.testing.io);
    const a = try fromFile(std.testing.io, first);
    const b = try fromFile(std.testing.io, second);
    try std.testing.expect(a.eql(b));

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "b.txt", .data = "b" });
    const other = try tmp.dir.openFile(std.testing.io, "b.txt", .{});
    defer other.close(std.testing.io);
    const c = try fromFile(std.testing.io, other);
    try std.testing.expect(!a.eql(c));
}

test "128-bit ReFS file IDs distinguish high 64-bit halves and detect zero" {
    const z = Id{ .dev = 0, .ino = 0, .ino_hi = 0 };
    try std.testing.expect(z.isZero());

    const refs_a = Id{ .dev = 0x1122, .ino = 0, .ino_hi = 1 };
    const refs_b = Id{ .dev = 0x1122, .ino = 0, .ino_hi = 2 };
    const refs_a2 = Id{ .dev = 0x1122, .ino = 0, .ino_hi = 1 };
    try std.testing.expect(!refs_a.isZero());
    try std.testing.expect(!refs_a.eql(refs_b));
    try std.testing.expect(refs_a.eql(refs_a2));
}
