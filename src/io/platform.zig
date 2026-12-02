//! Platform-specific OS and ISA optimization helpers with strict compile-time guards.
//!
//! All operating-system syscalls and target-specific hints are gated via `comptime` checks
//! on `builtin.os.tag` and `builtin.cpu` so non-Linux, non-POSIX, and baseline-ISA builds
//! compile cleanly without linking `libc`.

const builtin = @import("builtin");
const std = @import("std");

const is_darwin: bool = builtin.os.tag.isDarwin();
const is_bsd_with_libc: bool = switch (builtin.os.tag) {
    .freebsd, .openbsd, .netbsd, .dragonfly => builtin.link_libc,
    else => false,
};

/// Advises the OS kernel that `file` will be read sequentially from start to end,
/// expanding kernel readahead windows for cold NVMe/disk streaming.
/// No-op on platforms without a direct sequential readahead hint.
pub inline fn adviseSequentialFile(file: std.Io.File) void {
    switch (comptime builtin.os.tag) {
        .linux => {
            // POSIX_FADV_SEQUENTIAL = 2 on all Linux architectures.
            _ = std.os.linux.fadvise(file.handle, 0, 0, 2);
        },
        .macos, .ios, .tvos, .watchos, .visionos, .maccatalyst => {
            _ = std.c.fcntl(file.handle, std.c.F.RDAHEAD, @as(c_int, 1));
        },
        else => {},
    }
}

/// Advises the OS kernel that mapped pages in `memory` will be accessed sequentially
/// and encourages transparent huge pages where supported.
pub inline fn adviseMappedSequential(memory: []align(std.heap.page_size_min) const u8) void {
    switch (comptime builtin.os.tag) {
        .linux => {
            const ptr: [*]align(std.heap.page_size_min) u8 = @ptrFromInt(@intFromPtr(memory.ptr));
            std.posix.madvise(ptr, memory.len, std.posix.MADV.SEQUENTIAL) catch {};
            if (comptime @hasDecl(std.posix.MADV, "HUGEPAGE")) {
                std.posix.madvise(ptr, memory.len, std.posix.MADV.HUGEPAGE) catch {};
            }
        },
        .macos, .ios, .tvos, .watchos, .visionos, .maccatalyst => {
            const ptr: [*]align(std.heap.page_size_min) u8 = @ptrFromInt(@intFromPtr(memory.ptr));
            std.posix.madvise(ptr, memory.len, std.posix.MADV.SEQUENTIAL) catch {};
        },
        else => {
            if (comptime is_bsd_with_libc and @TypeOf(std.posix.MADV) != void and @hasDecl(std.posix.MADV, "SEQUENTIAL")) {
                const ptr: [*]align(std.heap.page_size_min) u8 = @ptrFromInt(@intFromPtr(memory.ptr));
                std.posix.madvise(ptr, memory.len, std.posix.MADV.SEQUENTIAL) catch {};
            }
        },
    }
}

var cached_optimal_workers: std.atomic.Value(u32) = .init(0);

/// Returns the preferred auto worker count for CPU-intensive parallel search.
///
/// On Apple Silicon / Darwin, queries `hw.perflevel0.physicalcpu` (P-cores) first,
/// falling back to `hw.physicalcpu` and finally `std.Thread.getCpuCount()`. Using P-cores
/// avoids heterogeneous P+E straggler stalls on Apple Silicon. Always returns at least `1`.
pub fn optimalSearchWorkers() u32 {
    if (comptime builtin.single_threaded) return 1;
    const prev = cached_optimal_workers.load(.acquire);
    if (prev != 0) return prev;

    const detected = detectOptimalSearchWorkers();
    cached_optimal_workers.store(detected, .release);
    return detected;
}

fn detectOptimalSearchWorkers() u32 {
    if (comptime is_darwin) {
        if (darwinSysctlU32("hw.perflevel0.physicalcpu")) |p_cores| {
            if (p_cores > 0) return p_cores;
        }
        if (darwinSysctlU32("hw.physicalcpu")) |phys| {
            if (phys > 0) return phys;
        }
    }
    const n = std.Thread.getCpuCount() catch 1;
    const clamped = @max(@as(usize, 1), @min(n, @as(usize, std.math.maxInt(u32))));
    return @intCast(clamped);
}

fn darwinSysctlU32(name: [*:0]const u8) ?u32 {
    if (comptime !is_darwin) return null;
    var val: u32 = 0;
    var len: usize = @sizeOf(u32);
    if (std.c.sysctlbyname(name, &val, &len, null, 0) != 0) return null;
    if (len != @sizeOf(u32)) return null;
    return val;
}

/// Hints to the OS scheduler that the current worker thread is executing latency-sensitive
/// search work. On Darwin, sets `QOS_CLASS_USER_INITIATED` so worker threads are scheduled
/// onto performance cores rather than throttled efficiency cores.
pub inline fn setSearchThreadQos() void {
    if (comptime is_darwin) {
        _ = std.c.pthread_set_qos_class_self_np(.USER_INITIATED, 0);
    }
}

/// Thread-safe concurrent positional file reader for `RandomAccess` intra-source parallel search.
///
/// On POSIX systems, `pread(2)` is stateless and lock-free across threads on a single fd, so this
/// is a zero-overhead wrapper around `file.readPositional`.
///
/// On Windows, `std.Io.Dir.openFile` opens files with `FILE_SYNCHRONOUS_IO_NONALERT`
/// (`FO_SYNCHRONOUS_IO`), which causes `ntoskrnl` `NtReadFile` to acquire `FILE_OBJECT->Lock`
/// exclusively across threads even when an explicit `ByteOffset` is provided. To eliminate
/// kernel-level serialization and avoid mutating the caller's `CurrentByteOffset`, each concurrent
/// reader claims an independent `FILE_OBJECT` reopened lazily via `NtCreateFile` (relative to the
/// original handle with an empty `ObjectName`, mirroring Win32 `ReOpenFile`) from a lock-free
/// 64-slot pool and closes all reopened handles in `deinit()`.
pub const ParallelFileReader = if (builtin.os.tag == .windows)
    WindowsParallelFileReader
else
    PosixParallelFileReader;

const PosixParallelFileReader = struct {
    file: std.Io.File,
    io: std.Io,

    pub fn init(io: std.Io, file: std.Io.File) PosixParallelFileReader {
        return .{ .file = file, .io = io };
    }

    pub fn deinit(_: *PosixParallelFileReader) void {}

    pub fn readAt(self: *PosixParallelFileReader, offset: u64, dest: []u8) anyerror!usize {
        return self.file.readPositional(self.io, &.{dest}, offset);
    }

    pub fn readAtCallback(ctx: ?*anyopaque, offset: u64, dest: []u8) anyerror!usize {
        const self: *PosixParallelFileReader = @ptrCast(@alignCast(ctx.?));
        return self.readAt(offset, dest);
    }
};

const WindowsParallelFileReader = struct {
    const slot_count = 64;

    file: std.Io.File,
    io: std.Io,
    slot_busy: std.atomic.Value(u64) = .init(0),
    slot_handles: [slot_count]?std.os.windows.HANDLE = @splat(null),
    reopen_failed: std.atomic.Value(bool) = .init(false),

    pub fn init(io: std.Io, file: std.Io.File) WindowsParallelFileReader {
        return .{ .file = file, .io = io };
    }

    pub fn deinit(self: *WindowsParallelFileReader) void {
        for (&self.slot_handles) |*slot| {
            if (slot.*) |h| {
                std.os.windows.CloseHandle(h);
                slot.* = null;
            }
        }
    }

    fn acquireSlot(self: *WindowsParallelFileReader) ?u6 {
        var cur = self.slot_busy.load(.acquire);
        while (cur != ~@as(u64, 0)) {
            const bit: u6 = @intCast(@ctz(~cur));
            const next = cur | (@as(u64, 1) << bit);
            if (self.slot_busy.cmpxchgWeak(cur, next, .acq_rel, .acquire)) |observed| {
                cur = observed;
            } else {
                return bit;
            }
        }
        return null;
    }

    fn releaseSlot(self: *WindowsParallelFileReader, bit: u6) void {
        _ = self.slot_busy.fetchAnd(~(@as(u64, 1) << bit), .release);
    }

    fn reopenReadHandle(orig: std.os.windows.HANDLE) ?std.os.windows.HANDLE {
        const w = std.os.windows;
        var handle: w.HANDLE = undefined;
        var iosb: w.IO_STATUS_BLOCK = undefined;
        var empty_name: w.UNICODE_STRING = .{
            .Length = 0,
            .MaximumLength = 0,
            .Buffer = null,
        };
        const obj_attr = w.OBJECT.ATTRIBUTES{
            .RootDirectory = orig,
            .ObjectName = &empty_name,
        };
        const status = w.ntdll.NtCreateFile(
            &handle,
            .{
                .STANDARD = .{ .SYNCHRONIZE = true },
                .GENERIC = .{ .READ = true },
            },
            &obj_attr,
            &iosb,
            null,
            .{ .NORMAL = true },
            .VALID_FLAGS,
            .OPEN,
            .{
                .IO = .SYNCHRONOUS_NONALERT,
                .NON_DIRECTORY_FILE = true,
            },
            null,
            0,
        );
        if (status != .SUCCESS) return null;
        return handle;
    }

    pub fn readAt(self: *WindowsParallelFileReader, offset: u64, dest: []u8) anyerror!usize {
        if (!self.reopen_failed.load(.monotonic)) {
            if (self.acquireSlot()) |bit| {
                defer self.releaseSlot(bit);
                const h = self.slot_handles[bit] orelse blk: {
                    const reopened = reopenReadHandle(self.file.handle) orelse {
                        self.reopen_failed.store(true, .release);
                        return self.file.readPositional(self.io, &.{dest}, offset);
                    };
                    self.slot_handles[bit] = reopened;
                    break :blk reopened;
                };
                const worker_file = std.Io.File{
                    .handle = h,
                    .flags = .{ .nonblocking = false },
                };
                return worker_file.readPositional(self.io, &.{dest}, offset);
            }
        }
        return self.file.readPositional(self.io, &.{dest}, offset);
    }

    pub fn readAtCallback(ctx: ?*anyopaque, offset: u64, dest: []u8) anyerror!usize {
        const self: *WindowsParallelFileReader = @ptrCast(@alignCast(ctx.?));
        return self.readAt(offset, dest);
    }
};

/// Portable atomic `u64` counter that aliases `std.atomic.Value(u64)` on multi-threaded
/// 64-bit targets and falls back to a plain `u64` on single-threaded targets (e.g. `wasm32-wasi`)
/// where 64-bit hardware atomics are unavailable.
pub const AtomicU64 = if (builtin.single_threaded) struct {
    raw: u64 = 0,

    pub inline fn init(v: u64) @This() {
        return .{ .raw = v };
    }

    pub inline fn load(self: *const @This(), _: std.builtin.AtomicOrder) u64 {
        return self.raw;
    }

    pub inline fn store(self: *@This(), v: u64, _: std.builtin.AtomicOrder) void {
        self.raw = v;
    }

    pub inline fn fetchAdd(self: *@This(), delta: u64, _: std.builtin.AtomicOrder) u64 {
        const prev = self.raw;
        self.raw +%= delta;
        return prev;
    }

    pub inline fn cmpxchgWeak(
        self: *@This(),
        expected: u64,
        new_val: u64,
        _: std.builtin.AtomicOrder,
        _: std.builtin.AtomicOrder,
    ) ?u64 {
        if (self.raw == expected) {
            self.raw = new_val;
            return null;
        }
        return self.raw;
    }
} else std.atomic.Value(u64);

/// True at comptime when targeting `x86_64` with AVX2 enabled.
pub const has_x86_avx2: bool = builtin.cpu.arch == .x86_64 and
    std.Target.x86.featureSetHas(builtin.cpu.features, .avx2);

/// True at comptime when targeting `aarch64` with NEON enabled.
pub const has_aarch64_neon: bool = builtin.cpu.arch == .aarch64 and
    std.Target.aarch64.featureSetHas(builtin.cpu.features, .neon);

test "optimalSearchWorkers returns positive bounded count and caches consistently" {
    const w1 = optimalSearchWorkers();
    const w2 = optimalSearchWorkers();
    try std.testing.expect(w1 >= 1);
    try std.testing.expectEqual(w1, w2);
    if (!builtin.single_threaded) {
        const logical = std.Thread.getCpuCount() catch 1;
        try std.testing.expect(@as(usize, w1) <= @max(@as(usize, 1), logical));
    }
    setSearchThreadQos();
}

test "adviseSequentialFile and ParallelFileReader read file accurately" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    const payload = "0123456789abcdef_parallel_positional_read_test";
    try tmp.dir.writeFile(io, .{ .sub_path = "ra.txt", .data = payload });
    const file = try tmp.dir.openFile(io, "ra.txt", .{});
    defer file.close(io);

    adviseSequentialFile(file);

    var pfr = ParallelFileReader.init(io, file);
    defer pfr.deinit();

    var buf: [64]u8 = undefined;
    const n1 = try ParallelFileReader.readAtCallback(&pfr, 0, buf[0..16]);
    try std.testing.expectEqual(@as(usize, 16), n1);
    try std.testing.expectEqualStrings(payload[0..16], buf[0..16]);

    const n2 = try pfr.readAt(16, buf[16..payload.len]);
    try std.testing.expectEqual(payload.len - 16, n2);
    try std.testing.expectEqualStrings(payload, buf[0..payload.len]);
}
