//! Directory enumeration using a caller-supplied 32 KiB buffer.
//!
//! - On Linux and BSDs, uses `std.Io.Dir.Reader` with `.state = .reading` on freshly opened
//!   directories, eliminating the redundant initial `lseek(fd, 0, SEEK_SET)` syscall.
//! - On macOS / Darwin, uses `getattrlistbulk(2)` to retrieve `name + objtype + dev/ino + size`
//!   in a single syscall per batch (falling back transparently to `std.Io.Dir.Reader` if an
//!   exotic/virtual filesystem returns `ENOTSUP`/`EINVAL`), allowing downstream walkers and
//!   searchers to skip per-file `fstat64` and bypass `open` on zero-byte files.

const builtin = @import("builtin");
const std = @import("std");

pub const buffer_len: usize = 32 * 1024;

const is_darwin: bool = builtin.os.tag.isDarwin();
const skip_initial_lseek: bool = switch (builtin.os.tag) {
    .linux,
    .macos,
    .ios,
    .tvos,
    .watchos,
    .visionos,
    .maccatalyst,
    .freebsd,
    .openbsd,
    .netbsd,
    .dragonfly,
    .illumos,
    => true,
    else => false,
};

pub const RichEntry = struct {
    name: []const u8,
    kind: std.Io.File.Kind,
    inode: std.Io.File.INode,
    /// Device ID when populated directly by bulk directory listing (e.g. macOS `getattrlistbulk`).
    dev: ?u64 = null,
    /// Regular-file byte size when populated directly by bulk directory listing.
    size: ?u64 = null,
};

// macOS / Darwin `getattrlistbulk(2)` ABI definitions (`<sys/attr.h>`, `<sys/vnode.h>`).
const ATTR_BIT_MAP_COUNT: u16 = 5;
const ATTR_CMN_NAME: u32 = 0x0000_0001;
const ATTR_CMN_DEVID: u32 = 0x0000_0002;
const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
const ATTR_CMN_FILEID: u32 = 0x0200_0000;
const ATTR_CMN_ERROR: u32 = 0x2000_0000;
const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
const ATTR_FILE_DATALENGTH: u32 = 0x0000_0200;

const AttrList = extern struct {
    bitmapcount: u16 = ATTR_BIT_MAP_COUNT,
    reserved: u16 = 0,
    commonattr: u32 = 0,
    volattr: u32 = 0,
    dirattr: u32 = 0,
    fileattr: u32 = 0,
    forkattr: u32 = 0,
};

const AttributeSet = extern struct {
    commonattr: u32,
    volattr: u32,
    dirattr: u32,
    fileattr: u32,
    forkattr: u32,
};

const AttrReference = extern struct {
    dataoffset: i32,
    length: u32,
};

const DarwinBulkState = if (is_darwin) struct {
    dir: std.Io.Dir,
    scratch: []u8,
    pos: usize = 0,
    remaining: usize = 0,
    done: bool = false,
    started: bool = false,
    use_bulk: bool = true,
} else struct {};

const darwin_getattrlistbulk = if (is_darwin) struct {
    extern "c" fn getattrlistbulk(
        dirfd: std.posix.fd_t,
        attrList: *const AttrList,
        attrBuf: *anyopaque,
        bufSize: usize,
        options: u64,
    ) c_int;
}.getattrlistbulk else void;

pub const Lister = struct {
    reader: std.Io.Dir.Reader,
    bulk: DarwinBulkState,

    /// Initializes a directory lister for a freshly opened `dir` positioned at offset 0.
    pub fn init(dir: std.Io.Dir, scratch: []align(@alignOf(usize)) u8) Lister {
        std.debug.assert(scratch.len >= std.Io.Dir.Reader.min_buffer_len);
        var reader = std.Io.Dir.Reader.init(dir, scratch);
        if (comptime skip_initial_lseek) {
            // `dir` is freshly opened at offset 0; skip the redundant initial `lseek(fd, 0, SEEK_SET)`.
            reader.state = .reading;
        }
        return .{
            .reader = reader,
            .bulk = if (comptime is_darwin) .{
                .dir = dir,
                .scratch = scratch,
            } else .{},
        };
    }

    pub fn fill(self: *Lister, io: std.Io, out: []std.Io.Dir.Entry) std.Io.Dir.Reader.Error!usize {
        if (comptime is_darwin) {
            if (self.bulk.use_bulk) {
                var rich_buf: [64]RichEntry = undefined;
                const cap = @min(out.len, rich_buf.len);
                const n = try self.fillRich(io, rich_buf[0..cap]);
                for (rich_buf[0..n], 0..) |e, i| {
                    out[i] = .{
                        .name = e.name,
                        .kind = e.kind,
                        .inode = e.inode,
                    };
                }
                return n;
            }
        }
        if (self.reader.state == .finished) return 0;
        return self.reader.read(io, out);
    }

    pub fn fillRich(self: *Lister, io: std.Io, out: []RichEntry) std.Io.Dir.Reader.Error!usize {
        if (out.len == 0) return 0;
        if (comptime is_darwin) {
            if (self.bulk.use_bulk) {
                return self.fillDarwinBulk(io, out);
            }
        }
        if (self.reader.state == .finished) return 0;
        var tmp: [64]std.Io.Dir.Entry = undefined;
        const cap = @min(out.len, tmp.len);
        const n = try self.reader.read(io, tmp[0..cap]);
        for (tmp[0..n], 0..) |e, i| {
            out[i] = .{
                .name = e.name,
                .kind = e.kind,
                .inode = e.inode,
                .dev = null,
                .size = null,
            };
        }
        return n;
    }

    fn fillDarwinBulk(self: *Lister, io: std.Io, out: []RichEntry) std.Io.Dir.Reader.Error!usize {
        if (comptime !is_darwin) unreachable;
        if (self.bulk.done) return 0;

        var out_idx: usize = 0;
        while (out_idx < out.len) {
            if (self.bulk.remaining == 0) {
                // Do not overwrite `self.bulk.scratch` while `out[0..out_idx]` still borrows
                // name slices from the previous batch.
                if (out_idx != 0) break;

                try io.checkCancel();
                const req = AttrList{
                    .commonattr = ATTR_CMN_RETURNED_ATTRS |
                        ATTR_CMN_ERROR |
                        ATTR_CMN_NAME |
                        ATTR_CMN_DEVID |
                        ATTR_CMN_OBJTYPE |
                        ATTR_CMN_FILEID,
                    .fileattr = ATTR_FILE_DATALENGTH,
                };
                const rc: c_int = while (true) {
                    const r = darwin_getattrlistbulk(
                        self.bulk.dir.handle,
                        &req,
                        self.bulk.scratch.ptr,
                        self.bulk.scratch.len,
                        0,
                    );
                    if (r >= 0) break r;
                    const err = std.posix.errno(r);
                    if (err == .INTR) {
                        try io.checkCancel();
                        continue;
                    }
                    // If the first call reports unsupported on a virtual/exotic FS
                    // (e.g. devfs/autofs/FUSE), or if a small buffer hits ERANGE on any batch,
                    // transparently fall back to `getdirentries` (preserving dirfd position after batch 1).
                    if (err == .RANGE or (!self.bulk.started and (err == .OPNOTSUPP or err == .NOSYS or err == .INVAL))) {
                        self.bulk.use_bulk = false;
                        self.reader.state = if (self.bulk.started) .reading else .reset;
                        return self.fillRich(io, out);
                    }
                    return switch (err) {
                        .ACCES => error.AccessDenied,
                        .NOENT => blk: {
                            self.bulk.done = true;
                            break :blk 0;
                        },
                        else => error.Unexpected,
                    };
                };

                self.bulk.started = true;
                if (rc == 0) {
                    self.bulk.done = true;
                    break;
                }
                self.bulk.pos = 0;
                self.bulk.remaining = @intCast(rc);
            }

            const buf = self.bulk.scratch;
            while (self.bulk.remaining > 0 and out_idx < out.len) {
                if (self.bulk.pos + 4 > buf.len) {
                    self.bulk.remaining = 0;
                    break;
                }
                const entry_start = self.bulk.pos;
                const entry_len = readUnaligned(u32, buf, entry_start);
                if (entry_len < 4 + @sizeOf(AttributeSet) or entry_start + entry_len > buf.len) {
                    self.bulk.remaining = 0;
                    break;
                }
                const entry_end = entry_start + entry_len;
                self.bulk.pos = entry_end;
                self.bulk.remaining -= 1;

                var cursor: usize = entry_start + 4;
                const returned = readUnaligned(AttributeSet, buf, cursor);
                cursor += @sizeOf(AttributeSet);

                // Per `getattrlistbulk(2)`: ATTR_CMN_ERROR immediately follows ATTR_CMN_RETURNED_ATTRS.
                var entry_err: u32 = 0;
                if ((returned.commonattr & ATTR_CMN_ERROR) != 0) {
                    if (cursor + 4 > entry_end) continue;
                    entry_err = readUnaligned(u32, buf, cursor);
                    cursor += 4;
                }

                var name: []const u8 = &.{};
                if ((returned.commonattr & ATTR_CMN_NAME) != 0) {
                    if (cursor + @sizeOf(AttrReference) > entry_end) continue;
                    const ref_pos = cursor;
                    const name_ref = readUnaligned(AttrReference, buf, cursor);
                    cursor += @sizeOf(AttrReference);
                    if (name_ref.dataoffset >= 0) {
                        const off: usize = @intCast(name_ref.dataoffset);
                        const name_start = ref_pos + off;
                        const raw_len: usize = name_ref.length;
                        if (name_start <= entry_end and raw_len <= entry_end - name_start) {
                            const raw = buf[name_start .. name_start + raw_len];
                            name = std.mem.sliceTo(raw, 0);
                        }
                    }
                }

                if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) {
                    continue;
                }

                if (entry_err != 0) {
                    // Preserve entry name as `.unknown` so caller can stat/report exact error.
                    out[out_idx] = .{
                        .name = name,
                        .kind = .unknown,
                        .inode = 0,
                        .dev = null,
                        .size = null,
                    };
                    out_idx += 1;
                    continue;
                }

                var dev: ?u64 = null;
                if ((returned.commonattr & ATTR_CMN_DEVID) != 0) {
                    if (cursor + 4 > entry_end) continue;
                    const raw_dev = readUnaligned(i32, buf, cursor);
                    cursor += 4;
                    dev = @as(u64, @as(u32, @bitCast(raw_dev)));
                }

                var kind: std.Io.File.Kind = .unknown;
                if ((returned.commonattr & ATTR_CMN_OBJTYPE) != 0) {
                    if (cursor + 4 > entry_end) continue;
                    const obj_type = readUnaligned(u32, buf, cursor);
                    cursor += 4;
                    kind = vtypeToKind(obj_type);
                }

                var inode: std.Io.File.INode = 0;
                if ((returned.commonattr & ATTR_CMN_FILEID) != 0) {
                    if (cursor + 8 > entry_end) continue;
                    inode = @intCast(readUnaligned(u64, buf, cursor));
                    cursor += 8;
                }

                var size: ?u64 = null;
                if ((returned.fileattr & ATTR_FILE_DATALENGTH) != 0) {
                    if (cursor + 8 <= entry_end) {
                        const data_len = readUnaligned(i64, buf, cursor);
                        cursor += 8;
                        if (data_len >= 0 and kind == .file) {
                            size = @intCast(data_len);
                        }
                    }
                }

                out[out_idx] = .{
                    .name = name,
                    .kind = kind,
                    .inode = inode,
                    .dev = dev,
                    .size = size,
                };
                out_idx += 1;
            }
        }
        return out_idx;
    }
};

inline fn readUnaligned(comptime T: type, buf: []const u8, offset: usize) T {
    return @as(*align(1) const T, @ptrCast(buf.ptr + offset)).*;
}

fn vtypeToKind(vtype: u32) std.Io.File.Kind {
    // `<sys/vnode.h>` enum vtype: VREG=1, VDIR=2, VBLK=3, VCHR=4, VLNK=5, VSOCK=6, VFIFO=7.
    return switch (vtype) {
        1 => .file,
        2 => .directory,
        3 => .block_device,
        4 => .character_device,
        5 => .sym_link,
        6 => .unix_domain_socket,
        7 => .named_pipe,
        else => .unknown,
    };
}

test "Lister.fillRich enumerates files, dirs, zero-byte files, and sizes accurately" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;

    try tmp.dir.writeFile(io, .{ .sub_path = "empty.txt", .data = "" });
    try tmp.dir.writeFile(io, .{ .sub_path = "hello.txt", .data = "hello world\n" });
    try tmp.dir.createDir(io, "subdir", .default_dir);

    // Re-open directory freshly with iterate=true as callers do.
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const plen = try tmp.dir.realPath(io, &path_buf);
    var dir = try std.Io.Dir.openDirAbsolute(io, path_buf[0..plen], .{ .iterate = true });
    defer dir.close(io);

    const scratch = try std.testing.allocator.alignedAlloc(
        u8,
        std.mem.Alignment.fromByteUnits(@alignOf(usize)),
        buffer_len,
    );
    defer std.testing.allocator.free(scratch);

    var lister = Lister.init(dir, scratch);
    var entries: [2]RichEntry = undefined; // intentionally small to exercise multi-call draining!

    var saw_empty = false;
    var saw_hello = false;
    var saw_subdir = false;
    var total: usize = 0;

    while (true) {
        const n = try lister.fillRich(io, &entries);
        if (n == 0) break;
        for (entries[0..n]) |e| {
            total += 1;
            if (std.mem.eql(u8, e.name, "empty.txt")) {
                saw_empty = true;
                try std.testing.expectEqual(std.Io.File.Kind.file, e.kind);
                if (comptime is_darwin) {
                    try std.testing.expectEqual(@as(?u64, 0), e.size);
                    try std.testing.expect(e.dev != null);
                    try std.testing.expect(e.inode != 0);
                }
            } else if (std.mem.eql(u8, e.name, "hello.txt")) {
                saw_hello = true;
                try std.testing.expectEqual(std.Io.File.Kind.file, e.kind);
                if (comptime is_darwin) {
                    try std.testing.expectEqual(@as(?u64, 12), e.size);
                    try std.testing.expect(e.dev != null);
                    try std.testing.expect(e.inode != 0);
                }
            } else if (std.mem.eql(u8, e.name, "subdir")) {
                saw_subdir = true;
                try std.testing.expectEqual(std.Io.File.Kind.directory, e.kind);
                if (comptime is_darwin) {
                    try std.testing.expectEqual(@as(?u64, null), e.size);
                }
            }
        }
    }

    try std.testing.expectEqual(@as(usize, 3), total);
    try std.testing.expect(saw_empty);
    try std.testing.expect(saw_hello);
    try std.testing.expect(saw_subdir);
}
