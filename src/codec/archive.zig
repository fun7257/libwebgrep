//! [Module] codec/archive.zig
//! [Layer] Layer 3 — Zero-Disk-Landing In-Memory Archive Unpacker
//! [Role] Unpacks `.tar`, `.tar.gz`/`.tgz`, `.tar.zst`, `.tar.xz`, and `.zip` archives purely in memory
//!        into a virtual `source.Node` / `source.Memory` hierarchy with strict bomb, entry, and path-traversal guards.

const std = @import("std");
pub const source_mod = @import("../source.zig");
pub const decompress_mod = @import("decompress.zig");
const crc32_hw = @import("crc32_hw.zig");

pub const ArchiveFormat = enum {
    auto,
    tar,
    tar_gz,
    tar_zst,
    tar_xz,
    tar_bz2,
    tar_lz4,
    zip,
};

pub const ArchiveEntryMeta = struct {
    path: []const u8,
    kind: source_mod.Kind,
    size: u64,
    compressed_size: u64,
    mtime: ?i64 = null,
};

pub const ArchiveOptions = struct {
    format: ArchiveFormat = .auto,
    max_entries: usize = 10_000,
    max_entry_bytes: u64 = 64 * 1024 * 1024,
    max_total_bytes: u64 = 256 * 1024 * 1024,
    max_compression_ratio: u64 = 100,
    /// Maximum nesting depth for expanding inner archives (e.g. `.tar.gz` inside `.zip`). `0` disables nested expansion.
    max_archive_depth: usize = 0,
    entry_filter: ?*const fn (?*anyopaque, ArchiveEntryMeta) bool = null,
    entry_filter_ctx: ?*anyopaque = null,
};

pub const ArchiveError = error{
    UnsupportedFormat,
    CorruptArchive,
    ArchiveLimit,
    PathTraversal,
    OutOfMemory,
};

const TempNode = struct {
    name: []const u8,
    kind: source_mod.Kind,
    bytes: []const u8 = &.{},
    mtime: ?i64 = null,
    children: std.ArrayList(*TempNode) = .empty,
    /// Lazy name -> child-index map allocated on `scratch_alloc` once a directory exceeds 15 children.
    child_index: std.StringHashMapUnmanaged(usize) = .empty,

    fn findChild(self: *const TempNode, name: []const u8) ?*TempNode {
        if (self.child_index.count() > 0) {
            if (self.child_index.get(name)) |idx| return self.children.items[idx];
            return null;
        }
        for (self.children.items) |child| {
            if (std.mem.eql(u8, child.name, name)) return child;
        }
        return null;
    }

    fn appendChild(self: *TempNode, arena_alloc: std.mem.Allocator, scratch_alloc: std.mem.Allocator, child: *TempNode) error{OutOfMemory}!void {
        const new_idx = self.children.items.len;
        try self.children.append(arena_alloc, child);
        if (self.child_index.count() > 0) {
            try self.child_index.put(scratch_alloc, child.name, new_idx);
        } else if (self.children.items.len >= 16) {
            try self.child_index.ensureTotalCapacity(scratch_alloc, 32);
            for (self.children.items, 0..) |c, i| {
                self.child_index.putAssumeCapacity(c.name, i);
            }
        }
    }
};

fn freeTempIndices(scratch_alloc: std.mem.Allocator, node: *TempNode) void {
    for (node.children.items) |child| {
        if (child.kind == .directory) freeTempIndices(scratch_alloc, child);
    }
    node.child_index.deinit(scratch_alloc);
    node.child_index = .empty;
}

pub const ArchiveTree = struct {
    arena: std.heap.ArenaAllocator,
    root_node: *const source_mod.Node,
    memory: source_mod.Memory,

    pub fn initFromSlice(
        allocator: std.mem.Allocator,
        archive_bytes: []const u8,
        options: ArchiveOptions,
    ) ArchiveError!ArchiveTree {
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const arena_alloc = arena.allocator();

        const root_temp = try arena_alloc.create(TempNode);
        root_temp.* = .{
            .name = "",
            .kind = .directory,
        };
        defer freeTempIndices(allocator, root_temp);

        if (archive_bytes.len > 0) {
            var state = UnpackState{
                .root_archive_bytes = @max(@as(u64, 1), @as(u64, archive_bytes.len)),
            };
            try unpackArchiveSlice(arena_alloc, allocator, archive_bytes, root_temp, options, &state);
        } else if (options.format == .zip) {
            return error.CorruptArchive;
        }

        const frozen_root = try freezeTree(arena_alloc, root_temp);
        return .{
            .arena = arena,
            .root_node = frozen_root,
            .memory = .{ .root = frozen_root },
        };
    }

    pub fn initFromReader(
        allocator: std.mem.Allocator,
        reader: *std.Io.Reader,
        options: ArchiveOptions,
    ) ArchiveError!ArchiveTree {
        var raw_buf = std.ArrayList(u8).empty;
        defer raw_buf.deinit(allocator);

        var chunk: [16384]u8 = undefined;
        var total_read: u64 = 0;
        while (true) {
            const n = reader.readSliceShort(&chunk) catch return error.CorruptArchive;
            if (n == 0) break;
            total_read = std.math.add(u64, total_read, n) catch return error.ArchiveLimit;
            if (total_read > options.max_total_bytes) return error.ArchiveLimit;
            try raw_buf.appendSlice(allocator, chunk[0..n]);
        }

        return initFromSlice(allocator, raw_buf.items, options);
    }

    pub fn deinit(self: *ArchiveTree) void {
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn source(self: *ArchiveTree) source_mod.Source {
        return self.memory.source();
    }

    pub fn rootNode(self: *const ArchiveTree) *const source_mod.Node {
        return self.root_node;
    }
};

pub fn detectFormat(bytes: []const u8, requested: ArchiveFormat) ArchiveError!ArchiveFormat {
    if (requested != .auto) return requested;
    if (bytes.len == 0) return .tar;

    if (bytes.len >= 4) {
        if (std.mem.eql(u8, bytes[0..4], &std.zip.local_file_header_sig) or
            std.mem.eql(u8, bytes[0..4], &std.zip.end_record_sig) or
            std.mem.eql(u8, bytes[0..4], "PK\x07\x08"))
        {
            return .zip;
        }
    }
    if (bytes.len >= 2 and bytes[0] == 0x1F and bytes[1] == 0x8B) {
        return .tar_gz;
    }
    if (bytes.len >= 4 and std.mem.eql(u8, bytes[0..4], &.{ 0x28, 0xB5, 0x2F, 0xFD })) {
        return .tar_zst;
    }
    if (bytes.len >= 4 and bytes[0] == 'B' and bytes[1] == 'Z' and bytes[2] == 'h' and bytes[3] >= '1' and bytes[3] <= '9') {
        return .tar_bz2;
    }
    if (bytes.len >= 4 and std.mem.eql(u8, bytes[0..4], &.{ 0x04, 0x22, 0x4D, 0x18 })) {
        return .tar_lz4;
    }
    if (bytes.len >= 6 and std.mem.eql(u8, bytes[0..6], &.{ 0xFD, '7', 'z', 'X', 'Z', 0x00 })) {
        return .tar_xz;
    }
    if (looksLikeTar(bytes)) {
        return .tar;
    }
    return error.CorruptArchive;
}

const UnpackState = struct {
    entry_count: usize = 0,
    total_uncompressed: u64 = 0,
    root_archive_bytes: u64 = 1,
    depth: usize = 0,

    fn checkRootRatio(self: *const UnpackState, projected_total: u64, options: ArchiveOptions) ArchiveError!void {
        if (projected_total >= decompress_mod.ratio_check_min_bytes) {
            const max_allowed = std.math.mul(u64, self.root_archive_bytes, options.max_compression_ratio) catch std.math.maxInt(u64);
            if (projected_total > max_allowed) return error.ArchiveLimit;
        }
    }
};

fn unpackArchiveSlice(
    arena_alloc: std.mem.Allocator,
    scratch_alloc: std.mem.Allocator,
    archive_bytes: []const u8,
    root_temp: *TempNode,
    options: ArchiveOptions,
    state: *UnpackState,
) ArchiveError!void {
    const fmt = try detectFormat(archive_bytes, if (state.depth == 0) options.format else .auto);
    switch (fmt) {
        .tar => try unpackTar(arena_alloc, scratch_alloc, archive_bytes, root_temp, options, state),
        .tar_gz, .tar_zst, .tar_xz, .tar_bz2, .tar_lz4 => {
            var dec_bytes: u64 = 0;
            var offset_map = decompress_mod.OffsetMap{};
            defer offset_map.deinit(scratch_alloc);

            const comp_mode: decompress_mod.Compression = switch (fmt) {
                .tar_gz => .gzip,
                .tar_zst => .zstd,
                .tar_xz => .xz,
                .tar_bz2 => .bzip2,
                .tar_lz4 => .lz4,
                else => unreachable,
            };

            // Enforce root-archive compression ratio across nested archive layers so ratio^depth cannot bypass limits.
            const root_ratio_cap = std.math.mul(u64, state.root_archive_bytes, options.max_compression_ratio) catch std.math.maxInt(u64);
            const eff_max_total = @min(
                options.max_total_bytes,
                @max(root_ratio_cap, decompress_mod.ratio_check_min_bytes - 1),
            );

            const decompressed = decompress_mod.decompressSlice(
                scratch_alloc,
                archive_bytes,
                comp_mode,
                state.total_uncompressed,
                eff_max_total,
                options.max_compression_ratio,
                &dec_bytes,
                &offset_map,
            ) catch |err| switch (err) {
                error.DecompressLimit => return error.ArchiveLimit,
                error.CorruptStream => return error.CorruptArchive,
                error.OutOfMemory => return error.OutOfMemory,
            };

            const tar_slice = decompressed orelse return error.CorruptArchive;
            defer scratch_alloc.free(tar_slice);
            try unpackTar(arena_alloc, scratch_alloc, tar_slice, root_temp, options, state);
        },
        .zip => try unpackZip(arena_alloc, scratch_alloc, archive_bytes, root_temp, options, state),
        .auto => unreachable,
    }
}

fn hasNestedArchiveExt(path: []const u8) bool {
    const exts = [_][]const u8{
        ".zip",     ".tar",     ".tar.gz", ".tgz",
        ".tar.zst", ".tzst",    ".tar.xz", ".txz",
        ".tar.bz2", ".tbz2",    ".tar.lz4", ".tlz4",
    };
    for (exts) |ext| {
        if (path.len >= ext.len and std.ascii.eqlIgnoreCase(path[path.len - ext.len ..], ext)) return true;
    }
    return false;
}

fn attachTempChild(
    arena_alloc: std.mem.Allocator,
    scratch_alloc: std.mem.Allocator,
    parent: *TempNode,
    child: *TempNode,
) ArchiveError!void {
    if (parent.findChild(child.name)) |existing| {
        if (existing.kind != child.kind) return error.CorruptArchive;
        if (child.kind == .file) {
            existing.bytes = child.bytes;
            existing.mtime = child.mtime;
        } else if (child.kind == .directory) {
            if (child.mtime) |m| existing.mtime = m;
            for (child.children.items) |grandchild| {
                try attachTempChild(arena_alloc, scratch_alloc, existing, grandchild);
            }
        }
        return;
    }
    try parent.appendChild(arena_alloc, scratch_alloc, child);
}

fn maybeInsertOrExpandNested(
    arena_alloc: std.mem.Allocator,
    scratch_alloc: std.mem.Allocator,
    root: *TempNode,
    clean: []const u8,
    payload: []const u8,
    payload_in_arena: bool,
    mtime_val: ?i64,
    options: ArchiveOptions,
    state: *UnpackState,
) ArchiveError!void {
    if (state.depth < options.max_archive_depth and payload.len > 0 and hasNestedArchiveExt(clean)) {
        if (detectFormat(payload, .auto)) |_| {
            // Unpack into a detached TempNode with a snapshotted state so partial CorruptArchive
            // rollback leaves zero ghost `bundle.tar!` nodes or leaked counts, and outer container
            // bytes are deducted upon successful expansion to avoid double-counting.
            var detached = TempNode{
                .name = "",
                .kind = .directory,
            };
            defer freeTempIndices(scratch_alloc, &detached);

            var nested_state = state.*;
            nested_state.total_uncompressed -|= @as(u64, payload.len);
            nested_state.depth += 1;

            if (unpackArchiveSlice(arena_alloc, scratch_alloc, payload, &detached, options, &nested_state)) |_| {
                // Release temporary lookup maps inside detached before transferring nodes to root
                // so partial OOM during attachTempChild can never double-free any map.
                freeTempIndices(scratch_alloc, &detached);
                const nested_dir_name = try std.fmt.allocPrint(arena_alloc, "{s}!", .{clean});
                const nested_root = try ensureDirPath(arena_alloc, scratch_alloc, root, nested_dir_name, mtime_val);
                for (detached.children.items) |child| {
                    try attachTempChild(arena_alloc, scratch_alloc, nested_root, child);
                }
                state.entry_count = nested_state.entry_count;
                state.total_uncompressed = nested_state.total_uncompressed;
                return;
            } else |err| switch (err) {
                error.CorruptArchive, error.UnsupportedFormat => {
                    const owned = if (payload_in_arena or payload.len == 0) payload else try arena_alloc.dupe(u8, payload);
                    try insertFile(arena_alloc, scratch_alloc, root, clean, owned, mtime_val);
                    return;
                },
                else => return err,
            }
        } else |_| {}
    }
    const owned = if (payload_in_arena or payload.len == 0) payload else try arena_alloc.dupe(u8, payload);
    try insertFile(arena_alloc, scratch_alloc, root, clean, owned, mtime_val);
}

fn looksLikeTar(bytes: []const u8) bool {
    if (bytes.len < 512) return false;
    const block = bytes[0..512];
    if (std.mem.allEqual(u8, block, 0)) return true;
    if (std.mem.eql(u8, block[257..262], "ustar")) return true;
    return hasValidTarChecksum(block);
}

fn hasValidTarChecksum(block: *const [512]u8) bool {
    const raw_chk = block[148..156];
    const ltrimmed = std.mem.trimStart(u8, raw_chk, "0 ");
    const rtrimmed = std.mem.trimEnd(u8, ltrimmed, " \x00");
    if (rtrimmed.len == 0) return false;
    const expected = std.fmt.parseInt(u64, rtrimmed, 8) catch return false;

    var unsigned_sum: u64 = 0;
    var signed_sum: i64 = 0;
    for (block, 0..) |b, i| {
        const v: u8 = if (i >= 148 and i < 156) ' ' else b;
        unsigned_sum += v;
        signed_sum += @as(i8, @bitCast(v));
    }
    return expected == unsigned_sum or expected == @as(u64, @bitCast(signed_sum));
}

pub fn sanitizeArchivePath(raw_path: []const u8) ArchiveError!?[]const u8 {
    if (std.mem.findScalar(u8, raw_path, 0) != null) return error.PathTraversal;
    if (std.mem.findScalar(u8, raw_path, '\\') != null) return error.PathTraversal;
    if (raw_path.len >= 2 and std.ascii.isAlphabetic(raw_path[0]) and raw_path[1] == ':') {
        return error.PathTraversal;
    }

    var it = std.mem.splitScalar(u8, raw_path, '/');
    while (it.next()) |part| {
        if (std.mem.eql(u8, part, "..")) return error.PathTraversal;
        if (part.len >= 2 and std.ascii.isAlphabetic(part[0]) and part[1] == ':') {
            return error.PathTraversal;
        }
    }

    var p = raw_path;
    while (p.len > 0) {
        if (p[0] == '/') {
            p = p[1..];
        } else if (std.mem.startsWith(u8, p, "./")) {
            p = p[2..];
        } else if (std.mem.eql(u8, p, ".")) {
            p = "";
        } else {
            break;
        }
    }
    p = std.mem.trimEnd(u8, p, "/");
    if (p.len == 0 or std.mem.eql(u8, p, ".")) return null;
    return p;
}

fn ensureDirPath(
    arena_alloc: std.mem.Allocator,
    scratch_alloc: std.mem.Allocator,
    root: *TempNode,
    dir_path: []const u8,
    leaf_mtime: ?i64,
) ArchiveError!*TempNode {
    var curr = root;
    var it = std.mem.splitScalar(u8, dir_path, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) return error.PathTraversal;
        if (curr.findChild(seg)) |existing| {
            if (existing.kind != .directory) return error.CorruptArchive;
            curr = existing;
        } else {
            const new_dir = try arena_alloc.create(TempNode);
            new_dir.* = .{
                .name = try arena_alloc.dupe(u8, seg),
                .kind = .directory,
            };
            try curr.appendChild(arena_alloc, scratch_alloc, new_dir);
            curr = new_dir;
        }
    }
    if (leaf_mtime) |m| curr.mtime = m;
    return curr;
}

fn insertFile(
    arena_alloc: std.mem.Allocator,
    scratch_alloc: std.mem.Allocator,
    root: *TempNode,
    clean_path: []const u8,
    payload: []const u8,
    mtime: ?i64,
) ArchiveError!void {
    const parent, const base = if (std.mem.findScalarLast(u8, clean_path, '/')) |slash| blk: {
        const dir = try ensureDirPath(arena_alloc, scratch_alloc, root, clean_path[0..slash], null);
        break :blk .{ dir, clean_path[slash + 1 ..] };
    } else .{ root, clean_path };

    if (base.len == 0 or std.mem.eql(u8, base, ".")) return;
    if (std.mem.eql(u8, base, "..")) return error.PathTraversal;

    if (parent.findChild(base)) |child| {
        if (child.kind != .file) return error.CorruptArchive;
        child.bytes = payload;
        child.mtime = mtime;
        return;
    }

    const new_file = try arena_alloc.create(TempNode);
    new_file.* = .{
        .name = try arena_alloc.dupe(u8, base),
        .kind = .file,
        .bytes = payload,
        .mtime = mtime,
    };
    try parent.appendChild(arena_alloc, scratch_alloc, new_file);
}

fn freezeTree(
    arena_alloc: std.mem.Allocator,
    temp: *const TempNode,
) ArchiveError!*const source_mod.Node {
    const node = try arena_alloc.create(source_mod.Node);
    if (temp.kind == .directory) {
        const children = try arena_alloc.alloc(*const source_mod.Node, temp.children.items.len);
        for (temp.children.items, 0..) |child, i| {
            children[i] = try freezeTree(arena_alloc, child);
        }
        if (children.len > 1) {
            std.mem.sort(*const source_mod.Node, children, {}, struct {
                fn lessThan(_: void, a: *const source_mod.Node, b: *const source_mod.Node) bool {
                    return std.mem.order(u8, a.name, b.name) == .lt;
                }
            }.lessThan);
        }
        node.* = .{
            .name = temp.name,
            .kind = .directory,
            .bytes = &.{},
            .children = children,
            .mtime = temp.mtime,
        };
    } else {
        node.* = .{
            .name = temp.name,
            .kind = temp.kind,
            .bytes = temp.bytes,
            .children = &.{},
            .mtime = temp.mtime,
        };
    }
    return node;
}

pub fn extractTarMtime(header_buf: *const [512]u8) ?i64 {
    const raw = header_buf[136..148];
    if ((raw[0] & 0x80) != 0) {
        const val = std.mem.readInt(i64, raw[4..12], .big);
        return if (val == 0) null else val;
    }
    const ltrimmed = std.mem.trimStart(u8, raw, "0 ");
    const rtrimmed = std.mem.trimEnd(u8, ltrimmed, " \x00");
    if (rtrimmed.len == 0) return null;
    const parsed = std.fmt.parseInt(u64, rtrimmed, 8) catch return null;
    return std.math.cast(i64, parsed);
}

/// Converts MS-DOS 16-bit time (`mod_time`) and 16-bit date (`mod_date`) into UTC Unix epoch seconds.
pub fn dosDateTimeToUnix(mod_time: u16, mod_date: u16) i64 {
    const year: i64 = 1980 + @as(i64, mod_date >> 9);
    const raw_month: u32 = (mod_date >> 5) & 0x0F;
    const month: u32 = std.math.clamp(raw_month, 1, 12);
    const raw_day: u32 = mod_date & 0x1F;
    const day: u32 = std.math.clamp(raw_day, 1, 31);

    const hour: i64 = @min(@as(u16, 23), mod_time >> 11);
    const minute: i64 = @min(@as(u16, 59), (mod_time >> 5) & 0x3F);
    const second: i64 = @min(@as(u16, 59), (mod_time & 0x1F) * 2);

    const y_adj: i64 = year - @as(i64, @intFromBool(month <= 2));
    const era: i64 = @divFloor(y_adj, 400);
    const yoe: u64 = @intCast(y_adj - era * 400);
    const m_u64: u64 = month;
    const d_u64: u64 = day;
    const doy: u64 = (153 * (if (m_u64 > 2) m_u64 - 3 else m_u64 + 9) + 2) / 5 + d_u64 - 1;
    const doe: u64 = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const days: i64 = era * 146097 + @as(i64, @intCast(doe)) - 719468;

    return days * 86400 + hour * 3600 + minute * 60 + second;
}

/// Converts UTC Unix epoch seconds into MS-DOS 16-bit time and date (clamped to 1980..2107).
pub fn unixToDosDateTime(unix_sec: i64) struct { mod_time: u16, mod_date: u16 } {
    const clamped = std.math.clamp(unix_sec, std.time.epoch.dos, 4354819199);
    const days: i64 = @divFloor(clamped, 86400);
    const rem_sec: u32 = @intCast(clamped - days * 86400);
    const hour: u16 = @intCast(rem_sec / 3600);
    const minute: u16 = @intCast((rem_sec % 3600) / 60);
    const sec2: u16 = @intCast((rem_sec % 60) / 2);

    const z: i64 = days + 719468;
    const era: i64 = @divFloor(z, 146097);
    const doe: u64 = @intCast(z - era * 146097);
    const yoe: u64 = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const y_base: i64 = @as(i64, @intCast(yoe)) + era * 400;
    const doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const mp: u64 = (5 * doy + 2) / 153;
    const d: u16 = @intCast(doy - (153 * mp + 2) / 5 + 1);
    const m: u16 = @intCast(if (mp < 10) mp + 3 else mp - 9);
    const y: i64 = y_base + @as(i64, @intFromBool(m <= 2));

    const dos_year: u16 = @intCast(std.math.clamp(y - 1980, 0, 127));
    const mod_date: u16 = (dos_year << 9) | (m << 5) | d;
    const mod_time: u16 = (hour << 11) | (minute << 5) | sec2;
    return .{ .mod_time = mod_time, .mod_date = mod_date };
}

fn parseZipExtendedTimestampMtime(extra: []const u8) ?i64 {
    var pos: usize = 0;
    while (pos + 4 <= extra.len) {
        const tag = std.mem.readInt(u16, extra[pos..][0..2], .little);
        const data_len = @as(usize, std.mem.readInt(u16, extra[pos + 2 ..][0..2], .little));
        pos += 4;
        if (data_len > extra.len - pos) break;
        const data = extra[pos .. pos + data_len];
        pos += data_len;
        if (tag == 0x5455 and data.len >= 5) {
            const ts_flags = data[0];
            if ((ts_flags & 0x01) != 0) {
                const unix_sec = std.mem.readInt(i32, data[1..][0..4], .little);
                return @as(i64, unix_sec);
            }
        }
    }
    return null;
}

const BoundedDiagAllocator = struct {
    parent: std.mem.Allocator,
    used: usize = 0,
    limit: usize = 512 * 1024,
    limit_hit: bool = false,

    fn allocator(self: *BoundedDiagAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = allocFn,
                .resize = resizeFn,
                .remap = remapFn,
                .free = freeFn,
            },
        };
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *BoundedDiagAllocator = @ptrCast(@alignCast(ctx));
        if (len > self.limit -| self.used) {
            self.limit_hit = true;
            return null;
        }
        const ptr = self.parent.rawAlloc(len, alignment, ret_addr) orelse return null;
        self.used += len;
        return ptr;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *BoundedDiagAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len and (new_len - memory.len) > self.limit -| self.used) {
            self.limit_hit = true;
            return false;
        }
        if (!self.parent.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (new_len >= memory.len) {
            self.used += new_len - memory.len;
        } else {
            self.used -= memory.len - new_len;
        }
        return true;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *BoundedDiagAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len and (new_len - memory.len) > self.limit -| self.used) {
            self.limit_hit = true;
            return null;
        }
        const ptr = self.parent.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len >= memory.len) {
            self.used += new_len - memory.len;
        } else {
            self.used -= memory.len - new_len;
        }
        return ptr;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *BoundedDiagAllocator = @ptrCast(@alignCast(ctx));
        self.used -|= memory.len;
        self.parent.rawFree(memory, alignment, ret_addr);
    }
};

fn clearTarDiagErrors(diag: *std.tar.Diagnostics) void {
    for (diag.errors.items) |item| {
        switch (item) {
            .unable_to_create_sym_link => |info| {
                diag.allocator.free(info.file_name);
                diag.allocator.free(info.link_name);
            },
            .unable_to_create_file => |info| {
                diag.allocator.free(info.file_name);
            },
            .unsupported_file_type => |info| {
                diag.allocator.free(info.file_name);
            },
            .components_outside_stripped_prefix => |info| {
                diag.allocator.free(info.file_name);
            },
        }
    }
    diag.errors.clearRetainingCapacity();
}

fn unpackTar(
    arena_alloc: std.mem.Allocator,
    scratch_alloc: std.mem.Allocator,
    tar_bytes: []const u8,
    root: *TempNode,
    options: ArchiveOptions,
    state: *UnpackState,
) ArchiveError!void {
    if (tar_bytes.len == 0) return;
    if (tar_bytes.len < 512) return error.CorruptArchive;

    // Pre-scan raw 512-byte header blocks for null-byte injection inside the nominal filename
    // or invalid checksums before handing off to std.tar.Iterator.
    var reader = std.Io.Reader.fixed(tar_bytes);
    const file_name_buf = try scratch_alloc.alloc(u8, 4096);
    defer scratch_alloc.free(file_name_buf);
    const link_name_buf = try scratch_alloc.alloc(u8, 4096);
    defer scratch_alloc.free(link_name_buf);
    var diag_alloc = BoundedDiagAllocator{ .parent = scratch_alloc };
    var diag = std.tar.Diagnostics{ .allocator = diag_alloc.allocator() };
    defer diag.deinit();

    var it = std.tar.Iterator.init(&reader, .{
        .file_name_buffer = file_name_buf,
        .link_name_buffer = link_name_buf,
        .diagnostics = &diag,
    });

    while (true) {
        clearTarDiagErrors(&diag);
        const maybe_file = it.next() catch |err| switch (err) {
            error.PaxNullInValue, error.PaxNullInKeyword => return error.PathTraversal,
            error.OutOfMemory => return if (diag_alloc.limit_hit) error.ArchiveLimit else error.OutOfMemory,
            else => return error.CorruptArchive,
        };
        const file = maybe_file orelse break;

        // Skip symlinks so they are never followed or exposed in the virtual tree.
        if (file.kind == .sym_link) {
            continue;
        }

        const clean = (try sanitizeArchivePath(file.name)) orelse continue;

        const entry_kind: source_mod.Kind = switch (file.kind) {
            .directory => .directory,
            .file => .file,
            .sym_link => unreachable,
        };
        const mtime_val: ?i64 = extractTarMtime(&it.header_buffer);

        if (options.entry_filter) |filter_fn| {
            const meta = ArchiveEntryMeta{
                .path = clean,
                .kind = entry_kind,
                .size = file.size,
                .compressed_size = file.size,
                .mtime = mtime_val,
            };
            if (!filter_fn(options.entry_filter_ctx, meta)) {
                continue;
            }
        }

        state.entry_count += 1;
        if (state.entry_count > options.max_entries) return error.ArchiveLimit;

        if (file.size > options.max_entry_bytes) return error.ArchiveLimit;
        // Verify remaining tar slice bytes before pre-allocating entry buffers (truncated-header DoS defense).
        if (file.kind == .file and file.size > @as(u64, reader.end - reader.seek)) {
            return error.CorruptArchive;
        }
        state.total_uncompressed = std.math.add(u64, state.total_uncompressed, file.size) catch return error.ArchiveLimit;
        if (state.total_uncompressed > options.max_total_bytes) return error.ArchiveLimit;
        try state.checkRootRatio(state.total_uncompressed, options);

        switch (file.kind) {
            .directory => {
                _ = try ensureDirPath(arena_alloc, scratch_alloc, root, clean, mtime_val);
            },
            .file => {
                const may_expand_nested = state.depth < options.max_archive_depth and file.size > 0 and hasNestedArchiveExt(clean);
                if (may_expand_nested) {
                    const tmp = try scratch_alloc.alloc(u8, @intCast(file.size));
                    defer scratch_alloc.free(tmp);
                    reader.readSliceAll(tmp) catch return error.CorruptArchive;
                    it.unread_file_bytes = 0;
                    try maybeInsertOrExpandNested(arena_alloc, scratch_alloc, root, clean, tmp, false, mtime_val, options, state);
                } else {
                    const payload = try arena_alloc.alloc(u8, @intCast(file.size));
                    reader.readSliceAll(payload) catch return error.CorruptArchive;
                    it.unread_file_bytes = 0;
                    try maybeInsertOrExpandNested(arena_alloc, scratch_alloc, root, clean, payload, true, mtime_val, options, state);
                }
            },
            .sym_link => unreachable,
        }
    }
}

fn parseZip64ExtraField(
    extra: []const u8,
    uncomp_size: *u64,
    comp_size: *u64,
    local_offset: *u64,
) ArchiveError!void {
    const need_uncomp = (uncomp_size.* == 0xFFFFFFFF);
    const need_comp = (comp_size.* == 0xFFFFFFFF);
    const need_off = (local_offset.* == 0xFFFFFFFF);
    if (!need_uncomp and !need_comp and !need_off) return;

    var pos: usize = 0;
    while (pos + 4 <= extra.len) {
        const header_id = std.mem.readInt(u16, extra[pos..][0..2], .little);
        const data_size = std.mem.readInt(u16, extra[pos + 2 ..][0..2], .little);
        pos += 4;
        if (data_size > extra.len - pos) return error.CorruptArchive;
        if (header_id == 0x0001) {
            var fp: usize = pos;
            const fend = pos + data_size;
            if (need_uncomp) {
                if (fp + 8 > fend) return error.CorruptArchive;
                uncomp_size.* = std.mem.readInt(u64, extra[fp..][0..8], .little);
                fp += 8;
            }
            if (need_comp) {
                if (fp + 8 > fend) return error.CorruptArchive;
                comp_size.* = std.mem.readInt(u64, extra[fp..][0..8], .little);
                fp += 8;
            }
            if (need_off) {
                if (fp + 8 > fend) return error.CorruptArchive;
                local_offset.* = std.mem.readInt(u64, extra[fp..][0..8], .little);
                fp += 8;
            }
            return;
        }
        pos += data_size;
    }
    return error.CorruptArchive;
}

fn unpackZip(
    arena_alloc: std.mem.Allocator,
    scratch_alloc: std.mem.Allocator,
    zip_bytes: []const u8,
    root: *TempNode,
    options: ArchiveOptions,
    state: *UnpackState,
) ArchiveError!void {
    if (zip_bytes.len < 22) return error.CorruptArchive;

    var eocd_pos: ?usize = null;
    const min_pos = zip_bytes.len -| (22 + 65535);
    var pos: usize = zip_bytes.len - 22;
    while (true) {
        if (std.mem.eql(u8, zip_bytes[pos..][0..4], &std.zip.end_record_sig)) {
            const comment_len = std.mem.readInt(u16, zip_bytes[pos + 20 ..][0..2], .little);
            if (pos + 22 + comment_len <= zip_bytes.len) {
                eocd_pos = pos;
                break;
            }
        }
        if (pos == min_pos) break;
        pos -= 1;
    }
    const eocd = eocd_pos orelse return error.CorruptArchive;

    var total_entries: u64 = std.mem.readInt(u16, zip_bytes[eocd + 10 ..][0..2], .little);
    var cd_size: u64 = std.mem.readInt(u32, zip_bytes[eocd + 12 ..][0..4], .little);
    var cd_offset: u64 = std.mem.readInt(u32, zip_bytes[eocd + 16 ..][0..4], .little);

    // ZIP64 End of Central Directory Locator (0x07064b50) immediately precedes EOCD
    if ((total_entries == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF) and eocd >= 20) {
        const loc = eocd - 20;
        if (std.mem.eql(u8, zip_bytes[loc..][0..4], &std.zip.end_locator64_sig)) {
            const eocd64_off_u64 = std.mem.readInt(u64, zip_bytes[loc + 8 ..][0..8], .little);
            const eocd64_off = std.math.cast(usize, eocd64_off_u64) orelse return error.CorruptArchive;
            if (eocd64_off + 56 > loc) return error.CorruptArchive;
            if (!std.mem.eql(u8, zip_bytes[eocd64_off..][0..4], &std.zip.end_record64_sig)) {
                return error.CorruptArchive;
            }
            if (total_entries == 0xFFFF) {
                total_entries = std.mem.readInt(u64, zip_bytes[eocd64_off + 32 ..][0..8], .little);
            }
            if (cd_size == 0xFFFFFFFF) {
                cd_size = std.mem.readInt(u64, zip_bytes[eocd64_off + 40 ..][0..8], .little);
            }
            if (cd_offset == 0xFFFFFFFF) {
                cd_offset = std.mem.readInt(u64, zip_bytes[eocd64_off + 48 ..][0..8], .little);
            }
        }
    }

    const cd_offset_usize = std.math.cast(usize, cd_offset) orelse return error.CorruptArchive;
    const cd_size_usize = std.math.cast(usize, cd_size) orelse return error.CorruptArchive;
    const cd_end = std.math.add(usize, cd_offset_usize, cd_size_usize) catch return error.CorruptArchive;
    if (cd_end > eocd or cd_end > zip_bytes.len) return error.CorruptArchive;

    var cd_pos: usize = cd_offset_usize;

    // Reusable ephemeral Zstd decompression window across all method-93 entries in this ZIP.
    var zstd_win_buf: ?[]u8 = null;
    defer if (zstd_win_buf) |b| scratch_alloc.free(b);

    // Track claimed LFH `[lfh_off, data_end)` spans to forbid overlapping `zbsm`-class ZIP bombs.
    const LfhRange = struct { start: usize, end: usize };
    var claimed_ranges = std.ArrayList(LfhRange).empty;
    defer claimed_ranges.deinit(scratch_alloc);
    var max_claimed_end: usize = 0;

    var idx: u64 = 0;
    while (idx < total_entries) : (idx += 1) {
        const hdr_end = std.math.add(usize, cd_pos, 46) catch return error.CorruptArchive;
        if (hdr_end > cd_end) return error.CorruptArchive;

        if (!std.mem.eql(u8, zip_bytes[cd_pos..][0..4], &std.zip.central_file_header_sig)) return error.CorruptArchive;

        const flags = std.mem.readInt(u16, zip_bytes[cd_pos + 8 ..][0..2], .little);
        const method = std.mem.readInt(u16, zip_bytes[cd_pos + 10 ..][0..2], .little);
        const mod_time = std.mem.readInt(u16, zip_bytes[cd_pos + 12 ..][0..2], .little);
        const mod_date = std.mem.readInt(u16, zip_bytes[cd_pos + 14 ..][0..2], .little);
        const expected_crc32 = std.mem.readInt(u32, zip_bytes[cd_pos + 16 ..][0..4], .little);
        var comp_size: u64 = std.mem.readInt(u32, zip_bytes[cd_pos + 20 ..][0..4], .little);
        var uncomp_size: u64 = std.mem.readInt(u32, zip_bytes[cd_pos + 24 ..][0..4], .little);
        const name_len = std.mem.readInt(u16, zip_bytes[cd_pos + 28 ..][0..2], .little);
        const extra_len = std.mem.readInt(u16, zip_bytes[cd_pos + 30 ..][0..2], .little);
        const comment_len = std.mem.readInt(u16, zip_bytes[cd_pos + 32 ..][0..2], .little);
        const external_attr = std.mem.readInt(u32, zip_bytes[cd_pos + 38 ..][0..4], .little);
        var local_offset: u64 = std.mem.readInt(u32, zip_bytes[cd_pos + 42 ..][0..4], .little);

        const var_len = @as(usize, name_len) + @as(usize, extra_len) + @as(usize, comment_len);
        const rec_end = std.math.add(usize, hdr_end, var_len) catch return error.CorruptArchive;
        if (rec_end > cd_end) return error.CorruptArchive;

        const name_end = hdr_end + @as(usize, name_len);
        const raw_name = zip_bytes[hdr_end..name_end];
        const extra_slice = zip_bytes[name_end .. name_end + @as(usize, extra_len)];
        cd_pos = rec_end;

        try parseZip64ExtraField(extra_slice, &uncomp_size, &comp_size, &local_offset);

        // Check POSIX S_IFLNK (0o120000) in upper 16 bits of external_attr; skip symlinks.
        const unix_mode = (external_attr >> 16) & 0o170000;
        if (unix_mode == 0o120000) {
            continue;
        }

        const is_dir = (raw_name.len > 0 and raw_name[raw_name.len - 1] == '/') or (unix_mode == 0o040000);
        const clean = (try sanitizeArchivePath(raw_name)) orelse continue;

        const mtime_val: ?i64 = parseZipExtendedTimestampMtime(extra_slice) orelse
            if (mod_time != 0 or mod_date != 0) dosDateTimeToUnix(mod_time, mod_date) else null;

        if (options.entry_filter) |filter_fn| {
            const meta = ArchiveEntryMeta{
                .path = clean,
                .kind = if (is_dir) .directory else .file,
                .size = uncomp_size,
                .compressed_size = comp_size,
                .mtime = mtime_val,
            };
            if (!filter_fn(options.entry_filter_ctx, meta)) {
                continue;
            }
        }

        if ((flags & 1) != 0) return error.UnsupportedFormat;

        state.entry_count += 1;
        if (state.entry_count > options.max_entries) return error.ArchiveLimit;

        if (is_dir) {
            _ = try ensureDirPath(arena_alloc, scratch_alloc, root, clean, mtime_val);
            continue;
        }

        if (uncomp_size > options.max_entry_bytes) return error.ArchiveLimit;
        const projected_total = std.math.add(u64, state.total_uncompressed, uncomp_size) catch return error.ArchiveLimit;
        if (projected_total > options.max_total_bytes) return error.ArchiveLimit;
        try state.checkRootRatio(projected_total, options);

        if (uncomp_size >= decompress_mod.ratio_check_min_bytes) {
            const raw_base: u64 = @max(1, comp_size);
            const max_allowed = std.math.mul(u64, raw_base, options.max_compression_ratio) catch std.math.maxInt(u64);
            if (uncomp_size > max_allowed) return error.ArchiveLimit;
        }

        // Validate Local File Header (LFH)
        const lfh_off = std.math.cast(usize, local_offset) orelse return error.CorruptArchive;
        const comp_size_usize = std.math.cast(usize, comp_size) orelse return error.CorruptArchive;
        const lfh_end = std.math.add(usize, lfh_off, 30) catch return error.CorruptArchive;
        if (lfh_end > cd_offset_usize or lfh_end > zip_bytes.len) return error.CorruptArchive;

        if (!std.mem.eql(u8, zip_bytes[lfh_off..][0..4], &std.zip.local_file_header_sig)) return error.CorruptArchive;

        const lfh_name_len = std.mem.readInt(u16, zip_bytes[lfh_off + 26 ..][0..2], .little);
        const lfh_extra_len = std.mem.readInt(u16, zip_bytes[lfh_off + 28 ..][0..2], .little);
        const data_start = std.math.add(usize, lfh_end, @as(usize, lfh_name_len) + @as(usize, lfh_extra_len)) catch return error.CorruptArchive;
        const data_end = std.math.add(usize, data_start, comp_size_usize) catch return error.CorruptArchive;
        if (data_end > cd_offset_usize or data_end > zip_bytes.len) return error.CorruptArchive;

        // Reject overlapping `[lfh_off, data_end)` ranges (defends against zbsm overlapping-LFH zip bombs).
        if (lfh_off >= max_claimed_end) {
            try claimed_ranges.append(scratch_alloc, .{ .start = lfh_off, .end = data_end });
            max_claimed_end = data_end;
        } else {
            const insert_pos = std.sort.partitionPoint(LfhRange, claimed_ranges.items, lfh_off, struct {
                fn pred(target: usize, r: LfhRange) bool {
                    return r.start < target;
                }
            }.pred);
            if (insert_pos > 0 and claimed_ranges.items[insert_pos - 1].end > lfh_off) {
                return error.CorruptArchive;
            }
            if (insert_pos < claimed_ranges.items.len and data_end > claimed_ranges.items[insert_pos].start) {
                return error.CorruptArchive;
            }
            try claimed_ranges.insert(scratch_alloc, insert_pos, .{ .start = lfh_off, .end = data_end });
            if (data_end > max_claimed_end) max_claimed_end = data_end;
        }

        const comp_slice = zip_bytes[data_start..data_end];

        var scratch_out = std.ArrayList(u8).empty;
        defer scratch_out.deinit(scratch_alloc);

        const payload: []const u8 = switch (method) {
            0 => blk: {
                if (comp_size != uncomp_size) return error.CorruptArchive;
                state.total_uncompressed = projected_total;
                break :blk comp_slice;
            },
            8 => blk: {
                var in_reader = std.Io.Reader.fixed(comp_slice);
                var dec_win: [std.compress.flate.max_window_len]u8 = undefined;
                var decompressor = std.compress.flate.Decompress.init(&in_reader, .raw, &dec_win);

                var chunk: [16384]u8 = undefined;
                var entry_dec: u64 = 0;
                const raw_base: u64 = @max(1, comp_size);

                while (true) {
                    const n = decompressor.reader.readSliceShort(&chunk) catch return error.CorruptArchive;
                    if (n == 0) break;

                    entry_dec = std.math.add(u64, entry_dec, n) catch return error.ArchiveLimit;
                    if (entry_dec > options.max_entry_bytes) return error.ArchiveLimit;

                    state.total_uncompressed = std.math.add(u64, state.total_uncompressed, n) catch return error.ArchiveLimit;
                    if (state.total_uncompressed > options.max_total_bytes) return error.ArchiveLimit;
                    try state.checkRootRatio(state.total_uncompressed, options);

                    if (entry_dec >= decompress_mod.ratio_check_min_bytes) {
                        const max_allowed = std.math.mul(u64, raw_base, options.max_compression_ratio) catch std.math.maxInt(u64);
                        if (entry_dec > max_allowed) return error.ArchiveLimit;
                    }

                    try scratch_out.appendSlice(scratch_alloc, chunk[0..n]);
                }

                if (entry_dec != uncomp_size) return error.CorruptArchive;
                break :blk scratch_out.items;
            },
            12 => blk: {
                var in_reader = std.Io.Reader.fixed(comp_slice);
                var decompressor = decompress_mod.bzip2.Bzip2Decompressor.init(scratch_alloc, &in_reader);
                defer decompressor.deinit();

                var chunk: [16384]u8 = undefined;
                var entry_dec: u64 = 0;
                const raw_base: u64 = @max(1, comp_size);

                while (true) {
                    const n = decompressor.read(&chunk) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => return error.CorruptArchive,
                    };
                    if (n == 0) break;

                    entry_dec = std.math.add(u64, entry_dec, n) catch return error.ArchiveLimit;
                    if (entry_dec > options.max_entry_bytes) return error.ArchiveLimit;

                    state.total_uncompressed = std.math.add(u64, state.total_uncompressed, n) catch return error.ArchiveLimit;
                    if (state.total_uncompressed > options.max_total_bytes) return error.ArchiveLimit;
                    try state.checkRootRatio(state.total_uncompressed, options);

                    if (entry_dec >= decompress_mod.ratio_check_min_bytes) {
                        const max_allowed = std.math.mul(u64, raw_base, options.max_compression_ratio) catch std.math.maxInt(u64);
                        if (entry_dec > max_allowed) return error.ArchiveLimit;
                    }

                    try scratch_out.appendSlice(scratch_alloc, chunk[0..n]);
                }

                if (entry_dec != uncomp_size) return error.CorruptArchive;
                break :blk scratch_out.items;
            },
            93 => blk: {
                var in_reader = std.Io.Reader.fixed(comp_slice);
                const win_len = decompress_mod.inspectZstdWindowLen(comp_slice, options.max_entry_bytes);
                const need_win = std.math.add(usize, @as(usize, win_len), std.compress.zstd.block_size_max) catch return error.OutOfMemory;
                const win_buf = if (zstd_win_buf != null and zstd_win_buf.?.len >= need_win)
                    zstd_win_buf.?[0..need_win]
                else blk_win: {
                    if (zstd_win_buf) |old| {
                        scratch_alloc.free(old);
                        zstd_win_buf = null;
                    }
                    const b = try scratch_alloc.alloc(u8, need_win);
                    zstd_win_buf = b;
                    break :blk_win b;
                };
                var decompressor = std.compress.zstd.Decompress.init(&in_reader, win_buf, .{ .window_len = win_len });

                var chunk: [16384]u8 = undefined;
                var entry_dec: u64 = 0;
                const raw_base: u64 = @max(1, comp_size);

                while (true) {
                    const n = decompressor.reader.readSliceShort(&chunk) catch return error.CorruptArchive;
                    if (n == 0) break;

                    entry_dec = std.math.add(u64, entry_dec, n) catch return error.ArchiveLimit;
                    if (entry_dec > options.max_entry_bytes) return error.ArchiveLimit;

                    state.total_uncompressed = std.math.add(u64, state.total_uncompressed, n) catch return error.ArchiveLimit;
                    if (state.total_uncompressed > options.max_total_bytes) return error.ArchiveLimit;
                    try state.checkRootRatio(state.total_uncompressed, options);

                    if (entry_dec >= decompress_mod.ratio_check_min_bytes) {
                        const max_allowed = std.math.mul(u64, raw_base, options.max_compression_ratio) catch std.math.maxInt(u64);
                        if (entry_dec > max_allowed) return error.ArchiveLimit;
                    }

                    try scratch_out.appendSlice(scratch_alloc, chunk[0..n]);
                }

                if (entry_dec != uncomp_size) return error.CorruptArchive;
                break :blk scratch_out.items;
            },
            else => return error.UnsupportedFormat,
        };

        const actual_crc32 = crc32_hw.Crc32.hash(payload);
        if (actual_crc32 != expected_crc32) return error.CorruptArchive;

        try maybeInsertOrExpandNested(arena_alloc, scratch_alloc, root, clean, payload, false, mtime_val, options, state);
    }
}

pub const TestArchiveEntry = struct {
    path: []const u8,
    data: []const u8 = "",
    kind: enum { file, directory, symlink } = .file,
    link_target: []const u8 = "",
    zip_method: enum { store, deflate } = .store,
    mtime: ?i64 = null,
    zip_extended_timestamp: bool = true,
};

pub fn buildTestTarAlloc(allocator: std.mem.Allocator, entries: []const TestArchiveEntry) ![]u8 {
    var buf = std.ArrayList(u8).empty;
    errdefer buf.deinit(allocator);

    for (entries) |entry| {
        var hdr = std.tar.Writer.Header.init(switch (entry.kind) {
            .file => .regular,
            .directory => .directory,
            .symlink => .symbolic_link,
        });
        if (entry.path.len <= hdr.name.len) {
            @memcpy(hdr.name[0..entry.path.len], entry.path);
        } else {
            return error.NameTooLong;
        }
        const size: u64 = if (entry.kind == .file) entry.data.len else 0;
        try hdr.setSize(size);
        if (entry.mtime) |ts| {
            if (ts >= 0) {
                const raw_hdr = std.mem.asBytes(&hdr);
                var v: u64 = @intCast(ts);
                var idx_oct: usize = 11;
                while (idx_oct > 0) {
                    idx_oct -= 1;
                    raw_hdr[136 + idx_oct] = @intCast('0' + (v & 7));
                    v >>= 3;
                }
                raw_hdr[147] = 0;
            }
        }
        if (entry.kind == .symlink) {
            try hdr.setLinkname(entry.link_target);
        }
        try hdr.updateChecksum();
        try buf.appendSlice(allocator, std.mem.asBytes(&hdr));
        if (entry.kind == .file and entry.data.len > 0) {
            try buf.appendSlice(allocator, entry.data);
            const rem = entry.data.len % 512;
            if (rem != 0) {
                try buf.appendNTimes(allocator, 0, 512 - rem);
            }
        }
    }
    // Two 512-byte zero blocks at end of archive
    try buf.appendNTimes(allocator, 0, 1024);
    return buf.toOwnedSlice(allocator);
}

pub fn deflateRawStoredAlloc(allocator: std.mem.Allocator, payload: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();

    var raw_buf: [4096]u8 = undefined;
    var raw = std.compress.flate.Compress.Raw.init(&out.writer, &raw_buf, .raw) catch return error.OutOfMemory;
    raw.writer.writeAll(payload) catch return error.OutOfMemory;
    raw.finish() catch return error.OutOfMemory;

    return out.toOwnedSlice();
}

pub fn buildTestZipAlloc(allocator: std.mem.Allocator, entries: []const TestArchiveEntry) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    const CdRec = struct {
        method: u16,
        mod_time: u16,
        mod_date: u16,
        crc32: u32,
        comp_size: u32,
        uncomp_size: u32,
        external_attr: u32,
        local_offset: u32,
        path: []const u8,
        ext_mtime: ?i32,
    };
    var cd_recs = std.ArrayList(CdRec).empty;
    defer cd_recs.deinit(allocator);

    for (entries) |entry| {
        const local_offset: u32 = @intCast(out.items.len);
        const raw_data = if (entry.kind == .file) entry.data else if (entry.kind == .symlink) entry.link_target else "";
        const crc = crc32_hw.Crc32.hash(raw_data);

        var comp_owned: ?[]u8 = null;
        defer if (comp_owned) |c| allocator.free(c);

        const method: u16, const comp_slice: []const u8 = if (entry.kind == .file and entry.zip_method == .deflate) blk: {
            comp_owned = try deflateRawStoredAlloc(allocator, raw_data);
            break :blk .{ 8, comp_owned.? };
        } else .{ 0, raw_data };

        var mod_time: u16 = 0;
        var mod_date: u16 = 0;
        var ext_mtime: ?i32 = null;
        if (entry.mtime) |ts| {
            const dos = unixToDosDateTime(ts);
            mod_time = dos.mod_time;
            mod_date = dos.mod_date;
            if (entry.zip_extended_timestamp) {
                ext_mtime = std.math.cast(i32, ts);
            }
        }

        // Local File Header (30 bytes)
        var lfh: [30]u8 = @splat(0);
        lfh[0..4].* = std.zip.local_file_header_sig;
        std.mem.writeInt(u16, lfh[4..6], 20, .little);
        std.mem.writeInt(u16, lfh[8..10], method, .little);
        std.mem.writeInt(u16, lfh[10..12], mod_time, .little);
        std.mem.writeInt(u16, lfh[12..14], mod_date, .little);
        std.mem.writeInt(u32, lfh[14..18], crc, .little);
        std.mem.writeInt(u32, lfh[18..22], @intCast(comp_slice.len), .little);
        std.mem.writeInt(u32, lfh[22..26], @intCast(raw_data.len), .little);
        std.mem.writeInt(u16, lfh[26..28], @intCast(entry.path.len), .little);
        try out.appendSlice(allocator, &lfh);
        try out.appendSlice(allocator, entry.path);
        try out.appendSlice(allocator, comp_slice);

        const ext_attr: u32 = switch (entry.kind) {
            .file => @as(u32, 0o100644) << 16,
            .directory => @as(u32, 0o040755) << 16,
            .symlink => @as(u32, 0o120777) << 16,
        };

        try cd_recs.append(allocator, .{
            .method = method,
            .mod_time = mod_time,
            .mod_date = mod_date,
            .crc32 = crc,
            .comp_size = @intCast(comp_slice.len),
            .uncomp_size = @intCast(raw_data.len),
            .external_attr = ext_attr,
            .local_offset = local_offset,
            .path = entry.path,
            .ext_mtime = ext_mtime,
        });
    }

    const cd_offset: u32 = @intCast(out.items.len);
    for (cd_recs.items) |rec| {
        const extra_len: u16 = if (rec.ext_mtime != null) 9 else 0;
        var cdh: [46]u8 = @splat(0);
        cdh[0..4].* = std.zip.central_file_header_sig;
        std.mem.writeInt(u16, cdh[4..6], 0x0314, .little); // UNIX, 2.0
        std.mem.writeInt(u16, cdh[6..8], 20, .little);
        std.mem.writeInt(u16, cdh[10..12], rec.method, .little);
        std.mem.writeInt(u16, cdh[12..14], rec.mod_time, .little);
        std.mem.writeInt(u16, cdh[14..16], rec.mod_date, .little);
        std.mem.writeInt(u32, cdh[16..20], rec.crc32, .little);
        std.mem.writeInt(u32, cdh[20..24], rec.comp_size, .little);
        std.mem.writeInt(u32, cdh[24..28], rec.uncomp_size, .little);
        std.mem.writeInt(u16, cdh[28..30], @intCast(rec.path.len), .little);
        std.mem.writeInt(u16, cdh[30..32], extra_len, .little);
        std.mem.writeInt(u32, cdh[38..42], rec.external_attr, .little);
        std.mem.writeInt(u32, cdh[42..46], rec.local_offset, .little);
        try out.appendSlice(allocator, &cdh);
        try out.appendSlice(allocator, rec.path);
        if (rec.ext_mtime) |ts_i32| {
            var ext_ut: [9]u8 = undefined;
            std.mem.writeInt(u16, ext_ut[0..2], 0x5455, .little);
            std.mem.writeInt(u16, ext_ut[2..4], 5, .little);
            ext_ut[4] = 0x01;
            std.mem.writeInt(i32, ext_ut[5..9], ts_i32, .little);
            try out.appendSlice(allocator, &ext_ut);
        }
    }
    const cd_size: u32 = @intCast(out.items.len - cd_offset);

    var eocd: [22]u8 = @splat(0);
    eocd[0..4].* = std.zip.end_record_sig;
    std.mem.writeInt(u16, eocd[8..10], @intCast(cd_recs.items.len), .little);
    std.mem.writeInt(u16, eocd[10..12], @intCast(cd_recs.items.len), .little);
    std.mem.writeInt(u32, eocd[12..16], cd_size, .little);
    std.mem.writeInt(u32, eocd[16..20], cd_offset, .little);
    try out.appendSlice(allocator, &eocd);

    return out.toOwnedSlice(allocator);
}

test "ArchiveTree unpacks uncompressed .tar in memory" {
    const tar_bytes = try buildTestTarAlloc(std.testing.allocator, &.{
        .{ .path = "src", .kind = .directory },
        .{ .path = "src/main.zig", .data = "pub fn main() void {}\n" },
        .{ .path = "README.md", .data = "# Hello\n" },
    });
    defer std.testing.allocator.free(tar_bytes);

    var tree = try ArchiveTree.initFromSlice(std.testing.allocator, tar_bytes, .{ .format = .auto });
    defer tree.deinit();

    const src = tree.source();
    const h = try src.open(std.testing.io, "src/main.zig");
    defer src.close(std.testing.io, h);

    var buf: [64]u8 = undefined;
    const n = try src.read(std.testing.io, h, &buf);
    try std.testing.expectEqualStrings("pub fn main() void {}\n", buf[0..n]);
}

test "ArchiveTree unpacks .zip with Store and Deflate + CRC32" {
    const zip_bytes = try buildTestZipAlloc(std.testing.allocator, &.{
        .{ .path = "stored.txt", .data = "stored payload", .zip_method = .store },
        .{ .path = "nested/deflated.txt", .data = "deflated payload line", .zip_method = .deflate },
    });
    defer std.testing.allocator.free(zip_bytes);

    var tree = try ArchiveTree.initFromSlice(std.testing.allocator, zip_bytes, .{ .format = .auto });
    defer tree.deinit();

    const src = tree.source();
    const h1 = try src.open(std.testing.io, "stored.txt");
    defer src.close(std.testing.io, h1);
    var buf1: [64]u8 = undefined;
    const n1 = try src.read(std.testing.io, h1, &buf1);
    try std.testing.expectEqualStrings("stored payload", buf1[0..n1]);

    const h2 = try src.open(std.testing.io, "nested/deflated.txt");
    defer src.close(std.testing.io, h2);
    var buf2: [64]u8 = undefined;
    const n2 = try src.read(std.testing.io, h2, &buf2);
    try std.testing.expectEqualStrings("deflated payload line", buf2[0..n2]);
}

test "ArchiveTree unpacks .tar.gz with auto-detection" {
    const tar_bytes = try buildTestTarAlloc(std.testing.allocator, &.{
        .{ .path = "pkg/lib.zig", .data = "const x = 42;\n" },
    });
    defer std.testing.allocator.free(tar_bytes);

    const tgz_bytes = try decompress_mod.compressGzipStoredAlloc(std.testing.allocator, tar_bytes);
    defer std.testing.allocator.free(tgz_bytes);

    var tree = try ArchiveTree.initFromSlice(std.testing.allocator, tgz_bytes, .{ .format = .auto });
    defer tree.deinit();

    const node = source_mod.Memory.lookup(tree.rootNode(), "pkg/lib.zig");
    try std.testing.expect(node != null);
    try std.testing.expectEqualStrings("const x = 42;\n", node.?.bytes);
}

test "ArchiveTree rejects path traversal entries" {
    const bad_tar = try buildTestTarAlloc(std.testing.allocator, &.{
        .{ .path = "../escape.txt", .data = "evil" },
    });
    defer std.testing.allocator.free(bad_tar);
    try std.testing.expectError(error.PathTraversal, ArchiveTree.initFromSlice(std.testing.allocator, bad_tar, .{}));

    const bad_zip = try buildTestZipAlloc(std.testing.allocator, &.{
        .{ .path = "a/../../escape.txt", .data = "evil" },
    });
    defer std.testing.allocator.free(bad_zip);
    try std.testing.expectError(error.PathTraversal, ArchiveTree.initFromSlice(std.testing.allocator, bad_zip, .{}));
}

test "ArchiveTree rejects symlink entries" {
    const tar_with_link = try buildTestTarAlloc(std.testing.allocator, &.{
        .{ .path = "evil_link", .kind = .symlink, .link_target = "/etc/passwd" },
        .{ .path = "safe.txt", .data = "safe content" },
    });
    defer std.testing.allocator.free(tar_with_link);

    var tree = try ArchiveTree.initFromSlice(std.testing.allocator, tar_with_link, .{});
    defer tree.deinit();

    try std.testing.expect(source_mod.Memory.lookup(tree.rootNode(), "evil_link") == null);
    try std.testing.expect(source_mod.Memory.lookup(tree.rootNode(), "safe.txt") != null);
}

test "ArchiveTree enforces max_entries cap" {
    const tar_bytes = try buildTestTarAlloc(std.testing.allocator, &.{
        .{ .path = "1.txt", .data = "1" },
        .{ .path = "2.txt", .data = "2" },
        .{ .path = "3.txt", .data = "3" },
    });
    defer std.testing.allocator.free(tar_bytes);

    try std.testing.expectError(
        error.ArchiveLimit,
        ArchiveTree.initFromSlice(std.testing.allocator, tar_bytes, .{ .max_entries = 2 }),
    );
}

test "ArchiveTree enforces max_entry_bytes cap" {
    const tar_bytes = try buildTestTarAlloc(std.testing.allocator, &.{
        .{ .path = "big.txt", .data = "0123456789ABCDEF" },
    });
    defer std.testing.allocator.free(tar_bytes);

    try std.testing.expectError(
        error.ArchiveLimit,
        ArchiveTree.initFromSlice(std.testing.allocator, tar_bytes, .{ .max_entry_bytes = 8 }),
    );
}

test "ArchiveTree handles empty archives" {
    const empty_tar = try buildTestTarAlloc(std.testing.allocator, &.{});
    defer std.testing.allocator.free(empty_tar);
    var t1 = try ArchiveTree.initFromSlice(std.testing.allocator, empty_tar, .{});
    defer t1.deinit();
    try std.testing.expectEqual(@as(usize, 0), t1.rootNode().children.len);

    const empty_zip = try buildTestZipAlloc(std.testing.allocator, &.{});
    defer std.testing.allocator.free(empty_zip);
    var t2 = try ArchiveTree.initFromSlice(std.testing.allocator, empty_zip, .{});
    defer t2.deinit();
    try std.testing.expectEqual(@as(usize, 0), t2.rootNode().children.len);
}

test "ArchiveTree v0.8: tar.lz4, ZIP64, ZIP Zstd method 93, and nested archives" {
    const alloc = std.testing.allocator;

    // 1. .tar.lz4 auto-detection
    const raw_tar = try buildTestTarAlloc(alloc, &.{
        .{ .path = "inner/log.txt", .data = "LZ4_TAR_HIT\n" },
    });
    defer alloc.free(raw_tar);
    const tar_lz4 = try decompress_mod.lz4.compressLz4StoredAlloc(alloc, raw_tar);
    defer alloc.free(tar_lz4);
    {
        var tree = try ArchiveTree.initFromSlice(alloc, tar_lz4, .{});
        defer tree.deinit();
        const src = tree.source();
        var buf: [64]u8 = undefined;
        const h = try src.open(std.Io.failing, "inner/log.txt");
        defer src.close(std.Io.failing, h);
        const n = try src.read(std.Io.failing, h, &buf);
        try std.testing.expectEqualStrings("LZ4_TAR_HIT\n", buf[0..n]);
    }

    // 2. Nested archive: .tar.gz inside .zip
    const inner_tgz = try decompress_mod.compressGzipStoredAlloc(alloc, raw_tar);
    defer alloc.free(inner_tgz);
    const outer_zip = try buildTestZipAlloc(alloc, &.{
        .{ .path = "bundle.tar.gz", .data = inner_tgz },
    });
    defer alloc.free(outer_zip);
    {
        var tree = try ArchiveTree.initFromSlice(alloc, outer_zip, .{ .max_archive_depth = 1 });
        defer tree.deinit();
        const src = tree.source();
        var buf: [64]u8 = undefined;
        const h = try src.open(std.Io.failing, "bundle.tar.gz!/inner/log.txt");
        defer src.close(std.Io.failing, h);
        const n = try src.read(std.Io.failing, h, &buf);
        try std.testing.expectEqualStrings("LZ4_TAR_HIT\n", buf[0..n]);
    }

    // 3. ZIP64 + Zstd (method 93) entry
    {
        const plain = "ZIP64_ZSTD_PAYLOAD_MATCH\n";
        const zst_payload = try decompress_mod.compressZstdRawAlloc(alloc, plain);
        defer alloc.free(zst_payload);
        const name = "z64.txt";
        const crc = crc32_hw.Crc32.hash(plain);

        var buf = std.ArrayList(u8).empty;
        defer buf.deinit(alloc);

        // Local File Header (method 93)
        var lfh: [30]u8 = @splat(0);
        lfh[0..4].* = std.zip.local_file_header_sig;
        std.mem.writeInt(u16, lfh[4..6], 45, .little);
        std.mem.writeInt(u16, lfh[8..10], 93, .little);
        std.mem.writeInt(u32, lfh[14..18], crc, .little);
        std.mem.writeInt(u32, lfh[18..22], @intCast(zst_payload.len), .little);
        std.mem.writeInt(u32, lfh[22..26], @intCast(plain.len), .little);
        std.mem.writeInt(u16, lfh[26..28], name.len, .little);
        try buf.appendSlice(alloc, &lfh);
        try buf.appendSlice(alloc, name);
        try buf.appendSlice(alloc, zst_payload);

        const cd_off: u64 = buf.items.len;
        // ZIP64 Extra Field (0x0001): uncomp_size (8) + comp_size (8) + local_offset (8) = 24 bytes
        var z64_extra: [28]u8 = undefined;
        std.mem.writeInt(u16, z64_extra[0..2], 0x0001, .little);
        std.mem.writeInt(u16, z64_extra[2..4], 24, .little);
        std.mem.writeInt(u64, z64_extra[4..12], plain.len, .little);
        std.mem.writeInt(u64, z64_extra[12..20], zst_payload.len, .little);
        std.mem.writeInt(u64, z64_extra[20..28], 0, .little);

        var cdh: [46]u8 = @splat(0);
        cdh[0..4].* = std.zip.central_file_header_sig;
        std.mem.writeInt(u16, cdh[4..6], 45, .little);
        std.mem.writeInt(u16, cdh[6..8], 45, .little);
        std.mem.writeInt(u16, cdh[10..12], 93, .little);
        std.mem.writeInt(u32, cdh[16..20], crc, .little);
        std.mem.writeInt(u32, cdh[20..24], 0xFFFFFFFF, .little);
        std.mem.writeInt(u32, cdh[24..28], 0xFFFFFFFF, .little);
        std.mem.writeInt(u16, cdh[28..30], name.len, .little);
        std.mem.writeInt(u16, cdh[30..32], z64_extra.len, .little);
        std.mem.writeInt(u32, cdh[42..46], 0xFFFFFFFF, .little);
        try buf.appendSlice(alloc, &cdh);
        try buf.appendSlice(alloc, name);
        try buf.appendSlice(alloc, &z64_extra);
        const cd_size: u64 = buf.items.len - cd_off;

        // ZIP64 EOCD (56 bytes)
        const eocd64_off: u64 = buf.items.len;
        var eocd64: [56]u8 = @splat(0);
        eocd64[0..4].* = std.zip.end_record64_sig;
        std.mem.writeInt(u64, eocd64[4..12], 44, .little);
        std.mem.writeInt(u16, eocd64[12..14], 45, .little);
        std.mem.writeInt(u16, eocd64[14..16], 45, .little);
        std.mem.writeInt(u64, eocd64[24..32], 1, .little);
        std.mem.writeInt(u64, eocd64[32..40], 1, .little);
        std.mem.writeInt(u64, eocd64[40..48], cd_size, .little);
        std.mem.writeInt(u64, eocd64[48..56], cd_off, .little);
        try buf.appendSlice(alloc, &eocd64);

        // ZIP64 EOCD Locator (20 bytes)
        var loc: [20]u8 = @splat(0);
        loc[0..4].* = std.zip.end_locator64_sig;
        std.mem.writeInt(u64, loc[8..16], eocd64_off, .little);
        std.mem.writeInt(u32, loc[16..20], 1, .little);
        try buf.appendSlice(alloc, &loc);

        // Standard EOCD (22 bytes) with 0xFFFF / 0xFFFFFFFF sentinels
        var eocd: [22]u8 = @splat(0);
        eocd[0..4].* = std.zip.end_record_sig;
        std.mem.writeInt(u16, eocd[8..10], 0xFFFF, .little);
        std.mem.writeInt(u16, eocd[10..12], 0xFFFF, .little);
        std.mem.writeInt(u32, eocd[12..16], 0xFFFFFFFF, .little);
        std.mem.writeInt(u32, eocd[16..20], 0xFFFFFFFF, .little);
        try buf.appendSlice(alloc, &eocd);

        var tree = try ArchiveTree.initFromSlice(alloc, buf.items, .{});
        defer tree.deinit();
        const src = tree.source();
        var out: [64]u8 = undefined;
        const h = try src.open(std.Io.failing, "z64.txt");
        defer src.close(std.Io.failing, h);
        const n = try src.read(std.Io.failing, h, &out);
        try std.testing.expectEqualStrings(plain, out[0..n]);
    }
}

test "archive: multi-entry Zstd/Bzip2 ZIP and compressed tar keep retained arena bounded" {
    const TrackingAllocator = struct {
        parent: std.mem.Allocator,
        live_bytes: usize = 0,
        peak_bytes: usize = 0,

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{
                .ptr = self,
                .vtable = &.{
                    .alloc = allocFn,
                    .resize = resizeFn,
                    .remap = remapFn,
                    .free = freeFn,
                },
            };
        }

        fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const ptr = self.parent.rawAlloc(len, alignment, ret_addr) orelse return null;
            self.live_bytes += len;
            if (self.live_bytes > self.peak_bytes) self.peak_bytes = self.live_bytes;
            return ptr;
        }

        fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (!self.parent.rawResize(memory, alignment, new_len, ret_addr)) return false;
            if (new_len >= memory.len) {
                self.live_bytes += new_len - memory.len;
                if (self.live_bytes > self.peak_bytes) self.peak_bytes = self.live_bytes;
            } else {
                self.live_bytes -= memory.len - new_len;
            }
            return true;
        }

        fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const ptr = self.parent.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
            if (new_len >= memory.len) {
                self.live_bytes += new_len - memory.len;
                if (self.live_bytes > self.peak_bytes) self.peak_bytes = self.live_bytes;
            } else {
                self.live_bytes -= memory.len - new_len;
            }
            return ptr;
        }

        fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.live_bytes -= memory.len;
            self.parent.rawFree(memory, alignment, ret_addr);
        }
    };

    const alloc = std.testing.allocator;

    // 1. Multi-entry ZIP containing 6 Zstd (method 93) entries + 2 Bzip2 (method 12) entries.
    {
        const rep = "AAAAAABBBBBB";
        const bz2_plain = "hello bzip2 world! " ++ rep ++ rep ++ rep ++ rep ++ rep ++ rep ++ rep ++ rep ++ "\nline two\n";
        const bz2_comp = [_]u8{
            0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xe6, 0x98, 0x03, 0x29, 0x00, 0x00,
            0x2e, 0x5d, 0x80, 0x10, 0x10, 0x60, 0x00, 0x10, 0x00, 0x30, 0x00, 0x16, 0x65, 0xd4, 0x90, 0x20,
            0x00, 0x54, 0x50, 0x34, 0xd0, 0xc9, 0x89, 0x81, 0x29, 0x4f, 0xd2, 0x8f, 0x48, 0xf5, 0x1b, 0x49,
            0xa6, 0x90, 0x04, 0x01, 0x4f, 0x0a, 0x79, 0x9c, 0x58, 0x06, 0xb3, 0x34, 0xf4, 0x03, 0x20, 0x15,
            0x62, 0xae, 0xfa, 0xcb, 0xdf, 0x7c, 0xe9, 0x6c, 0x9b, 0xb1, 0x68, 0x91, 0x77, 0x24, 0x53, 0x85,
            0x09, 0x0e, 0x69, 0x80, 0x32, 0x90,
        };
        const zst_plain = "small zstd zip entry payload for arena bloat test\n";
        const zst_comp = try decompress_mod.compressZstdRawAlloc(alloc, zst_plain);
        defer alloc.free(zst_comp);

        const EntrySpec = struct { name: []const u8, method: u16, plain: []const u8, comp: []const u8 };
        const specs = [_]EntrySpec{
            .{ .name = "z0.txt", .method = 93, .plain = zst_plain, .comp = zst_comp },
            .{ .name = "z1.txt", .method = 93, .plain = zst_plain, .comp = zst_comp },
            .{ .name = "z2.txt", .method = 93, .plain = zst_plain, .comp = zst_comp },
            .{ .name = "b0.txt", .method = 12, .plain = bz2_plain, .comp = &bz2_comp },
            .{ .name = "z3.txt", .method = 93, .plain = zst_plain, .comp = zst_comp },
            .{ .name = "z4.txt", .method = 93, .plain = zst_plain, .comp = zst_comp },
            .{ .name = "b1.txt", .method = 12, .plain = bz2_plain, .comp = &bz2_comp },
            .{ .name = "z5.txt", .method = 93, .plain = zst_plain, .comp = zst_comp },
        };

        var zip_buf = std.ArrayList(u8).empty;
        defer zip_buf.deinit(alloc);
        var offsets: [specs.len]u32 = undefined;

        for (specs, 0..) |s, i| {
            offsets[i] = @intCast(zip_buf.items.len);
            const crc = crc32_hw.Crc32.hash(s.plain);
            var lfh: [30]u8 = @splat(0);
            lfh[0..4].* = std.zip.local_file_header_sig;
            std.mem.writeInt(u16, lfh[4..6], 45, .little);
            std.mem.writeInt(u16, lfh[8..10], s.method, .little);
            std.mem.writeInt(u32, lfh[14..18], crc, .little);
            std.mem.writeInt(u32, lfh[18..22], @intCast(s.comp.len), .little);
            std.mem.writeInt(u32, lfh[22..26], @intCast(s.plain.len), .little);
            std.mem.writeInt(u16, lfh[26..28], @intCast(s.name.len), .little);
            try zip_buf.appendSlice(alloc, &lfh);
            try zip_buf.appendSlice(alloc, s.name);
            try zip_buf.appendSlice(alloc, s.comp);
        }

        const cd_off: u32 = @intCast(zip_buf.items.len);
        for (specs, 0..) |s, i| {
            const crc = crc32_hw.Crc32.hash(s.plain);
            var cdh: [46]u8 = @splat(0);
            cdh[0..4].* = std.zip.central_file_header_sig;
            std.mem.writeInt(u16, cdh[4..6], 45, .little);
            std.mem.writeInt(u16, cdh[6..8], 45, .little);
            std.mem.writeInt(u16, cdh[10..12], s.method, .little);
            std.mem.writeInt(u32, cdh[16..20], crc, .little);
            std.mem.writeInt(u32, cdh[20..24], @intCast(s.comp.len), .little);
            std.mem.writeInt(u32, cdh[24..28], @intCast(s.plain.len), .little);
            std.mem.writeInt(u16, cdh[28..30], @intCast(s.name.len), .little);
            std.mem.writeInt(u32, cdh[42..46], offsets[i], .little);
            try zip_buf.appendSlice(alloc, &cdh);
            try zip_buf.appendSlice(alloc, s.name);
        }
        const cd_size: u32 = @as(u32, @intCast(zip_buf.items.len)) - cd_off;

        var eocd: [22]u8 = @splat(0);
        eocd[0..4].* = std.zip.end_record_sig;
        std.mem.writeInt(u16, eocd[8..10], specs.len, .little);
        std.mem.writeInt(u16, eocd[10..12], specs.len, .little);
        std.mem.writeInt(u32, eocd[12..16], cd_size, .little);
        std.mem.writeInt(u32, eocd[16..20], cd_off, .little);
        try zip_buf.appendSlice(alloc, &eocd);

        var tracker = TrackingAllocator{ .parent = alloc };
        var tree = try ArchiveTree.initFromSlice(tracker.allocator(), zip_buf.items, .{});
        defer {
            tree.deinit();
            std.testing.expectEqual(@as(usize, 0), tracker.live_bytes) catch unreachable;
        }

        // Retained memory must hold only the small unpacked payloads & nodes, never the 8.125 MiB Zstd
        // windows or 3.6 MiB Bzip2 tables; peak must reflect a single reused Zstd window (< 16 MiB).
        try std.testing.expect(tracker.live_bytes < 128 * 1024);
        try std.testing.expect(tracker.peak_bytes < 16 * 1024 * 1024);

        const src = tree.source();
        var out: [256]u8 = undefined;
        for (specs) |s| {
            const h = try src.open(std.Io.failing, s.name);
            defer src.close(std.Io.failing, h);
            const n = try src.read(std.Io.failing, h, &out);
            try std.testing.expectEqualStrings(s.plain, out[0..n]);
        }
    }

    // 2. Compressed .tar.gz frees the temporary decompressed tar_slice instead of retaining it in Arena.
    {
        const big_skipped = try alloc.alloc(u8, 128 * 1024);
        defer alloc.free(big_skipped);
        @memset(big_skipped, 'X');

        const raw_tar = try buildTestTarAlloc(alloc, &.{
            .{ .path = "skip_big.bin", .data = big_skipped },
            .{ .path = "keep.txt", .data = "kept-needle\n" },
        });
        defer alloc.free(raw_tar);
        const tgz = try decompress_mod.compressGzipStoredAlloc(alloc, raw_tar);
        defer alloc.free(tgz);

        const KeepOnly = struct {
            fn allow(_: ?*anyopaque, meta: ArchiveEntryMeta) bool {
                return std.mem.eql(u8, meta.path, "keep.txt");
            }
        };

        var tracker = TrackingAllocator{ .parent = alloc };
        var tree = try ArchiveTree.initFromSlice(tracker.allocator(), tgz, .{
            .entry_filter = KeepOnly.allow,
        });
        defer {
            tree.deinit();
            std.testing.expectEqual(@as(usize, 0), tracker.live_bytes) catch unreachable;
        }

        // If tar_slice (130+ KiB) had remained pinned in the Arena, live_bytes would exceed 128 KiB.
        try std.testing.expect(tracker.live_bytes < 32 * 1024);
    }
}

test "archive: OOM injection via checkAllAllocationFailures on tar.gz, zip, and nested archive" {
    const alloc = std.testing.allocator;
    const raw_tar = try buildTestTarAlloc(alloc, &.{
        .{ .path = "inner/log.txt", .data = "archive-oom-target\n" },
    });
    defer alloc.free(raw_tar);
    const tgz = try decompress_mod.compressGzipStoredAlloc(alloc, raw_tar);
    defer alloc.free(tgz);
    const outer_zip = try buildTestZipAlloc(alloc, &.{
        .{ .path = "plain.txt", .data = "hello-zip\n", .zip_method = .store },
        .{ .path = "deflated.txt", .data = "deflated-zip-line\n", .zip_method = .deflate },
        .{ .path = "nested.tar.gz", .data = tgz, .zip_method = .store },
    });
    defer alloc.free(outer_zip);

    const Runner = struct {
        fn runTgz(a: std.mem.Allocator, data: []const u8) !void {
            var tree = try ArchiveTree.initFromSlice(a, data, .{});
            defer tree.deinit();
        }
        fn runNestedZip(a: std.mem.Allocator, data: []const u8) !void {
            var tree = try ArchiveTree.initFromSlice(a, data, .{ .max_archive_depth = 1 });
            defer tree.deinit();
        }
    };

    try std.testing.checkAllAllocationFailures(alloc, Runner.runTgz, .{tgz});
    try std.testing.checkAllAllocationFailures(alloc, Runner.runNestedZip, .{outer_zip});
}

test {
    _ = @import("archive_adversarial_tests.zig");
}
