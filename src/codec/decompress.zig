//! [Module] codec/decompress.zig
//! [Layer] Layer 3 — Stream Codec & Bomb-Safe Decompression
//! [Role] In-process streaming decompression and decompression bomb protection (Gzip / Zstd / XZ).
//! [Invariants]
//!   1. Never spawn external decompression subprocesses (`gzip`/`zstd`/`xz` are strictly forbidden); 100% in-process streaming.
//!   2. Track decompressed byte count (`decompressed_bytes`) and compression ratio (`decompressed_bytes / raw_bytes`) in real time;
//!      immediately abort and return `error.DecompressLimit` once `max_decompressed_bytes` or `max_compression_ratio` is exceeded
//!      (recorded by Searcher as `LimitHit.decompressed_bytes`).
//!   3. Corrupt compressed streams never panic or raise fatal errors; they map to `error.CorruptStream` (recorded by Searcher as `SoftError.read_failed`).
//! [HotPath] `sniff` (branch-free header magic check) and `pumpDecompress`.

const std = @import("std");
pub const offset_map_mod = @import("offset_map.zig");
pub const OffsetMap = offset_map_mod.OffsetMap;
pub const SearchByteOffset = offset_map_mod.SearchByteOffset;
pub const RawByteOffset = offset_map_mod.RawByteOffset;
pub const lz4 = @import("lz4.zig");
pub const bzip2 = @import("bzip2.zig");
pub const brotli = @import("brotli.zig");
pub const crc32_hw = @import("crc32_hw.zig");

pub const Compression = enum {
    /// Do not decompress by default; process as a raw byte stream.
    none,
    /// Auto-detect Gzip (`1F 8B`), Zstd (`28 B5 2F FD`), XZ (`FD 37 7A 58 5A 00`), Bzip2 (`BZh[1-9]`), or LZ4 Frame (`04 22 4D 18`) by magic bytes.
    auto,
    /// Force Gzip (RFC 1952) decompression.
    gzip,
    /// Force Zstandard (RFC 8878) decompression.
    zstd,
    /// Force XZ container decompression.
    xz,
    /// Force zlib (RFC 1950) decompression.
    zlib,
    /// Force raw Deflate (RFC 1951) decompression.
    deflate,
    /// Force LZ4 Frame decompression.
    lz4,
    /// Force Bzip2 decompression.
    bzip2,
    /// Force Brotli (RFC 7932) decompression.
    brotli,
};

pub const Detected = enum {
    need_more,
    raw,
    gzip,
    zstd,
    xz,
    zlib,
    deflate,
    lz4,
    bzip2,
    brotli,
};

pub const default_max_compression_ratio: u64 = 100;
pub const max_compression_ratio_hard_cap: u64 = 1000;
/// Minimum decompressed bytes before enforcing the compression ratio check, avoiding false positives on tiny inputs due to header overhead.
pub const ratio_check_min_bytes: u64 = 64;
/// RFC 8878 maximum standard Zstd window size (128 MiB) supported for `--ultra` / `--long` streams.
pub const max_zstd_window_len: u64 = 128 * 1024 * 1024;

pub const Error = error{
    OutOfMemory,
    DecompressLimit,
    CorruptStream,
};

/// Inspects Zstd frame header(s) in `bytes` to determine the required `window_len`
/// for `std.compress.zstd.Decompress`.
/// - Keeps `<= 8 MiB` fast sizing for normal frames (and small exact sizing for single-segment frames).
/// - Allows up to `@min(max_zstd_window_len, effective_cap)` when frames declare `> 8 MiB` windows (`--ultra`/`--long`).
/// - Refuses to oversize allocations when a malformed header declares a window exceeding the allowed cap.
pub fn inspectZstdWindowLen(bytes: []const u8, max_window_cap: ?u64) u32 {
    const default_win: u64 = std.compress.zstd.default_window_len;
    const hard_cap: u64 = if (max_window_cap) |cap|
        @max(default_win, @min(max_zstd_window_len, cap))
    else
        max_zstd_window_len;

    const ZstdFrame = std.compress.zstd.Decompress.Frame;
    var reader = std.Io.Reader.fixed(bytes);
    var max_win: u64 = 0;
    var saw_frame = false;

    while (reader.seek < reader.end) {
        const magic = reader.takeInt(u32, .little) catch break;
        if (magic >= 0x184D2A50 and magic <= 0x184D2A5F) {
            const skip_len = reader.takeInt(u32, .little) catch break;
            reader.discardAll(skip_len) catch break;
            continue;
        }
        if (magic != @backingInt(ZstdFrame.Zstandard.magic)) break;

        const header = ZstdFrame.Zstandard.Header.decode(&reader) catch break;
        const win_sz = header.windowSize() orelse break;
        if (win_sz > hard_cap) {
            // Frame exceeds our allowed window cap; Decompress will reject with WindowOversize
            // without us allocating up to hard_cap unnecessarily.
            if (!saw_frame) return 1024;
            break;
        }
        saw_frame = true;
        if (win_sz > max_win) max_win = win_sz;

        var ok = true;
        while (true) {
            const bh = reader.takeStruct(ZstdFrame.Zstandard.Block.Header, .little) catch {
                ok = false;
                break;
            };
            const payload_bytes: usize = switch (bh.type) {
                .raw, .compressed => bh.size,
                .rle => 1,
                .reserved => {
                    ok = false;
                    break;
                },
            };
            reader.discardAll(payload_bytes) catch {
                ok = false;
                break;
            };
            if (bh.last) break;
        }
        if (!ok) break;
        if (header.descriptor.content_checksum_flag) {
            reader.discardAll(4) catch break;
        }
    }

    if (!saw_frame) return @intCast(default_win);
    const clamped = std.math.clamp(max_win, @as(u64, 1024), hard_cap);
    return @intCast(clamped);
}

/// Sniff compression magic bytes at the beginning of a stream.
pub fn sniff(bytes: []const u8, eof: bool) Detected {
    if (bytes.len >= 2 and bytes[0] == 0x1F and bytes[1] == 0x8B) return .gzip;
    if (bytes.len >= 4 and std.mem.eql(u8, bytes[0..4], &.{ 0x28, 0xB5, 0x2F, 0xFD })) return .zstd;
    if (bytes.len >= 4 and std.mem.eql(u8, bytes[0..4], &.{ 0x04, 0x22, 0x4D, 0x18 })) return .lz4;
    if (bytes.len >= 4 and bytes[0] == 'B' and bytes[1] == 'Z' and bytes[2] == 'h' and bytes[3] >= '1' and bytes[3] <= '9') return .bzip2;
    if (bytes.len >= 6 and std.mem.eql(u8, bytes[0..6], &.{ 0xFD, '7', 'z', 'X', 'Z', 0x00 })) return .xz;
    if (eof or bytes.len >= 6) return .raw;
    if (bytes.len == 0) return .need_more;
    if (bytes[0] == 0x1F or bytes[0] == 0x28 or bytes[0] == 0xFD or bytes[0] == 0x04 or bytes[0] == 'B') return .need_more;
    return .raw;
}

/// Decompress a slice in memory in a streaming fashion, enforcing `max_decompressed_bytes` and `max_compression_ratio` bomb checks in real time,
/// while recording block-level offset anchors into `offset_map`.
pub fn decompressSlice(
    allocator: std.mem.Allocator,
    compressed: []const u8,
    mode: Compression,
    initial_decompressed: u64,
    max_decompressed_bytes: ?u64,
    max_compression_ratio: ?u64,
    decompressed_out: *u64,
    offset_map: *OffsetMap,
) Error!?[]u8 {
    const format: Detected = switch (mode) {
        .none => return null,
        .gzip => .gzip,
        .zstd => .zstd,
        .xz => .xz,
        .zlib => .zlib,
        .deflate => .deflate,
        .lz4 => .lz4,
        .bzip2 => .bzip2,
        .brotli => .brotli,
        .auto => sniff(compressed, true),
    };
    if (format == .raw or format == .need_more) return null;

    const ratio_cap = max_compression_ratio orelse default_max_compression_ratio;
    var out_list = std.ArrayList(u8).empty;
    errdefer out_list.deinit(allocator);

    var in_reader = std.Io.Reader.fixed(compressed);
    var total_decompressed: u64 = initial_decompressed;
    try offset_map.record(allocator, 0, 0);

    switch (format) {
        .gzip => {
            var gz = try FastGzipStream.init(allocator, .{
                .initial_decompressed = initial_decompressed,
                .max_decompressed_bytes = max_decompressed_bytes,
                .max_compression_ratio = ratio_cap,
            });
            defer gz.deinit(allocator);
            const SliceReadCtx = struct {
                data: []const u8,
                pos: usize = 0,
                fn read(ctx: *anyopaque, out: []u8) anyerror!usize {
                    const self: *@This() = @ptrCast(@alignCast(ctx));
                    const avail = self.data.len - self.pos;
                    const n = @min(avail, out.len);
                    if (n > 0) @memcpy(out[0..n], self.data[self.pos .. self.pos + n]);
                    self.pos += n;
                    return n;
                }
            };
            var sctx = SliceReadCtx{ .data = compressed };
            var raw_read_dummy: u64 = 0;
            var chunk: [65536]u8 = undefined;
            while (true) {
                const n = gz.read(
                    allocator,
                    SliceReadCtx.read,
                    &sctx,
                    &chunk,
                    &raw_read_dummy,
                    &total_decompressed,
                    offset_map,
                ) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.DecompressLimit => return error.DecompressLimit,
                    error.CorruptStream, error.ReadFailed => return error.CorruptStream,
                };
                if (n == 0) break;
                try out_list.appendSlice(allocator, chunk[0..n]);
            }
            const final_out: u64 = @intCast(out_list.items.len);
            const final_raw: u64 = @min(gz.rawConsumed(), @as(u64, compressed.len));
            try offset_map.record(allocator, final_out, final_raw);
        },
        .zstd => {
            const zstd_cap: ?u64 = if (max_decompressed_bytes) |cap| cap -| total_decompressed else null;
            const win_len = inspectZstdWindowLen(compressed, zstd_cap);
            const win_buf_len = std.math.add(usize, @as(usize, win_len), std.compress.zstd.block_size_max) catch return error.OutOfMemory;
            const win_buf = try allocator.alloc(u8, win_buf_len);
            defer allocator.free(win_buf);
            var dec = std.compress.zstd.Decompress.init(&in_reader, win_buf, .{ .window_len = win_len });
            try pumpDecompress(
                allocator,
                &dec.reader,
                &in_reader,
                compressed.len,
                &out_list,
                &total_decompressed,
                max_decompressed_bytes,
                ratio_cap,
                offset_map,
            );
        },
        .xz => {
            var dec = std.compress.xz.Decompress.init(&in_reader, allocator, &.{}) catch |err| {
                if (@as(anyerror, err) == error.OutOfMemory) return error.OutOfMemory;
                return error.CorruptStream;
            };
            defer allocator.free(dec.reader.buffer);
            pumpDecompress(
                allocator,
                &dec.reader,
                &in_reader,
                compressed.len,
                &out_list,
                &total_decompressed,
                max_decompressed_bytes,
                ratio_cap,
                offset_map,
            ) catch |err| {
                if (err == error.CorruptStream) {
                    if (dec.err) |inner_err| {
                        if (inner_err == error.OutOfMemory) return error.OutOfMemory;
                    }
                }
                return err;
            };
        },
        .zlib => {
            var window: [std.compress.flate.max_window_len]u8 = undefined;
            var dec = std.compress.flate.Decompress.init(&in_reader, .zlib, &window);
            try pumpDecompress(
                allocator,
                &dec.reader,
                &in_reader,
                compressed.len,
                &out_list,
                &total_decompressed,
                max_decompressed_bytes,
                ratio_cap,
                offset_map,
            );
        },
        .deflate => {
            var window: [std.compress.flate.max_window_len]u8 = undefined;
            var dec = std.compress.flate.Decompress.init(&in_reader, .raw, &window);
            try pumpDecompress(
                allocator,
                &dec.reader,
                &in_reader,
                compressed.len,
                &out_list,
                &total_decompressed,
                max_decompressed_bytes,
                ratio_cap,
                offset_map,
            );
        },
        .lz4 => {
            var dec = lz4.Lz4Decompressor.init(allocator, &in_reader);
            defer dec.deinit();
            try pumpCustomDecompress(
                lz4.Lz4Decompressor,
                allocator,
                &dec,
                &in_reader,
                compressed.len,
                &out_list,
                &total_decompressed,
                max_decompressed_bytes,
                ratio_cap,
                offset_map,
            );
        },
        .bzip2 => {
            var dec = bzip2.Bzip2Decompressor.init(allocator, &in_reader);
            defer dec.deinit();
            try pumpCustomDecompress(
                bzip2.Bzip2Decompressor,
                allocator,
                &dec,
                &in_reader,
                compressed.len,
                &out_list,
                &total_decompressed,
                max_decompressed_bytes,
                ratio_cap,
                offset_map,
            );
        },
        .brotli => {
            var dec = brotli.BrotliDecompressor.init(allocator, &in_reader);
            defer dec.deinit();
            const raw_base: u64 = @max(@as(u64, 1), @as(u64, compressed.len));
            const ratio_byte_cap = std.math.mul(u64, raw_base, ratio_cap) catch std.math.maxInt(u64);
            const eff_ratio_cap = @max(ratio_byte_cap, ratio_check_min_bytes - 1);
            const rem_total_cap: u64 = if (max_decompressed_bytes) |cap|
                cap -| total_decompressed
            else
                std.math.maxInt(u64);
            dec.max_output_bytes = @min(rem_total_cap, eff_ratio_cap);
            try pumpCustomDecompress(
                brotli.BrotliDecompressor,
                allocator,
                &dec,
                &in_reader,
                compressed.len,
                &out_list,
                &total_decompressed,
                max_decompressed_bytes,
                ratio_cap,
                offset_map,
            );
        },
        .raw, .need_more => unreachable,
    }

    decompressed_out.* = total_decompressed;
    return try out_list.toOwnedSlice(allocator);
}

/// High-throughput, constant-memory O(1) streaming RFC 1951/1952 multi-member Gzip decompressor.
/// Uses a 64-bit register bitbuffer, 10-bit/9-bit flat Huffman tables, and 16-byte SIMD LZ77 match copy,
/// enforcing `max_decompressed_bytes` and `max_compression_ratio` bomb limits in real time.
pub const FastGzipStream = struct {
    pub const Options = struct {
        initial_decompressed: u64 = 0,
        max_decompressed_bytes: ?u64 = null,
        max_compression_ratio: ?u64 = null,
    };

    pub const ReadStreamError = Error || error{ReadFailed};

    const history_len: usize = 32 * 1024;
    const chunk_target: usize = 256 * 1024;
    const out_slack: usize = 512;
    const out_buf_cap: usize = history_len + chunk_target + out_slack;
    const in_buf_cap: usize = 64 * 1024;
    const lit_root_bits: u4 = 10;
    const dist_root_bits: u4 = 9;

    // Packed Huffman entry (u32):
    //   bits 0..7   : code_bits (for direct) or subtable shift bits (for subtable)
    //   bits 8..11  : extra_bits (for len/dist) or 0
    //   bits 12..13 : kind (0=literal, 1=eob, 2=len/dist, 3=subtable)
    //   bits 14..31 : value (literal byte, base_len/base_dist, or subtable offset)
    const Kind = enum(u2) {
        literal = 0,
        eob = 1,
        len_or_dist = 2,
        subtable = 3,
    };

    inline fn packEntry(kind: Kind, value: u32, extra: u4, bits: u8) u32 {
        return (@as(u32, bits)) | (@as(u32, extra) << 8) | (@as(u32, @intFromEnum(kind)) << 12) | (value << 14);
    }
    inline fn entryBits(e: u32) u8 {
        return @truncate(e);
    }
    inline fn entryExtra(e: u32) u4 {
        return @truncate(e >> 8);
    }
    inline fn entryKind(e: u32) Kind {
        return @enumFromInt(@as(u2, @truncate(e >> 12)));
    }
    inline fn entryValue(e: u32) u32 {
        return e >> 14;
    }

    const len_base = [29]u16{
        3,  4,  5,  6,  7,  8,  9,  10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
    };
    const len_extra = [29]u4{
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    };
    const dist_base = [30]u16{
        1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
        33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
        1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    };
    const dist_extra = [30]u4{
        0, 0, 0, 0, 1, 1, 2,  2,  3,  3,
        4, 4, 5, 5, 6, 6, 7,  7,  8,  8,
        9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
    };
    const cl_order = [19]u8{ 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

    const LitLenTable = struct {
        primary: [1 << lit_root_bits]u32 = undefined,
        sub: [1536]u32 = undefined,
    };

    const DistTable = struct {
        primary: [1 << dist_root_bits]u32 = undefined,
        sub: [640]u32 = undefined,
    };

    const fixed_lit_table: LitLenTable = blk: {
        @setEvalBranchQuota(200_000);
        var lens: [288]u4 = undefined;
        for (0..144) |idx| lens[idx] = 8;
        for (144..256) |idx| lens[idx] = 9;
        for (256..280) |idx| lens[idx] = 7;
        for (280..288) |idx| lens[idx] = 8;
        var tbl: LitLenTable = .{};
        buildLitLenTable(&tbl, &lens) catch unreachable;
        break :blk tbl;
    };

    const fixed_dist_table: DistTable = blk: {
        @setEvalBranchQuota(100_000);
        var lens: [32]u4 = @splat(5);
        var tbl: DistTable = .{};
        buildDistTable(&tbl, &lens) catch unreachable;
        break :blk tbl;
    };

    const Stage = enum {
        gzip_header,
        block_header,
        stored_block,
        huffman_block,
        gzip_footer,
        between_members,
        done,
    };

    storage: []u8,
    in_buf: []u8,
    out_buf: []u8,
    in_pos: usize = 0,
    in_end: usize = 0,
    in_eof: bool = false,
    total_raw_read: u64 = 0,

    bitbuf: u64 = 0,
    bitcnt: u8 = 0,

    out_pos: usize = 0,
    out_read: usize = 0,
    history_avail: usize = 0,

    stage: Stage = .gzip_header,
    final_block: bool = false,
    use_fixed: bool = false,
    stored_rem: u16 = 0,

    member_decompressed: u64 = 0,
    member_crc: u32 = 0,
    local_decompressed: u64 = 0,
    total_decompressed: u64 = 0,
    max_decompressed_bytes: ?u64 = null,
    ratio_cap: u64 = default_max_compression_ratio,

    dyn_lit: LitLenTable = .{},
    dyn_dist: DistTable = .{},

    pub fn init(allocator: std.mem.Allocator, opts: Options) error{OutOfMemory}!FastGzipStream {
        const storage = try allocator.alloc(u8, in_buf_cap + out_buf_cap);
        return .{
            .storage = storage,
            .in_buf = storage[0..in_buf_cap],
            .out_buf = storage[in_buf_cap .. in_buf_cap + out_buf_cap],
            .total_decompressed = opts.initial_decompressed,
            .max_decompressed_bytes = opts.max_decompressed_bytes,
            .ratio_cap = opts.max_compression_ratio orelse default_max_compression_ratio,
        };
    }

    pub fn deinit(self: *FastGzipStream, allocator: std.mem.Allocator) void {
        if (self.storage.len != 0) allocator.free(self.storage);
        self.storage = &.{};
        self.in_buf = &.{};
        self.out_buf = &.{};
    }

    pub inline fn rawConsumed(self: *const FastGzipStream) u64 {
        const buffered: u64 = @as(u64, self.in_end - self.in_pos) + @as(u64, self.bitcnt >> 3);
        return self.total_raw_read -| buffered;
    }

    fn buildLitLenTable(tbl: *LitLenTable, lens: []const u4) error{CorruptStream}!void {
        var count: [16]u16 = @splat(0);
        var max_len: usize = 0;
        for (lens) |l| {
            if (l != 0) {
                count[l] += 1;
                if (l > max_len) max_len = l;
            }
        }
        if (max_len == 0) return error.CorruptStream;

        // Verify completeness (Kraft sum == 1 << max_len) and no oversubscription.
        var left: i32 = 1;
        for (1..16) |b| {
            left <<= 1;
            left -= @as(i32, count[b]);
            if (left < 0) return error.CorruptStream;
        }
        if (left > 0 and (max_len > 1 or count[1] != 1)) return error.CorruptStream;

        var next_code: [16]u16 = @splat(0);
        var code: u32 = 0;
        for (1..16) |b| {
            code = (code + count[b - 1]) << 1;
            next_code[b] = @intCast(code);
        }

        // Fill primary table with invalid sentinel (bits = 0).
        @memset(&tbl.primary, 0);

        // Pass 1: symbols with code length <= lit_root_bits; also track max subtable length per prefix.
        var sub_max: [1 << lit_root_bits]u4 = @splat(0);
        var sym_codes: [288]u16 = undefined;
        for (lens, 0..) |l, sym| {
            if (l == 0) continue;
            const c = next_code[l];
            next_code[l] += 1;
            const rev: u16 = @bitReverse(c) >> @intCast(16 - @as(u5, l));
            sym_codes[sym] = rev;
            if (l <= lit_root_bits) {
                const entry = makeLitLenEntry(sym, l);
                const step: usize = @as(usize, 1) << l;
                var idx: usize = rev;
                while (idx < (1 << lit_root_bits)) : (idx += step) {
                    tbl.primary[idx] = entry;
                }
            } else {
                const pref: usize = rev & ((1 << lit_root_bits) - 1);
                const sub_bits: u4 = l - lit_root_bits;
                if (sub_bits > sub_max[pref]) sub_max[pref] = sub_bits;
            }
        }

        // Allocate subtables.
        var sub_used: usize = 0;
        for (0..(1 << lit_root_bits)) |pref| {
            const sb = sub_max[pref];
            if (sb == 0) continue;
            const sz: usize = @as(usize, 1) << sb;
            if (sub_used + sz > tbl.sub.len) return error.CorruptStream;
            @memset(tbl.sub[sub_used .. sub_used + sz], 0);
            tbl.primary[pref] = packEntry(.subtable, @intCast(sub_used), sb, lit_root_bits);
            sub_used += sz;
        }

        // Pass 2: fill subtables for symbols with code length > lit_root_bits.
        for (lens, 0..) |l, sym| {
            if (l <= lit_root_bits) continue;
            const rev = sym_codes[sym];
            const pref: usize = rev & ((1 << lit_root_bits) - 1);
            const pe = tbl.primary[pref];
            const sub_off: usize = entryValue(pe);
            const sb: u4 = entryExtra(pe);
            const sub_sz: usize = @as(usize, 1) << sb;
            const sub_len: u4 = l - lit_root_bits;
            const entry = makeLitLenEntry(sym, sub_len);
            const step: usize = @as(usize, 1) << sub_len;
            var idx: usize = rev >> lit_root_bits;
            while (idx < sub_sz) : (idx += step) {
                tbl.sub[sub_off + idx] = entry;
            }
        }
    }

    inline fn makeLitLenEntry(sym: usize, bits: u4) u32 {
        if (sym < 256) {
            return packEntry(.literal, @intCast(sym), 0, bits);
        } else if (sym == 256) {
            return packEntry(.eob, 0, 0, bits);
        } else if (sym <= 285) {
            const li = sym - 257;
            return packEntry(.len_or_dist, len_base[li], len_extra[li], bits);
        } else {
            // Symbols 286..287 are invalid at decode time (bits = 0 sentinel).
            return 0;
        }
    }

    fn buildDistTable(tbl: *DistTable, lens: []const u4) error{CorruptStream}!void {
        var count: [16]u16 = @splat(0);
        var max_len: usize = 0;
        var total_syms: u16 = 0;
        for (lens) |l| {
            if (l != 0) {
                count[l] += 1;
                total_syms += 1;
                if (l > max_len) max_len = l;
            }
        }
        @memset(&tbl.primary, 0);
        // Empty distance table is legal in RFC 1951 (a block with only literals).
        if (total_syms == 0) return;

        var left: i32 = 1;
        for (1..16) |b| {
            left <<= 1;
            left -= @as(i32, count[b]);
            if (left < 0) return error.CorruptStream;
        }
        if (left > 0 and !(max_len == 1 and count[1] == 1)) return error.CorruptStream;

        var next_code: [16]u16 = @splat(0);
        var code: u32 = 0;
        for (1..16) |b| {
            code = (code + count[b - 1]) << 1;
            next_code[b] = @intCast(code);
        }

        var sub_max: [1 << dist_root_bits]u4 = @splat(0);
        var sym_codes: [32]u16 = undefined;
        for (lens, 0..) |l, sym| {
            if (l == 0) continue;
            const c = next_code[l];
            next_code[l] += 1;
            const rev: u16 = @bitReverse(c) >> @intCast(16 - @as(u5, l));
            sym_codes[sym] = rev;
            if (l <= dist_root_bits) {
                const entry: u32 = if (sym < 30)
                    packEntry(.len_or_dist, dist_base[sym], dist_extra[sym], l)
                else
                    0;
                const step: usize = @as(usize, 1) << l;
                var idx: usize = rev;
                while (idx < (1 << dist_root_bits)) : (idx += step) {
                    tbl.primary[idx] = entry;
                }
            } else {
                const pref: usize = rev & ((1 << dist_root_bits) - 1);
                const sub_bits: u4 = l - dist_root_bits;
                if (sub_bits > sub_max[pref]) sub_max[pref] = sub_bits;
            }
        }

        var sub_used: usize = 0;
        for (0..(1 << dist_root_bits)) |pref| {
            const sb = sub_max[pref];
            if (sb == 0) continue;
            const sz: usize = @as(usize, 1) << sb;
            if (sub_used + sz > tbl.sub.len) return error.CorruptStream;
            @memset(tbl.sub[sub_used .. sub_used + sz], 0);
            tbl.primary[pref] = packEntry(.subtable, @intCast(sub_used), sb, dist_root_bits);
            sub_used += sz;
        }

        for (lens, 0..) |l, sym| {
            if (l <= dist_root_bits) continue;
            const rev = sym_codes[sym];
            const pref: usize = rev & ((1 << dist_root_bits) - 1);
            const pe = tbl.primary[pref];
            const sub_off: usize = entryValue(pe);
            const sb: u4 = entryExtra(pe);
            const sub_sz: usize = @as(usize, 1) << sb;
            const sub_len: u4 = l - dist_root_bits;
            const entry: u32 = if (sym < 30)
                packEntry(.len_or_dist, dist_base[sym], dist_extra[sym], sub_len)
            else
                0;
            const step: usize = @as(usize, 1) << sub_len;
            var idx: usize = rev >> dist_root_bits;
            while (idx < sub_sz) : (idx += step) {
                tbl.sub[sub_off + idx] = entry;
            }
        }
    }

    fn buildCodeLenTable(tbl: *[128]u16, lens: []const u4) error{CorruptStream}!void {
        var count: [8]u16 = @splat(0);
        var max_len: usize = 0;
        for (lens) |l| {
            if (l > 7) return error.CorruptStream;
            if (l != 0) {
                count[l] += 1;
                if (l > max_len) max_len = l;
            }
        }
        if (max_len == 0) return error.CorruptStream;
        var left: i32 = 1;
        for (1..8) |b| {
            left <<= 1;
            left -= @as(i32, count[b]);
            if (left < 0) return error.CorruptStream;
        }
        if (left > 0 and !(max_len == 1 and count[1] == 1)) return error.CorruptStream;

        var next_code: [8]u16 = @splat(0);
        var code: u16 = 0;
        for (1..8) |b| {
            code = (code + count[b - 1]) << 1;
            next_code[b] = code;
        }
        @memset(tbl, 0);
        for (lens, 0..) |l, sym| {
            if (l == 0) continue;
            const c = next_code[l];
            next_code[l] += 1;
            const rev: u16 = @bitReverse(c) >> @intCast(16 - @as(u5, l));
            const entry: u16 = (@as(u16, @intCast(sym)) << 4) | @as(u16, l);
            const step: usize = @as(usize, 1) << @intCast(l);
            var idx: usize = rev;
            while (idx < 128) : (idx += step) {
                tbl[idx] = entry;
            }
        }
    }

    fn refillInput(self: *FastGzipStream, readFn: *const fn (*anyopaque, []u8) anyerror!usize, read_ctx: *anyopaque, raw_read_out: *u64) ReadStreamError!void {
        if (self.in_eof) return;
        const rem = self.in_end - self.in_pos;
        if (rem > 0 and self.in_pos > 0) {
            @memmove(self.in_buf[0..rem], self.in_buf[self.in_pos..self.in_end]);
        }
        self.in_pos = 0;
        self.in_end = rem;
        while (self.in_end < self.in_buf.len) {
            const n = readFn(read_ctx, self.in_buf[self.in_end..]) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.ReadFailed,
            };
            if (n == 0) {
                self.in_eof = true;
                break;
            }
            self.in_end += n;
            self.total_raw_read += n;
            raw_read_out.* += n;
            if (self.in_end >= 4096) break;
        }
    }

    inline fn ensureBytes(self: *FastGzipStream, need: usize, readFn: *const fn (*anyopaque, []u8) anyerror!usize, read_ctx: *anyopaque, raw_read_out: *u64) ReadStreamError!bool {
        if (self.in_end - self.in_pos >= need) return true;
        while (self.in_end - self.in_pos < need and !self.in_eof) {
            try self.refillInput(readFn, read_ctx, raw_read_out);
        }
        return (self.in_end - self.in_pos) >= need;
    }

    inline fn fillBitsSafe(self: *FastGzipStream, need: u8, readFn: *const fn (*anyopaque, []u8) anyerror!usize, read_ctx: *anyopaque, raw_read_out: *u64) ReadStreamError!void {
        if (self.bitcnt >= need) return;
        if (self.in_end - self.in_pos < 8 and !self.in_eof) {
            try self.refillInput(readFn, read_ctx, raw_read_out);
        }
        while (self.bitcnt <= 56 and self.in_pos < self.in_end) {
            self.bitbuf |= @as(u64, self.in_buf[self.in_pos]) << @intCast(self.bitcnt);
            self.in_pos += 1;
            self.bitcnt += 8;
        }
    }

    inline fn takeBitsSafe(self: *FastGzipStream, n: u5, readFn: *const fn (*anyopaque, []u8) anyerror!usize, read_ctx: *anyopaque, raw_read_out: *u64) ReadStreamError!u16 {
        if (n == 0) return 0;
        if (self.bitcnt < n) try self.fillBitsSafe(n, readFn, read_ctx, raw_read_out);
        if (self.bitcnt < n) return error.CorruptStream;
        const mask = (@as(u64, 1) << @intCast(n)) - 1;
        const val: u16 = @intCast(self.bitbuf & mask);
        self.bitbuf >>= @intCast(n);
        self.bitcnt -= n;
        return val;
    }

    inline fn maskBitbuf(self: *FastGzipStream) void {
        self.bitbuf = if (self.bitcnt == 0)
            0
        else if (self.bitcnt >= 64)
            self.bitbuf
        else
            self.bitbuf & ((@as(u64, 1) << @intCast(self.bitcnt)) - 1);
    }

    inline fn alignToByte(self: *FastGzipStream) void {
        const drop: u6 = @intCast(self.bitcnt & 7);
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
        self.maskBitbuf();
    }

    fn readAlignedByte(self: *FastGzipStream, readFn: *const fn (*anyopaque, []u8) anyerror!usize, read_ctx: *anyopaque, raw_read_out: *u64) ReadStreamError!?u8 {
        if (self.bitcnt >= 8) {
            const b: u8 = @truncate(self.bitbuf);
            self.bitbuf >>= 8;
            self.bitcnt -= 8;
            if (self.bitcnt == 0) self.bitbuf = 0 else self.maskBitbuf();
            return b;
        }
        self.bitbuf = 0;
        if (self.in_pos >= self.in_end) {
            if (!try self.ensureBytes(1, readFn, read_ctx, raw_read_out)) return null;
        }
        const b = self.in_buf[self.in_pos];
        self.in_pos += 1;
        return b;
    }

    fn readAlignedExact(self: *FastGzipStream, dest: []u8, readFn: *const fn (*anyopaque, []u8) anyerror!usize, read_ctx: *anyopaque, raw_read_out: *u64) ReadStreamError!bool {
        var off: usize = 0;
        while (off < dest.len and self.bitcnt >= 8) {
            dest[off] = @truncate(self.bitbuf);
            self.bitbuf >>= 8;
            self.bitcnt -= 8;
            off += 1;
        }
        self.maskBitbuf();
        while (off < dest.len) {
            if (self.in_pos >= self.in_end) {
                if (!try self.ensureBytes(1, readFn, read_ctx, raw_read_out)) return false;
            }
            const take = @min(dest.len - off, self.in_end - self.in_pos);
            @memcpy(dest[off .. off + take], self.in_buf[self.in_pos .. self.in_pos + take]);
            self.in_pos += take;
            off += take;
        }
        return true;
    }

    fn checkBombLimits(self: *FastGzipStream, produced: usize) Error!void {
        if (produced == 0) return;
        self.member_decompressed = std.math.add(u64, self.member_decompressed, produced) catch return error.DecompressLimit;
        self.local_decompressed = std.math.add(u64, self.local_decompressed, produced) catch return error.DecompressLimit;
        self.total_decompressed = std.math.add(u64, self.total_decompressed, produced) catch return error.DecompressLimit;
        if (self.max_decompressed_bytes) |cap| {
            if (self.total_decompressed > cap) {
                @branchHint(.cold);
                return error.DecompressLimit;
            }
        }
        if (self.local_decompressed >= ratio_check_min_bytes) {
            const raw_c = @max(@as(u64, 1), self.rawConsumed());
            const max_allowed = std.math.mul(u64, raw_c, self.ratio_cap) catch std.math.maxInt(u64);
            if (self.local_decompressed > max_allowed) {
                @branchHint(.cold);
                return error.DecompressLimit;
            }
        }
    }

    fn parseGzipHeader(self: *FastGzipStream, skip_magic: bool, readFn: *const fn (*anyopaque, []u8) anyerror!usize, read_ctx: *anyopaque, raw_read_out: *u64) ReadStreamError!void {
        var hdr: [10]u8 = undefined;
        if (skip_magic) {
            hdr[0] = 0x1F;
            hdr[1] = 0x8B;
            if (!try self.readAlignedExact(hdr[2..10], readFn, read_ctx, raw_read_out)) return error.CorruptStream;
        } else {
            if (!try self.readAlignedExact(&hdr, readFn, read_ctx, raw_read_out)) return error.CorruptStream;
        }
        if (hdr[0] != 0x1F or hdr[1] != 0x8B or hdr[2] != 0x08) return error.CorruptStream;
        const flg = hdr[3];
        if ((flg & 0xE0) != 0) return error.CorruptStream;
        const want_hcrc = (flg & 0x02) != 0;
        var hcrc: u32 = if (want_hcrc) crc32_hw.crc32(0, &hdr) else 0;

        if ((flg & 0x04) != 0) { // FEXTRA
            var xl_buf: [2]u8 = undefined;
            if (!try self.readAlignedExact(&xl_buf, readFn, read_ctx, raw_read_out)) return error.CorruptStream;
            if (want_hcrc) hcrc = crc32_hw.crc32(hcrc, &xl_buf);
            var xlen: usize = std.mem.readInt(u16, &xl_buf, .little);
            while (xlen > 0) {
                if (self.bitcnt >= 8) {
                    const b: u8 = @truncate(self.bitbuf);
                    if (want_hcrc) hcrc = crc32_hw.crc32(hcrc, &.{b});
                    self.bitbuf >>= 8;
                    self.bitcnt -= 8;
                    if (self.bitcnt == 0) self.bitbuf = 0;
                    xlen -= 1;
                    continue;
                }
                self.bitbuf = 0;
                if (self.in_pos >= self.in_end) {
                    if (!try self.ensureBytes(1, readFn, read_ctx, raw_read_out)) return error.CorruptStream;
                }
                const skip = @min(xlen, self.in_end - self.in_pos);
                if (want_hcrc) hcrc = crc32_hw.crc32(hcrc, self.in_buf[self.in_pos .. self.in_pos + skip]);
                self.in_pos += skip;
                xlen -= skip;
            }
        }
        if ((flg & 0x08) != 0) { // FNAME
            while (true) {
                const b = (try self.readAlignedByte(readFn, read_ctx, raw_read_out)) orelse return error.CorruptStream;
                if (want_hcrc) hcrc = crc32_hw.crc32(hcrc, &.{b});
                if (b == 0) break;
            }
        }
        if ((flg & 0x10) != 0) { // FCOMMENT
            while (true) {
                const b = (try self.readAlignedByte(readFn, read_ctx, raw_read_out)) orelse return error.CorruptStream;
                if (want_hcrc) hcrc = crc32_hw.crc32(hcrc, &.{b});
                if (b == 0) break;
            }
        }
        if (want_hcrc) { // FHCRC (CRC16 = low 16 bits of IEEE CRC32 over header bytes)
            var hcrc_buf: [2]u8 = undefined;
            if (!try self.readAlignedExact(&hcrc_buf, readFn, read_ctx, raw_read_out)) return error.CorruptStream;
            const expected_crc16 = std.mem.readInt(u16, &hcrc_buf, .little);
            const actual_crc16: u16 = @truncate(hcrc);
            if (actual_crc16 != expected_crc16) return error.CorruptStream;
        }
        self.member_decompressed = 0;
        self.member_crc = 0;
        self.final_block = false;
        self.stage = .block_header;
    }

    fn parseDynamicTables(self: *FastGzipStream, readFn: *const fn (*anyopaque, []u8) anyerror!usize, read_ctx: *anyopaque, raw_read_out: *u64) ReadStreamError!void {
        const hlit: usize = @as(usize, try self.takeBitsSafe(5, readFn, read_ctx, raw_read_out)) + 257;
        const hdist: usize = @as(usize, try self.takeBitsSafe(5, readFn, read_ctx, raw_read_out)) + 1;
        const hclen: usize = @as(usize, try self.takeBitsSafe(4, readFn, read_ctx, raw_read_out)) + 4;
        if (hlit > 286 or hdist > 32) return error.CorruptStream;

        var cl_lens: [19]u4 = @splat(0);
        for (0..hclen) |k| {
            cl_lens[cl_order[k]] = @intCast(try self.takeBitsSafe(3, readFn, read_ctx, raw_read_out));
        }
        var cl_tbl: [128]u16 = undefined;
        try buildCodeLenTable(&cl_tbl, &cl_lens);

        const total_lens = hlit + hdist;
        var all_lens: [286 + 32]u4 = @splat(0);
        var idx: usize = 0;
        while (idx < total_lens) {
            if (self.bitcnt < 7) try self.fillBitsSafe(7, readFn, read_ctx, raw_read_out);
            const e = cl_tbl[@as(usize, @intCast(self.bitbuf & 0x7F))];
            const cb: u5 = @intCast(e & 0xF);
            if (cb == 0 or cb > self.bitcnt) return error.CorruptStream;
            const sym: u16 = e >> 4;
            self.bitbuf >>= @intCast(cb);
            self.bitcnt -= cb;

            if (sym < 16) {
                all_lens[idx] = @intCast(sym);
                idx += 1;
            } else if (sym == 16) {
                if (idx == 0) return error.CorruptStream;
                const rep = 3 + @as(usize, try self.takeBitsSafe(2, readFn, read_ctx, raw_read_out));
                if (idx + rep > total_lens) return error.CorruptStream;
                const prev = all_lens[idx - 1];
                @memset(all_lens[idx .. idx + rep], prev);
                idx += rep;
            } else if (sym == 17) {
                const rep = 3 + @as(usize, try self.takeBitsSafe(3, readFn, read_ctx, raw_read_out));
                if (idx + rep > total_lens) return error.CorruptStream;
                @memset(all_lens[idx .. idx + rep], 0);
                idx += rep;
            } else if (sym == 18) {
                const rep = 11 + @as(usize, try self.takeBitsSafe(7, readFn, read_ctx, raw_read_out));
                if (idx + rep > total_lens) return error.CorruptStream;
                @memset(all_lens[idx .. idx + rep], 0);
                idx += rep;
            } else {
                return error.CorruptStream;
            }
        }
        if (all_lens[256] == 0) return error.CorruptStream;
        try buildLitLenTable(&self.dyn_lit, all_lens[0..hlit]);
        try buildDistTable(&self.dyn_dist, all_lens[hlit .. hlit + hdist]);
    }

    inline fn copyMatchFast(out_buf: []u8, out_pos: usize, dist: usize, length: usize) void {
        const dst = out_buf.ptr + out_pos;
        const src = dst - dist;
        if (dist >= 16) {
            const Vec = @Vector(16, u8);
            var off: usize = 0;
            while (off < length) : (off += 16) {
                const v: Vec = src[off..][0..16].*;
                dst[off..][0..16].* = v;
            }
        } else if (dist == 1) {
            @memset(dst[0..length], src[0]);
        } else if (dist >= 8) {
            var off: usize = 0;
            while (off < length) : (off += 8) {
                const v = std.mem.readInt(u64, src[off..][0..8], .little);
                std.mem.writeInt(u64, dst[off..][0..8], v, .little);
            }
        } else {
            // Overlapping short distance (2..7): copy bytes sequentially.
            for (0..length) |k| {
                dst[k] = src[k];
            }
        }
    }

    fn decodeHuffmanFast(self: *FastGzipStream, lit_tbl: *const LitLenTable, dist_tbl: *const DistTable, out_limit: usize) error{CorruptStream}!bool {
        const in_buf = self.in_buf;
        const out_buf = self.out_buf;
        var in_pos = self.in_pos;
        const in_fast_limit = if (self.in_end >= 16) self.in_end - 16 else 0;
        var out_pos = self.out_pos;
        const out_fast_limit = if (out_limit >= 274) out_limit - 274 else 0;
        var bitbuf = self.bitbuf;
        var bitcnt = self.bitcnt;
        var hist_avail = self.history_avail;

        var hit_eob = false;
        while (in_pos <= in_fast_limit and out_pos <= out_fast_limit) {
            // Refill bitbuf to at least 56 bits with a single unaligned u64 load.
            if (bitcnt < 48) {
                const word = std.mem.readInt(u64, in_buf[in_pos..][0..8], .little);
                bitbuf |= word << @intCast(bitcnt);
                const adv: usize = @as(usize, 63 - bitcnt) >> 3;
                in_pos += adv;
                bitcnt += @intCast(adv << 3);
            }

            var e = lit_tbl.primary[@as(usize, @intCast(bitbuf & ((1 << lit_root_bits) - 1)))];
            if (entryKind(e) == .subtable) {
                @branchHint(.unlikely);
                bitbuf >>= lit_root_bits;
                bitcnt -= lit_root_bits;
                const sb = entryExtra(e);
                const sub_off = entryValue(e);
                e = lit_tbl.sub[sub_off + @as(usize, @intCast(bitbuf & ((@as(u64, 1) << sb) - 1)))];
            }
            const cb = entryBits(e);
            if (cb == 0) {
                @branchHint(.cold);
                self.in_pos = in_pos;
                self.out_pos = out_pos;
                self.bitbuf = bitbuf;
                self.bitcnt = bitcnt;
                self.history_avail = hist_avail;
                return error.CorruptStream;
            }
            bitbuf >>= @intCast(cb);
            bitcnt -= cb;

            switch (entryKind(e)) {
                .literal => {
                    out_buf[out_pos] = @truncate(entryValue(e));
                    out_pos += 1;
                    hist_avail += 1;
                },
                .eob => {
                    hit_eob = true;
                    break;
                },
                .len_or_dist => {
                    const extra_l = entryExtra(e);
                    const length: usize = entryValue(e) + @as(usize, @intCast(bitbuf & ((@as(u64, 1) << extra_l) - 1)));
                    bitbuf >>= extra_l;
                    bitcnt -= extra_l;

                    var de = dist_tbl.primary[@as(usize, @intCast(bitbuf & ((1 << dist_root_bits) - 1)))];
                    if (entryKind(de) == .subtable) {
                        @branchHint(.unlikely);
                        bitbuf >>= dist_root_bits;
                        bitcnt -= dist_root_bits;
                        const dsb = entryExtra(de);
                        const dsub_off = entryValue(de);
                        de = dist_tbl.sub[dsub_off + @as(usize, @intCast(bitbuf & ((@as(u64, 1) << dsb) - 1)))];
                    }
                    const dcb = entryBits(de);
                    if (dcb == 0) {
                        @branchHint(.cold);
                        self.in_pos = in_pos;
                        self.out_pos = out_pos;
                        self.bitbuf = bitbuf;
                        self.bitcnt = bitcnt;
                        self.history_avail = hist_avail;
                        return error.CorruptStream;
                    }
                    bitbuf >>= @intCast(dcb);
                    bitcnt -= dcb;

                    const extra_d = entryExtra(de);
                    const dist: usize = entryValue(de) + @as(usize, @intCast(bitbuf & ((@as(u64, 1) << extra_d) - 1)));
                    bitbuf >>= extra_d;
                    bitcnt -= extra_d;

                    if (dist > hist_avail or dist > out_pos) {
                        @branchHint(.cold);
                        self.in_pos = in_pos;
                        self.out_pos = out_pos;
                        self.bitbuf = bitbuf;
                        self.bitcnt = bitcnt;
                        self.history_avail = hist_avail;
                        return error.CorruptStream;
                    }

                    copyMatchFast(out_buf, out_pos, dist, length);
                    out_pos += length;
                    hist_avail += length;
                },
                .subtable => unreachable,
            }
        }

        self.in_pos = in_pos;
        self.out_pos = out_pos;
        self.bitbuf = bitbuf;
        self.bitcnt = bitcnt;
        self.maskBitbuf();
        self.history_avail = @min(hist_avail, history_len);
        return hit_eob;
    }

    fn decodeHuffmanSlow(
        self: *FastGzipStream,
        lit_tbl: *const LitLenTable,
        dist_tbl: *const DistTable,
        out_limit: usize,
        readFn: *const fn (*anyopaque, []u8) anyerror!usize,
        read_ctx: *anyopaque,
        raw_read_out: *u64,
    ) ReadStreamError!bool {
        while (self.out_pos + 258 <= out_limit) {
            if (self.bitcnt < 15) try self.fillBitsSafe(15, readFn, read_ctx, raw_read_out);
            var e = lit_tbl.primary[@as(usize, @intCast(self.bitbuf & ((1 << lit_root_bits) - 1)))];
            if (entryKind(e) == .subtable) {
                if (self.bitcnt < lit_root_bits) return error.CorruptStream;
                self.bitbuf >>= lit_root_bits;
                self.bitcnt -= lit_root_bits;
                const sb = entryExtra(e);
                const sub_off = entryValue(e);
                e = lit_tbl.sub[sub_off + @as(usize, @intCast(self.bitbuf & ((@as(u64, 1) << sb) - 1)))];
            }
            const cb = entryBits(e);
            if (cb == 0 or cb > self.bitcnt) return error.CorruptStream;
            self.bitbuf >>= @intCast(cb);
            self.bitcnt -= cb;

            switch (entryKind(e)) {
                .literal => {
                    self.out_buf[self.out_pos] = @truncate(entryValue(e));
                    self.out_pos += 1;
                    self.history_avail = @min(self.history_avail + 1, history_len);
                },
                .eob => return true,
                .len_or_dist => {
                    const extra_l = entryExtra(e);
                    const lex = try self.takeBitsSafe(extra_l, readFn, read_ctx, raw_read_out);
                    const length: usize = entryValue(e) + @as(usize, lex);

                    if (self.bitcnt < 15) try self.fillBitsSafe(15, readFn, read_ctx, raw_read_out);
                    var de = dist_tbl.primary[@as(usize, @intCast(self.bitbuf & ((1 << dist_root_bits) - 1)))];
                    if (entryKind(de) == .subtable) {
                        if (self.bitcnt < dist_root_bits) return error.CorruptStream;
                        self.bitbuf >>= dist_root_bits;
                        self.bitcnt -= dist_root_bits;
                        const dsb = entryExtra(de);
                        const dsub_off = entryValue(de);
                        de = dist_tbl.sub[dsub_off + @as(usize, @intCast(self.bitbuf & ((@as(u64, 1) << dsb) - 1)))];
                    }
                    const dcb = entryBits(de);
                    if (dcb == 0 or dcb > self.bitcnt) return error.CorruptStream;
                    self.bitbuf >>= @intCast(dcb);
                    self.bitcnt -= dcb;

                    const extra_d = entryExtra(de);
                    const dex = try self.takeBitsSafe(extra_d, readFn, read_ctx, raw_read_out);
                    const dist: usize = entryValue(de) + @as(usize, dex);
                    if (dist > self.history_avail or dist > self.out_pos) return error.CorruptStream;

                    copyMatchFast(self.out_buf, self.out_pos, dist, length);
                    self.out_pos += length;
                    self.history_avail = @min(self.history_avail + length, history_len);
                },
                .subtable => unreachable,
            }
            if (self.in_end - self.in_pos >= 16) return false;
        }
        return false;
    }

    /// Reads up to `dest.len` decompressed bytes in constant O(window) memory.
    /// Returns `0` on clean EOF. Enforces decompression bomb limits in real time.
    pub fn read(
        self: *FastGzipStream,
        allocator: std.mem.Allocator,
        readFn: *const fn (*anyopaque, []u8) anyerror!usize,
        read_ctx: *anyopaque,
        dest: []u8,
        raw_read_out: *u64,
        total_decompressed_out: *u64,
        offset_map: ?*OffsetMap,
    ) ReadStreamError!usize {
        if (dest.len == 0) return 0;

        while (self.out_read == self.out_pos) {
            if (self.stage == .done) return 0;

            // Slide window if needed to guarantee room for at least chunk_target bytes.
            if (self.out_pos >= history_len + chunk_target - 512) {
                const keep = @min(self.out_pos, history_len);
                if (keep > 0) {
                    @memcpy(self.out_buf[0..keep], self.out_buf[self.out_pos - keep .. self.out_pos]);
                }
                self.out_pos = keep;
                self.out_read = keep;
                self.history_avail = keep;
            }

            const out_before_chunk = self.out_pos;
            var chunk_accounted = out_before_chunk;
            const raw_before = self.rawConsumed();
            const dec_before = self.local_decompressed;

            // Target a bounded batch so bomb limits trigger promptly even on 10 GiB bombs.
            const max_fill = @min(
                self.out_buf.len - out_slack,
                self.out_pos + @max(@min(dest.len, chunk_target), @as(usize, 16 * 1024)),
            );

            while (self.out_pos < max_fill and self.stage != .done) {
                switch (self.stage) {
                    .gzip_header => try self.parseGzipHeader(false, readFn, read_ctx, raw_read_out),
                    .block_header => {
                        const bfinal = try self.takeBitsSafe(1, readFn, read_ctx, raw_read_out);
                        const btype = try self.takeBitsSafe(2, readFn, read_ctx, raw_read_out);
                        self.final_block = (bfinal != 0);
                        switch (btype) {
                            0 => {
                                self.alignToByte();
                                var lh: [4]u8 = undefined;
                                if (!try self.readAlignedExact(&lh, readFn, read_ctx, raw_read_out)) return error.CorruptStream;
                                const len_val = std.mem.readInt(u16, lh[0..2], .little);
                                const nlen_val = std.mem.readInt(u16, lh[2..4], .little);
                                if (len_val != ~nlen_val) return error.CorruptStream;
                                self.stored_rem = len_val;
                                self.stage = .stored_block;
                            },
                            1 => {
                                self.use_fixed = true;
                                self.stage = .huffman_block;
                            },
                            2 => {
                                try self.parseDynamicTables(readFn, read_ctx, raw_read_out);
                                self.use_fixed = false;
                                self.stage = .huffman_block;
                            },
                            else => return error.CorruptStream,
                        }
                    },
                    .stored_block => {
                        if (self.stored_rem == 0) {
                            self.stage = if (self.final_block) .gzip_footer else .block_header;
                            continue;
                        }
                        if (self.bitcnt >= 8) {
                            const b: u8 = @truncate(self.bitbuf);
                            self.bitbuf >>= 8;
                            self.bitcnt -= 8;
                            if (self.bitcnt == 0) self.bitbuf = 0 else self.maskBitbuf();
                            self.out_buf[self.out_pos] = b;
                            self.out_pos += 1;
                            self.history_avail = @min(self.history_avail + 1, history_len);
                            self.stored_rem -= 1;
                            if (self.stored_rem == 0) {
                                self.stage = if (self.final_block) .gzip_footer else .block_header;
                            }
                            continue;
                        }
                        self.bitbuf = 0;
                        if (self.in_pos >= self.in_end) {
                            if (!try self.ensureBytes(1, readFn, read_ctx, raw_read_out)) return error.CorruptStream;
                        }
                        const room = max_fill - self.out_pos;
                        const avail = self.in_end - self.in_pos;
                        const take = @min(@as(usize, self.stored_rem), @min(room, avail));
                        @memcpy(self.out_buf[self.out_pos .. self.out_pos + take], self.in_buf[self.in_pos .. self.in_pos + take]);
                        self.in_pos += take;
                        self.out_pos += take;
                        self.history_avail = @min(self.history_avail + take, history_len);
                        self.stored_rem -= @intCast(take);
                        if (self.stored_rem == 0) {
                            self.stage = if (self.final_block) .gzip_footer else .block_header;
                        }
                    },
                    .huffman_block => {
                        const lit_tbl = if (self.use_fixed) &fixed_lit_table else &self.dyn_lit;
                        const dist_tbl = if (self.use_fixed) &fixed_dist_table else &self.dyn_dist;
                        if (self.in_end - self.in_pos < 16 and !self.in_eof) {
                            try self.refillInput(readFn, read_ctx, raw_read_out);
                        }
                        const eob = if (self.in_end - self.in_pos >= 16 and self.out_pos + 274 <= max_fill)
                            try self.decodeHuffmanFast(lit_tbl, dist_tbl, max_fill)
                        else
                            try self.decodeHuffmanSlow(lit_tbl, dist_tbl, max_fill, readFn, read_ctx, raw_read_out);
                        if (eob) {
                            self.stage = if (self.final_block) .gzip_footer else .block_header;
                        } else if (self.out_pos + 274 > max_fill) {
                            break;
                        }
                    },
                    .gzip_footer => {
                        self.alignToByte();
                        var ftr: [8]u8 = undefined;
                        if (!try self.readAlignedExact(&ftr, readFn, read_ctx, raw_read_out)) return error.CorruptStream;
                        if (self.out_pos > chunk_accounted) {
                            const slice = self.out_buf[chunk_accounted..self.out_pos];
                            self.member_crc = crc32_hw.crc32(self.member_crc, slice);
                            try self.checkBombLimits(slice.len);
                            total_decompressed_out.* = self.total_decompressed;
                            chunk_accounted = self.out_pos;
                        }
                        const expected_crc = std.mem.readInt(u32, ftr[0..4], .little);
                        const expected_isize = std.mem.readInt(u32, ftr[4..8], .little);
                        if (self.member_crc != expected_crc or
                            @as(u32, @truncate(self.member_decompressed)) != expected_isize)
                        {
                            return error.CorruptStream;
                        }
                        const pending_produced = self.out_pos - out_before_chunk;
                        self.stage = .between_members;
                        // Flush current member's output before resetting member_decompressed for next member.
                        if (pending_produced > 0) break;
                    },
                    .between_members => {
                        // RFC 1952 concatenated multi-member gzip: skip optional NUL padding.
                        var first_non_nul: ?u8 = null;
                        while (true) {
                            const b = (try self.readAlignedByte(readFn, read_ctx, raw_read_out)) orelse break;
                            if (b != 0) {
                                first_non_nul = b;
                                break;
                            }
                        }
                        if (first_non_nul) |b0| {
                            if (b0 != 0x1F) return error.CorruptStream;
                            const b1 = (try self.readAlignedByte(readFn, read_ctx, raw_read_out)) orelse {
                                return error.CorruptStream;
                            };
                            if (b1 != 0x8B) return error.CorruptStream;
                            try self.parseGzipHeader(true, readFn, read_ctx, raw_read_out);
                            continue;
                        }
                        self.stage = .done;
                        break;
                    },
                    .done => break,
                }
            }

            const produced = self.out_pos - out_before_chunk;
            if (produced > 0) {
                if (offset_map) |om| {
                    try om.record(allocator, dec_before, raw_before);
                }
                if (self.out_pos > chunk_accounted) {
                    const slice = self.out_buf[chunk_accounted..self.out_pos];
                    self.member_crc = crc32_hw.crc32(self.member_crc, slice);
                    try self.checkBombLimits(slice.len);
                    total_decompressed_out.* = self.total_decompressed;
                    chunk_accounted = self.out_pos;
                }
            }
        }

        const avail = self.out_pos - self.out_read;
        const take = @min(avail, dest.len);
        @memcpy(dest[0..take], self.out_buf[self.out_read .. self.out_read + take]);
        self.out_read += take;
        return take;
    }
};

/// Streaming RFC 1952 multi-member Gzip reader over a `std.Io.Reader.fixed` (or buffered) input,
/// seamlessly transitioning across concatenated gzip members in constant O(window) memory.
pub const MultiMemberGzipReader = struct {
    input: *std.Io.Reader,
    window: *[std.compress.flate.max_window_len]u8,
    dec: std.compress.flate.Decompress,
    done: bool = false,
    err: ?Error = null,
    reader: std.Io.Reader,

    pub fn init(input: *std.Io.Reader, window: *[std.compress.flate.max_window_len]u8, buf: []u8) MultiMemberGzipReader {
        return .{
            .input = input,
            .window = window,
            .dec = std.compress.flate.Decompress.init(input, .gzip, window),
            .done = false,
            .err = null,
            .reader = .{
                .vtable = &.{ .stream = streamImpl },
                .buffer = buf,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn streamImpl(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *MultiMemberGzipReader = @fieldParentPtr("reader", r);
        while (true) {
            if (self.done) return error.EndOfStream;
            if (self.dec.reader.stream(w, limit)) |n| {
                return n;
            } else |err| switch (err) {
                error.EndOfStream => {
                    // Refill across buffered reader boundaries while skipping optional inter-member NUL padding.
                    while (true) {
                        const b = self.input.peekByte() catch |pe| switch (pe) {
                            error.EndOfStream => {
                                self.done = true;
                                return error.EndOfStream;
                            },
                            error.ReadFailed => return error.ReadFailed,
                        };
                        if (b == 0) {
                            self.input.toss(1);
                            continue;
                        }
                        break;
                    }
                    const magic = self.input.peek(2) catch |pe| switch (pe) {
                        error.EndOfStream => {
                            self.err = error.CorruptStream;
                            return error.ReadFailed;
                        },
                        error.ReadFailed => return error.ReadFailed,
                    };
                    if (magic[0] == 0x1F and magic[1] == 0x8B) {
                        self.dec = std.compress.flate.Decompress.init(self.input, .gzip, self.window);
                        continue;
                    }
                    self.err = error.CorruptStream;
                    return error.ReadFailed;
                },
                else => return err,
            }
        }
    }
};

fn pumpDecompress(
    allocator: std.mem.Allocator,
    dec_reader: *std.Io.Reader,
    raw_reader: *const std.Io.Reader,
    total_raw_len: usize,
    out_list: *std.ArrayList(u8),
    total_decompressed: *u64,
    max_decompressed_bytes: ?u64,
    ratio_cap: u64,
    offset_map: *OffsetMap,
) Error!void {
    var local_decompressed: u64 = 0;
    return pumpDecompressAcc(
        allocator,
        dec_reader,
        raw_reader,
        total_raw_len,
        out_list,
        &local_decompressed,
        total_decompressed,
        max_decompressed_bytes,
        ratio_cap,
        offset_map,
    );
}

fn pumpDecompressAcc(
    allocator: std.mem.Allocator,
    dec_reader: *std.Io.Reader,
    raw_reader: *const std.Io.Reader,
    total_raw_len: usize,
    out_list: *std.ArrayList(u8),
    local_decompressed: *u64,
    total_decompressed: *u64,
    max_decompressed_bytes: ?u64,
    ratio_cap: u64,
    offset_map: *OffsetMap,
) Error!void {
    var chunk: [16384]u8 = undefined;
    var block_raw_start: u64 = @intCast(@min(raw_reader.seek, total_raw_len));
    while (true) {
        const raw_before: u64 = @intCast(@min(raw_reader.seek, total_raw_len));
        const n = dec_reader.readSliceShort(&chunk) catch {
            @branchHint(.cold);
            return error.CorruptStream;
        };
        if (n == 0) break;

        const out_before: u64 = @intCast(out_list.items.len);
        const raw_after: u64 = @intCast(@min(raw_reader.seek, total_raw_len));
        if (raw_after > raw_before) {
            if (out_before > 0 and raw_before > block_raw_start) {
                // Close the preceding compressed block at its starting raw offset before advancing to the next block.
                try offset_map.record(allocator, out_before, block_raw_start);
            }
            block_raw_start = raw_before;
        }
        try offset_map.record(allocator, out_before, block_raw_start);

        local_decompressed.* = std.math.add(u64, local_decompressed.*, n) catch return error.DecompressLimit;
        total_decompressed.* = std.math.add(u64, total_decompressed.*, n) catch return error.DecompressLimit;
        if (max_decompressed_bytes) |cap| {
            if (total_decompressed.* > cap) {
                @branchHint(.cold);
                return error.DecompressLimit;
            }
        }

        const raw_consumed: u64 = @max(1, @as(u64, @intCast(@min(raw_reader.seek, total_raw_len))));
        if (local_decompressed.* >= ratio_check_min_bytes) {
            const max_allowed = std.math.mul(u64, raw_consumed, ratio_cap) catch std.math.maxInt(u64);
            if (local_decompressed.* > max_allowed) {
                @branchHint(.cold);
                return error.DecompressLimit;
            }
        }

        try out_list.appendSlice(allocator, chunk[0..n]);
    }
    const final_out: u64 = @intCast(out_list.items.len);
    const final_raw: u64 = @intCast(@min(raw_reader.seek, total_raw_len));
    if (final_out > 0 and final_raw > block_raw_start) {
        try offset_map.record(allocator, final_out, block_raw_start);
    }
    try offset_map.record(allocator, final_out, final_raw);
}

fn pumpCustomDecompress(
    comptime D: type,
    allocator: std.mem.Allocator,
    dec: *D,
    raw_reader: *const std.Io.Reader,
    total_raw_len: usize,
    out_list: *std.ArrayList(u8),
    total_decompressed: *u64,
    max_decompressed_bytes: ?u64,
    ratio_cap: u64,
    offset_map: *OffsetMap,
) Error!void {
    var chunk: [16384]u8 = undefined;
    var local_decompressed: u64 = 0;
    var block_raw_start: u64 = @intCast(@min(raw_reader.seek, total_raw_len));
    while (true) {
        const raw_before: u64 = @intCast(@min(raw_reader.seek, total_raw_len));
        const n = dec.read(&chunk) catch |err| {
            @branchHint(.cold);
            if (err == error.OutOfMemory) return error.OutOfMemory;
            if (@as(anyerror, err) == error.DecompressLimit) return error.DecompressLimit;
            return error.CorruptStream;
        };
        if (n == 0) break;

        const out_before: u64 = @intCast(out_list.items.len);
        const raw_after: u64 = @intCast(@min(raw_reader.seek, total_raw_len));
        if (raw_after > raw_before) {
            if (out_before > 0 and raw_before > block_raw_start) {
                try offset_map.record(allocator, out_before, block_raw_start);
            }
            block_raw_start = raw_before;
        }
        try offset_map.record(allocator, out_before, block_raw_start);

        local_decompressed = std.math.add(u64, local_decompressed, n) catch return error.DecompressLimit;
        total_decompressed.* = std.math.add(u64, total_decompressed.*, n) catch return error.DecompressLimit;
        if (max_decompressed_bytes) |cap| {
            if (total_decompressed.* > cap) {
                @branchHint(.cold);
                return error.DecompressLimit;
            }
        }

        const raw_consumed: u64 = @max(1, @as(u64, @intCast(@min(raw_reader.seek, total_raw_len))));
        if (local_decompressed >= ratio_check_min_bytes) {
            const max_allowed = std.math.mul(u64, raw_consumed, ratio_cap) catch std.math.maxInt(u64);
            if (local_decompressed > max_allowed) {
                @branchHint(.cold);
                return error.DecompressLimit;
            }
        }

        try out_list.appendSlice(allocator, chunk[0..n]);
    }
    const final_out: u64 = @intCast(out_list.items.len);
    const final_raw: u64 = @intCast(@min(raw_reader.seek, total_raw_len));
    if (final_out > 0 and final_raw > block_raw_start) {
        try offset_map.record(allocator, final_out, block_raw_start);
    }
    try offset_map.record(allocator, final_out, final_raw);
}

/// Helper to generate a valid Gzip byte stream (using Stored Deflate blocks + CRC32 + ISIZE) for unit tests constructing normal compressed streams and high-ratio bombs.
pub fn compressGzipStoredAlloc(allocator: std.mem.Allocator, payload: []const u8) error{OutOfMemory}![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();

    var raw_buf: [4096]u8 = undefined;
    var raw = std.compress.flate.Compress.Raw.init(&out.writer, &raw_buf, .gzip) catch return error.OutOfMemory;
    raw.writer.writeAll(payload) catch return error.OutOfMemory;
    raw.finish() catch return error.OutOfMemory;

    return out.toOwnedSlice();
}

/// Helper to generate a valid Zstd frame (uncompressed Raw Block) for unit tests.
pub fn compressZstdRawAlloc(allocator: std.mem.Allocator, payload: []const u8) error{OutOfMemory}![]u8 {
    std.debug.assert(payload.len <= (1 << 17) - 1);
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    // Zstd Frame Magic (4B): 0x28, 0xB5, 0x2F, 0xFD
    try out.appendSlice(allocator, &[_]u8{ 0x28, 0xB5, 0x2F, 0xFD });
    // Frame_Header_Descriptor: Single_Segment_Flag = 1 (bit 5 = 0x20), FCS_Field_Size = 0 (1 byte FCS) if <=255 else 1 (2 bytes)
    if (payload.len <= 255) {
        try out.append(allocator, 0x20);
        try out.append(allocator, @intCast(payload.len));
    } else {
        try out.append(allocator, 0x60); // Single_Segment_Flag=1, FCS_Field_Size=1 (2B, +256)
        var fcs: [2]u8 = undefined;
        std.mem.writeInt(u16, &fcs, @intCast(payload.len - 256), .little);
        try out.appendSlice(allocator, &fcs);
    }
    // Block_Header (3B little-endian): Last_Block=1 (bit 0), Block_Type=0 (Raw_Block, bits 1..2), Block_Size=payload.len (bits 3..23)
    const bh: u24 = (@as(u24, @intCast(payload.len)) << 3) | 1;
    var bh_bytes: [3]u8 = undefined;
    std.mem.writeInt(u24, &bh_bytes, bh, .little);
    try out.appendSlice(allocator, &bh_bytes);
    try out.appendSlice(allocator, payload);

    return out.toOwnedSlice(allocator);
}

test {
    _ = offset_map_mod;
}

test "Gzip decompression and bomb limit enforcement" {
    const text = "line1\nMATCH_GZIP\nline3\n";
    const gz = try compressGzipStoredAlloc(std.testing.allocator, text);
    defer std.testing.allocator.free(gz);

    var dec_bytes: u64 = 0;
    var map = OffsetMap{};
    defer map.deinit(std.testing.allocator);

    const out = (try decompressSlice(
        std.testing.allocator,
        gz,
        .auto,
        0,
        1024,
        100,
        &dec_bytes,
        &map,
    )).?;
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings(text, out);
    try std.testing.expectEqual(@as(u64, text.len), dec_bytes);

    // Simulate a high-compression-ratio Gzip bomb (a short compressed stream inflating to 1032 'A' bytes, immediately blocked when the ratio cap is low)
    const bomb_gz = [_]u8{
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x73, 0x74, 0xa4, 0x3d, 0x00, 0x00, 0x8d, 0xef, 0x72, 0x2f,
        0x08, 0x04, 0x00, 0x00,
    };
    var bomb_bytes: u64 = 0;
    var bomb_map = OffsetMap{};
    defer bomb_map.deinit(std.testing.allocator);
    try std.testing.expectError(
        error.DecompressLimit,
        decompressSlice(std.testing.allocator, &bomb_gz, .gzip, 0, null, 3, &bomb_bytes, &bomb_map),
    );
}

test "Zstd decompression and corrupt stream handling" {
    const text = "hello zstd\nMATCH_ZSTD\n";
    const zst = try compressZstdRawAlloc(std.testing.allocator, text);
    defer std.testing.allocator.free(zst);

    var dec_bytes: u64 = 0;
    var map = OffsetMap{};
    defer map.deinit(std.testing.allocator);

    const out = (try decompressSlice(
        std.testing.allocator,
        zst,
        .auto,
        0,
        1024,
        100,
        &dec_bytes,
        &map,
    )).?;
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings(text, out);

    // A corrupt Zstd frame must return error.CorruptStream
    const corrupt_zst = [_]u8{ 0x28, 0xB5, 0x2F, 0xFD, 0xFF, 0xFF, 0xFF };
    try std.testing.expectError(
        error.CorruptStream,
        decompressSlice(std.testing.allocator, &corrupt_zst, .auto, 0, 1024, 100, &dec_bytes, &map),
    );
}

test "multi-member RFC 1952 gzip decompression in decompressSlice and MultiMemberGzipReader" {
    const alloc = std.testing.allocator;
    const part1 = "member one alpha\nMATCH_ONE\n";
    const part2 = "member two beta\nMATCH_TWO\n";
    const part3 = "member three gamma\nMATCH_THREE\n";

    const gz1 = try compressGzipStoredAlloc(alloc, part1);
    defer alloc.free(gz1);
    const gz2 = try compressGzipStoredAlloc(alloc, part2);
    defer alloc.free(gz2);
    const gz3 = try compressGzipStoredAlloc(alloc, part3);
    defer alloc.free(gz3);

    var concat = std.ArrayList(u8).empty;
    defer concat.deinit(alloc);
    try concat.appendSlice(alloc, gz1);
    try concat.appendSlice(alloc, gz2);
    try concat.appendSlice(alloc, gz3);

    const expected = part1 ++ part2 ++ part3;
    var dec_bytes: u64 = 0;
    var map = OffsetMap{};
    defer map.deinit(alloc);
    const out = (try decompressSlice(alloc, concat.items, .gzip, 0, 4096, 100, &dec_bytes, &map)).?;
    defer alloc.free(out);
    try std.testing.expectEqualStrings(expected, out);
    try std.testing.expectEqual(@as(u64, expected.len), dec_bytes);

    // Streaming MultiMemberGzipReader must yield byte-identical output across all 3 members.
    var in_reader = std.Io.Reader.fixed(concat.items);
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var rbuf: [64]u8 = undefined;
    var mm = MultiMemberGzipReader.init(&in_reader, &window, &rbuf);
    var streamed = std.ArrayList(u8).empty;
    defer streamed.deinit(alloc);
    var tmp: [32]u8 = undefined;
    while (true) {
        const n = try mm.reader.readSliceShort(&tmp);
        if (n == 0) break;
        try streamed.appendSlice(alloc, tmp[0..n]);
    }
    try std.testing.expectEqualStrings(expected, streamed.items);
}

test "FastGzipStream: streaming deflate window slide, dynamic/fixed blocks, and corrupt/limit enforcement" {
    const alloc = std.testing.allocator;

    // 1. Build a >600 KiB repetitive payload (exercising multiple 256 KiB output chunks + 32 KiB LZ77 history slides)
    //    and compress it using std.compress.flate.Compress (dynamic/fixed Huffman LZ77 blocks, not stored).
    var plain = std.ArrayList(u8).empty;
    defer plain.deinit(alloc);
    const cycle =
        "2026-05-01T10:12:01.001Z INFO  [api] req=a1b2c3d4e5f6 latency=0012ms ok\n" ++
        "2026-05-01T10:12:01.004Z ERROR [http] req=123456789abc latency=1205ms timeout\n";
    for (0..4200) |_| {
        try plain.appendSlice(alloc, cycle);
    }

    var comp_out = try std.Io.Writer.Allocating.initCapacity(alloc, 4096);
    defer comp_out.deinit();
    var comp_buf: [65536]u8 = undefined;
    var comp = try std.compress.flate.Compress.init(&comp_out.writer, &comp_buf, .gzip, .level_4);
    try comp.writer.writeAll(plain.items);
    try comp.finish();
    const gz_bytes = comp_out.written();

    // Stream through FastGzipStream with small 137-byte reads to exercise chunk boundaries + window slides.
    var gs = try FastGzipStream.init(alloc, .{
        .max_decompressed_bytes = plain.items.len + 1024,
        .max_compression_ratio = 1000,
    });
    defer gs.deinit(alloc);

    const ChunkCtx = struct {
        data: []const u8,
        pos: usize = 0,
        fn read(ctx: *anyopaque, out: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const avail = self.data.len - self.pos;
            const n = @min(avail, @min(out.len, @as(usize, 509)));
            if (n > 0) @memcpy(out[0..n], self.data[self.pos .. self.pos + n]);
            self.pos += n;
            return n;
        }
    };
    var cctx = ChunkCtx{ .data = gz_bytes };
    var out = std.ArrayList(u8).empty;
    defer out.deinit(alloc);
    var raw_read: u64 = 0;
    var total_dec: u64 = 0;
    var dst: [137]u8 = undefined;
    while (true) {
        const n = try gs.read(alloc, ChunkCtx.read, &cctx, &dst, &raw_read, &total_dec, null);
        if (n == 0) break;
        try out.appendSlice(alloc, dst[0..n]);
    }
    try std.testing.expectEqual(plain.items.len, out.items.len);
    try std.testing.expectEqualSlices(u8, plain.items, out.items);
    try std.testing.expectEqual(@as(u64, plain.items.len), total_dec);
    try std.testing.expectEqual(@as(u64, gz_bytes.len), raw_read);

    // 2. Corrupt header must return error.CorruptStream
    var bad_gs = try FastGzipStream.init(alloc, .{});
    defer bad_gs.deinit(alloc);
    var bad_ctx = ChunkCtx{ .data = &[_]u8{ 0x1F, 0x8B, 0x09, 0x00, 0, 0, 0, 0, 0, 0 } };
    var bad_raw: u64 = 0;
    var bad_dec: u64 = 0;
    try std.testing.expectError(
        error.CorruptStream,
        bad_gs.read(alloc, ChunkCtx.read, &bad_ctx, &dst, &bad_raw, &bad_dec, null),
    );
}

test "FastGzipStream: RFC 1952 CRC32, ISIZE, and FHCRC integrity validation" {
    const alloc = std.testing.allocator;
    const payload = "FastGzipStream integrity verification payload!\nsecond line for crc32_hw\n";
    const base_gz = try compressGzipStoredAlloc(alloc, payload);
    defer alloc.free(base_gz);

    const SliceCtx = struct {
        data: []const u8,
        pos: usize = 0,
        fn read(ctx: *anyopaque, out: []u8) anyerror!usize {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const avail = self.data.len - self.pos;
            const n = @min(avail, out.len);
            if (n > 0) @memcpy(out[0..n], self.data[self.pos .. self.pos + n]);
            self.pos += n;
            return n;
        }
    };

    const runStream = struct {
        fn run(a: std.mem.Allocator, gz: []const u8) ![]u8 {
            var gs = try FastGzipStream.init(a, .{});
            defer gs.deinit(a);
            var ctx = SliceCtx{ .data = gz };
            var out = std.ArrayList(u8).empty;
            errdefer out.deinit(a);
            var raw_read: u64 = 0;
            var total_dec: u64 = 0;
            var tmp: [64]u8 = undefined;
            while (true) {
                const n = try gs.read(a, SliceCtx.read, &ctx, &tmp, &raw_read, &total_dec, null);
                if (n == 0) break;
                try out.appendSlice(a, tmp[0..n]);
            }
            return out.toOwnedSlice(a);
        }
    }.run;

    // 1. Corrupt CRC32 (flip a bit in the 4-byte CRC32 footer) -> error.CorruptStream
    {
        const bad_crc = try alloc.dupe(u8, base_gz);
        defer alloc.free(bad_crc);
        bad_crc[bad_crc.len - 8] ^= 0x01;
        try std.testing.expectError(error.CorruptStream, runStream(alloc, bad_crc));
    }

    // 2. Corrupt ISIZE (flip a bit in the 4-byte ISIZE footer) -> error.CorruptStream
    {
        const bad_isize = try alloc.dupe(u8, base_gz);
        defer alloc.free(bad_isize);
        bad_isize[bad_isize.len - 4] ^= 0x01;
        try std.testing.expectError(error.CorruptStream, runStream(alloc, bad_isize));
    }

    // 3. Truncated footer (missing ISIZE bytes) -> error.CorruptStream
    {
        try std.testing.expectError(error.CorruptStream, runStream(alloc, base_gz[0 .. base_gz.len - 2]));
    }

    // 4. Valid FHCRC + FEXTRA + FNAME + FCOMMENT passes; flipping FHCRC fails with error.CorruptStream
    {
        var with_hdr = std.ArrayList(u8).empty;
        defer with_hdr.deinit(alloc);
        // Header with FLG = FHCRC(0x02) | FEXTRA(0x04) | FNAME(0x08) | FCOMMENT(0x10) = 0x1E
        try with_hdr.appendSlice(alloc, &[_]u8{ 0x1F, 0x8B, 0x08, 0x1E, 0, 0, 0, 0, 0, 0xFF });
        // FEXTRA: xlen = 4, data = "TEST"
        try with_hdr.appendSlice(alloc, &[_]u8{ 0x04, 0x00, 'T', 'E', 'S', 'T' });
        // FNAME: "demo.txt\0"
        try with_hdr.appendSlice(alloc, "demo.txt\x00");
        // FCOMMENT: "comment\0"
        try with_hdr.appendSlice(alloc, "comment\x00");
        const hcrc16: u16 = @truncate(crc32_hw.crc32(0, with_hdr.items));
        var hcrc_bytes: [2]u8 = undefined;
        std.mem.writeInt(u16, &hcrc_bytes, hcrc16, .little);
        const hcrc_off = with_hdr.items.len;
        try with_hdr.appendSlice(alloc, &hcrc_bytes);
        // Append raw deflate payload + footer from base_gz (skipping 10-byte simple header)
        try with_hdr.appendSlice(alloc, base_gz[10..]);

        const ok_out = try runStream(alloc, with_hdr.items);
        defer alloc.free(ok_out);
        try std.testing.expectEqualStrings(payload, ok_out);

        // Corrupt FHCRC -> error.CorruptStream
        with_hdr.items[hcrc_off] ^= 0x80;
        try std.testing.expectError(error.CorruptStream, runStream(alloc, with_hdr.items));
    }
}

test "decompressSlice: xz OutOfMemory is preserved instead of CorruptStream" {
    const base_alloc = std.testing.allocator;
    const payload = "xz oom preservation check payload\n";

    // Build a valid single-block uncompressed LZMA2 XZ stream.
    var xz_buf = std.ArrayList(u8).empty;
    defer xz_buf.deinit(base_alloc);

    try xz_buf.appendSlice(base_alloc, &.{ 0xFD, '7', 'z', 'X', 'Z', 0x00, 0x00, 0x00 });
    var crc_b: [4]u8 = undefined;
    std.mem.writeInt(u32, &crc_b, crc32_hw.Crc32.hash(&.{ 0x00, 0x00 }), .little);
    try xz_buf.appendSlice(base_alloc, &crc_b);

    const block_hdr = [_]u8{ 0x02, 0x00, 0x21, 0x01, 0x00, 0x00, 0x00, 0x00 };
    try xz_buf.appendSlice(base_alloc, &block_hdr);
    std.mem.writeInt(u32, &crc_b, crc32_hw.Crc32.hash(&block_hdr), .little);
    try xz_buf.appendSlice(base_alloc, &crc_b);

    const enc_len: u16 = @intCast(payload.len - 1);
    try xz_buf.append(base_alloc, 0x01);
    try xz_buf.append(base_alloc, @intCast(enc_len >> 8));
    try xz_buf.append(base_alloc, @intCast(enc_len & 0xFF));
    try xz_buf.appendSlice(base_alloc, payload);
    try xz_buf.append(base_alloc, 0x00);
    const packed_len: usize = 3 + payload.len + 1;
    const blk_pad: usize = (4 - (packed_len % 4)) % 4;
    try xz_buf.appendNTimes(base_alloc, 0, blk_pad);

    const idx_start = xz_buf.items.len;
    try xz_buf.append(base_alloc, 0x00);
    try xz_buf.append(base_alloc, 1); // record_count = 1
    try xz_buf.append(base_alloc, @intCast(12 + packed_len)); // unpadded_size (< 128)
    try xz_buf.append(base_alloc, @intCast(payload.len)); // uncompressed_size (< 128)
    const idx_pad = (4 - ((xz_buf.items.len - idx_start) % 4)) % 4;
    try xz_buf.appendNTimes(base_alloc, 0, idx_pad);
    std.mem.writeInt(u32, &crc_b, crc32_hw.Crc32.hash(xz_buf.items[idx_start..]), .little);
    try xz_buf.appendSlice(base_alloc, &crc_b);
    const idx_total_len: u32 = @intCast(xz_buf.items.len - idx_start);

    var ftr_body: [6]u8 = undefined;
    std.mem.writeInt(u32, ftr_body[0..4], (idx_total_len / 4) - 1, .little);
    ftr_body[4] = 0x00;
    ftr_body[5] = 0x00;
    std.mem.writeInt(u32, &crc_b, crc32_hw.Crc32.hash(&ftr_body), .little);
    try xz_buf.appendSlice(base_alloc, &crc_b);
    try xz_buf.appendSlice(base_alloc, &ftr_body);
    try xz_buf.appendSlice(base_alloc, "YZ");

    const Runner = struct {
        fn run(alloc: std.mem.Allocator, data: []const u8) !void {
            var dec_bytes: u64 = 0;
            var om = OffsetMap{};
            defer om.deinit(alloc);
            const out = (try decompressSlice(alloc, data, .xz, 0, null, null, &dec_bytes, &om)) orelse return error.TestUnexpectedResult;
            defer alloc.free(out);
            try std.testing.expectEqualStrings(payload, out);
        }
    };

    try std.testing.checkAllAllocationFailures(base_alloc, Runner.run, .{xz_buf.items});
}

test "regression: FastGzipStream stale bitbuffer, hdist=32, 1440-entry subtable, and corrupt trailing bytes" {
    const alloc = std.testing.allocator;

    // 1. Multi-member Huffman-compressed gzip (>24B so decodeHuffmanFast runs) + inter-member NUL padding
    //    must not corrupt the second member via stale high bits in bitbuf.
    {
        const s1 = "first_member_huffman_payload_0123456789_repeated_alpha_beta_gamma_delta\n";
        const s2 = "second_member_huffman_payload_abcdefghi_repeated_omega_sigma_theta_zeta\n";
        const m1 = s1 ++ s1 ++ s1 ++ s1 ++ s1 ++ s1 ++ s1 ++ s1;
        const m2 = s2 ++ s2 ++ s2 ++ s2 ++ s2 ++ s2 ++ s2 ++ s2;

        var c1 = try std.Io.Writer.Allocating.initCapacity(alloc, 4096);
        defer c1.deinit();
        var b1: [std.compress.flate.max_window_len]u8 = undefined;
        var comp1 = try std.compress.flate.Compress.init(&c1.writer, &b1, .gzip, .level_4);
        try comp1.writer.writeAll(m1);
        try comp1.finish();

        var c2 = try std.Io.Writer.Allocating.initCapacity(alloc, 4096);
        defer c2.deinit();
        var b2: [std.compress.flate.max_window_len]u8 = undefined;
        var comp2 = try std.compress.flate.Compress.init(&c2.writer, &b2, .gzip, .level_4);
        try comp2.writer.writeAll(m2);
        try comp2.finish();

        var concat = std.ArrayList(u8).empty;
        defer concat.deinit(alloc);
        try concat.appendSlice(alloc, c1.written());
        try concat.appendSlice(alloc, &.{ 0x00, 0x00, 0x00 }); // optional inter-member NUL padding
        try concat.appendSlice(alloc, c2.written());

        var dec_bytes: u64 = 0;
        var om = OffsetMap{};
        defer om.deinit(alloc);
        const got = (try decompressSlice(alloc, concat.items, .gzip, 0, null, 1000, &dec_bytes, &om)).?;
        defer alloc.free(got);
        try std.testing.expectEqualStrings(m1 ++ m2, got);

        // Trailing truncated 0x1F or corrupt non-NUL trailing bytes must return error.CorruptStream.
        try concat.append(alloc, 0x1F);
        try std.testing.expectError(
            error.CorruptStream,
            decompressSlice(alloc, concat.items, .gzip, 0, null, 1000, &dec_bytes, &om),
        );
        try concat.append(alloc, 0x00);
        try std.testing.expectError(
            error.CorruptStream,
            decompressSlice(alloc, concat.items, .gzip, 0, null, 1000, &dec_bytes, &om),
        );
    }

    // 2. Kraft-complete 286-symbol Dynamic Huffman LitLen table needing 1440 subtable entries (> 1024)
    //    and 32-symbol distance table (hdist == 32).
    {
        var lit_lens: [286]u4 = @splat(0);
        // 7 root symbols: lengths {1, 2, 3, 4, 6, 9, 10} -> Kraft = 979/1024
        lit_lens[0] = 1;
        lit_lens[1] = 2;
        lit_lens[2] = 3;
        lit_lens[3] = 4;
        lit_lens[4] = 6;
        lit_lens[5] = 9;
        lit_lens[6] = 10;
        // 45 groups of 6 symbols with lengths {11, 12, 13, 14, 15, 15} -> 45 * 32 = 1440 sub entries, Kraft = 45/1024
        var s: usize = 7;
        for (0..45) |_| {
            lit_lens[s + 0] = 11;
            lit_lens[s + 1] = 12;
            lit_lens[s + 2] = 13;
            lit_lens[s + 3] = 14;
            lit_lens[s + 4] = 15;
            lit_lens[s + 5] = 15;
            s += 6;
        }
        var lit_tbl: FastGzipStream.LitLenTable = .{};
        try FastGzipStream.buildLitLenTable(&lit_tbl, &lit_lens);

        var dist_lens: [32]u4 = @splat(5);
        var dist_tbl: FastGzipStream.DistTable = .{};
        try FastGzipStream.buildDistTable(&dist_tbl, &dist_lens);
    }
}

test "regression: MultiMemberGzipReader handles chunked refill boundaries and rejects corrupt trailing bytes" {
    const alloc = std.testing.allocator;
    const p1 = "chunked_member_one\n";
    const p2 = "chunked_member_two\n";
    const gz1 = try compressGzipStoredAlloc(alloc, p1);
    defer alloc.free(gz1);
    const gz2 = try compressGzipStoredAlloc(alloc, p2);
    defer alloc.free(gz2);

    var concat = std.ArrayList(u8).empty;
    defer concat.deinit(alloc);
    try concat.appendSlice(alloc, gz1);
    try concat.appendSlice(alloc, &.{ 0x00, 0x00 });
    try concat.appendSlice(alloc, gz2);

    const ChunkedReader = struct {
        reader: std.Io.Reader,
        data: []const u8,
        pos: usize = 0,
        step: usize,
        buf: [16]u8 = undefined,

        fn streamFn(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("reader", r);
            if (self.pos >= self.data.len) return error.EndOfStream;
            const take = limit.minInt(@min(self.step, self.data.len - self.pos));
            if (take == 0) return 0;
            const n = try w.write(self.data[self.pos .. self.pos + take]);
            self.pos += n;
            return n;
        }
    };

    // Feed 7 bytes at a time so Member 1 ends across a refill boundary with 0 or 1 bytes buffered.
    var cr = ChunkedReader{
        .reader = .{
            .vtable = &.{ .stream = ChunkedReader.streamFn },
            .buffer = &.{},
            .seek = 0,
            .end = 0,
        },
        .data = concat.items,
        .step = 7,
    };
    cr.reader.buffer = &cr.buf;

    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var rbuf: [64]u8 = undefined;
    var mm = MultiMemberGzipReader.init(&cr.reader, &window, &rbuf);

    var out = std.ArrayList(u8).empty;
    defer out.deinit(alloc);
    var tmp: [32]u8 = undefined;
    while (true) {
        const n = try mm.reader.readSliceShort(&tmp);
        if (n == 0) break;
        try out.appendSlice(alloc, tmp[0..n]);
    }
    try std.testing.expectEqualStrings(p1 ++ p2, out.items);

    // Trailing corrupt byte must fail with error.ReadFailed and mm.err == error.CorruptStream.
    try concat.append(alloc, 0xDE);
    var bad_in = std.Io.Reader.fixed(concat.items);
    var bad_mm = MultiMemberGzipReader.init(&bad_in, &window, &rbuf);
    var saw_err = false;
    while (true) {
        const n = bad_mm.reader.readSliceShort(&tmp) catch |err| {
            try std.testing.expectEqual(error.ReadFailed, err);
            try std.testing.expectEqual(@as(?Error, error.CorruptStream), bad_mm.err);
            saw_err = true;
            break;
        };
        if (n == 0) break;
    }
    try std.testing.expect(saw_err);
}

test "regression: Zstd >8 MiB window support and multi-chunk block OffsetMap anchoring" {
    const alloc = std.testing.allocator;

    // 1. Valid Zstd frame with 16 MiB Window_Descriptor (exponent=14, mantissa=0 -> 0x70) succeeds within budget.
    {
        const payload = "ZSTD_16MIB_WINDOW_OK\n";
        var zst = std.ArrayList(u8).empty;
        defer zst.deinit(alloc);
        try zst.appendSlice(alloc, &.{ 0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x70 });
        const bh: u24 = (@as(u24, payload.len) << 3) | 1;
        var bh_b: [3]u8 = undefined;
        std.mem.writeInt(u24, &bh_b, bh, .little);
        try zst.appendSlice(alloc, &bh_b);
        try zst.appendSlice(alloc, payload);

        try std.testing.expectEqual(@as(u32, 16 * 1024 * 1024), inspectZstdWindowLen(zst.items, 32 * 1024 * 1024));
        var dec_bytes: u64 = 0;
        var om = OffsetMap{};
        defer om.deinit(alloc);
        const out = (try decompressSlice(alloc, zst.items, .zstd, 0, 32 * 1024 * 1024, 100, &dec_bytes, &om)).?;
        defer alloc.free(out);
        try std.testing.expectEqualStrings(payload, out);
    }

    // 2. Oversized Zstd header (>128 MiB window) returns small probe size and rejects with CorruptStream without 128 MiB alloc.
    {
        const huge_hdr = [_]u8{ 0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xF8, 0x01, 0x00, 0x00 };
        try std.testing.expect(inspectZstdWindowLen(&huge_hdr, null) <= 1024);
        var dec_bytes: u64 = 0;
        var om = OffsetMap{};
        defer om.deinit(alloc);
        try std.testing.expectError(
            error.CorruptStream,
            decompressSlice(alloc, &huge_hdr, .zstd, 0, null, 100, &dec_bytes, &om),
        );
    }

    // 3. Multi-chunk Zstd block OffsetMap must anchor all chunks of Block 0 to raw_offset 0 (no Block 1 drift).
    {
        const blk0_len: usize = 3 * 16384; // 48 KiB -> read in three 16 KiB chunks
        const blk1_len: usize = 16384;
        var zst = std.ArrayList(u8).empty;
        defer zst.deinit(alloc);
        // Window_Descriptor 0x30 -> exponent=6, window_log=16 -> 64 KiB window (>= 48 KiB block)
        try zst.appendSlice(alloc, &.{ 0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x30 });
        // Block 0: Raw, last=0, size=49152
        var bh0: [3]u8 = undefined;
        std.mem.writeInt(u24, &bh0, (@as(u24, blk0_len) << 3) | 0, .little);
        try zst.appendSlice(alloc, &bh0);
        try zst.appendNTimes(alloc, 'A', blk0_len);
        const blk1_raw_start: u64 = @intCast(zst.items.len);
        // Block 1: Raw, last=1, size=16384
        var bh1: [3]u8 = undefined;
        std.mem.writeInt(u24, &bh1, (@as(u24, blk1_len) << 3) | 1, .little);
        try zst.appendSlice(alloc, &bh1);
        try zst.appendNTimes(alloc, 'B', blk1_len);

        var dec_bytes: u64 = 0;
        var om = OffsetMap{};
        defer om.deinit(alloc);
        const out = (try decompressSlice(alloc, zst.items, .zstd, 0, null, 100, &dec_bytes, &om)).?;
        defer alloc.free(out);
        try std.testing.expectEqual(blk0_len + blk1_len, out.len);
        try std.testing.expectEqual(@as(u64, 0), om.map(0));
        try std.testing.expectEqual(@as(u64, 0), om.map(16384));
        try std.testing.expectEqual(@as(u64, 0), om.map(32768));
        try std.testing.expectEqual(@as(u64, 0), om.map(blk0_len - 1));
        try std.testing.expectEqual(blk1_raw_start, om.map(blk0_len));
    }
}

test {
    _ = lz4;
    _ = bzip2;
    _ = brotli;
    _ = crc32_hw;
}
