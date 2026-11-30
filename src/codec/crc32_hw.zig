//! [Module] codec/crc32_hw.zig
//! [Layer] Layer 1 — Hardware-Accelerated IEEE 802.3 CRC-32 (ISO-HDLC)
//! [Role] Drop-in hardware-accelerated IEEE CRC-32 (`0xEDB88320`) used by Gzip (RFC 1952),
//!        ZIP archives, seekable gzip indices, Bloom filters, and tree builders.
//!        - AArch64 with `.crc` (Apple Silicon, ARMv8.1+): 3-way parallel `crc32x` with
//!          comptime GF(2) 1024-byte shift table + scalar `crc32x`/`crc32w`/`crc32h`/`crc32b` tail.
//!        - All other targets: comptime-generated Slicing-by-8 IEEE CRC-32.

const builtin = @import("builtin");
const std = @import("std");

const has_aarch64_crc: bool = builtin.cpu.arch == .aarch64 and
    std.Target.aarch64.featureSetHas(builtin.cpu.features, .crc);

const ieee_poly: u32 = 0xEDB88320;

/// Slicing-by-8 lookup tables (`[8][256]u32`, 8 KiB `.rodata`), generated at comptime.
/// `slice_tables[0]` is the standard byte-at-a-time reflected IEEE CRC-32 table.
const slice_tables: [8][256]u32 = blk: {
    @setEvalBranchQuota(200_000);
    var t: [8][256]u32 = undefined;
    for (0..256) |i| {
        var c: u32 = @intCast(i);
        for (0..8) |_| {
            c = if ((c & 1) != 0) (c >> 1) ^ ieee_poly else (c >> 1);
        }
        t[0][i] = c;
    }
    for (1..8) |s| {
        for (0..256) |i| {
            const prev = t[s - 1][i];
            t[s][i] = (prev >> 8) ^ t[0][prev & 0xFF];
        }
    }
    break :blk t;
};

/// Advance an uninverted CRC register by 1 zero byte in GF(2).
fn gf2ShiftZeroByte(c: u32) u32 {
    return (c >> 8) ^ slice_tables[0][c & 0xFF];
}

/// GF(2) matrix-vector multiplication: `mat * vec`.
fn gf2MatrixTimes(mat: *const [32]u32, vec: u32) u32 {
    var sum: u32 = 0;
    var v = vec;
    var idx: usize = 0;
    while (v != 0) : (idx += 1) {
        if ((v & 1) != 0) sum ^= mat[idx];
        v >>= 1;
    }
    return sum;
}

/// Square a 32x32 GF(2) matrix: `dest = src * src`.
fn gf2MatrixSquare(dest: *[32]u32, src: *const [32]u32) void {
    for (0..32) |i| {
        dest[i] = gf2MatrixTimes(src, src[i]);
    }
}

/// Build the `[4][256]u32` byte-sliced linear operator that shifts an uninverted CRC register
/// by `len_bytes` zero bytes (i.e. multiplies by `x^(8 * len_bytes) mod P(x)`).
fn buildZeroShiftTable(comptime len_bytes: usize) [4][256]u32 {
    @setEvalBranchQuota(500_000);
    // Start with the 1-bit shift matrix (odd): row 0 = poly, row k = 1 << (k - 1).
    var odd: [32]u32 = undefined;
    odd[0] = ieee_poly;
    var row: u32 = 1;
    for (1..32) |n| {
        odd[n] = row;
        row <<= 1;
    }
    var even: [32]u32 = undefined;
    gf2MatrixSquare(&even, &odd); // 2 bits
    gf2MatrixSquare(&odd, &even); // 4 bits
    gf2MatrixSquare(&even, &odd); // 8 bits (1 byte)

    // Compute (even)^(len_bytes) via binary exponentiation.
    var acc: [32]u32 = undefined;
    for (0..32) |i| acc[i] = @as(u32, 1) << @intCast(i); // identity

    var cur = even;
    var rem = len_bytes;
    while (rem != 0) {
        if ((rem & 1) != 0) {
            var next_acc: [32]u32 = undefined;
            for (0..32) |i| next_acc[i] = gf2MatrixTimes(&cur, acc[i]);
            acc = next_acc;
        }
        rem >>= 1;
        if (rem != 0) {
            var next_cur: [32]u32 = undefined;
            gf2MatrixSquare(&next_cur, &cur);
            cur = next_cur;
        }
    }

    var tbl: [4][256]u32 = undefined;
    for (0..4) |byte_idx| {
        const shift: u5 = @intCast(byte_idx * 8);
        for (0..256) |b| {
            tbl[byte_idx][b] = gf2MatrixTimes(&acc, @as(u32, @intCast(b)) << shift);
        }
    }
    return tbl;
}

const lane_block_bytes: usize = 1024;
const shift_1024_table: [4][256]u32 = if (has_aarch64_crc) buildZeroShiftTable(lane_block_bytes) else undefined;

inline fn shiftZero1024(c: u32) u32 {
    return shift_1024_table[0][c & 0xFF] ^
        shift_1024_table[1][(c >> 8) & 0xFF] ^
        shift_1024_table[2][(c >> 16) & 0xFF] ^
        shift_1024_table[3][c >> 24];
}

inline fn hwCrc32b(c: u32, v: u8) u32 {
    return asm ("crc32b %[out:w], %[in:w], %[v:w]"
        : [out] "=r" (-> u32),
        : [in] "r" (c),
          [v] "r" (@as(u32, v)),
    );
}

inline fn hwCrc32h(c: u32, v: u16) u32 {
    return asm ("crc32h %[out:w], %[in:w], %[v:w]"
        : [out] "=r" (-> u32),
        : [in] "r" (c),
          [v] "r" (@as(u32, v)),
    );
}

inline fn hwCrc32w(c: u32, v: u32) u32 {
    return asm ("crc32w %[out:w], %[in:w], %[v:w]"
        : [out] "=r" (-> u32),
        : [in] "r" (c),
          [v] "r" (v),
    );
}

inline fn hwCrc32x(c: u32, v: u64) u32 {
    return asm ("crc32x %[out:w], %[in:w], %[v:x]"
        : [out] "=r" (-> u32),
        : [in] "r" (c),
          [v] "r" (v),
    );
}

fn crc32Aarch64Hw(init_crc: u32, data: []const u8) u32 {
    var c: u32 = ~init_crc;
    var p = data.ptr;
    var rem = data.len;

    // 3-way parallel crc32x over 3 * 1024B = 3072B stripes saturates Apple Silicon / Neoverse CRC pipelines.
    const stripe = lane_block_bytes * 3;
    while (rem >= stripe) {
        var c0: u32 = c;
        var c1: u32 = 0;
        var c2: u32 = 0;
        const p0 = p;
        const p1 = p + lane_block_bytes;
        const p2 = p + lane_block_bytes * 2;
        var off: usize = 0;
        while (off < lane_block_bytes) : (off += 32) {
            inline for (0..4) |k| {
                const o = off + k * 8;
                c0 = hwCrc32x(c0, std.mem.readInt(u64, p0[o..][0..8], .little));
                c1 = hwCrc32x(c1, std.mem.readInt(u64, p1[o..][0..8], .little));
                c2 = hwCrc32x(c2, std.mem.readInt(u64, p2[o..][0..8], .little));
            }
        }
        // Combine by GF(2) linearity: F(B0||B1||B2, c) = S_L(S_L(c0) ^ c1) ^ c2.
        c = shiftZero1024(shiftZero1024(c0) ^ c1) ^ c2;
        p += stripe;
        rem -= stripe;
    }

    while (rem >= 32) {
        c = hwCrc32x(c, std.mem.readInt(u64, p[0..8], .little));
        c = hwCrc32x(c, std.mem.readInt(u64, p[8..16], .little));
        c = hwCrc32x(c, std.mem.readInt(u64, p[16..24], .little));
        c = hwCrc32x(c, std.mem.readInt(u64, p[24..32], .little));
        p += 32;
        rem -= 32;
    }
    while (rem >= 8) {
        c = hwCrc32x(c, std.mem.readInt(u64, p[0..8], .little));
        p += 8;
        rem -= 8;
    }
    if (rem >= 4) {
        c = hwCrc32w(c, std.mem.readInt(u32, p[0..4], .little));
        p += 4;
        rem -= 4;
    }
    if (rem >= 2) {
        c = hwCrc32h(c, std.mem.readInt(u16, p[0..2], .little));
        p += 2;
        rem -= 2;
    }
    if (rem >= 1) {
        c = hwCrc32b(c, p[0]);
    }
    return ~c;
}

/// Portable Slicing-by-8 IEEE CRC-32 fallback.
pub fn crc32Slice8(init_crc: u32, data: []const u8) u32 {
    var c: u32 = ~init_crc;
    var p = data.ptr;
    var rem = data.len;

    while (rem >= 8) {
        const lo = std.mem.readInt(u32, p[0..4], .little) ^ c;
        const hi = std.mem.readInt(u32, p[4..8], .little);
        c = slice_tables[7][lo & 0xFF] ^
            slice_tables[6][(lo >> 8) & 0xFF] ^
            slice_tables[5][(lo >> 16) & 0xFF] ^
            slice_tables[4][lo >> 24] ^
            slice_tables[3][hi & 0xFF] ^
            slice_tables[2][(hi >> 8) & 0xFF] ^
            slice_tables[1][(hi >> 16) & 0xFF] ^
            slice_tables[0][hi >> 24];
        p += 8;
        rem -= 8;
    }
    while (rem > 0) : (rem -= 1) {
        c = (c >> 8) ^ slice_tables[0][(c ^ p[0]) & 0xFF];
        p += 1;
    }
    return ~c;
}

/// Computes IEEE 802.3 CRC-32 (`CRC-32/ISO-HDLC`) incrementally starting from `init_crc`
/// (pass `0` for a fresh computation).
pub inline fn crc32(init_crc: u32, data: []const u8) u32 {
    if (comptime has_aarch64_crc) {
        return crc32Aarch64Hw(init_crc, data);
    }
    return crc32Slice8(init_crc, data);
}

/// Drop-in streaming IEEE CRC-32 hasher compatible with `std.hash.Crc32`.
pub const Crc32 = struct {
    crc: u32 = 0,

    pub inline fn init() Crc32 {
        return .{};
    }

    pub inline fn update(self: *Crc32, input: []const u8) void {
        self.crc = crc32(self.crc, input);
    }

    pub inline fn final(self: *const Crc32) u32 {
        return self.crc;
    }

    pub inline fn hash(input: []const u8) u32 {
        return crc32(0, input);
    }
};

test "crc32_hw: matches std.hash.Crc32 across edge sizes, multi-stripe 3-way blocks, and incremental chunks" {
    const ref_check = "123456789";
    try std.testing.expectEqual(@as(u32, 0xCBF43926), crc32(0, ref_check));
    try std.testing.expectEqual(@as(u32, 0xCBF43926), crc32Slice8(0, ref_check));
    try std.testing.expectEqual(@as(u32, 0), crc32(0, ""));
    try std.testing.expectEqual(@as(u32, 0), crc32Slice8(0, ""));

    const alloc = std.testing.allocator;
    const buf = try alloc.alloc(u8, 16384);
    defer alloc.free(buf);
    var prng = std.Random.DefaultPrng.init(0xC0DEC320);
    prng.random().bytes(buf);

    // Exhaustive sizes covering 0..64, 1024-byte boundaries, 3072-byte 3-way stripe boundaries, and large buffers.
    const sizes = [_]usize{
        0,    1,    2,    3,    4,    5,    7,    8,    9,    15,   16,   17,
        31,   32,   33,   63,   64,   65,   127,  511,  1023, 1024, 1025, 2048,
        3071, 3072, 3073, 3079, 3080, 4096, 6143, 6144, 6145, 9216, 12345, 16384,
    };
    for (sizes) |sz| {
        const expected = std.hash.Crc32.hash(buf[0..sz]);
        try std.testing.expectEqual(expected, crc32(0, buf[0..sz]));
        try std.testing.expectEqual(expected, crc32Slice8(0, buf[0..sz]));
    }

    // Incremental multi-chunk hashing across arbitrary splits (including odd offsets & stripe crossings).
    var h = Crc32.init();
    var pos: usize = 0;
    const steps = [_]usize{ 1, 7, 13, 33, 509, 3072, 1025, 3073, 19, 99999 };
    for (steps) |st| {
        if (pos >= buf.len) break;
        const end = @min(buf.len, pos + st);
        h.update(buf[pos..end]);
        pos = end;
    }
    try std.testing.expectEqual(std.hash.Crc32.hash(buf), h.final());
}
