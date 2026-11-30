//! Membership search when all patterns are single bytes.
//!
//! For up to 16 distinct bytes, `@Vector` comparisons are unrolled at comptime by count
//! with splats hoisted out of the loop.
//! For > 16 distinct bytes, uses an exact 2-half nibble-LUT SIMD scan (16B NEON `tbl` /
//! SSSE3 `pshufb` / WASM `i8x16.swizzle` or 32B AVX2 `vpshufb`, plus runtime AVX2/SSSE3
//! dispatch on portable x86_64) with zero false positives and zero false negatives,
//! falling back to a 256-entry lookup table on targets without a shuffle instruction.

const builtin = @import("builtin");
const std = @import("std");
const ascii = @import("ascii.zig");
const build_options = @import("build_options");
const cpuid = @import("../io/cpuid.zig");
const memchr = @import("memchr.zig");

const absent = std.math.maxInt(u32);
const width = memchr.native_width;

const WasmNibbleIsa = struct {
    pub const lanes: usize = 16;
    pub inline fn lookup(table_v: @Vector(16, u8), idx: @Vector(16, u8)) @Vector(16, u8) {
        return asm (
            \\ local.get %[table]
            \\ local.get %[idx]
            \\ i8x16.swizzle
            \\ local.set %[out]
            : [out] "=r" (-> @Vector(16, u8)),
            : [table] "r" (table_v),
              [idx] "r" (idx),
        );
    }
};

const static_avx2_nibble = builtin.cpu.arch == .x86_64 and build_options.teddy == .avx2 and
    std.Target.x86.featureSetHas(builtin.cpu.features, .avx2);
const static_wasm_nibble = (builtin.cpu.arch == .wasm32 or builtin.cpu.arch == .wasm64) and
    std.Target.wasm.featureSetHas(builtin.cpu.features, .simd128);
const static_nibble_isa = static_avx2_nibble or static_wasm_nibble or switch (builtin.cpu.arch) {
    .aarch64 => std.Target.aarch64.featureSetHas(builtin.cpu.features, .neon),
    .x86_64 => build_options.teddy != .off and std.Target.x86.featureSetHas(builtin.cpu.features, .ssse3),
    else => false,
};
const runtime_nibble_isa = !static_nibble_isa and builtin.cpu.arch == .x86_64 and build_options.teddy == .runtime;
const has_nibble_isa = static_nibble_isa or runtime_nibble_isa;
const nibble_isa = if (static_avx2_nibble)
    @import("teddy_avx2.zig")
else if (static_wasm_nibble)
    WasmNibbleIsa
else if (has_nibble_isa) switch (builtin.cpu.arch) {
    .aarch64 => @import("teddy_neon.zig"),
    .x86_64 => @import("teddy_ssse3.zig"),
    else => struct {},
} else struct {};
const nibble_lanes: comptime_int = if (has_nibble_isa) nibble_isa.lanes else 16;
const NibbleVec = @Vector(nibble_lanes, u8);
const rt_avx2_mod = if (runtime_nibble_isa) @import("teddy_avx2_rt.zig") else struct {};

const hi_mask_low: [16]u8 = .{ 1, 2, 4, 8, 16, 32, 64, 128, 0, 0, 0, 0, 0, 0, 0, 0 };
const hi_mask_high: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 4, 8, 16, 32, 64, 128 };

const NibbleMode = enum { low_only, high_only, both };

pub const Set = struct {
    id_of: [256]u32 = @splat(absent),
    bytes: [16]u8 = @splat(0),
    /// Exact nibble bitmap for bytes `0x00..0x7F`: `nibble_lo[b & 0xF]` has bit `1 << (b >> 4)` iff `b` is in the set.
    nibble_lo: [16]u8 = @splat(0),
    /// Exact nibble bitmap for bytes `0x80..0xFF`: `nibble_hi[b & 0xF]` has bit `1 << ((b >> 4) - 8)` iff `b` is in the set.
    nibble_hi: [16]u8 = @splat(0),
    used: u16 = 0,
    has_low: bool = false,
    has_high: bool = false,
    rt_ssse3: bool = false,
    rt_avx2: bool = false,

    /// Initializes a set for membership scanning. Duplicate bytes are recorded once. Does not allocate.
    pub fn initBytes(bytes: []const u8) Set {
        var self = Set{};
        for (bytes) |byte| self.note(byte, 0);
        self.initRuntimeIsa();
        return self;
    }

    pub fn init(patterns: []const []const u8, ignore_case: bool) Set {
        if (ignore_case) return initPatterns(patterns, true);
        return initPatterns(patterns, false);
    }

    fn initPatterns(patterns: []const []const u8, comptime ignore: bool) Set {
        var self = Set{};
        for (patterns, 0..) |pat, id| {
            if (pat.len != 1) continue;
            const pid: u32 = @intCast(id);
            if (ignore) {
                const forms = ascii.caseVariants(pat[0]);
                self.note(forms[0], pid);
                if (forms[1] != forms[0]) self.note(forms[1], pid);
            } else {
                self.note(pat[0], pid);
            }
        }
        self.initRuntimeIsa();
        return self;
    }

    fn initRuntimeIsa(self: *Set) void {
        if (comptime runtime_nibble_isa) {
            if (self.used > 16) {
                const feats = cpuid.detectX86();
                self.rt_ssse3 = feats.ssse3;
                self.rt_avx2 = feats.avx2;
            }
        }
    }

    fn note(self: *Set, byte: u8, id: u32) void {
        if (self.id_of[byte] != absent) return;
        self.id_of[byte] = id;
        if (self.used < self.bytes.len) self.bytes[self.used] = byte;
        if (byte < 128) {
            self.nibble_lo[byte & 0x0f] |= @as(u8, 1) << @intCast(byte >> 4);
            self.has_low = true;
        } else {
            self.nibble_hi[byte & 0x0f] |= @as(u8, 1) << @intCast((byte >> 4) - 8);
            self.has_high = true;
        }
        self.used += 1;
    }

    pub fn find(self: *const Set, haystack: []const u8, start: usize) ?usize {
        if (start >= haystack.len or self.used == 0) return null;
        if (self.used <= 16) return findSmall(self.bytes, self.used, haystack, start, false, undefined);
        if (comptime has_nibble_isa) {
            return self.findLargeNibble(haystack, start, false, undefined);
        }
        return self.findScalar(haystack, start, false, undefined);
    }

    pub fn findWatchingNul(self: *const Set, haystack: []const u8, start: usize, nul_out: *?usize) ?usize {
        if (start >= haystack.len) return null;
        if (self.used == 0) {
            if (memchr.find(width, haystack, start, 0)) |at| nul_out.* = at;
            return null;
        }
        if (self.used <= 16) return findSmall(self.bytes, self.used, haystack, start, true, nul_out);
        if (comptime has_nibble_isa) {
            return self.findLargeNibble(haystack, start, true, nul_out);
        }
        return self.findScalar(haystack, start, true, nul_out);
    }

    inline fn findScalar(
        self: *const Set,
        haystack: []const u8,
        start: usize,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) ?usize {
        var i = start;
        while (i < haystack.len) : (i += 1) {
            const b = haystack[i];
            if (watch_nul and b == 0) {
                nul_out.* = i;
                return null;
            }
            if (self.id_of[b] != absent) return i;
        }
        return null;
    }

    fn findLargeNibble(
        self: *const Set,
        haystack: []const u8,
        start: usize,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) ?usize {
        if (comptime runtime_nibble_isa) {
            if (self.rt_avx2 and (self.has_low != self.has_high)) {
                return self.findLargeAvx2Rt(haystack, start, watch_nul, nul_out);
            }
            if (!self.rt_ssse3) return self.findScalar(haystack, start, watch_nul, nul_out);
        }
        if (self.has_low and !self.has_high) {
            return self.findNibbleMode(.low_only, haystack, start, watch_nul, nul_out);
        } else if (!self.has_low and self.has_high) {
            return self.findNibbleMode(.high_only, haystack, start, watch_nul, nul_out);
        } else {
            return self.findNibbleMode(.both, haystack, start, watch_nul, nul_out);
        }
    }

    fn findLargeAvx2Rt(
        self: *const Set,
        haystack: []const u8,
        start: usize,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) ?usize {
        const lo_tab: *const [16]u8 = if (self.has_low) &self.nibble_lo else &self.nibble_hi;
        const hi_tab: *const [16]u8 = if (self.has_low) &hi_mask_low else &hi_mask_high;
        var pos = start;
        if (haystack.len - pos >= 32) {
            const limit = haystack.len - 32;
            var acc_buf: [32]u8 = undefined;
            const hit = rt_avx2_mod.skipMissesFp1(watch_nul, haystack.ptr, pos, limit, lo_tab, hi_tab, &acc_buf);
            if (hit.pos <= limit) {
                if (watch_nul and hit.nul_mask != 0) {
                    const z_rel: usize = @ctz(hit.nul_mask);
                    if (hit.acc_mask == 0 or z_rel <= @as(usize, @ctz(hit.acc_mask))) {
                        nul_out.* = hit.pos + z_rel;
                        return null;
                    }
                }
                if (hit.acc_mask != 0) {
                    return hit.pos + @as(usize, @ctz(hit.acc_mask));
                }
            }
            pos = hit.pos;
        }
        return self.findScalar(haystack, pos, watch_nul, nul_out);
    }

    noinline fn findNibbleMode(
        self: *const Set,
        comptime mode: NibbleMode,
        haystack: []const u8,
        start: usize,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) ?usize {
        const zero: NibbleVec = @splat(0);
        const lo_mask: NibbleVec = @splat(0x0f);
        const hi_shift: NibbleVec = @splat(@as(u8, 4));
        const lo_v: NibbleVec = if (comptime mode != .high_only)
            std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), self.nibble_lo))
        else
            zero;
        const hi_lo_v: NibbleVec = if (comptime mode != .high_only)
            std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), hi_mask_low))
        else
            zero;
        const hi_v: NibbleVec = if (comptime mode != .low_only)
            std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), self.nibble_hi))
        else
            zero;
        const hi_hi_v: NibbleVec = if (comptime mode != .low_only)
            std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), hi_mask_high))
        else
            zero;

        var i: usize = start;
        const len = haystack.len;
        if (len - i >= nibble_lanes) {
            const stride = nibble_lanes * 4;
            while (len - i >= stride) {
                var accs: [4]NibbleVec = undefined;
                var min_b: NibbleVec = @splat(1);
                inline for (0..4) |w| {
                    const block: NibbleVec = haystack[i + w * nibble_lanes ..][0..nibble_lanes].*;
                    accs[w] = evalNibble(mode, block, lo_mask, hi_shift, lo_v, hi_lo_v, hi_v, hi_hi_v);
                    if (watch_nul) {
                        min_b = if (w == 0) block else @min(min_b, block);
                    }
                }
                const combined = (accs[0] | accs[1]) | (accs[2] | accs[3]);
                const nul_mask: NibbleVec = if (watch_nul)
                    @select(u8, min_b == zero, @as(NibbleVec, @splat(0xFF)), zero)
                else
                    zero;
                const check_v = if (watch_nul) combined | nul_mask else combined;
                if (@reduce(.Or, check_v) != 0) {
                    @branchHint(.unlikely);
                    inline for (0..4) |w| {
                        const at = i + w * nibble_lanes;
                        const m_rel = memchr.firstTrueLane(nibble_lanes, accs[w] != zero);
                        if (watch_nul) {
                            const block: NibbleVec = haystack[at..][0..nibble_lanes].*;
                            if (memchr.firstTrueLane(nibble_lanes, block == zero)) |z_rel| {
                                if (m_rel == null or z_rel <= m_rel.?) {
                                    nul_out.* = at + z_rel;
                                    return null;
                                }
                            }
                        }
                        if (m_rel) |rel| return at + rel;
                    }
                }
                i += stride;
            }
            while (len - i >= nibble_lanes) {
                const block: NibbleVec = haystack[i..][0..nibble_lanes].*;
                const acc = evalNibble(mode, block, lo_mask, hi_shift, lo_v, hi_lo_v, hi_v, hi_hi_v);
                const m_rel = memchr.firstTrueLane(nibble_lanes, acc != zero);
                if (watch_nul) {
                    if (memchr.firstTrueLane(nibble_lanes, block == zero)) |z_rel| {
                        @branchHint(.unlikely);
                        if (m_rel == null or z_rel <= m_rel.?) {
                            nul_out.* = i + z_rel;
                            return null;
                        }
                    }
                }
                if (m_rel) |rel| {
                    @branchHint(.unlikely);
                    return i + rel;
                }
                i += nibble_lanes;
            }
        }
        return self.findScalar(haystack, i, watch_nul, nul_out);
    }
};

inline fn evalNibble(
    comptime mode: NibbleMode,
    block: NibbleVec,
    lo_mask: NibbleVec,
    hi_shift: NibbleVec,
    lo_v: NibbleVec,
    hi_lo_v: NibbleVec,
    hi_v: NibbleVec,
    hi_hi_v: NibbleVec,
) NibbleVec {
    const lo_idx = block & lo_mask;
    const hi_idx = block >> hi_shift;
    return switch (mode) {
        .low_only => nibble_isa.lookup(lo_v, lo_idx) & nibble_isa.lookup(hi_lo_v, hi_idx),
        .high_only => nibble_isa.lookup(hi_v, lo_idx) & nibble_isa.lookup(hi_hi_v, hi_idx),
        .both => (nibble_isa.lookup(lo_v, lo_idx) & nibble_isa.lookup(hi_lo_v, hi_idx)) |
            (nibble_isa.lookup(hi_v, lo_idx) & nibble_isa.lookup(hi_hi_v, hi_idx)),
    };
}

fn findSmall(
    bytes: [16]u8,
    used: u16,
    haystack: []const u8,
    start: usize,
    comptime watch_nul: bool,
    nul_out: *?usize,
) ?usize {
    switch (used) {
        inline 1...16 => |n| return findN(n, &bytes, haystack, start, watch_nul, nul_out),
        else => return null,
    }
}

fn findN(
    comptime n: u16,
    bytes: *const [16]u8,
    haystack: []const u8,
    start: usize,
    comptime watch_nul: bool,
    nul_out: *?usize,
) ?usize {
    const V = @Vector(width, u8);
    const zero: V = @splat(0);
    var splats: [n]V = undefined;
    inline for (0..n) |k| splats[k] = @splat(bytes[k]);
    var i: usize = start;
    const len = haystack.len;
    if (len - i >= width) {
        const stride = width * 4;
        while (len - i >= stride) {
            var hits: [4]@Vector(width, bool) = undefined;
            inline for (0..4) |w| {
                const block: V = haystack[i + w * width ..][0..width].*;
                const m = maskOf(n, block, &splats);
                hits[w] = if (watch_nul) m | (block == zero) else m;
            }
            if (@reduce(.Or, (hits[0] | hits[1]) | (hits[2] | hits[3]))) {
                @branchHint(.unlikely);
                inline for (0..4) |w| {
                    if (@reduce(.Or, hits[w])) {
                        const at = i + w * width;
                        const block: V = haystack[at..][0..width].*;
                        const m = maskOf(n, block, &splats);
                        const m_rel = memchr.firstTrueLane(width, m);
                        if (watch_nul) {
                            if (memchr.firstTrueLane(width, block == zero)) |z_rel| {
                                if (m_rel == null or z_rel <= m_rel.?) {
                                    nul_out.* = at + z_rel;
                                    return null;
                                }
                            }
                        }
                        if (m_rel) |rel| return at + rel;
                    }
                }
            }
            i += stride;
        }
        while (len - i >= width) {
            const block: V = haystack[i..][0..width].*;
            const hit = maskOf(n, block, &splats);
            const m_rel = memchr.firstTrueLane(width, hit);
            if (watch_nul) {
                if (memchr.firstTrueLane(width, block == zero)) |z_rel| {
                    @branchHint(.unlikely);
                    if (m_rel == null or z_rel <= m_rel.?) {
                        nul_out.* = i + z_rel;
                        return null;
                    }
                }
            }
            if (m_rel) |rel| {
                @branchHint(.unlikely);
                return i + rel;
            }
            i += width;
        }
    }
    while (i < len) : (i += 1) {
        const c = haystack[i];
        if (watch_nul and c == 0) {
            nul_out.* = i;
            return null;
        }
        inline for (0..n) |k| {
            if (c == bytes[k]) return i;
        }
    }
    return null;
}

inline fn maskOf(comptime n: u16, block: @Vector(width, u8), splats: *const [n]@Vector(width, u8)) @Vector(width, bool) {
    var hits: @Vector(width, bool) = @splat(false);
    inline for (0..n) |k| hits = hits | (block == splats[k]);
    return hits;
}

fn scalarPos(set: *const Set, haystack: []const u8, start: usize) ?usize {
    var i = start;
    while (i < haystack.len) : (i += 1) {
        if (set.id_of[haystack[i]] != absent) return i;
    }
    return null;
}

fn expectByte(set: Set, needle: u8) !void {
    const stride = width * 4;
    const spots = [_]usize{ 1, stride + 1, stride * 2 + 3 };
    for (spots) |at| {
        var hay: [stride * 2 + 4]u8 = @splat(0);
        hay[at] = needle;
        try std.testing.expectEqual(scalarPos(&set, &hay, 0), set.find(&hay, 0));
        try std.testing.expectEqual(at, set.find(&hay, 0).?);
        try std.testing.expectEqual(scalarPos(&set, &hay, at + 1), set.find(&hay, at + 1));
    }
    var blank: [stride * 2 + 4]u8 = @splat(0);
    try std.testing.expect(set.find(&blank, 0) == null);
}

test "1, 16, and 17 bytes match lookup table on second stride" {
    var one_buf: [1]u8 = .{7};
    const one = Set.init(&.{&one_buf}, false);
    try std.testing.expectEqual(@as(u16, 1), one.used);
    try expectByte(one, 7);

    var mid_buf: [16][1]u8 = undefined;
    var mid_pats: [16][]const u8 = undefined;
    for (&mid_buf, 0..) |*slot, i| {
        slot[0] = @intCast(i + 1);
        mid_pats[i] = slot;
    }
    const mid = Set.init(&mid_pats, false);
    try std.testing.expectEqual(@as(u16, 16), mid.used);
    try expectByte(mid, 1);
    try expectByte(mid, 16);

    var wide_buf: [17][1]u8 = undefined;
    var wide_pats: [17][]const u8 = undefined;
    for (&wide_buf, 0..) |*slot, i| {
        slot[0] = @intCast(i + 1);
        wide_pats[i] = slot;
    }
    const wide = Set.init(&wide_pats, false);
    try std.testing.expectEqual(@as(u16, 17), wide.used);
    try expectByte(wide, 17);
    try expectByte(wide, 1);
}

test "byteset >16B nibble SIMD: ASCII-only, high-only, mixed halves, and watch_nul exactness" {
    // 1. ASCII-only >16B (9 case-insensitive letters -> 18 distinct bytes)
    const ci_pats = [_][]const u8{ "a", "b", "c", "d", "e", "f", "g", "h", "i" };
    const ascii_set = Set.init(&ci_pats, true);
    try std.testing.expectEqual(@as(u16, 18), ascii_set.used);
    try std.testing.expect(ascii_set.has_low and !ascii_set.has_high);

    var hay: [320]u8 = @splat('z');
    // Ensure non-members sharing nibbles (e.g. 'j', 'q', 'A'|0x80) do NOT false-positive
    hay[10] = 'j';
    hay[75] = 'q';
    hay[130] = 'A' | 0x80;
    try std.testing.expectEqual(@as(?usize, null), ascii_set.find(&hay, 0));
    hay[195] = 'I';
    try std.testing.expectEqual(@as(?usize, 195), ascii_set.find(&hay, 0));
    var nul: ?usize = null;
    try std.testing.expectEqual(@as(?usize, 195), ascii_set.findWatchingNul(&hay, 0, &nul));
    try std.testing.expectEqual(@as(?usize, null), nul);

    // NUL before match in same block
    hay[193] = 0;
    try std.testing.expectEqual(@as(?usize, null), ascii_set.findWatchingNul(&hay, 0, &nul));
    try std.testing.expectEqual(@as(?usize, 193), nul);

    // NUL after match in same block -> match wins
    hay[193] = 'z';
    hay[197] = 0;
    nul = null;
    try std.testing.expectEqual(@as(?usize, 195), ascii_set.findWatchingNul(&hay, 0, &nul));
    try std.testing.expectEqual(@as(?usize, null), nul);

    // 2. High-only >16B (20 non-ASCII bytes 0xA0..0xB3)
    var high_bytes: [20]u8 = undefined;
    for (0..20) |k| high_bytes[k] = @intCast(0xA0 + k);
    const high_set = Set.initBytes(&high_bytes);
    try std.testing.expect(!high_set.has_low and high_set.has_high);
    @memset(&hay, 0x20); // 0x20 shares low nibble 0 and high&7==2 with 0xA0 -> must NOT match
    try std.testing.expectEqual(@as(?usize, null), high_set.find(&hay, 0));
    hay[260] = 0xB3;
    try std.testing.expectEqual(@as(?usize, 260), high_set.find(&hay, 0));

    // 3. Mixed ASCII + non-ASCII >16B (exact 2-half lookup, zero ghost bytes!)
    var mixed_bytes: [24]u8 = undefined;
    for (0..12) |k| mixed_bytes[k] = @intCast('0' + k); // 0x30..0x3B
    for (0..12) |k| mixed_bytes[12 + k] = @intCast(0xB0 + k); // 0xB0..0xBB
    const mixed_set = Set.initBytes(&mixed_bytes);
    try std.testing.expect(mixed_set.has_low and mixed_set.has_high);
    // Test every single non-member byte 0..255 never false-positives
    var all_non: [256]u8 = undefined;
    var non_len: usize = 0;
    for (0..256) |b| {
        if (mixed_set.id_of[b] == absent) {
            all_non[non_len] = @intCast(b);
            non_len += 1;
        }
    }
    try std.testing.expectEqual(@as(?usize, null), mixed_set.find(all_non[0..non_len], 0));
    // And every member byte IS found at every position class
    for (mixed_bytes) |mb| {
        @memset(&hay, 'Z');
        hay[145] = mb;
        try std.testing.expectEqual(@as(?usize, 145), mixed_set.find(&hay, 0));
    }
}
