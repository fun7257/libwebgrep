//! [Module] regex/prefilter.zig
//! [Layer] Layer 2 — Regex Required Literal & Alternation Prefilter Extractor
//! [Role] Analyzes regex syntax to extract required prefix/interior/trailing literals (`Finder`)
//!        or top-level alternation branch prefixes (`Multi`) for 14-29 GB/s SIMD prefiltering.
//! [Invariants]
//!   1. Prefilters are strictly conservative: every valid regex match must contain the prefilter candidate,
//!      ensuring zero false negatives before NFA verification.
//! [HotPath] Initialization-only (`extractLiterals` / `tryExtractAltLiterals` / `extractSetLiterals`).

const builtin = @import("builtin");
const std = @import("std");
const ascii = @import("../finder/ascii.zig");
const build_options = @import("build_options");
const frequency = @import("../finder/frequency.zig");
const matcher = @import("../matcher.zig");
const memchr = @import("../finder/memchr.zig");
const Finder = @import("../finder/finder.zig").Finder;
const Multi = @import("../finder/multi.zig").Multi;
const inst_mod = @import("inst.zig");
const CaseMode = inst_mod.CaseMode;
const popLastUtf8Codepoint = inst_mod.popLastUtf8Codepoint;
const utf8SeqLenAt = inst_mod.utf8SeqLenAt;

pub const AltSmallIsa = enum {
    none,
    neon,
    x86_ssse3,
    x86_avx2,
    wasm_simd128,
};

pub const alt_small_isa: AltSmallIsa = blk: {
    if (builtin.cpu.arch == .aarch64 and std.Target.aarch64.featureSetHas(builtin.cpu.features, .neon)) {
        break :blk .neon;
    }
    if (builtin.cpu.arch == .x86_64 and build_options.teddy != .off) {
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .avx2)) {
            break :blk .x86_avx2;
        }
        if (std.Target.x86.featureSetHas(builtin.cpu.features, .ssse3)) {
            break :blk .x86_ssse3;
        }
    }
    if ((builtin.cpu.arch == .wasm32 or builtin.cpu.arch == .wasm64) and
        std.Target.wasm.featureSetHas(builtin.cpu.features, .simd128))
    {
        break :blk .wasm_simd128;
    }
    break :blk .none;
};

pub const has_neon_tbl = (alt_small_isa == .neon);
pub const has_alt_small_simd = (alt_small_isa != .none);

/// Specialized 3-byte SIMD (AArch64 NEON `tbl`, x86_64 SSSE3 `pshufb` / AVX2 `vpshufb`, WASM
/// `i8x16.swizzle`) alternation prefilter for 2..8 branches (lengths 3..64, non-Unicode-folded)
/// without a long common prefix.
///
/// Assigns 1 distinct bit (`1 << branch_id`) per branch (zero bucket collisions) and uses a single
/// uniform 3-byte fingerprint offset `common_off` across all branches. When every fingerprint byte
/// position fits inside a 16-byte span (`max - min <= 15`, e.g. `alpha|bravo|charlie|delta`), each
/// byte lookup uses a single 16-entry LUT (`all_range16 == true`), avoiding nibble splitting:
/// - NEON `tbl` and WASM `i8x16.swizzle` zero indices `>= 16` directly on `v -% base`.
/// - x86_64 `pshufb`/`vpshufb` use unsigned saturating add `(v -% base) +| 0x70`, mapping
///   `0..15 -> 0x70..0x7F` (bit 7 clear, low nibble preserved) and `16..255 -> 0x80..0xFF`
///   (bit 7 set -> lane zeroed).
/// Uses `[2]u64` lane extraction on NEON (avoiding `pmovmskb` emulation) and native `pmovmskb` /
/// `vpmovmskb` / `i8x16.bitmask` on x86_64 and WASM.
pub const AltSmallPrefilter = struct {
    pub const max_branches: usize = 8;
    pub const max_pat_len: usize = 64;
    pub const vec_len: usize = if (alt_small_isa == .x86_avx2) 32 else 16;
    const Vec = @Vector(vec_len, u8);
    const MaskInt = @Int(.unsigned, vec_len);

    count: u8,
    ignore_case: bool,
    min_len: u8,
    max_len: u8,
    common_off: u8,
    all_range16: bool,
    range_base: [3]u8,
    range_lut: [3][16]u8,
    lo_lut: [3][16]u8,
    hi_lut: [3][16]u8,
    pat_len: [max_branches]u8,
    pat_bytes: [max_branches][max_pat_len]u8,
    pat_lower: [max_branches][max_pat_len]u8,
    pat_mask: [max_branches][max_pat_len]u8,
    /// Optional fused uniform-range terminal DFA chains populated after AOT DFA determinization.
    has_uniform_chains: bool = false,
    chain_len: [max_branches]u8 = @splat(0),
    chain_lo: [max_branches]u8 = @splat(0),
    chain_span: [max_branches]u8 = @splat(0xFF),

    pub fn tryInit(slices: []const []const u8, ignore_case: bool) ?AltSmallPrefilter {
        if (comptime !has_alt_small_simd) return null;
        if (slices.len < 2 or slices.len > max_branches) return null;
        var min_len: usize = std.math.maxInt(usize);
        var max_len: usize = 0;
        for (slices) |s| {
            if (s.len < 3 or s.len > max_pat_len) return null;
            if (s.len < min_len) min_len = s.len;
            if (s.len > max_len) max_len = s.len;
        }

        const max_off = @min(min_len - 3, 8);
        var best_off: usize = 0;
        var best_range16 = false;
        var best_score: u32 = std.math.maxInt(u32);

        for (0..max_off + 1) |off| {
            var range16 = true;
            var score: u32 = @intCast(off * 4);
            for (0..3) |k| {
                var lo_b: u8 = 255;
                var hi_b: u8 = 0;
                var seen: [256]bool = @splat(false);
                for (slices) |s| {
                    const ch = s[off + k];
                    const forms = if (ignore_case) ascii.caseVariants(ch) else [2]u8{ ch, ch };
                    const r: u32 = if (ignore_case)
                        @max(frequency.default_rank[forms[0]], frequency.default_rank[forms[1]])
                    else
                        frequency.default_rank[ch];
                    score += r;
                    inline for (forms) |f| {
                        if (f < lo_b) lo_b = f;
                        if (f > hi_b) hi_b = f;
                    }
                    if (seen[forms[0]]) score += 60;
                    seen[forms[0]] = true;
                    seen[forms[1]] = true;
                }
                if (hi_b - lo_b > 15) range16 = false;
            }
            // Strongly prefer offsets where all 3 fingerprint bytes use single-register 16B range `tbl`.
            if (range16 and !best_range16) {
                best_range16 = true;
                best_off = off;
                best_score = score;
            } else if (range16 == best_range16 and score < best_score) {
                best_off = off;
                best_score = score;
            }
        }

        var res = AltSmallPrefilter{
            .count = @intCast(slices.len),
            .ignore_case = ignore_case,
            .min_len = @intCast(min_len),
            .max_len = @intCast(max_len),
            .common_off = @intCast(best_off),
            .all_range16 = best_range16,
            .range_base = .{ 0, 0, 0 },
            .range_lut = @splat(@splat(0)),
            .lo_lut = @splat(@splat(0)),
            .hi_lut = @splat(@splat(0)),
            .pat_len = @splat(0),
            .pat_bytes = @splat(@splat(0)),
            .pat_lower = @splat(@splat(0)),
            .pat_mask = @splat(@splat(0)),
        };

        for (0..3) |k| {
            var lo_b: u8 = 255;
            for (slices) |s| {
                const ch = s[best_off + k];
                const forms = if (ignore_case) ascii.caseVariants(ch) else [2]u8{ ch, ch };
                if (forms[0] < lo_b) lo_b = forms[0];
                if (forms[1] < lo_b) lo_b = forms[1];
            }
            res.range_base[k] = lo_b;
            for (slices, 0..) |s, id| {
                const bit: u8 = @as(u8, 1) << @intCast(id);
                const ch = s[best_off + k];
                const forms = if (ignore_case) ascii.caseVariants(ch) else [2]u8{ ch, ch };
                res.lo_lut[k][forms[0] & 0x0F] |= bit;
                res.hi_lut[k][forms[0] >> 4] |= bit;
                if (best_range16) res.range_lut[k][forms[0] - lo_b] |= bit;
                if (forms[1] != forms[0]) {
                    res.lo_lut[k][forms[1] & 0x0F] |= bit;
                    res.hi_lut[k][forms[1] >> 4] |= bit;
                    if (best_range16) res.range_lut[k][forms[1] - lo_b] |= bit;
                }
            }
        }

        for (slices, 0..) |s, id| {
            res.pat_len[id] = @intCast(s.len);
            @memcpy(res.pat_bytes[id][0..s.len], s);
            if (ignore_case) {
                for (s, 0..) |b, j| {
                    const forms = ascii.caseVariants(b);
                    if (forms[0] != forms[1]) {
                        res.pat_lower[id][j] = forms[0];
                        res.pat_mask[id][j] = 0x20;
                    } else {
                        res.pat_lower[id][j] = b;
                        res.pat_mask[id][j] = 0x00;
                    }
                }
            }
        }

        return res;
    }

    inline fn loadLut(lut: [16]u8) Vec {
        if (comptime vec_len == 16) {
            return lut;
        } else {
            const v16: @Vector(16, u8) = lut;
            return std.simd.join(v16, v16);
        }
    }

    inline fn neonTbl(table_v: @Vector(16, u8), idx: @Vector(16, u8)) @Vector(16, u8) {
        return asm (
            \\ tbl %[out].16b, {%[table].16b}, %[idx].16b
            : [out] "=w" (-> @Vector(16, u8)),
            : [table] "w" (table_v),
              [idx] "w" (idx),
        );
    }

    inline fn ssse3Pshufb(table_v: @Vector(16, u8), idx: @Vector(16, u8)) @Vector(16, u8) {
        if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .avx)) {
            return asm (
                \\ vpshufb %[idx], %[table], %[out]
                : [out] "=x" (-> @Vector(16, u8)),
                : [table] "x" (table_v),
                  [idx] "x" (idx),
            );
        }
        return asm (
            \\ movdqa %[table], %[out]
            \\ pshufb %[idx], %[out]
            : [out] "=&x" (-> @Vector(16, u8)),
            : [table] "x" (table_v),
              [idx] "x" (idx),
        );
    }

    inline fn avx2Vpshufb(table_v: @Vector(32, u8), idx: @Vector(32, u8)) @Vector(32, u8) {
        return asm (
            \\ vpshufb %[idx], %[table], %[out]
            : [out] "=v" (-> @Vector(32, u8)),
            : [table] "v" (table_v),
              [idx] "v" (idx),
        );
    }

    inline fn wasmSwizzle(table_v: @Vector(16, u8), idx: @Vector(16, u8)) @Vector(16, u8) {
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

    inline fn rangeLookup(table_v: Vec, v: Vec, base: Vec) Vec {
        const diff = v -% base;
        return switch (alt_small_isa) {
            .neon => neonTbl(table_v, diff),
            .wasm_simd128 => wasmSwizzle(table_v, diff),
            // Unsigned saturating add +| 0x70 maps 0..15 -> 0x70..0x7F (bit 7 clear, low nibble
            // preserved) and 16..255 -> 0x80..0xFF (bit 7 set -> pshufb/vpshufb zeroes lane).
            .x86_ssse3 => ssse3Pshufb(table_v, diff +| @as(Vec, @splat(0x70))),
            .x86_avx2 => avx2Vpshufb(table_v, diff +| @as(Vec, @splat(0x70))),
            .none => unreachable,
        };
    }

    inline fn nibbleLookup(table_v: Vec, nibble_idx: Vec) Vec {
        return switch (alt_small_isa) {
            .neon => neonTbl(table_v, nibble_idx),
            .wasm_simd128 => wasmSwizzle(table_v, nibble_idx),
            .x86_ssse3 => ssse3Pshufb(table_v, nibble_idx),
            .x86_avx2 => avx2Vpshufb(table_v, nibble_idx),
            .none => unreachable,
        };
    }

    inline fn anyNonZero(v: Vec) bool {
        if (comptime alt_small_isa == .neon) {
            const halves: [2]u64 = @bitCast(v);
            return (halves[0] | halves[1]) != 0;
        } else {
            const zero: Vec = @splat(0);
            const bits: MaskInt = @bitCast(v != zero);
            return bits != 0;
        }
    }

    pub inline fn confirmPrefix(self: *const AltSmallPrefilter, haystack: []const u8, pat_start: usize, id: usize) bool {
        const plen: usize = self.pat_len[id];
        if (pat_start + plen > haystack.len) return false;
        const win = haystack[pat_start..][0..plen];
        if (!self.ignore_case) {
            const p = &self.pat_bytes[id];
            if (plen >= 16) {
                if (plen <= 32) {
                    const V16 = @Vector(16, u8);
                    const a0: V16 = p[0..16].*;
                    const b0: V16 = win[0..16].*;
                    const a1: V16 = p[plen - 16 ..][0..16].*;
                    const b1: V16 = win[plen - 16 ..][0..16].*;
                    return @reduce(.Or, (a0 ^ b0) | (a1 ^ b1)) == 0;
                }
                return std.mem.eql(u8, p[0..plen], win);
            }
            if (plen >= 8) {
                const a0: u64 = @bitCast(p[0..8].*);
                const b0: u64 = @bitCast(win[0..8].*);
                const a1: u64 = @bitCast(p[plen - 8 ..][0..8].*);
                const b1: u64 = @bitCast(win[plen - 8 ..][0..8].*);
                return ((a0 ^ b0) | (a1 ^ b1)) == 0;
            }
            if (plen >= 4) {
                const a0: u32 = @bitCast(p[0..4].*);
                const b0: u32 = @bitCast(win[0..4].*);
                const a1: u32 = @bitCast(p[plen - 4 ..][0..4].*);
                const b1: u32 = @bitCast(win[plen - 4 ..][0..4].*);
                return ((a0 ^ b0) | (a1 ^ b1)) == 0;
            }
            const a0: u16 = @bitCast(p[0..2].*);
            const b0: u16 = @bitCast(win[0..2].*);
            const a1: u16 = @bitCast(p[plen - 2 ..][0..2].*);
            const b1: u16 = @bitCast(win[plen - 2 ..][0..2].*);
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        const lower = &self.pat_lower[id];
        const mask = &self.pat_mask[id];
        if (plen >= 16) {
            if (plen <= 32) {
                const V16 = @Vector(16, u8);
                const w0: V16 = win[0..16].*;
                const m0: V16 = mask[0..16].*;
                const l0: V16 = lower[0..16].*;
                const w1: V16 = win[plen - 16 ..][0..16].*;
                const m1: V16 = mask[plen - 16 ..][0..16].*;
                const l1: V16 = lower[plen - 16 ..][0..16].*;
                return @reduce(.Or, ((w0 | m0) ^ l0) | ((w1 | m1) ^ l1)) == 0;
            }
            return std.ascii.eqlIgnoreCase(self.pat_bytes[id][0..plen], win);
        }
        if (plen >= 8) {
            const w0: u64 = @bitCast(win[0..8].*);
            const m0: u64 = @bitCast(mask[0..8].*);
            const l0: u64 = @bitCast(lower[0..8].*);
            const w1: u64 = @bitCast(win[plen - 8 ..][0..8].*);
            const m1: u64 = @bitCast(mask[plen - 8 ..][0..8].*);
            const l1: u64 = @bitCast(lower[plen - 8 ..][0..8].*);
            return (((w0 | m0) ^ l0) | ((w1 | m1) ^ l1)) == 0;
        }
        if (plen >= 4) {
            const w0: u32 = @bitCast(win[0..4].*);
            const m0: u32 = @bitCast(mask[0..4].*);
            const l0: u32 = @bitCast(lower[0..4].*);
            const w1: u32 = @bitCast(win[plen - 4 ..][0..4].*);
            const m1: u32 = @bitCast(mask[plen - 4 ..][0..4].*);
            const l1: u32 = @bitCast(lower[plen - 4 ..][0..4].*);
            return (((w0 | m0) ^ l0) | ((w1 | m1) ^ l1)) == 0;
        }
        const w0: u16 = @bitCast(win[0..2].*);
        const m0: u16 = @bitCast(mask[0..2].*);
        const l0: u16 = @bitCast(lower[0..2].*);
        const w1: u16 = @bitCast(win[plen - 2 ..][0..2].*);
        const m1: u16 = @bitCast(mask[plen - 2 ..][0..2].*);
        const l1: u16 = @bitCast(lower[plen - 2 ..][0..2].*);
        return (((w0 | m0) ^ l0) | ((w1 | m1) ^ l1)) == 0;
    }

    pub const BlockHit = union(enum) {
        none,
        match: matcher.Match,
        nul,
        done,
    };

    inline fn firstZeroInBlock(block_at: usize, zero_vec: Vec) ?usize {
        if (comptime alt_small_isa == .neon) {
            const zh: [2]u64 = @bitCast(zero_vec);
            if ((zh[0] | zh[1]) != 0) {
                @branchHint(.cold);
                const zrel: usize = if (zh[0] != 0)
                    @as(usize, @ctz(zh[0])) >> 3
                else
                    8 + (@as(usize, @ctz(zh[1])) >> 3);
                return block_at + zrel;
            }
            return null;
        } else {
            const zero: Vec = @splat(0);
            const z_bits: MaskInt = @bitCast(zero_vec != zero);
            if (z_bits != 0) {
                @branchHint(.cold);
                return block_at + @as(usize, @ctz(z_bits));
            }
            return null;
        }
    }

    inline fn verifyBlock(
        self: *const AltSmallPrefilter,
        haystack: []const u8,
        block_at: usize,
        eff_max_at: *usize,
        cand_vec: Vec,
        zero_vec: Vec,
        comptime watch_nul: bool,
        comptime earliest: bool,
        best: *?matcher.Match,
        first_nul: *?usize,
        nul_out: *?usize,
        verifier: anytype,
    ) BlockHit {
        const off: usize = self.common_off;
        const min_tail: usize = @as(usize, self.min_len) - off;
        const block_nul: ?usize = if (watch_nul) firstZeroInBlock(block_at, zero_vec) else null;
        if (comptime watch_nul and earliest) {
            if (block_nul) |zpos| {
                first_nul.* = if (first_nul.*) |fz| @min(fz, zpos) else zpos;
                if (zpos < min_tail) return .done;
                eff_max_at.* = @min(eff_max_at.*, zpos - min_tail);
            }
        }
        if (comptime alt_small_isa == .neon) {
            const halves: [2]u64 = @bitCast(cand_vec);
            if ((halves[0] | halves[1]) != 0) {
                inline for (0..2) |half_idx| {
                    var word: u64 = halves[half_idx];
                    while (word != 0) {
                        const lane: usize = @as(usize, @ctz(word)) >> 3;
                        const cand_mask: u8 = @truncate(word >> @intCast(lane * 8));
                        word &= ~(@as(u64, 0xFF) << @intCast(lane * 8));
                        const at = block_at + half_idx * 8 + lane;
                        if (at > eff_max_at.*) break;
                        const pat_start = at - off;
                        var bits: u8 = cand_mask;
                        while (bits != 0) : (bits &= bits - 1) {
                            const id: usize = @ctz(bits);
                            if (!self.confirmPrefix(haystack, pat_start, id)) continue;
                            const pat_end = pat_start + self.pat_len[id];
                            if (verifier.verify(haystack, pat_start, pat_end, id)) |match_end| {
                                if (watch_nul) {
                                    if (comptime earliest) {
                                        if (first_nul.*) |fz| {
                                            if (fz < match_end) continue;
                                        }
                                        const search_end = if (first_nul.*) |fz| @min(match_end, fz) else match_end;
                                        if (search_end > block_at + vec_len) {
                                            if (memchr.find(vec_len, haystack[0..search_end], block_at + vec_len, 0)) |z| {
                                                first_nul.* = if (first_nul.*) |fz| @min(fz, z) else z;
                                                if (z < min_tail) return .done;
                                                eff_max_at.* = @min(eff_max_at.*, z - min_tail);
                                                continue;
                                            }
                                        }
                                    } else {
                                        if (block_nul) |zpos| {
                                            if (zpos < match_end) {
                                                nul_out.* = zpos;
                                                return .nul;
                                            }
                                        }
                                        if (match_end > block_at + vec_len) {
                                            if (memchr.find(vec_len, haystack[0..match_end], block_at + vec_len, 0)) |z| {
                                                nul_out.* = z;
                                                return .nul;
                                            }
                                        }
                                    }
                                }
                                if (comptime earliest) {
                                    const cand = matcher.Match{ .start = pat_start, .end = match_end, .pattern_id = null };
                                    if (best.* == null or cand.end < best.*.?.end or (cand.end == best.*.?.end and cand.start < best.*.?.start)) {
                                        best.* = cand;
                                        if (cand.end <= min_tail) return .done;
                                        eff_max_at.* = @min(eff_max_at.*, cand.end - min_tail - 1);
                                    }
                                } else {
                                    return .{ .match = .{ .start = pat_start, .end = match_end, .pattern_id = null } };
                                }
                            }
                        }
                    }
                }
            }
            if (comptime earliest) {
                if (watch_nul and block_nul != null) return .done;
                if (block_at + vec_len > eff_max_at.*) return .done;
                return .none;
            }
            if (watch_nul) {
                if (block_nul) |zpos| {
                    nul_out.* = zpos;
                    return .nul;
                }
            }
            return .none;
        } else {
            const zero: Vec = @splat(0);
            var cand_bits: MaskInt = @bitCast(cand_vec != zero);
            if (cand_bits != 0) {
                const cand_arr: [vec_len]u8 = cand_vec;
                while (cand_bits != 0) : (cand_bits &= cand_bits - 1) {
                    const lane: usize = @ctz(cand_bits);
                    const at = block_at + lane;
                    if (at > eff_max_at.*) break;
                    const pat_start = at - off;
                    var bits: u8 = cand_arr[lane];
                    while (bits != 0) : (bits &= bits - 1) {
                        const id: usize = @ctz(bits);
                        if (!self.confirmPrefix(haystack, pat_start, id)) continue;
                        const pat_end = pat_start + self.pat_len[id];
                        if (verifier.verify(haystack, pat_start, pat_end, id)) |match_end| {
                            if (watch_nul) {
                                if (comptime earliest) {
                                    if (first_nul.*) |fz| {
                                        if (fz < match_end) continue;
                                    }
                                    const search_end = if (first_nul.*) |fz| @min(match_end, fz) else match_end;
                                    if (search_end > block_at + vec_len) {
                                        if (memchr.find(vec_len, haystack[0..search_end], block_at + vec_len, 0)) |z| {
                                            first_nul.* = if (first_nul.*) |fz| @min(fz, z) else z;
                                            if (z < min_tail) return .done;
                                            eff_max_at.* = @min(eff_max_at.*, z - min_tail);
                                            continue;
                                        }
                                    }
                                } else {
                                    if (block_nul) |zpos| {
                                        if (zpos < match_end) {
                                            nul_out.* = zpos;
                                            return .nul;
                                        }
                                    }
                                    if (match_end > block_at + vec_len) {
                                        if (memchr.find(vec_len, haystack[0..match_end], block_at + vec_len, 0)) |z| {
                                            nul_out.* = z;
                                            return .nul;
                                        }
                                    }
                                }
                            }
                            if (comptime earliest) {
                                const cand = matcher.Match{ .start = pat_start, .end = match_end, .pattern_id = null };
                                if (best.* == null or cand.end < best.*.?.end or (cand.end == best.*.?.end and cand.start < best.*.?.start)) {
                                    best.* = cand;
                                    if (cand.end <= min_tail) return .done;
                                    eff_max_at.* = @min(eff_max_at.*, cand.end - min_tail - 1);
                                }
                            } else {
                                return .{ .match = .{ .start = pat_start, .end = match_end, .pattern_id = null } };
                            }
                        }
                    }
                }
            }
            if (comptime earliest) {
                if (watch_nul and block_nul != null) return .done;
                if (block_at + vec_len > eff_max_at.*) return .done;
                return .none;
            }
            if (watch_nul) {
                if (block_nul) |zpos| {
                    nul_out.* = zpos;
                    return .nul;
                }
            }
            return .none;
        }
    }

    pub fn findVerified(
        self: *const AltSmallPrefilter,
        haystack: []const u8,
        start: usize,
        mode: matcher.MatchMode,
        comptime watch_nul: bool,
        nul_out: *?usize,
        verifier: anytype,
    ) ?matcher.Match {
        if (comptime !has_alt_small_simd) unreachable;
        const min_len: usize = self.min_len;
        if (start > haystack.len or min_len > haystack.len - start) {
            if (watch_nul and start < haystack.len) {
                if (memchr.find(vec_len, haystack, start, 0)) |z| nul_out.* = z;
            }
            return null;
        }
        if (mode == .earliest) {
            if (self.all_range16) {
                return self.findLoop(true, watch_nul, true, haystack, start, nul_out, verifier);
            }
            return self.findLoop(false, watch_nul, true, haystack, start, nul_out, verifier);
        }
        if (self.all_range16) {
            return self.findLoop(true, watch_nul, false, haystack, start, nul_out, verifier);
        }
        return self.findLoop(false, watch_nul, false, haystack, start, nul_out, verifier);
    }

    fn findLoop(
        self: *const AltSmallPrefilter,
        comptime use_range16: bool,
        comptime watch_nul: bool,
        comptime earliest: bool,
        haystack: []const u8,
        start: usize,
        nul_out: *?usize,
        verifier: anytype,
    ) ?matcher.Match {
        const V = Vec;
        const zero: V = @splat(0);
        const ff: V = @splat(0xFF);
        const low_mask: V = @splat(0x0F);

        const off: usize = self.common_off;
        const min_tail: usize = @as(usize, self.min_len) - off;
        var eff_max_at: usize = haystack.len - min_tail;
        var best: ?matcher.Match = null;
        var first_nul: ?usize = null;

        if (watch_nul and off > 0) {
            const p_end = @min(haystack.len, start + off);
            if (memchr.find(vec_len, haystack[0..p_end], start, 0)) |z| {
                nul_out.* = z;
                return null;
            }
        }

        const r_t0: V = loadLut(self.range_lut[0]);
        const r_t1: V = loadLut(self.range_lut[1]);
        const r_t2: V = loadLut(self.range_lut[2]);
        const r_b0: V = @splat(self.range_base[0]);
        const r_b1: V = @splat(self.range_base[1]);
        const r_b2: V = @splat(self.range_base[2]);

        const lo0: V = loadLut(self.lo_lut[0]);
        const hi0: V = loadLut(self.hi_lut[0]);
        const lo1: V = loadLut(self.lo_lut[1]);
        const hi1: V = loadLut(self.hi_lut[1]);
        const lo2: V = loadLut(self.lo_lut[2]);
        const hi2: V = loadLut(self.hi_lut[2]);

        var at: usize = start + off;

        // 1-vector initial probe so dense hits resolve without loading 5 vectors.
        if (at <= eff_max_at and at + vec_len + 2 <= haystack.len) {
            const v0: V = haystack[at..][0..vec_len].*;
            const v1: V = haystack[at + 1 ..][0..vec_len].*;
            const v2: V = haystack[at + 2 ..][0..vec_len].*;
            const c0: V = if (comptime use_range16)
                rangeLookup(r_t0, v0, r_b0) & rangeLookup(r_t1, v1, r_b1) & rangeLookup(r_t2, v2, r_b2)
            else
                (nibbleLookup(lo0, v0 & low_mask) & nibbleLookup(hi0, v0 >> @splat(4))) &
                    (nibbleLookup(lo1, v1 & low_mask) & nibbleLookup(hi1, v1 >> @splat(4))) &
                    (nibbleLookup(lo2, v2 & low_mask) & nibbleLookup(hi2, v2 >> @splat(4)));
            const z0: V = if (watch_nul) @select(u8, v0 == zero, ff, zero) else zero;
            if (anyNonZero(if (watch_nul) (c0 | z0) else c0)) {
                switch (self.verifyBlock(haystack, at, &eff_max_at, c0, z0, watch_nul, earliest, &best, &first_nul, nul_out, verifier)) {
                    .match => |m| return m,
                    .nul => return null,
                    .done => {
                        if (best) |m| return m;
                        if (watch_nul) {
                            if (first_nul) |fz| nul_out.* = fz;
                        }
                        return null;
                    },
                    .none => {},
                }
            }
            at += vec_len;
        }

        // 4x unrolled loop (64B on 16B ISAs, 128B on AVX2) using 1 load per vector + `mergeShift`
        // alignment across vector boundaries.
        const loop_need = vec_len * 5;
        const loop_stride = vec_len * 4;
        if (at <= eff_max_at and at + loop_need <= haystack.len) {
            const v_init: V = haystack[at..][0..vec_len].*;
            var m0_0: V = undefined;
            var m1_0: V = undefined;
            var m2_0: V = undefined;
            if (comptime use_range16) {
                m0_0 = rangeLookup(r_t0, v_init, r_b0);
                m1_0 = rangeLookup(r_t1, v_init, r_b1);
                m2_0 = rangeLookup(r_t2, v_init, r_b2);
            } else {
                const l = v_init & low_mask;
                const h = v_init >> @splat(4);
                m0_0 = nibbleLookup(lo0, l) & nibbleLookup(hi0, h);
                m1_0 = nibbleLookup(lo1, l) & nibbleLookup(hi1, h);
                m2_0 = nibbleLookup(lo2, l) & nibbleLookup(hi2, h);
            }
            var z0: V = if (watch_nul) @select(u8, v_init == zero, ff, zero) else zero;

            while (at <= eff_max_at and at + loop_need <= haystack.len) {
                const v1: V = haystack[at + vec_len ..][0..vec_len].*;
                const v2: V = haystack[at + vec_len * 2 ..][0..vec_len].*;
                const v3: V = haystack[at + vec_len * 3 ..][0..vec_len].*;
                const v4: V = haystack[at + vec_len * 4 ..][0..vec_len].*;

                var m0_1: V = undefined;
                var m1_1: V = undefined;
                var m2_1: V = undefined;
                var m0_2: V = undefined;
                var m1_2: V = undefined;
                var m2_2: V = undefined;
                var m0_3: V = undefined;
                var m1_3: V = undefined;
                var m2_3: V = undefined;
                var m0_4: V = undefined;
                var m1_4: V = undefined;
                var m2_4: V = undefined;

                if (comptime use_range16) {
                    m0_1 = rangeLookup(r_t0, v1, r_b0);
                    m1_1 = rangeLookup(r_t1, v1, r_b1);
                    m2_1 = rangeLookup(r_t2, v1, r_b2);

                    m0_2 = rangeLookup(r_t0, v2, r_b0);
                    m1_2 = rangeLookup(r_t1, v2, r_b1);
                    m2_2 = rangeLookup(r_t2, v2, r_b2);

                    m0_3 = rangeLookup(r_t0, v3, r_b0);
                    m1_3 = rangeLookup(r_t1, v3, r_b1);
                    m2_3 = rangeLookup(r_t2, v3, r_b2);

                    m0_4 = rangeLookup(r_t0, v4, r_b0);
                    m1_4 = rangeLookup(r_t1, v4, r_b1);
                    m2_4 = rangeLookup(r_t2, v4, r_b2);
                } else {
                    const l1 = v1 & low_mask;
                    const h1 = v1 >> @splat(4);
                    m0_1 = nibbleLookup(lo0, l1) & nibbleLookup(hi0, h1);
                    m1_1 = nibbleLookup(lo1, l1) & nibbleLookup(hi1, h1);
                    m2_1 = nibbleLookup(lo2, l1) & nibbleLookup(hi2, h1);

                    const l2 = v2 & low_mask;
                    const h2 = v2 >> @splat(4);
                    m0_2 = nibbleLookup(lo0, l2) & nibbleLookup(hi0, h2);
                    m1_2 = nibbleLookup(lo1, l2) & nibbleLookup(hi1, h2);
                    m2_2 = nibbleLookup(lo2, l2) & nibbleLookup(hi2, h2);

                    const l3 = v3 & low_mask;
                    const h3 = v3 >> @splat(4);
                    m0_3 = nibbleLookup(lo0, l3) & nibbleLookup(hi0, h3);
                    m1_3 = nibbleLookup(lo1, l3) & nibbleLookup(hi1, h3);
                    m2_3 = nibbleLookup(lo2, l3) & nibbleLookup(hi2, h3);

                    const l4 = v4 & low_mask;
                    const h4 = v4 >> @splat(4);
                    m0_4 = nibbleLookup(lo0, l4) & nibbleLookup(hi0, h4);
                    m1_4 = nibbleLookup(lo1, l4) & nibbleLookup(hi1, h4);
                    m2_4 = nibbleLookup(lo2, l4) & nibbleLookup(hi2, h4);
                }

                const c0 = m0_0 & std.simd.mergeShift(m1_0, m1_1, 1) & std.simd.mergeShift(m2_0, m2_1, 2);
                const c1 = m0_1 & std.simd.mergeShift(m1_1, m1_2, 1) & std.simd.mergeShift(m2_1, m2_2, 2);
                const c2 = m0_2 & std.simd.mergeShift(m1_2, m1_3, 1) & std.simd.mergeShift(m2_2, m2_3, 2);
                const c3 = m0_3 & std.simd.mergeShift(m1_3, m1_4, 1) & std.simd.mergeShift(m2_3, m2_4, 2);

                const z1: V = if (watch_nul) @select(u8, v1 == zero, ff, zero) else zero;
                const z2: V = if (watch_nul) @select(u8, v2 == zero, ff, zero) else zero;
                const z3: V = if (watch_nul) @select(u8, v3 == zero, ff, zero) else zero;
                const z4: V = if (watch_nul) @select(u8, v4 == zero, ff, zero) else zero;

                const any_c = (c0 | c1) | (c2 | c3);
                const any_all = if (watch_nul) (any_c | ((z0 | z1) | (z2 | z3))) else any_c;
                if (anyNonZero(any_all)) {
                    @branchHint(.unlikely);
                    const cs = [4]V{ c0, c1, c2, c3 };
                    const zs = [4]V{ z0, z1, z2, z3 };
                    inline for (0..4) |k| {
                        const blk_at = at + k * vec_len;
                        if (blk_at > eff_max_at) {
                            if (comptime earliest) {
                                if (best) |m| return m;
                                if (watch_nul) {
                                    if (first_nul) |fz| nul_out.* = fz;
                                }
                                return null;
                            }
                            break;
                        }
                        if (anyNonZero(if (watch_nul) (cs[k] | zs[k]) else cs[k])) {
                            switch (self.verifyBlock(haystack, blk_at, &eff_max_at, cs[k], zs[k], watch_nul, earliest, &best, &first_nul, nul_out, verifier)) {
                                .match => |m| return m,
                                .nul => return null,
                                .done => {
                                    if (best) |m| return m;
                                    if (watch_nul) {
                                        if (first_nul) |fz| nul_out.* = fz;
                                    }
                                    return null;
                                },
                                .none => {},
                            }
                        }
                    }
                }

                m0_0 = m0_4;
                m1_0 = m1_4;
                m2_0 = m2_4;
                z0 = z4;
                at += loop_stride;
            }
        }

        // Remaining single-vector blocks
        while (at <= eff_max_at and at + vec_len + 2 <= haystack.len) {
            const v0: V = haystack[at..][0..vec_len].*;
            const v1: V = haystack[at + 1 ..][0..vec_len].*;
            const v2: V = haystack[at + 2 ..][0..vec_len].*;
            const c0: V = if (comptime use_range16)
                rangeLookup(r_t0, v0, r_b0) & rangeLookup(r_t1, v1, r_b1) & rangeLookup(r_t2, v2, r_b2)
            else
                (nibbleLookup(lo0, v0 & low_mask) & nibbleLookup(hi0, v0 >> @splat(4))) &
                    (nibbleLookup(lo1, v1 & low_mask) & nibbleLookup(hi1, v1 >> @splat(4))) &
                    (nibbleLookup(lo2, v2 & low_mask) & nibbleLookup(hi2, v2 >> @splat(4)));
            const z0: V = if (watch_nul) @select(u8, v0 == zero, ff, zero) else zero;
            if (anyNonZero(if (watch_nul) (c0 | z0) else c0)) {
                @branchHint(.unlikely);
                switch (self.verifyBlock(haystack, at, &eff_max_at, c0, z0, watch_nul, earliest, &best, &first_nul, nul_out, verifier)) {
                    .match => |m| return m,
                    .nul => return null,
                    .done => {
                        if (best) |m| return m;
                        if (watch_nul) {
                            if (first_nul) |fz| nul_out.* = fz;
                        }
                        return null;
                    },
                    .none => {},
                }
            }
            at += vec_len;
        }

        // Scalar tail
        while (at <= eff_max_at) : (at += 1) {
            const b0 = haystack[at];
            if (watch_nul and b0 == 0) {
                if (comptime earliest) {
                    first_nul = if (first_nul) |fz| @min(fz, at) else at;
                    break;
                }
                nul_out.* = at;
                return null;
            }
            const b1 = haystack[at + 1];
            const b2 = haystack[at + 2];
            const m0 = self.lo_lut[0][b0 & 0x0F] & self.hi_lut[0][b0 >> 4];
            const m1 = self.lo_lut[1][b1 & 0x0F] & self.hi_lut[1][b1 >> 4];
            const m2 = self.lo_lut[2][b2 & 0x0F] & self.hi_lut[2][b2 >> 4];
            var bits: u8 = m0 & m1 & m2;
            if (bits == 0) continue;
            const pat_start = at - off;
            while (bits != 0) : (bits &= bits - 1) {
                const id: usize = @ctz(bits);
                if (!self.confirmPrefix(haystack, pat_start, id)) continue;
                const pat_end = pat_start + self.pat_len[id];
                if (verifier.verify(haystack, pat_start, pat_end, id)) |match_end| {
                    if (watch_nul) {
                        if (comptime earliest) {
                            if (first_nul) |fz| {
                                if (fz < match_end) continue;
                            }
                        }
                        const check_from = @min(haystack.len, at);
                        const check_end = @min(haystack.len, if (comptime earliest) (if (first_nul) |fz| @min(match_end, fz) else match_end) else match_end);
                        if (check_from < check_end) {
                            if (memchr.find(vec_len, haystack[0..check_end], check_from, 0)) |z| {
                                if (comptime earliest) {
                                    first_nul = if (first_nul) |fz| @min(fz, z) else z;
                                    if (z < min_tail) {
                                        if (best) |m| return m;
                                        nul_out.* = first_nul.?;
                                        return null;
                                    }
                                    eff_max_at = @min(eff_max_at, z - min_tail);
                                    continue;
                                }
                                nul_out.* = z;
                                return null;
                            }
                        }
                    }
                    if (comptime earliest) {
                        const cand = matcher.Match{ .start = pat_start, .end = match_end, .pattern_id = null };
                        if (best == null or cand.end < best.?.end or (cand.end == best.?.end and cand.start < best.?.start)) {
                            best = cand;
                            if (cand.end <= min_tail) return cand;
                            eff_max_at = @min(eff_max_at, cand.end - min_tail - 1);
                        }
                    } else {
                        return .{ .start = pat_start, .end = match_end, .pattern_id = null };
                    }
                }
            }
        }

        if (comptime earliest) {
            if (best) |m| return m;
            if (watch_nul) {
                if (first_nul) |fz| {
                    nul_out.* = fz;
                    return null;
                }
            }
        }
        if (watch_nul and at < haystack.len) {
            if (memchr.find(vec_len, haystack, at, 0)) |z| nul_out.* = z;
        }
        return null;
    }
};

pub fn extractLiterals(self: anytype, pattern: []const u8, options: inst_mod.RegexOptions) !void {
    if (self.saw_extended) return;
    // Analyze required literal runs on the main spine: top-level contiguous literals outside `(a|b)`, `*`, `?`, or `{0,...}`
    var first_lit = std.ArrayList(u8).empty;
    defer first_lit.deinit(self.allocator);
    var best_lit = std.ArrayList(u8).empty;
    defer best_lit.deinit(self.allocator);
    var curr_lit = std.ArrayList(u8).empty;
    defer curr_lit.deinit(self.allocator);

    var depth: usize = 0;
    var has_top_alt = false;
    var prefix_active = true;
    var exact_only = true;
    var curr_offset: usize = 0;
    var best_offset: usize = 0;
    var fixed_offset: ?usize = 0;

    var i: usize = 0;
    while (i < pattern.len) {
        const c = pattern[i];
        switch (c) {
            '(' => {
                // Check for standalone inline flag group `(?i)`, `(?m)`, `(?s)`, `(?U)`, `(?-i)` or named group `(?P<name>...)` / `(?<name>...)`
                if (i + 2 < pattern.len and pattern[i + 1] == '?') {
                    if (i + 3 < pattern.len and pattern[i + 2] == 'P' and pattern[i + 3] == '<') {
                        if (curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(self.allocator, curr_lit.items);
                            best_offset = curr_offset;
                        }
                        curr_lit.clearRetainingCapacity();
                        depth += 1;
                        prefix_active = false;
                        exact_only = false;
                        fixed_offset = null;
                        if (std.mem.findScalarPos(u8, pattern, i + 4, '>')) |gt| {
                            i = gt + 1;
                        } else {
                            return;
                        }
                        continue;
                    }
                    if (pattern[i + 2] == '<') {
                        if (curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(self.allocator, curr_lit.items);
                            best_offset = curr_offset;
                        }
                        curr_lit.clearRetainingCapacity();
                        depth += 1;
                        prefix_active = false;
                        exact_only = false;
                        fixed_offset = null;
                        if (std.mem.findScalarPos(u8, pattern, i + 3, '>')) |gt| {
                            i = gt + 1;
                        } else {
                            return;
                        }
                        continue;
                    }
                    var j = i + 2;
                    var only_flags = false;
                    var has_neg_or_scoped = false;
                    while (j < pattern.len and (pattern[j] == 'i' or pattern[j] == 'm' or pattern[j] == 's' or pattern[j] == 'U' or pattern[j] == 'u' or pattern[j] == 'x' or pattern[j] == '-')) : (j += 1) {
                        only_flags = true;
                        if (pattern[j] == 'x') return;
                        if (pattern[j] == '-') has_neg_or_scoped = true;
                    }
                    if (j < pattern.len and pattern[j] == ')' and only_flags and !has_neg_or_scoped and i == 0) {
                        i = j + 1;
                        continue;
                    }
                    if (j < pattern.len and (pattern[j] == ')' or pattern[j] == ':') and only_flags) {
                        return;
                    }
                }
                if (curr_lit.items.len > best_lit.items.len) {
                    best_lit.clearRetainingCapacity();
                    try best_lit.appendSlice(self.allocator, curr_lit.items);
                    best_offset = curr_offset;
                }
                curr_lit.clearRetainingCapacity();
                depth += 1;
                prefix_active = false;
                exact_only = false;
                fixed_offset = null;
                i += 1;
            },
            ')' => {
                if (depth > 0) depth -= 1;
                i += 1;
            },
            '|' => {
                if (depth == 0) has_top_alt = true;
                prefix_active = false;
                exact_only = false;
                fixed_offset = null;
                curr_lit.clearRetainingCapacity();
                i += 1;
            },
            '*', '?', '{' => {
                // Quantifier applies to the preceding atom: pop the last UTF-8 codepoint from curr_lit if non-empty
                popLastUtf8Codepoint(&curr_lit);
                if (prefix_active) popLastUtf8Codepoint(&first_lit);
                if (curr_lit.items.len > best_lit.items.len) {
                    best_lit.clearRetainingCapacity();
                    try best_lit.appendSlice(self.allocator, curr_lit.items);
                    best_offset = curr_offset;
                }
                curr_lit.clearRetainingCapacity();
                prefix_active = false;
                exact_only = false;
                fixed_offset = null;
                if (c == '{') {
                    while (i < pattern.len and pattern[i] != '}') i += 1;
                }
                if (i < pattern.len) i += 1;
                if (i < pattern.len and pattern[i] == '?') i += 1;
            },
            '+' => {
                // `a+` occurs at least once, so the last character remains part of the required prefix, though subsequent offsets are no longer fixed
                if (curr_lit.items.len > best_lit.items.len) {
                    best_lit.clearRetainingCapacity();
                    try best_lit.appendSlice(self.allocator, curr_lit.items);
                    best_offset = curr_offset;
                }
                curr_lit.clearRetainingCapacity();
                prefix_active = false;
                exact_only = false;
                fixed_offset = null;
                i += 1;
                if (i < pattern.len and pattern[i] == '?') i += 1;
            },
            '.', '^', '$' => {
                if (curr_lit.items.len > best_lit.items.len) {
                    best_lit.clearRetainingCapacity();
                    try best_lit.appendSlice(self.allocator, curr_lit.items);
                    best_offset = curr_offset;
                }
                curr_lit.clearRetainingCapacity();
                prefix_active = false;
                exact_only = false;
                fixed_offset = null;
                i += 1;
            },
            '[' => {
                if (curr_lit.items.len > best_lit.items.len) {
                    best_lit.clearRetainingCapacity();
                    try best_lit.appendSlice(self.allocator, curr_lit.items);
                    best_offset = curr_offset;
                }
                curr_lit.clearRetainingCapacity();
                prefix_active = false;
                exact_only = false;
                var class_fixed_one = !(self.ignore_case and self.unicode_case);
                i += 1;
                if (inst_mod.isClassNegationAt(pattern, i, options.bang_class_negation)) {
                    class_fixed_one = false;
                    i += 1;
                }
                if (i < pattern.len and pattern[i] == ']') i += 1;
                while (i < pattern.len and pattern[i] != ']') {
                    if (pattern[i] == '[' and i + 1 < pattern.len and pattern[i + 1] == ':') {
                        if (std.mem.findPos(u8, pattern, i + 2, ":]")) |end_posix| {
                            if (pattern[i + 2] == '^') class_fixed_one = false;
                            i = end_posix + 2;
                            continue;
                        }
                    }
                    if (pattern[i] >= 0x80) class_fixed_one = false;
                    if (pattern[i] == '\\' and i + 1 < pattern.len) {
                        const esc = pattern[i + 1];
                        if (esc == 'Q') {
                            class_fixed_one = false;
                            i += 2;
                            if (std.mem.findPos(u8, pattern, i, "\\E")) |e_pos| {
                                i = e_pos + 2;
                            } else {
                                i = pattern.len;
                            }
                            continue;
                        }
                        if (esc == 'x' or esc == 'u') {
                            class_fixed_one = false;
                            i += 2;
                            if (i < pattern.len and pattern[i] == '{') {
                                while (i < pattern.len and pattern[i] != '}') i += 1;
                                if (i < pattern.len) i += 1;
                            } else {
                                i = @min(pattern.len, i + (if (esc == 'x') @as(usize, 2) else @as(usize, 4)));
                            }
                            continue;
                        }
                        if (esc == 'D' or esc == 'W' or esc == 'S' or esc == 'p' or esc == 'P' or esc >= 0x80) {
                            class_fixed_one = false;
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if (i < pattern.len) i += 1;
                if (class_fixed_one and fixed_offset != null) {
                    fixed_offset.? += 1;
                } else {
                    fixed_offset = null;
                }
            },
            '\\' => {
                if (i + 1 >= pattern.len) break;
                const next_c = pattern[i + 1];
                if (next_c == 'Q') {
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(self.allocator, curr_lit.items);
                        best_offset = curr_offset;
                    }
                    curr_lit.clearRetainingCapacity();
                    prefix_active = false;
                    exact_only = false;
                    fixed_offset = null;
                    i += 2;
                    if (std.mem.findPos(u8, pattern, i, "\\E")) |e_pos| {
                        i = e_pos + 2;
                    } else {
                        i = pattern.len;
                    }
                    continue;
                }
                if (next_c == 'x' or next_c == 'u') {
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(self.allocator, curr_lit.items);
                        best_offset = curr_offset;
                    }
                    curr_lit.clearRetainingCapacity();
                    prefix_active = false;
                    exact_only = false;
                    fixed_offset = null;
                    i += 2;
                    if (i < pattern.len and pattern[i] == '{') {
                        while (i < pattern.len and pattern[i] != '}') i += 1;
                        if (i < pattern.len) i += 1;
                    } else {
                        i = @min(pattern.len, i + (if (next_c == 'x') @as(usize, 2) else @as(usize, 4)));
                    }
                    continue;
                }
                if (next_c == 'p' or next_c == 'P') {
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(self.allocator, curr_lit.items);
                        best_offset = curr_offset;
                    }
                    curr_lit.clearRetainingCapacity();
                    prefix_active = false;
                    exact_only = false;
                    fixed_offset = null;
                    i += 2;
                    if (i < pattern.len and pattern[i] == '{') {
                        while (i < pattern.len and pattern[i] != '}') i += 1;
                        if (i < pattern.len) i += 1;
                    } else if (i < pattern.len) {
                        i += 1;
                    }
                    continue;
                }
                if (next_c >= 0x80) {
                    const seq_len = utf8SeqLenAt(pattern, i + 1, pattern.len);
                    if (depth == 0) {
                        if (curr_lit.items.len == 0) curr_offset = fixed_offset orelse 0;
                        try curr_lit.appendSlice(self.allocator, pattern[i + 1 .. i + 1 + seq_len]);
                        if (prefix_active) try first_lit.appendSlice(self.allocator, pattern[i + 1 .. i + 1 + seq_len]);
                        if (fixed_offset != null) {
                            if (self.ignore_case and self.unicode_case) {
                                fixed_offset = null;
                            } else {
                                fixed_offset.? += seq_len;
                            }
                        }
                    }
                    i += 1 + seq_len;
                    continue;
                }
                const decoded: ?u8 = switch (next_c) {
                    'a' => 0x07,
                    'f' => 0x0C,
                    'v' => 0x0B,
                    'n' => if (self.multiline) '\n' else null,
                    'r' => '\r',
                    't' => '\t',
                    'A', 'z', 'Z', 'd', 'D', 'w', 'W', 's', 'S', 'b', 'B', '0' => null,
                    else => next_c,
                };
                if (decoded) |lit_b| {
                    if (depth == 0) {
                        if (curr_lit.items.len == 0) curr_offset = fixed_offset orelse 0;
                        try curr_lit.append(self.allocator, lit_b);
                        if (prefix_active) try first_lit.append(self.allocator, lit_b);
                        if (fixed_offset != null) {
                            if (self.ignore_case and self.unicode_case and (lit_b >= 0x80 or lit_b == 'k' or lit_b == 'K' or lit_b == 's' or lit_b == 'S')) {
                                fixed_offset = null;
                            } else {
                                fixed_offset.? += 1;
                            }
                        }
                    }
                } else {
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(self.allocator, curr_lit.items);
                        best_offset = curr_offset;
                    }
                    curr_lit.clearRetainingCapacity();
                    prefix_active = false;
                    exact_only = false;
                    fixed_offset = null;
                }
                i += 2;
            },
            else => {
                if (depth == 0 and (c != '\n' or self.multiline)) {
                    const seq_len = utf8SeqLenAt(pattern, i, pattern.len);
                    if (curr_lit.items.len == 0) curr_offset = fixed_offset orelse 0;
                    try curr_lit.appendSlice(self.allocator, pattern[i .. i + seq_len]);
                    if (prefix_active) try first_lit.appendSlice(self.allocator, pattern[i .. i + seq_len]);
                    if (fixed_offset != null) {
                        if (self.ignore_case and self.unicode_case and (seq_len > 1 or c == 'k' or c == 'K' or c == 's' or c == 'S')) {
                            fixed_offset = null;
                        } else {
                            fixed_offset.? += seq_len;
                        }
                    }
                    i += seq_len;
                    continue;
                } else {
                    prefix_active = false;
                    exact_only = false;
                    fixed_offset = null;
                }
                i += 1;
            },
        }
    }
    var best_is_trailing = false;
    if (curr_lit.items.len > best_lit.items.len) {
        best_lit.clearRetainingCapacity();
        try best_lit.appendSlice(self.allocator, curr_lit.items);
        best_offset = curr_offset;
        best_is_trailing = true;
    }

    const find_opts = matcher.FindOptions{
        .case = if (self.ignore_case) .insensitive else options.case,
        .unicode_case = self.unicode_case,
        .max_pattern_count = options.max_pattern_count,
        .max_pattern_bytes = options.max_pattern_bytes,
        .max_unicode_variants = options.max_unicode_variants,
        .multiline = self.multiline,
        .max_multiline_window = self.max_multiline_window,
    };

    if (has_top_alt) {
        try tryExtractAltLiterals(self, pattern, find_opts);
        return;
    }

    if (first_lit.items.len >= 2 or (first_lit.items.len == 1 and best_lit.items.len < 2)) {
        self.req_literal_bytes = try self.allocator.dupe(u8, first_lit.items);
        self.req_literal_offset = 0;
        self.req_is_prefix = true;
        const max_first_exact = if (self.ignore_case and self.unicode_case) first_lit.items.len *| 3 else first_lit.items.len;
        self.req_is_exact = exact_only and (!self.multiline or max_first_exact <= self.max_multiline_window);
        self.prefilter = Finder.init(self.req_literal_bytes, find_opts) catch null;

        // If another required literal of length >= 2 exists beyond the prefix literal (e.g., `ERROR.*timeout`), save it as tail_finder
        if (!exact_only and curr_lit.items.len >= 2 and !std.mem.eql(u8, curr_lit.items, first_lit.items)) {
            self.tail_literal_bytes = try self.allocator.dupe(u8, curr_lit.items);
            self.tail_finder = Finder.init(self.tail_literal_bytes, find_opts) catch null;
        }
    } else if (best_lit.items.len >= 1) {
        if (best_lit.items.len <= 2) {
            try tryExtractLeadingAltPrefixes(self, pattern, find_opts);
            if (self.alt_prefilter != null) return;
        }
        self.req_literal_bytes = try self.allocator.dupe(u8, best_lit.items);
        self.req_literal_offset = best_offset;
        self.req_is_prefix = false;
        self.req_is_exact = false;
        self.prefilter = Finder.init(self.req_literal_bytes, find_opts) catch null;

        if (!best_is_trailing and depth == 0 and curr_lit.items.len >= 2) {
            self.tail_literal_bytes = try self.allocator.dupe(u8, curr_lit.items);
            self.tail_finder = Finder.init(self.tail_literal_bytes, find_opts) catch null;
        }
    } else {
        try tryExtractAltLiterals(self, pattern, find_opts);
        if (self.alt_prefilter == null) {
            try tryExtractLeadingAltPrefixes(self, pattern, find_opts);
        }
    }
}

pub fn tryExtractAltLiterals(self: anytype, pattern: []const u8, find_opts: matcher.FindOptions) !void {
    if (self.saw_extended) return;
    var inner = pattern;
    if (inner.len >= 3 and inner[0] == '(' and inner[inner.len - 1] == ')') {
        // Check whether the opening '(' at index 0 matches the closing ')' at inner.len - 1
        var depth: usize = 0;
        var in_class = false;
        var j: usize = 0;
        var wraps_entire = true;
        while (j < inner.len) : (j += 1) {
            const ch = inner[j];
            if (ch == '\\' and j + 1 < inner.len) {
                if (inner[j + 1] == 'Q') {
                    j += 2;
                    while (j + 1 < inner.len and !(inner[j] == '\\' and inner[j + 1] == 'E')) : (j += 1) {}
                    if (j + 1 < inner.len) j += 1;
                    continue;
                }
                j += 1;
                continue;
            }
            if (in_class) {
                if (ch == '[' and j + 1 < inner.len and inner[j + 1] == ':') {
                    if (std.mem.findPos(u8, inner, j + 2, ":]")) |end_posix| {
                        j = end_posix + 1;
                        continue;
                    }
                }
                if (ch == ']') in_class = false;
                continue;
            }
            if (ch == '[') {
                in_class = true;
                if (inst_mod.isClassNegationAt(inner, j + 1, true)) j += 1;
                if (j + 1 < inner.len and inner[j + 1] == ']') j += 1;
            } else if (ch == '(') {
                depth += 1;
            } else if (ch == ')') {
                depth -= 1;
                if (depth == 0 and j + 1 < inner.len) {
                    wraps_entire = false;
                    break;
                }
            }
        }
        if (wraps_entire and depth == 0) {
            if (std.mem.startsWith(u8, inner, "(?:")) {
                inner = inner[3 .. inner.len - 1];
            } else if (std.mem.startsWith(u8, inner, "(?P<")) {
                if (std.mem.findScalarPos(u8, inner, 4, '>')) |gt| {
                    inner = inner[gt + 1 .. inner.len - 1];
                }
            } else if (std.mem.startsWith(u8, inner, "(?<")) {
                if (std.mem.findScalarPos(u8, inner, 3, '>')) |gt| {
                    inner = inner[gt + 1 .. inner.len - 1];
                }
            } else if (inner[1] != '?') {
                inner = inner[1 .. inner.len - 1];
            }
        }
    }

    const max_alt_branches: usize = 256;
    var branches = std.ArrayList([]const u8).empty;
    defer branches.deinit(self.allocator);
    var branch_start: usize = 0;
    var depth: usize = 0;
    var in_class = false;
    var i: usize = 0;
    while (i < inner.len) : (i += 1) {
        const ch = inner[i];
        if (ch == '\\' and i + 1 < inner.len) {
            if (inner[i + 1] == 'Q') {
                i += 2;
                while (i + 1 < inner.len and !(inner[i] == '\\' and inner[i + 1] == 'E')) : (i += 1) {}
                if (i + 1 < inner.len) i += 1;
                continue;
            }
            i += 1;
            continue;
        }
        if (in_class) {
            if (ch == '[' and i + 1 < inner.len and inner[i + 1] == ':') {
                if (std.mem.findPos(u8, inner, i + 2, ":]")) |end_posix| {
                    i = end_posix + 1;
                    continue;
                }
            }
            if (ch == ']') in_class = false;
            continue;
        }
        if (ch == '[') {
            in_class = true;
            if (inst_mod.isClassNegationAt(inner, i + 1, true)) i += 1;
            if (i + 1 < inner.len and inner[i + 1] == ']') i += 1;
        } else if (ch == '(') {
            depth += 1;
        } else if (ch == ')') {
            if (depth > 0) depth -= 1;
        } else if (ch == '|' and depth == 0) {
            if (branches.items.len + 1 >= max_alt_branches) return;
            try branches.append(self.allocator, inner[branch_start..i]);
            branch_start = i + 1;
        }
    }
    try branches.append(self.allocator, inner[branch_start..]);
    if (branches.items.len < 2) return;

    var prefixes = std.ArrayList([]const u8).empty;
    errdefer {
        for (prefixes.items) |s| self.allocator.free(s);
        prefixes.deinit(self.allocator);
    }

    var prefix_buf = std.ArrayList(u8).empty;
    defer prefix_buf.deinit(self.allocator);

    var all_exact = true;
    for (branches.items) |br| {
        prefix_buf.clearRetainingCapacity();
        var k: usize = 0;
        var br_exact = true;
        while (k < br.len) {
            const c = br[k];
            switch (c) {
                '.', '^', '$', '[', '(', ')' => {
                    br_exact = false;
                    break;
                },
                '*', '?', '{' => {
                    popLastUtf8Codepoint(&prefix_buf);
                    br_exact = false;
                    break;
                },
                '+' => {
                    br_exact = false;
                    break;
                },
                '\\' => {
                    if (k + 1 >= br.len) {
                        br_exact = false;
                        break;
                    }
                    const next_c = br[k + 1];
                    if (next_c >= 0x80) {
                        const seq_len = utf8SeqLenAt(br, k + 1, br.len);
                        try prefix_buf.appendSlice(self.allocator, br[k + 1 .. k + 1 + seq_len]);
                        k += 1 + seq_len;
                        continue;
                    }
                    if (next_c == 'p' or next_c == 'P' or next_c == 'A' or next_c == 'z' or next_c == 'Z' or
                        next_c == 'x' or next_c == 'u' or next_c == 'Q' or
                        next_c == 'd' or next_c == 'D' or next_c == 'w' or next_c == 'W' or
                        next_c == 's' or next_c == 'S' or next_c == 'b' or next_c == 'B' or next_c == '0')
                    {
                        br_exact = false;
                        break;
                    }
                    const lit_b: u8 = switch (next_c) {
                        'a' => 0x07,
                        'f' => 0x0C,
                        'v' => 0x0B,
                        'n' => if (!self.multiline) {
                            br_exact = false;
                            break;
                        } else '\n',
                        'r' => '\r',
                        't' => '\t',
                        else => next_c,
                    };
                    try prefix_buf.append(self.allocator, lit_b);
                    k += 2;
                },
                else => {
                    if (c == '\n' and !self.multiline) {
                        br_exact = false;
                        break;
                    }
                    const seq_len = utf8SeqLenAt(br, k, br.len);
                    try prefix_buf.appendSlice(self.allocator, br[k .. k + seq_len]);
                    k += seq_len;
                },
            }
        }
        if (!br_exact or k != br.len) all_exact = false;
        if (prefix_buf.items.len < 2) {
            for (prefixes.items) |s| self.allocator.free(s);
            prefixes.deinit(self.allocator);
            return;
        }
        const duped = try self.allocator.dupe(u8, prefix_buf.items);
        errdefer self.allocator.free(duped);
        try prefixes.append(self.allocator, duped);
    }

    const owned_slices = try prefixes.toOwnedSlice(self.allocator);
    if (Multi.init(self.allocator, owned_slices, find_opts)) |m| {
        self.alt_literal_slices = owned_slices;
        self.alt_prefilter = m;
        self.alt_is_prefix = true;
        var max_br_len: usize = 0;
        for (owned_slices) |s| {
            if (s.len > max_br_len) max_br_len = s.len;
        }
        const max_alt_exact = if (self.ignore_case and self.unicode_case) max_br_len *| 3 else max_br_len;
        self.alt_is_exact = all_exact and (!self.multiline or max_alt_exact <= self.max_multiline_window);

        // When >= 4 alternation branches share a long common prefix (e.g., `ALT_TOKEN_00|...|ALT_TOKEN_31`),
        // attach a single-literal `PackedPair` Finder on the LCP so rare-hit scans run at 23 GB/s instead of Teddy/AC.
        if (owned_slices.len >= 4 and (!self.ignore_case or !self.unicode_case)) {
            var lcp_len = owned_slices[0].len;
            for (owned_slices[1..]) |s| {
                const lim = @min(lcp_len, s.len);
                var k: usize = 0;
                while (k < lim) : (k += 1) {
                    const a = if (self.ignore_case) std.ascii.toLower(owned_slices[0][k]) else owned_slices[0][k];
                    const b = if (self.ignore_case) std.ascii.toLower(s[k]) else s[k];
                    if (a != b) break;
                }
                lcp_len = k;
                if (lcp_len < 3) break;
            }
            // Trim trailing UTF-8 continuation bytes so LCP ends on a valid codepoint boundary.
            while (lcp_len > 0 and (owned_slices[0][lcp_len - 1] & 0xC0) == 0x80) : (lcp_len -= 1) {}
            if (lcp_len >= 3) {
                if (self.allocator.dupe(u8, owned_slices[0][0..lcp_len])) |lcp_owned| {
                    if (Finder.init(lcp_owned, find_opts)) |lcp_f| {
                        self.alt_lcp_bytes = lcp_owned;
                        self.alt_lcp_finder = lcp_f;
                        self.alt_max_branch_len = max_br_len;
                    } else |_| {
                        self.allocator.free(lcp_owned);
                    }
                } else |_| {}
            }
        }
        if (self.alt_lcp_finder == null and (!self.ignore_case or !self.unicode_case)) {
            self.alt_small_prefilter = AltSmallPrefilter.tryInit(owned_slices, self.ignore_case);
        }
    } else |_| {
        for (owned_slices) |s| self.allocator.free(s);
        self.allocator.free(owned_slices);
    }
}

/// Extracts branch prefix literals from a leading alternation group `(?:b1|b2|...|bk)...`
/// (up to 32 branches, non-empty required literal prefix per branch, no top-level `|` outside the group,
/// and optional fixed literal suffix immediately after `)` appended to exact branches).
/// Populates `alt_prefilter` (`Multi` -> AVX2 Teddy) with `alt_is_exact = false` and `alt_is_prefix = true`.
pub fn tryExtractLeadingAltPrefixes(self: anytype, pattern: []const u8, find_opts: matcher.FindOptions) !void {
    if (self.saw_extended) return;
    if (inst_mod.hasTopLevelAlt(pattern)) return;

    var start_idx: usize = 0;
    // Allow optional leading standalone inline flags `(?i)` / `(?m)` / `(?s)` / `(?U)` / `(?u)` (without `-` or `x`)
    if (pattern.len >= 4 and pattern[0] == '(' and pattern[1] == '?') {
        var j: usize = 2;
        var only_flags = false;
        var has_neg = false;
        while (j < pattern.len and (pattern[j] == 'i' or pattern[j] == 'm' or pattern[j] == 's' or pattern[j] == 'U' or pattern[j] == 'u' or pattern[j] == 'x' or pattern[j] == '-')) : (j += 1) {
            only_flags = true;
            if (pattern[j] == 'x') return;
            if (pattern[j] == '-') has_neg = true;
        }
        if (j < pattern.len and pattern[j] == ')' and only_flags and !has_neg) {
            start_idx = j + 1;
        }
    }

    if (start_idx + 3 >= pattern.len or pattern[start_idx] != '(') return;

    // Locate the matching ')' for the opening '(' at `start_idx`
    var close_idx: ?usize = null;
    {
        var depth: usize = 0;
        var in_class = false;
        var j: usize = start_idx;
        while (j < pattern.len) : (j += 1) {
            const ch = pattern[j];
            if (ch == '\\' and j + 1 < pattern.len) {
                if (pattern[j + 1] == 'Q') {
                    j += 2;
                    while (j + 1 < pattern.len and !(pattern[j] == '\\' and pattern[j + 1] == 'E')) : (j += 1) {}
                    if (j + 1 < pattern.len) j += 1;
                    continue;
                }
                j += 1;
                continue;
            }
            if (in_class) {
                if (ch == '[' and j + 1 < pattern.len and pattern[j + 1] == ':') {
                    if (std.mem.findPos(u8, pattern, j + 2, ":]")) |end_posix| {
                        j = end_posix + 1;
                        continue;
                    }
                }
                if (ch == ']') in_class = false;
                continue;
            }
            if (ch == '[') {
                in_class = true;
                if (inst_mod.isClassNegationAt(pattern, j + 1, true)) j += 1;
                if (j + 1 < pattern.len and pattern[j + 1] == ']') j += 1;
            } else if (ch == '(') {
                depth += 1;
            } else if (ch == ')') {
                depth -= 1;
                if (depth == 0) {
                    close_idx = j;
                    break;
                }
            }
        }
    }
    const c_idx = close_idx orelse return;
    if (c_idx <= start_idx + 1) return;

    const group_slice = pattern[start_idx .. c_idx + 1];
    const inner: []const u8 = if (std.mem.startsWith(u8, group_slice, "(?:"))
        group_slice[3 .. group_slice.len - 1]
    else if (std.mem.startsWith(u8, group_slice, "(?P<")) blk: {
        const gt = std.mem.findScalarPos(u8, group_slice, 4, '>') orelse return;
        break :blk group_slice[gt + 1 .. group_slice.len - 1];
    } else if (std.mem.startsWith(u8, group_slice, "(?<")) blk: {
        const gt = std.mem.findScalarPos(u8, group_slice, 3, '>') orelse return;
        break :blk group_slice[gt + 1 .. group_slice.len - 1];
    } else if (group_slice[1] != '?')
        group_slice[1 .. group_slice.len - 1]
    else
        return;

    // Check quantifier immediately after closing ')'
    const after = c_idx + 1;
    var allow_suffix = true;
    if (after < pattern.len) {
        switch (pattern[after]) {
            '*', '?' => return, // Leading group is optional
            '+' => allow_suffix = false,
            '{' => {
                var j = after + 1;
                var min_val: usize = 0;
                var has_digit = false;
                while (j < pattern.len and std.ascii.isDigit(pattern[j])) : (j += 1) {
                    has_digit = true;
                    min_val = min_val *| 10 +| (pattern[j] - '0');
                }
                if (!has_digit or min_val == 0) return; // Leading group is optional
                allow_suffix = false;
            },
            else => {},
        }
    } else {
        allow_suffix = false;
    }

    // Split `inner` on top-level `|` (up to 32 branches)
    const max_leading_branches: usize = 32;
    var branches = std.ArrayList([]const u8).empty;
    defer branches.deinit(self.allocator);
    {
        var branch_start: usize = 0;
        var depth: usize = 0;
        var in_class = false;
        var i: usize = 0;
        while (i < inner.len) : (i += 1) {
            const ch = inner[i];
            if (ch == '\\' and i + 1 < inner.len) {
                if (inner[i + 1] == 'Q') {
                    i += 2;
                    while (i + 1 < inner.len and !(inner[i] == '\\' and inner[i + 1] == 'E')) : (i += 1) {}
                    if (i + 1 < inner.len) i += 1;
                    continue;
                }
                i += 1;
                continue;
            }
            if (in_class) {
                if (ch == '[' and i + 1 < inner.len and inner[i + 1] == ':') {
                    if (std.mem.findPos(u8, inner, i + 2, ":]")) |end_posix| {
                        i = end_posix + 1;
                        continue;
                    }
                }
                if (ch == ']') in_class = false;
                continue;
            }
            if (ch == '[') {
                in_class = true;
                if (inst_mod.isClassNegationAt(inner, i + 1, true)) i += 1;
                if (i + 1 < inner.len and inner[i + 1] == ']') i += 1;
            } else if (ch == '(') {
                depth += 1;
            } else if (ch == ')') {
                if (depth > 0) depth -= 1;
            } else if (ch == '|' and depth == 0) {
                if (branches.items.len + 1 >= max_leading_branches) return;
                try branches.append(self.allocator, inner[branch_start..i]);
                branch_start = i + 1;
            }
        }
        try branches.append(self.allocator, inner[branch_start..]);
    }
    if (branches.items.len < 2 or branches.items.len > max_leading_branches) return;

    // Extract optional fixed literal suffix immediately after ')' (e.g. `_` in `(?:err|warn)_[a-z]+`)
    var suffix_buf = std.ArrayList(u8).empty;
    defer suffix_buf.deinit(self.allocator);
    if (allow_suffix and after < pattern.len) {
        const tail = pattern[after..];
        var t: usize = 0;
        while (t < tail.len) {
            const c = tail[t];
            switch (c) {
                '.', '^', '$', '[', '(', ')', '|' => break,
                '*', '?' => {
                    popLastUtf8Codepoint(&suffix_buf);
                    break;
                },
                '{' => {
                    var j = t + 1;
                    var min_val: usize = 0;
                    var has_digit = false;
                    while (j < tail.len and std.ascii.isDigit(tail[j])) : (j += 1) {
                        has_digit = true;
                        min_val = min_val *| 10 +| (tail[j] - '0');
                    }
                    if (!has_digit or min_val == 0) {
                        popLastUtf8Codepoint(&suffix_buf);
                    }
                    break;
                },
                '+' => break,
                '\\' => {
                    if (t + 1 >= tail.len) break;
                    const next_c = tail[t + 1];
                    if (next_c >= 0x80) {
                        const seq_len = utf8SeqLenAt(tail, t + 1, tail.len);
                        try suffix_buf.appendSlice(self.allocator, tail[t + 1 .. t + 1 + seq_len]);
                        t += 1 + seq_len;
                        continue;
                    }
                    if (next_c == 'p' or next_c == 'P' or next_c == 'A' or next_c == 'z' or next_c == 'Z' or
                        next_c == 'x' or next_c == 'u' or next_c == 'Q' or
                        next_c == 'd' or next_c == 'D' or next_c == 'w' or next_c == 'W' or
                        next_c == 's' or next_c == 'S' or next_c == 'b' or next_c == 'B' or next_c == '0')
                    {
                        break;
                    }
                    const lit_b: u8 = switch (next_c) {
                        'a' => 0x07,
                        'f' => 0x0C,
                        'v' => 0x0B,
                        'n' => if (!self.multiline) break else '\n',
                        'r' => '\r',
                        't' => '\t',
                        else => next_c,
                    };
                    try suffix_buf.append(self.allocator, lit_b);
                    t += 2;
                },
                else => {
                    if (c == '\n' and !self.multiline) break;
                    const seq_len = utf8SeqLenAt(tail, t, tail.len);
                    try suffix_buf.appendSlice(self.allocator, tail[t .. t + seq_len]);
                    t += seq_len;
                },
            }
        }
    }

    var prefixes = std.ArrayList([]const u8).empty;
    errdefer {
        for (prefixes.items) |s| self.allocator.free(s);
        prefixes.deinit(self.allocator);
    }

    var prefix_buf = std.ArrayList(u8).empty;
    defer prefix_buf.deinit(self.allocator);

    for (branches.items) |br| {
        prefix_buf.clearRetainingCapacity();
        var k: usize = 0;
        var br_exact = true;
        while (k < br.len) {
            const c = br[k];
            switch (c) {
                '.', '^', '$', '[', '(', ')' => {
                    br_exact = false;
                    break;
                },
                '*', '?', '{' => {
                    popLastUtf8Codepoint(&prefix_buf);
                    br_exact = false;
                    break;
                },
                '+' => {
                    br_exact = false;
                    break;
                },
                '\\' => {
                    if (k + 1 >= br.len) {
                        br_exact = false;
                        break;
                    }
                    const next_c = br[k + 1];
                    if (next_c >= 0x80) {
                        const seq_len = utf8SeqLenAt(br, k + 1, br.len);
                        try prefix_buf.appendSlice(self.allocator, br[k + 1 .. k + 1 + seq_len]);
                        k += 1 + seq_len;
                        continue;
                    }
                    if (next_c == 'p' or next_c == 'P' or next_c == 'A' or next_c == 'z' or next_c == 'Z' or
                        next_c == 'x' or next_c == 'u' or next_c == 'Q' or
                        next_c == 'd' or next_c == 'D' or next_c == 'w' or next_c == 'W' or
                        next_c == 's' or next_c == 'S' or next_c == 'b' or next_c == 'B' or next_c == '0')
                    {
                        br_exact = false;
                        break;
                    }
                    const lit_b: u8 = switch (next_c) {
                        'a' => 0x07,
                        'f' => 0x0C,
                        'v' => 0x0B,
                        'n' => if (!self.multiline) {
                            br_exact = false;
                            break;
                        } else '\n',
                        'r' => '\r',
                        't' => '\t',
                        else => next_c,
                    };
                    try prefix_buf.append(self.allocator, lit_b);
                    k += 2;
                },
                else => {
                    if (c == '\n' and !self.multiline) {
                        br_exact = false;
                        break;
                    }
                    const seq_len = utf8SeqLenAt(br, k, br.len);
                    try prefix_buf.appendSlice(self.allocator, br[k .. k + seq_len]);
                    k += seq_len;
                },
            }
        }
        if (prefix_buf.items.len == 0) {
            for (prefixes.items) |s| self.allocator.free(s);
            prefixes.deinit(self.allocator);
            return;
        }
        if (br_exact and k == br.len and suffix_buf.items.len > 0) {
            try prefix_buf.appendSlice(self.allocator, suffix_buf.items);
        }
        if (prefix_buf.items.len < 2) {
            for (prefixes.items) |s| self.allocator.free(s);
            prefixes.deinit(self.allocator);
            return;
        }
        const duped = try self.allocator.dupe(u8, prefix_buf.items);
        errdefer self.allocator.free(duped);
        try prefixes.append(self.allocator, duped);
    }

    const owned_slices = try prefixes.toOwnedSlice(self.allocator);
    if (Multi.init(self.allocator, owned_slices, find_opts)) |m| {
        self.alt_literal_slices = owned_slices;
        self.alt_prefilter = m;
        self.alt_is_exact = false;
        self.alt_is_prefix = true;
        if (!self.ignore_case or !self.unicode_case) {
            self.alt_small_prefilter = AltSmallPrefilter.tryInit(owned_slices, self.ignore_case);
        }
    } else |_| {
        for (owned_slices) |s| self.allocator.free(s);
        self.allocator.free(owned_slices);
    }
}

pub const SetLitKind = enum(u2) {
    exact = 0,
    prefix = 1,
    interior = 2,
};

pub const SetExtractItem = struct {
    bytes: []u8,
    pat_id: u32,
    kind: SetLitKind,
    min_before: u32 = 0,
};

pub const SetExtractResult = struct {
    items: []SetExtractItem,

    pub fn deinit(self: *SetExtractResult, allocator: std.mem.Allocator) void {
        for (self.items) |it| allocator.free(it.bytes);
        allocator.free(self.items);
        self.* = undefined;
    }
};

/// Extracts conservative required literals across every pattern in a `RegexSet` (up to `max_total_literals`).
/// Supports leading standalone inline flags (`(?i)`, `(?m)`, `(?s)`, `(?u)`, `(?U)`), top-level `|` (including
/// outer `(...)` / `(?:...)` wrappers), leading zero-width anchors (`^`, `\A`, `\b`, `\B`), longest interior/trailing
/// literal with conservative `min_before`, and leading alternation groups `(?:b1|b2|...)`.
/// Returns `null` if any pattern has no extractable required literal or exceeds literal caps (routing the set to DFA).
pub fn extractSetLiterals(
    allocator: std.mem.Allocator,
    patterns: []const []const u8,
    multiline: bool,
    max_total_literals: usize,
) !?SetExtractResult {
    if (patterns.len == 0 or max_total_literals == 0) return null;

    var items = std.ArrayList(SetExtractItem).empty;
    errdefer {
        for (items.items) |it| allocator.free(it.bytes);
        items.deinit(allocator);
    }

    for (patterns, 0..) |raw_pat, idx| {
        if (!try extractSetPatternLiterals(allocator, raw_pat, @intCast(idx), multiline, max_total_literals, &items)) {
            for (items.items) |it| allocator.free(it.bytes);
            items.deinit(allocator);
            return null;
        }
    }

    if (items.items.len == 0) {
        items.deinit(allocator);
        return null;
    }

    return .{
        .items = try items.toOwnedSlice(allocator),
    };
}

fn stripLeadingSetFlags(pattern: []const u8, had_flags: *bool) ?[]const u8 {
    var s = pattern;
    while (s.len >= 4 and s[0] == '(' and s[1] == '?') {
        var j: usize = 2;
        var only_flags = false;
        while (j < s.len and (s[j] == 'i' or s[j] == 'm' or s[j] == 's' or s[j] == 'U' or s[j] == 'u' or s[j] == 'x' or s[j] == '-')) : (j += 1) {
            only_flags = true;
            if (s[j] == 'x' or s[j] == '-') return null;
        }
        if (only_flags and j < s.len and s[j] == ')') {
            had_flags.* = true;
            s = s[j + 1 ..];
            continue;
        }
        break;
    }
    return s;
}

fn unwrapOuterGroup(pattern: []const u8, unwrapped: *bool) []const u8 {
    var inner = pattern;
    while (inner.len >= 3 and inner[0] == '(' and inner[inner.len - 1] == ')') {
        var depth: usize = 0;
        var in_class = false;
        var j: usize = 0;
        var wraps_entire = true;
        while (j < inner.len) : (j += 1) {
            const ch = inner[j];
            if (ch == '\\' and j + 1 < inner.len) {
                if (inner[j + 1] == 'Q') {
                    j += 2;
                    while (j + 1 < inner.len and !(inner[j] == '\\' and inner[j + 1] == 'E')) : (j += 1) {}
                    if (j + 1 < inner.len) j += 1;
                    continue;
                }
                j += 1;
                continue;
            }
            if (in_class) {
                if (ch == '[' and j + 1 < inner.len and inner[j + 1] == ':') {
                    if (std.mem.findPos(u8, inner, j + 2, ":]")) |end_posix| {
                        j = end_posix + 1;
                        continue;
                    }
                }
                if (ch == ']') in_class = false;
                continue;
            }
            if (ch == '[') {
                in_class = true;
                if (inst_mod.isClassNegationAt(inner, j + 1, true)) j += 1;
                if (j + 1 < inner.len and inner[j + 1] == ']') j += 1;
            } else if (ch == '(') {
                depth += 1;
            } else if (ch == ')') {
                depth -= 1;
                if (depth == 0 and j + 1 < inner.len) {
                    wraps_entire = false;
                    break;
                }
            }
        }
        if (!wraps_entire or depth != 0) break;

        if (std.mem.startsWith(u8, inner, "(?:")) {
            inner = inner[3 .. inner.len - 1];
            unwrapped.* = true;
        } else if (std.mem.startsWith(u8, inner, "(?P<")) {
            const gt = std.mem.findScalarPos(u8, inner, 4, '>') orelse break;
            inner = inner[gt + 1 .. inner.len - 1];
            unwrapped.* = true;
        } else if (std.mem.startsWith(u8, inner, "(?<")) {
            const gt = std.mem.findScalarPos(u8, inner, 3, '>') orelse break;
            inner = inner[gt + 1 .. inner.len - 1];
            unwrapped.* = true;
        } else if (inner[1] != '?') {
            inner = inner[1 .. inner.len - 1];
            unwrapped.* = true;
        } else {
            break;
        }
    }
    return inner;
}

fn splitTopLevelBranches(
    allocator: std.mem.Allocator,
    pattern: []const u8,
    max_branches: usize,
    out: *std.ArrayList([]const u8),
) !bool {
    var branch_start: usize = 0;
    var depth: usize = 0;
    var in_class = false;
    var i: usize = 0;
    while (i < pattern.len) : (i += 1) {
        const ch = pattern[i];
        if (ch == '\\' and i + 1 < pattern.len) {
            if (pattern[i + 1] == 'Q') {
                i += 2;
                while (i + 1 < pattern.len and !(pattern[i] == '\\' and pattern[i + 1] == 'E')) : (i += 1) {}
                if (i + 1 < pattern.len) i += 1;
                continue;
            }
            i += 1;
            continue;
        }
        if (in_class) {
            if (ch == '[' and i + 1 < pattern.len and pattern[i + 1] == ':') {
                if (std.mem.findPos(u8, pattern, i + 2, ":]")) |end_posix| {
                    i = end_posix + 1;
                    continue;
                }
            }
            if (ch == ']') in_class = false;
            continue;
        }
        if (ch == '[') {
            in_class = true;
            if (inst_mod.isClassNegationAt(pattern, i + 1, true)) i += 1;
            if (i + 1 < pattern.len and pattern[i + 1] == ']') i += 1;
        } else if (ch == '(') {
            depth += 1;
        } else if (ch == ')') {
            if (depth > 0) depth -= 1;
        } else if (ch == '|' and depth == 0) {
            if (out.items.len + 1 >= max_branches) return false;
            try out.append(allocator, pattern[branch_start..i]);
            branch_start = i + 1;
        }
    }
    try out.append(allocator, pattern[branch_start..]);
    return true;
}

fn extractSetPatternLiterals(
    allocator: std.mem.Allocator,
    raw_pat: []const u8,
    pat_id: u32,
    multiline: bool,
    max_total_literals: usize,
    out_items: *std.ArrayList(SetExtractItem),
) !bool {
    var had_flags = false;
    const stripped = stripLeadingSetFlags(raw_pat, &had_flags) orelse return false;
    if (stripped.len == 0) return false;

    var unwrapped = false;
    const inner = unwrapOuterGroup(stripped, &unwrapped);
    if (inner.len == 0) return false;

    const max_pat_branches: usize = 16;
    var branches = std.ArrayList([]const u8).empty;
    defer branches.deinit(allocator);
    if (!try splitTopLevelBranches(allocator, inner, max_pat_branches, &branches)) return false;

    if (branches.items.len >= 2) {
        if (out_items.items.len + branches.items.len > max_total_literals) return false;
        for (branches.items) |br| {
            var br_flags = had_flags;
            const br_s = stripLeadingSetFlags(br, &br_flags) orelse return false;
            var br_unw = false;
            const br_in = unwrapOuterGroup(br_s, &br_unw);
            if (br_in.len == 0 or inst_mod.hasTopLevelAlt(br_in)) return false;
            if (!try extractSetSpineLiterals(allocator, br_in, pat_id, multiline, br_flags, max_total_literals, out_items)) {
                return false;
            }
        }
        return true;
    }

    return extractSetSpineLiterals(allocator, inner, pat_id, multiline, had_flags, max_total_literals, out_items);
}

fn extractSetSpineLiterals(
    allocator: std.mem.Allocator,
    pattern: []const u8,
    pat_id: u32,
    multiline: bool,
    had_inline_flags: bool,
    max_total_literals: usize,
    out_items: *std.ArrayList(SetExtractItem),
) !bool {
    var first_lit = std.ArrayList(u8).empty;
    defer first_lit.deinit(allocator);
    var best_lit = std.ArrayList(u8).empty;
    defer best_lit.deinit(allocator);
    var curr_lit = std.ArrayList(u8).empty;
    defer curr_lit.deinit(allocator);

    var depth: usize = 0;
    var prefix_active = true;
    var exact_only = !had_inline_flags;
    var min_len_so_far: usize = 0;
    var last_atom_min_bytes: usize = 0;
    var curr_min_before: usize = 0;
    var best_min_before: usize = 0;

    var i: usize = 0;
    while (i < pattern.len) {
        const c = pattern[i];
        switch (c) {
            '(' => {
                if (i + 2 < pattern.len and pattern[i + 1] == '?') {
                    if (i + 3 < pattern.len and pattern[i + 2] == 'P' and pattern[i + 3] == '<') {
                        if (depth == 0 and curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        depth += 1;
                        prefix_active = false;
                        exact_only = false;
                        last_atom_min_bytes = 0;
                        if (std.mem.findScalarPos(u8, pattern, i + 4, '>')) |gt| {
                            i = gt + 1;
                            continue;
                        }
                        return false;
                    }
                    if (pattern[i + 2] == '<') {
                        if (depth == 0 and curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        depth += 1;
                        prefix_active = false;
                        exact_only = false;
                        last_atom_min_bytes = 0;
                        if (std.mem.findScalarPos(u8, pattern, i + 3, '>')) |gt| {
                            i = gt + 1;
                            continue;
                        }
                        return false;
                    }
                    var j = i + 2;
                    var only_flags = false;
                    while (j < pattern.len and (pattern[j] == 'i' or pattern[j] == 'm' or pattern[j] == 's' or pattern[j] == 'U' or pattern[j] == 'u' or pattern[j] == 'x' or pattern[j] == '-')) : (j += 1) {
                        only_flags = true;
                        if (pattern[j] == 'x' or pattern[j] == '-') return false;
                    }
                    if (only_flags and j < pattern.len and pattern[j] == ')') {
                        // Standalone inline flag mid-pattern
                        exact_only = false;
                        if (depth == 0 and curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        if (first_lit.items.len > 0 or min_len_so_far > 0) prefix_active = false;
                        last_atom_min_bytes = 0;
                        i = j + 1;
                        continue;
                    }
                    if (only_flags and j < pattern.len and pattern[j] == ':') {
                        if (depth == 0 and curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        depth += 1;
                        prefix_active = false;
                        exact_only = false;
                        last_atom_min_bytes = 0;
                        i = j + 1;
                        continue;
                    }
                }
                if (depth == 0 and curr_lit.items.len > best_lit.items.len) {
                    best_lit.clearRetainingCapacity();
                    try best_lit.appendSlice(allocator, curr_lit.items);
                    best_min_before = curr_min_before;
                }
                curr_lit.clearRetainingCapacity();
                depth += 1;
                prefix_active = false;
                exact_only = false;
                last_atom_min_bytes = 0;
                i += 1;
            },
            ')' => {
                if (depth > 0) depth -= 1;
                last_atom_min_bytes = 0;
                i += 1;
            },
            '|' => {
                if (depth == 0) return false;
                i += 1;
            },
            '*', '?' => {
                if (depth == 0) {
                    popLastUtf8Codepoint(&curr_lit);
                    if (prefix_active) popLastUtf8Codepoint(&first_lit);
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(allocator, curr_lit.items);
                        best_min_before = curr_min_before;
                    }
                    curr_lit.clearRetainingCapacity();
                    min_len_so_far -|= last_atom_min_bytes;
                    last_atom_min_bytes = 0;
                    prefix_active = false;
                    exact_only = false;
                }
                i += 1;
                if (i < pattern.len and pattern[i] == '?') i += 1;
            },
            '{' => {
                var j = i + 1;
                var min_val: usize = 0;
                var has_digit = false;
                while (j < pattern.len and std.ascii.isDigit(pattern[j])) : (j += 1) {
                    has_digit = true;
                    min_val = min_val *| 10 +| (pattern[j] - '0');
                }
                var valid_brace = false;
                if (has_digit and j < pattern.len) {
                    if (pattern[j] == '}') {
                        valid_brace = true;
                    } else if (pattern[j] == ',') {
                        j += 1;
                        while (j < pattern.len and std.ascii.isDigit(pattern[j])) : (j += 1) {}
                        if (j < pattern.len and pattern[j] == '}') valid_brace = true;
                    }
                }
                if (depth == 0) {
                    if (!valid_brace or min_val == 0) {
                        popLastUtf8Codepoint(&curr_lit);
                        if (prefix_active) popLastUtf8Codepoint(&first_lit);
                        min_len_so_far -|= last_atom_min_bytes;
                    } else if (min_val > 1) {
                        min_len_so_far +|= (min_val - 1) *| last_atom_min_bytes;
                    }
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(allocator, curr_lit.items);
                        best_min_before = curr_min_before;
                    }
                    curr_lit.clearRetainingCapacity();
                    last_atom_min_bytes = 0;
                    prefix_active = false;
                    exact_only = false;
                }
                if (valid_brace) {
                    i = j + 1;
                } else {
                    while (i < pattern.len and pattern[i] != '}') i += 1;
                    if (i < pattern.len) i += 1;
                }
                if (i < pattern.len and pattern[i] == '?') i += 1;
            },
            '+' => {
                if (depth == 0) {
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(allocator, curr_lit.items);
                        best_min_before = curr_min_before;
                    }
                    curr_lit.clearRetainingCapacity();
                    last_atom_min_bytes = 0;
                    prefix_active = false;
                    exact_only = false;
                }
                i += 1;
                if (i < pattern.len and pattern[i] == '?') i += 1;
            },
            '^' => {
                if (depth == 0) {
                    exact_only = false;
                    if (curr_lit.items.len > 0 or first_lit.items.len > 0 or min_len_so_far > 0) {
                        if (curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        prefix_active = false;
                    }
                    last_atom_min_bytes = 0;
                }
                i += 1;
            },
            '$' => {
                if (depth == 0) {
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(allocator, curr_lit.items);
                        best_min_before = curr_min_before;
                    }
                    curr_lit.clearRetainingCapacity();
                    prefix_active = false;
                    exact_only = false;
                    last_atom_min_bytes = 0;
                }
                i += 1;
            },
            '.' => {
                if (depth == 0) {
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(allocator, curr_lit.items);
                        best_min_before = curr_min_before;
                    }
                    curr_lit.clearRetainingCapacity();
                    prefix_active = false;
                    exact_only = false;
                    last_atom_min_bytes = 1;
                    min_len_so_far +|= 1;
                }
                i += 1;
            },
            '[' => {
                if (depth == 0) {
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(allocator, curr_lit.items);
                        best_min_before = curr_min_before;
                    }
                    curr_lit.clearRetainingCapacity();
                    prefix_active = false;
                    exact_only = false;
                }
                i += 1;
                if (inst_mod.isClassNegationAt(pattern, i, true)) i += 1;
                if (i < pattern.len and pattern[i] == ']') i += 1;
                while (i < pattern.len and pattern[i] != ']') {
                    if (pattern[i] == '[' and i + 1 < pattern.len and pattern[i + 1] == ':') {
                        if (std.mem.findPos(u8, pattern, i + 2, ":]")) |end_posix| {
                            i = end_posix + 2;
                            continue;
                        }
                    }
                    if (pattern[i] == '\\' and i + 1 < pattern.len) {
                        const esc = pattern[i + 1];
                        if (esc == 'Q') {
                            i += 2;
                            if (std.mem.findPos(u8, pattern, i, "\\E")) |e_pos| {
                                i = e_pos + 2;
                            } else {
                                i = pattern.len;
                            }
                            continue;
                        }
                        if (esc == 'x' or esc == 'u') {
                            i += 2;
                            if (i < pattern.len and pattern[i] == '{') {
                                while (i < pattern.len and pattern[i] != '}') i += 1;
                                if (i < pattern.len) i += 1;
                            } else {
                                i = @min(pattern.len, i + (if (esc == 'x') @as(usize, 2) else @as(usize, 4)));
                            }
                            continue;
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if (i < pattern.len) i += 1;
                if (depth == 0) {
                    last_atom_min_bytes = 1;
                    min_len_so_far +|= 1;
                }
            },
            '\\' => {
                if (i + 1 >= pattern.len) break;
                const next_c = pattern[i + 1];
                if (next_c == 'Q') {
                    if (depth == 0) {
                        if (curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        prefix_active = false;
                        exact_only = false;
                        last_atom_min_bytes = 0;
                    }
                    i += 2;
                    if (std.mem.findPos(u8, pattern, i, "\\E")) |e_pos| {
                        i = e_pos + 2;
                    } else {
                        i = pattern.len;
                    }
                    continue;
                }
                if (next_c == 'x' or next_c == 'u') {
                    if (depth == 0) {
                        if (curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        prefix_active = false;
                        exact_only = false;
                        last_atom_min_bytes = 1;
                        min_len_so_far +|= 1;
                    }
                    i += 2;
                    if (i < pattern.len and pattern[i] == '{') {
                        while (i < pattern.len and pattern[i] != '}') i += 1;
                        if (i < pattern.len) i += 1;
                    } else {
                        i = @min(pattern.len, i + (if (next_c == 'x') @as(usize, 2) else @as(usize, 4)));
                    }
                    continue;
                }
                if (next_c == 'p' or next_c == 'P') {
                    if (depth == 0) {
                        if (curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        prefix_active = false;
                        exact_only = false;
                        last_atom_min_bytes = 1;
                        min_len_so_far +|= 1;
                    }
                    i += 2;
                    if (i < pattern.len and pattern[i] == '{') {
                        while (i < pattern.len and pattern[i] != '}') i += 1;
                        if (i < pattern.len) i += 1;
                    } else if (i < pattern.len) {
                        i += 1;
                    }
                    continue;
                }
                if (next_c == 'A' or next_c == 'b' or next_c == 'B') {
                    if (depth == 0) {
                        exact_only = false;
                        if (curr_lit.items.len > 0 or first_lit.items.len > 0 or min_len_so_far > 0) {
                            if (curr_lit.items.len > best_lit.items.len) {
                                best_lit.clearRetainingCapacity();
                                try best_lit.appendSlice(allocator, curr_lit.items);
                                best_min_before = curr_min_before;
                            }
                            curr_lit.clearRetainingCapacity();
                            prefix_active = false;
                        }
                        last_atom_min_bytes = 0;
                    }
                    i += 2;
                    continue;
                }
                if (next_c == 'z' or next_c == 'Z' or next_c == '0') {
                    if (depth == 0) {
                        if (curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        prefix_active = false;
                        exact_only = false;
                        last_atom_min_bytes = 0;
                    }
                    i += 2;
                    continue;
                }
                if (next_c == 'd' or next_c == 'D' or next_c == 'w' or next_c == 'W' or next_c == 's' or next_c == 'S') {
                    if (depth == 0) {
                        if (curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        prefix_active = false;
                        exact_only = false;
                        last_atom_min_bytes = 1;
                        min_len_so_far +|= 1;
                    }
                    i += 2;
                    continue;
                }
                if (next_c >= 0x80) {
                    const seq_len = utf8SeqLenAt(pattern, i + 1, pattern.len);
                    if (depth == 0) {
                        if (curr_lit.items.len == 0) curr_min_before = min_len_so_far;
                        try curr_lit.appendSlice(allocator, pattern[i + 1 .. i + 1 + seq_len]);
                        if (prefix_active) try first_lit.appendSlice(allocator, pattern[i + 1 .. i + 1 + seq_len]);
                        last_atom_min_bytes = 1;
                        min_len_so_far +|= 1;
                    }
                    i += 1 + seq_len;
                    continue;
                }
                const decoded: ?u8 = switch (next_c) {
                    'a' => 0x07,
                    'f' => 0x0C,
                    'v' => 0x0B,
                    'n' => if (multiline) '\n' else null,
                    'r' => '\r',
                    't' => '\t',
                    else => next_c,
                };
                if (decoded) |lit_b| {
                    if (depth == 0) {
                        if (curr_lit.items.len == 0) curr_min_before = min_len_so_far;
                        try curr_lit.append(allocator, lit_b);
                        if (prefix_active) try first_lit.append(allocator, lit_b);
                        last_atom_min_bytes = 1;
                        min_len_so_far +|= 1;
                    }
                } else {
                    if (depth == 0) {
                        if (curr_lit.items.len > best_lit.items.len) {
                            best_lit.clearRetainingCapacity();
                            try best_lit.appendSlice(allocator, curr_lit.items);
                            best_min_before = curr_min_before;
                        }
                        curr_lit.clearRetainingCapacity();
                        prefix_active = false;
                        exact_only = false;
                        last_atom_min_bytes = 0;
                    }
                }
                i += 2;
            },
            else => {
                if (depth == 0 and (c != '\n' or multiline)) {
                    const seq_len = utf8SeqLenAt(pattern, i, pattern.len);
                    if (curr_lit.items.len == 0) curr_min_before = min_len_so_far;
                    try curr_lit.appendSlice(allocator, pattern[i .. i + seq_len]);
                    if (prefix_active) try first_lit.appendSlice(allocator, pattern[i .. i + seq_len]);
                    last_atom_min_bytes = 1;
                    min_len_so_far +|= 1;
                    i += seq_len;
                    continue;
                } else if (depth == 0) {
                    if (curr_lit.items.len > best_lit.items.len) {
                        best_lit.clearRetainingCapacity();
                        try best_lit.appendSlice(allocator, curr_lit.items);
                        best_min_before = curr_min_before;
                    }
                    curr_lit.clearRetainingCapacity();
                    prefix_active = false;
                    exact_only = false;
                    last_atom_min_bytes = 0;
                }
                i += 1;
            },
        }
    }

    if (curr_lit.items.len > best_lit.items.len) {
        best_lit.clearRetainingCapacity();
        try best_lit.appendSlice(allocator, curr_lit.items);
        best_min_before = curr_min_before;
    }

    // If no leading literal, try leading alternation group `(?:b1|b2|...)` when its branch prefixes
    // are at least as informative as `best_lit` (promoting e.g. `(?:FATAL|PANIC)_OOM_[0-9]+` to `.prefix`).
    if (first_lit.items.len == 0) {
        if (try tryExtractSetLeadingAltGroup(allocator, pattern, pat_id, multiline, best_lit.items.len, max_total_literals, out_items)) {
            return true;
        }
    }

    if (exact_only and first_lit.items.len > 0) {
        if (out_items.items.len >= max_total_literals) return false;
        const duped = try allocator.dupe(u8, first_lit.items);
        errdefer allocator.free(duped);
        try out_items.append(allocator, .{
            .bytes = duped,
            .pat_id = pat_id,
            .kind = .exact,
            .min_before = 0,
        });
        return true;
    }

    const pick_first = first_lit.items.len >= 3 or
        (first_lit.items.len >= 2 and first_lit.items.len >= best_lit.items.len) or
        (first_lit.items.len == 1 and best_lit.items.len <= 1);

    if (pick_first) {
        if (out_items.items.len >= max_total_literals) return false;
        const duped = try allocator.dupe(u8, first_lit.items);
        errdefer allocator.free(duped);
        try out_items.append(allocator, .{
            .bytes = duped,
            .pat_id = pat_id,
            .kind = .prefix,
            .min_before = 0,
        });
        return true;
    }

    if (best_lit.items.len >= 1) {
        if (out_items.items.len >= max_total_literals) return false;
        const duped = try allocator.dupe(u8, best_lit.items);
        errdefer allocator.free(duped);
        try out_items.append(allocator, .{
            .bytes = duped,
            .pat_id = pat_id,
            .kind = .interior,
            .min_before = @intCast(@min(best_min_before, std.math.maxInt(u32))),
        });
        return true;
    }

    return false;
}

fn tryExtractSetLeadingAltGroup(
    allocator: std.mem.Allocator,
    pattern: []const u8,
    pat_id: u32,
    multiline: bool,
    best_lit_len: usize,
    max_total_literals: usize,
    out_items: *std.ArrayList(SetExtractItem),
) !bool {
    var start_idx: usize = 0;
    // Allow leading zero-width anchors `^`, `\A`, `\b`, `\B` before the leading alt group
    while (start_idx < pattern.len) {
        if (pattern[start_idx] == '^') {
            start_idx += 1;
        } else if (pattern[start_idx] == '\\' and start_idx + 1 < pattern.len and
            (pattern[start_idx + 1] == 'A' or pattern[start_idx + 1] == 'b' or pattern[start_idx + 1] == 'B'))
        {
            start_idx += 2;
        } else {
            break;
        }
    }
    if (start_idx + 3 >= pattern.len or pattern[start_idx] != '(') return false;

    var close_idx: ?usize = null;
    {
        var depth: usize = 0;
        var in_class = false;
        var j: usize = start_idx;
        while (j < pattern.len) : (j += 1) {
            const ch = pattern[j];
            if (ch == '\\' and j + 1 < pattern.len) {
                if (pattern[j + 1] == 'Q') {
                    j += 2;
                    while (j + 1 < pattern.len and !(pattern[j] == '\\' and pattern[j + 1] == 'E')) : (j += 1) {}
                    if (j + 1 < pattern.len) j += 1;
                    continue;
                }
                j += 1;
                continue;
            }
            if (in_class) {
                if (ch == '[' and j + 1 < pattern.len and pattern[j + 1] == ':') {
                    if (std.mem.findPos(u8, pattern, j + 2, ":]")) |end_posix| {
                        j = end_posix + 1;
                        continue;
                    }
                }
                if (ch == ']') in_class = false;
                continue;
            }
            if (ch == '[') {
                in_class = true;
                if (inst_mod.isClassNegationAt(pattern, j + 1, true)) j += 1;
                if (j + 1 < pattern.len and pattern[j + 1] == ']') j += 1;
            } else if (ch == '(') {
                depth += 1;
            } else if (ch == ')') {
                depth -= 1;
                if (depth == 0) {
                    close_idx = j;
                    break;
                }
            }
        }
    }
    const c_idx = close_idx orelse return false;
    if (c_idx <= start_idx + 1) return false;

    const group_slice = pattern[start_idx .. c_idx + 1];
    const inner: []const u8 = if (std.mem.startsWith(u8, group_slice, "(?:"))
        group_slice[3 .. group_slice.len - 1]
    else if (std.mem.startsWith(u8, group_slice, "(?P<")) blk: {
        const gt = std.mem.findScalarPos(u8, group_slice, 4, '>') orelse return false;
        break :blk group_slice[gt + 1 .. group_slice.len - 1];
    } else if (std.mem.startsWith(u8, group_slice, "(?<")) blk: {
        const gt = std.mem.findScalarPos(u8, group_slice, 3, '>') orelse return false;
        break :blk group_slice[gt + 1 .. group_slice.len - 1];
    } else if (group_slice[1] != '?')
        group_slice[1 .. group_slice.len - 1]
    else
        return false;

    const after = c_idx + 1;
    var allow_suffix = true;
    if (after < pattern.len) {
        switch (pattern[after]) {
            '*', '?' => return false,
            '+' => allow_suffix = false,
            '{' => {
                var j = after + 1;
                var min_val: usize = 0;
                var has_digit = false;
                while (j < pattern.len and std.ascii.isDigit(pattern[j])) : (j += 1) {
                    has_digit = true;
                    min_val = min_val *| 10 +| (pattern[j] - '0');
                }
                if (!has_digit or min_val == 0) return false;
                allow_suffix = false;
            },
            else => {},
        }
    } else {
        allow_suffix = false;
    }

    const max_leading_branches: usize = 16;
    var branches = std.ArrayList([]const u8).empty;
    defer branches.deinit(allocator);
    if (!try splitTopLevelBranches(allocator, inner, max_leading_branches, &branches)) return false;
    if (branches.items.len < 2 or out_items.items.len + branches.items.len > max_total_literals) return false;

    var suffix_buf = std.ArrayList(u8).empty;
    defer suffix_buf.deinit(allocator);
    if (allow_suffix and after < pattern.len) {
        const tail = pattern[after..];
        var t: usize = 0;
        while (t < tail.len) {
            const ch = tail[t];
            switch (ch) {
                '.', '^', '$', '[', '(', ')', '|' => break,
                '*', '?' => {
                    popLastUtf8Codepoint(&suffix_buf);
                    break;
                },
                '{' => {
                    var j = t + 1;
                    var min_val: usize = 0;
                    var has_digit = false;
                    while (j < tail.len and std.ascii.isDigit(tail[j])) : (j += 1) {
                        has_digit = true;
                        min_val = min_val *| 10 +| (tail[j] - '0');
                    }
                    if (!has_digit or min_val == 0) popLastUtf8Codepoint(&suffix_buf);
                    break;
                },
                '+' => break,
                '\\' => {
                    if (t + 1 >= tail.len) break;
                    const nc = tail[t + 1];
                    if (nc >= 0x80) {
                        const seq_len = utf8SeqLenAt(tail, t + 1, tail.len);
                        try suffix_buf.appendSlice(allocator, tail[t + 1 .. t + 1 + seq_len]);
                        t += 1 + seq_len;
                        continue;
                    }
                    if (nc == 'p' or nc == 'P' or nc == 'A' or nc == 'z' or nc == 'Z' or
                        nc == 'x' or nc == 'u' or nc == 'Q' or
                        nc == 'd' or nc == 'D' or nc == 'w' or nc == 'W' or
                        nc == 's' or nc == 'S' or nc == 'b' or nc == 'B' or nc == '0')
                    {
                        break;
                    }
                    const lit_b: u8 = switch (nc) {
                        'a' => 0x07,
                        'f' => 0x0C,
                        'v' => 0x0B,
                        'n' => if (!multiline) break else '\n',
                        'r' => '\r',
                        't' => '\t',
                        else => nc,
                    };
                    try suffix_buf.append(allocator, lit_b);
                    t += 2;
                },
                else => {
                    if (ch == '\n' and !multiline) break;
                    const seq_len = utf8SeqLenAt(tail, t, tail.len);
                    try suffix_buf.appendSlice(allocator, tail[t .. t + seq_len]);
                    t += seq_len;
                },
            }
        }
    }

    var local = std.ArrayList([]u8).empty;
    errdefer {
        for (local.items) |s| allocator.free(s);
        local.deinit(allocator);
    }

    var prefix_buf = std.ArrayList(u8).empty;
    defer prefix_buf.deinit(allocator);

    for (branches.items) |br| {
        prefix_buf.clearRetainingCapacity();
        var k: usize = 0;
        var br_exact = true;
        while (k < br.len) {
            const ch = br[k];
            switch (ch) {
                '.', '^', '$', '[', '(', ')' => {
                    br_exact = false;
                    break;
                },
                '*', '?', '{' => {
                    popLastUtf8Codepoint(&prefix_buf);
                    br_exact = false;
                    break;
                },
                '+' => {
                    br_exact = false;
                    break;
                },
                '\\' => {
                    if (k + 1 >= br.len) {
                        br_exact = false;
                        break;
                    }
                    const nc = br[k + 1];
                    if (nc >= 0x80) {
                        const seq_len = utf8SeqLenAt(br, k + 1, br.len);
                        try prefix_buf.appendSlice(allocator, br[k + 1 .. k + 1 + seq_len]);
                        k += 1 + seq_len;
                        continue;
                    }
                    if (nc == 'p' or nc == 'P' or nc == 'A' or nc == 'z' or nc == 'Z' or
                        nc == 'x' or nc == 'u' or nc == 'Q' or
                        nc == 'd' or nc == 'D' or nc == 'w' or nc == 'W' or
                        nc == 's' or nc == 'S' or nc == 'b' or nc == 'B' or nc == '0')
                    {
                        br_exact = false;
                        break;
                    }
                    const lit_b: u8 = switch (nc) {
                        'a' => 0x07,
                        'f' => 0x0C,
                        'v' => 0x0B,
                        'n' => if (!multiline) {
                            br_exact = false;
                            break;
                        } else '\n',
                        'r' => '\r',
                        't' => '\t',
                        else => nc,
                    };
                    try prefix_buf.append(allocator, lit_b);
                    k += 2;
                },
                else => {
                    if (ch == '\n' and !multiline) {
                        br_exact = false;
                        break;
                    }
                    const seq_len = utf8SeqLenAt(br, k, br.len);
                    try prefix_buf.appendSlice(allocator, br[k .. k + seq_len]);
                    k += seq_len;
                },
            }
        }
        if (prefix_buf.items.len == 0) {
            for (local.items) |s| allocator.free(s);
            local.deinit(allocator);
            return false;
        }
        if (br_exact and k == br.len and suffix_buf.items.len > 0) {
            try prefix_buf.appendSlice(allocator, suffix_buf.items);
        }
        const duped = try allocator.dupe(u8, prefix_buf.items);
        errdefer allocator.free(duped);
        try local.append(allocator, duped);
    }

    var min_branch_len: usize = std.math.maxInt(usize);
    for (local.items) |s| {
        if (s.len < min_branch_len) min_branch_len = s.len;
    }
    if (best_lit_len > 2 and min_branch_len < 3 and min_branch_len < best_lit_len) {
        for (local.items) |s| allocator.free(s);
        local.deinit(allocator);
        return false;
    }

    try out_items.ensureUnusedCapacity(allocator, local.items.len);
    for (local.items) |s| {
        out_items.appendAssumeCapacity(.{
            .bytes = s,
            .pat_id = pat_id,
            .kind = .prefix,
            .min_before = 0,
        });
    }
    local.deinit(allocator);
    return true;
}
