//! Hybrid Dense-Prefix + Compact Contiguous-NFA Aho-Corasick automaton with byte equivalence classes.
//!
//! Memory is allocated only during automaton construction; searches do not allocate.
//! Construction builds a compact linked-edge trie (20 bytes/node, zero per-node heap allocations),
//! computes failure links in BFS order, derives exact O(256) byte equivalence classes (every byte
//! appearing in a pattern gets a distinct class; all absent bytes share dead class 0), and shares
//! output lists via suffix links in O(patterns) space.
//!
//! States are ordered by BFS depth so depth 0 (root), all depth-1 states, and hot depth-2 states
//! form a cache-resident pre-multiplied dense DFA table (~16–256 KiB, with `MATCH_BIT` and
//! `SPARSE_BIT` packed into each `u32` transition to eliminate multiplies and per-byte `out_head`
//! loads). Deeper states (for 500–2,000+ pattern sets) use a compact contiguous sorted-edge NFA
//! whose failure links drop back into the dense prefix in O(1).
//! When there are at most 16 distinct anchor bytes, search first scans for those bytes with SIMD
//! vectors and verifies only the patterns attached to them.
//! Implemented directly from the Aho and Corasick failure function without copying third-party source.

const std = @import("std");
const builtin = @import("builtin");
const ascii = @import("ascii.zig");
const build_options = @import("build_options");
const byteset = @import("byteset.zig");
const cpuid = @import("../io/cpuid.zig");
const frequency = @import("frequency.zig");
const matcher = @import("../matcher.zig");
const memchr = @import("memchr.zig");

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
    pub inline fn shift(a: @Vector(16, u8), b: @Vector(16, u8), comptime n: u8) @Vector(16, u8) {
        return std.simd.mergeShift(a, b, @intCast(n));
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
const nibble_lanes: usize = if (has_nibble_isa) nibble_isa.lanes else 16;
const NibbleVec = @Vector(nibble_lanes, u8);
const rt_avx2_mod = if (runtime_nibble_isa) @import("teddy_avx2_rt.zig") else struct {};

const sentinel: u32 = 0;

/// Bit 31 marks a state with at least one matching pattern output.
const match_bit: u32 = 0x8000_0000;
/// Bit 30 marks a sparse (contiguous NFA) state; clear means pre-multiplied dense row offset.
const sparse_bit: u32 = 0x4000_0000;
/// Lower 30 bits hold either `dense_state_idx * nclasses` (dense) or `state_idx - dense_count` (sparse).
const payload_mask: u32 = 0x3FFF_FFFF;

/// Dense table cell budget (~263 KiB max): fits cleanly in L2 cache while guaranteeing depth 0 and
/// all depth-1 states remain 100% dense even for a full 256-byte alphabet.
const dense_budget_cells: usize = 65_792;

/// Extended L2 dense cell budget (~524 KiB max) reserved exclusively for depth <= 2 states,
/// keeping 2,000+ pattern sets 100% dense through depth 2 without bloating depth >= 3.
const dense_depth2_budget_cells: usize = 131_072;

/// Adaptive 4-stream ILP lane sizing and maximum pattern length for interleaved dense scanning.
const ilp_min_lane: usize = 256;
const ilp_max_lane: usize = 2048;
const ilp_max_pat_len: u32 = 128;

/// Chunk size for cache-hot periodic NUL detection in `findWatchingNul` when not using SIMD skip.
const nul_chunk_bytes: usize = 32 * 1024;

/// All 256 byte values pre-sorted by `frequency.default_rank` descending (tie-broken by byte ascending)
/// so BFS assigns dense slots to hot text prefixes first.
const bytes_by_freq_desc: [256]u8 = blk: {
    @setEvalBranchQuota(100_000);
    var order: [256]u8 = undefined;
    for (0..256) |i| order[i] = @intCast(i);
    for (1..256) |i| {
        const key = order[i];
        const key_rank = frequency.default_rank[key];
        var j = i;
        while (j > 0) : (j -= 1) {
            const prev = order[j - 1];
            const prev_rank = frequency.default_rank[prev];
            if (prev_rank > key_rank or (prev_rank == key_rank and prev < key)) break;
            order[j] = prev;
        }
        order[j] = key;
    }
    break :blk order;
};

const Out = struct {
    len: u32,
    id: u32,
    next: u32,
};

const SparseState = struct {
    /// Pre-encoded failure state (`dense_row_off` if `< sparse_bit`, else `sparse_bit | sparse_idx`).
    /// `match_bit` is never set here.
    fail: u32,
    edge_off: u32,
    edge_len: u16,
    _pad: u16 = 0,
};

const Cand = struct {
    start: usize,
    end: usize,
    id: u32,
};

const Anchor = struct {
    offset: u32,
    id: u32,
};

const Span = struct {
    begin: u32 = 0,
    count: u32 = 0,
};

const AnchorSet = struct {
    use: bool = false,
    items: []Anchor = &.{},
    spans: [256]Span = @splat(.{}),
    members: byteset.Set = .{},
    max_off: u32 = 0,
    min_len: u32 = 0,
};

const max_group_keys = 24;
const num_group_buckets = 8;

const GroupKey = struct {
    bytes: [3]u8 = .{ 0, 0, 0 },
    begin: u32 = 0,
    count: u32 = 0,
    sample_id: u32 = 0,
    sample_off: u32 = 0,
    common_back: u32 = 0,
    common_fwd: u32 = 0,
    has_short_pat: bool = true,
    next_byte_mask: [4]u64 = .{ 0, 0, 0, 0 },
};

const GroupAnchor = struct {
    offset: u32,
    id: u32,
    next_byte: u8 = 0,
};

const GroupedTeddy = struct {
    fp: u8,
    key_count: u8,
    fp0_fast_ok: bool,
    max_offset: u32,
    min_tail_len: u32,
    lo: [3][16]u8,
    hi: [3][16]u8,
    bucket_keys: [num_group_buckets]u32,
    keys: [max_group_keys]GroupKey,
    anchors: []GroupAnchor,
};

pub const Ac = struct {
    dense: []u32,
    dense_count: u32,
    class_of: [256]u8,
    nclasses: u16,
    inv_nclasses: u64,
    sparse_states: []SparseState,
    sparse_edge_bytes: []u8,
    sparse_edge_next: []u32,
    out_head: []u32,
    outs: []Out,
    max_len: u32,
    empty_id: ?u32,
    ignore_case: bool,
    patterns: []const []const u8,
    anchored: []Anchor,
    spans: [256]Span,
    members: byteset.Set,
    max_off: u32,
    min_len: u32,
    use_anchor: bool,
    use_nibble_skip: bool = false,
    use_avx2_rt: bool = false,
    start_lo: [16]u8,
    start_hi: [16]u8,
    grouped: ?*GroupedTeddy = null,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *Ac) void {
        if (self.dense.len != 0) self.allocator.free(self.dense);
        if (self.sparse_states.len != 0) self.allocator.free(self.sparse_states);
        if (self.sparse_edge_bytes.len != 0) self.allocator.free(self.sparse_edge_bytes);
        if (self.sparse_edge_next.len != 0) self.allocator.free(self.sparse_edge_next);
        if (self.out_head.len != 0) self.allocator.free(self.out_head);
        if (self.outs.len != 0) self.allocator.free(self.outs);
        if (self.use_anchor) self.allocator.free(self.anchored);
        if (self.grouped) |gt| {
            if (gt.anchors.len != 0) self.allocator.free(gt.anchors);
            self.allocator.destroy(gt);
        }
        self.* = undefined;
    }

    pub fn find(self: *const Ac, haystack: []const u8, start: usize, mode: matcher.MatchMode) ?matcher.Match {
        var unused: ?usize = null;
        return switch (mode) {
            .earliest => self.findImpl(haystack, start, .earliest, false, &unused),
            .leftmost_first => self.findImpl(haystack, start, .leftmost_first, false, &unused),
        };
    }

    pub fn findEnd(self: *const Ac, haystack: []const u8, start: usize, mode: matcher.MatchMode) ?usize {
        if (start > haystack.len) return null;
        if (comptime has_nibble_isa) {
            if (self.grouped) |gt| {
                var unused: ?usize = null;
                return switch (mode) {
                    .earliest => self.findGrouped(gt, haystack, start, .earliest, true, false, &unused),
                    .leftmost_first => self.findGrouped(gt, haystack, start, .leftmost_first, true, false, &unused),
                };
            }
        }
        if (mode == .earliest and !self.use_anchor) {
            return self.findEndEarliestAc(haystack, start);
        }
        const hit = self.find(haystack, start, mode) orelse return null;
        return hit.end;
    }

    pub fn findWatchingNul(
        self: *const Ac,
        haystack: []const u8,
        start: usize,
        mode: matcher.MatchMode,
        nul_out: *?usize,
    ) ?matcher.Match {
        return switch (mode) {
            .earliest => self.findImpl(haystack, start, .earliest, true, nul_out),
            .leftmost_first => self.findImpl(haystack, start, .leftmost_first, true, nul_out),
        };
    }

    noinline fn findImpl(
        self: *const Ac,
        haystack: []const u8,
        start: usize,
        comptime mode: matcher.MatchMode,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) ?matcher.Match {
        if (start > haystack.len) return null;
        if (comptime has_nibble_isa) {
            if (self.grouped) |gt| {
                return self.findGrouped(gt, haystack, start, mode, false, watch_nul, nul_out);
            }
        }
        if (self.use_anchor) return self.findAnchored(haystack, start, mode, watch_nul, nul_out);
        var best: ?Cand = null;
        if (self.empty_id) |id| {
            consider(&best, start, start, id, mode);
            if (comptime mode == .earliest) return toMatch(best);
            if (id == 0) return toMatch(best);
        }
        if (self.max_len == 0 or start == haystack.len) {
            if (watch_nul and best == null and start < haystack.len) {
                if (memchr.find(memchr.native_width, haystack, start, 0)) |nul_at| nul_out.* = nul_at;
            }
            return toMatch(best);
        }

        const dense = self.dense.ptr;
        const class_of = &self.class_of;

        const LoopState = struct {
            state: u32 = 0, // Invariant: (state & match_bit) == 0 at outer/loop boundaries
            i: usize,
            scan_end: usize,
            step_limit: usize = 0,
            nul_checked: usize,
            skip_cooldown: usize,
            skip_backoff: usize = 1024,
            ilp_lane: usize = ilp_min_lane,
        };
        var ls = LoopState{
            .i = start,
            .scan_end = haystack.len,
            .nul_checked = start,
            .skip_cooldown = start,
        };
        if (comptime mode == .leftmost_first) {
            if (best) |chosen| {
                ls.scan_end = @min(haystack.len, chosen.start +| @as(usize, self.max_len));
            }
        }

        outer: while (ls.i < ls.scan_end) {
            if (comptime has_nibble_isa) {
                const nibble_stride: usize = if (comptime runtime_nibble_isa)
                    (if (self.use_avx2_rt) 128 else nibble_lanes * 4)
                else
                    nibble_lanes * 4;
                if (self.use_nibble_skip and ls.state == 0 and best == null and
                    ls.i >= ls.skip_cooldown and ls.i + nibble_stride <= ls.scan_end)
                {
                    // Flush any unchecked scalar gap [ls.nul_checked .. ls.i) before nibbleSkip
                    // advances ls.nul_checked past ls.i. Safe because state == 0 and best == null
                    // guarantees any future match starts >= ls.i.
                    if (watch_nul and ls.nul_checked < ls.i) {
                        if (memchr.find(memchr.native_width, haystack[0..ls.i], ls.nul_checked, 0)) |nul_at| {
                            nul_out.* = nul_at;
                            return null;
                        }
                        ls.nul_checked = ls.i;
                    }
                    const before = ls.i;
                    const skip_res = if (comptime runtime_nibble_isa) blk: {
                        if (self.use_avx2_rt) {
                            break :blk nibbleSkipAvx2Rt(&self.start_lo, &self.start_hi, haystack, ls.i, watch_nul, &ls.nul_checked, nul_out);
                        }
                        const lo_v: NibbleVec = std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), self.start_lo));
                        const hi_v: NibbleVec = std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), self.start_hi));
                        break :blk nibbleSkip(lo_v, hi_v, haystack, ls.i, watch_nul, &ls.nul_checked, nul_out);
                    } else blk: {
                        const lo_v: NibbleVec = std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), self.start_lo));
                        const hi_v: NibbleVec = std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), self.start_hi));
                        break :blk nibbleSkip(lo_v, hi_v, haystack, ls.i, watch_nul, &ls.nul_checked, nul_out);
                    };
                    if (skip_res.nul_hit) return null;
                    ls.i = skip_res.pos;
                    if (ls.i >= ls.scan_end) break :outer;
                    if (ls.i >= before + nibble_stride) {
                        ls.skip_backoff = 1024;
                        ls.skip_cooldown = ls.i + 16;
                    } else {
                        ls.skip_cooldown = ls.i + ls.skip_backoff;
                        if (ls.skip_backoff < 65536) ls.skip_backoff *= 2;
                    }
                }
            }

            ls.step_limit = ls.scan_end;
            if (comptime has_nibble_isa) {
                if (self.use_nibble_skip and best == null and ls.skip_cooldown > ls.i and ls.skip_cooldown < ls.step_limit) {
                    ls.step_limit = ls.skip_cooldown;
                }
            }
            if (watch_nul and best == null) {
                const nul_limit = ls.i +| nul_chunk_bytes;
                if (nul_limit < ls.step_limit) ls.step_limit = nul_limit;
            }

            const ilp_warmup_end = start +| 192;
            if (ls.state == 0 and best == null and self.max_len <= ilp_max_pat_len and ls.i >= ilp_warmup_end) {
                const ov: usize = self.max_len - 1;
                if (ls.step_limit - ls.i >= 4 * ilp_min_lane and ls.scan_end - ls.i >= 4 * ilp_min_lane + ov) {
                    const res = self.scan4Stream(haystack, ls.i, ls.step_limit, ls.scan_end, ls.ilp_lane);
                    if (res.hit) {
                        self.resolve4StreamMatch(
                            haystack,
                            res.pos,
                            res.lane,
                            res.hit_k,
                            res.hit_n,
                            mode,
                            &best,
                            &ls.scan_end,
                        );
                        break :outer;
                    }
                    ls.i = res.pos;
                    ls.ilp_lane = res.lane;
                }
            } else if (best == null and self.max_len <= ilp_max_pat_len) {
                if (ls.i < ilp_warmup_end and ilp_warmup_end < ls.step_limit) {
                    ls.step_limit = ilp_warmup_end;
                } else if (ls.state != 0 and ls.i >= ilp_warmup_end) {
                    const resync_limit = ls.i +| 32;
                    if (resync_limit < ls.step_limit) ls.step_limit = resync_limit;
                }
            }

            var i = ls.i;
            var state = ls.state;
            while (i < ls.step_limit) {
                if (state >= sparse_bit) {
                    const next = self.stepSparse(state & payload_mask, haystack[i]);
                    i += 1;
                    if ((next & match_bit) != 0) {
                        @branchHint(.unlikely);
                        self.recordMatches(next, i, mode, &best, &ls.scan_end);
                        if (comptime mode == .earliest) {
                            ls.i = i;
                            ls.state = next & ~match_bit;
                            break :outer;
                        }
                        if (ls.scan_end < ls.step_limit) ls.step_limit = ls.scan_end;
                    }
                    state = next & ~match_bit;
                    continue;
                }

                // Hot 4x unrolled dense prefix loop: zero multiplies, zero out_head loads.
                const step_limit = ls.step_limit;
                while (i + 4 <= step_limit) {
                    const s0 = dense[state + class_of[haystack[i]]];
                    if (s0 >= sparse_bit) {
                        state = s0;
                        break;
                    }
                    const s1 = dense[s0 + class_of[haystack[i + 1]]];
                    if (s1 >= sparse_bit) {
                        state = s1;
                        i += 1;
                        break;
                    }
                    const s2 = dense[s1 + class_of[haystack[i + 2]]];
                    if (s2 >= sparse_bit) {
                        state = s2;
                        i += 2;
                        break;
                    }
                    const s3 = dense[s2 + class_of[haystack[i + 3]]];
                    if (s3 >= sparse_bit) {
                        state = s3;
                        i += 3;
                        break;
                    }
                    state = s3;
                    i += 4;
                }

                if (state < sparse_bit) {
                    while (i < step_limit) {
                        const next = dense[state + class_of[haystack[i]]];
                        if (next >= sparse_bit) {
                            state = next;
                            break;
                        }
                        state = next;
                        i += 1;
                    }
                }

                if (state >= sparse_bit) {
                    i += 1;
                    if ((state & match_bit) != 0) {
                        @branchHint(.unlikely);
                        self.recordMatches(state, i, mode, &best, &ls.scan_end);
                        if (comptime mode == .earliest) {
                            ls.i = i;
                            ls.state = state & ~match_bit;
                            break :outer;
                        }
                        if (ls.scan_end < ls.step_limit) ls.step_limit = ls.scan_end;
                        state &= ~match_bit;
                    }
                }
            }
            ls.i = i;
            ls.state = state;

            if (watch_nul and best == null) {
                const safe_end = if (ls.state == 0) ls.i else ls.i -| @as(usize, self.max_len);
                if (safe_end > ls.nul_checked and (safe_end - ls.nul_checked >= nul_chunk_bytes or ls.i >= ls.scan_end)) {
                    if (memchr.find(memchr.native_width, haystack[0..safe_end], ls.nul_checked, 0)) |nul_at| {
                        nul_out.* = nul_at;
                        return null;
                    }
                    ls.nul_checked = safe_end;
                }
            }
        }

        const chosen = best orelse {
            if (watch_nul and ls.nul_checked < haystack.len) {
                if (memchr.find(memchr.native_width, haystack, ls.nul_checked, 0)) |nul_at| nul_out.* = nul_at;
            }
            return null;
        };
        if (watch_nul and ls.nul_checked < chosen.end) {
            if (memchr.find(memchr.native_width, haystack[0..chosen.end], ls.nul_checked, 0)) |nul_at| {
                nul_out.* = nul_at;
                return null;
            }
        }
        return .{ .start = chosen.start, .end = chosen.end, .pattern_id = chosen.id };
    }

    const Scan4Result = struct {
        pos: usize,
        lane: usize,
        hit: bool,
        hit_k: usize = 0,
        hit_n: [4]u32 = .{ 0, 0, 0, 0 },
    };

    noinline fn scan4Stream(
        self: *const Ac,
        haystack: []const u8,
        start_pos: usize,
        step_limit: usize,
        scan_end: usize,
        start_lane: usize,
    ) Scan4Result {
        const dense = self.dense.ptr;
        const class_of = &self.class_of;
        const ov: usize = self.max_len - 1;
        var pos = start_pos;
        var cur_lane = start_lane;

        while (step_limit - pos >= 4 * ilp_min_lane and scan_end - pos >= 4 * ilp_min_lane + ov) {
            const avail_step = step_limit - pos;
            const avail_scan = scan_end - pos;
            var lane = cur_lane;
            while (lane > ilp_min_lane and (4 * lane > avail_step or 4 * lane + ov > avail_scan)) {
                lane >>= 1;
            }
            const limit = lane + ov;
            const p0 = haystack.ptr + pos;
            const p1 = p0 + lane;
            const p2 = p1 + lane;
            const p3 = p2 + lane;

            var s0: u32 = 0;
            var s1: u32 = 0;
            var s2: u32 = 0;
            var s3: u32 = 0;
            var k: usize = 0;

            while (k < limit) {
                const n0 = dense[s0 + class_of[p0[k]]];
                const n1 = dense[s1 + class_of[p1[k]]];
                const n2 = dense[s2 + class_of[p2[k]]];
                const n3 = dense[s3 + class_of[p3[k]]];
                const comb = (n0 | n1) | (n2 | n3);
                if (comb >= sparse_bit) {
                    @branchHint(.unlikely);
                    if ((comb & match_bit) != 0) {
                        return .{
                            .pos = pos,
                            .lane = lane,
                            .hit = true,
                            .hit_k = k,
                            .hit_n = .{ n0, n1, n2, n3 },
                        };
                    }
                    // At least one lane entered a sparse state without matching; step all 4 lanes
                    // in lockstep until all return to dense or a match fires.
                    s0 = n0;
                    s1 = n1;
                    s2 = n2;
                    s3 = n3;
                    k += 1;
                    while (k < limit and ((s0 | s1) | (s2 | s3)) >= sparse_bit) {
                        const sn0 = if (s0 < sparse_bit) dense[s0 + class_of[p0[k]]] else self.stepSparse(s0 & payload_mask, p0[k]);
                        const sn1 = if (s1 < sparse_bit) dense[s1 + class_of[p1[k]]] else self.stepSparse(s1 & payload_mask, p1[k]);
                        const sn2 = if (s2 < sparse_bit) dense[s2 + class_of[p2[k]]] else self.stepSparse(s2 & payload_mask, p2[k]);
                        const sn3 = if (s3 < sparse_bit) dense[s3 + class_of[p3[k]]] else self.stepSparse(s3 & payload_mask, p3[k]);
                        if ((((sn0 | sn1) | (sn2 | sn3)) & match_bit) != 0) {
                            return .{
                                .pos = pos,
                                .lane = lane,
                                .hit = true,
                                .hit_k = k,
                                .hit_n = .{ sn0, sn1, sn2, sn3 },
                            };
                        }
                        s0 = sn0;
                        s1 = sn1;
                        s2 = sn2;
                        s3 = sn3;
                        k += 1;
                    }
                    continue;
                }
                s0 = n0;
                s1 = n1;
                s2 = n2;
                s3 = n3;
                k += 1;
            }

            pos += 4 * lane;
            if (lane == cur_lane and cur_lane < ilp_max_lane) {
                cur_lane *= 2;
            }
        }

        return .{ .pos = pos, .lane = cur_lane, .hit = false };
    }

    noinline fn resolve4StreamMatch(
        self: *const Ac,
        haystack: []const u8,
        pos: usize,
        lane: usize,
        hit_k: usize,
        hit_n: [4]u32,
        comptime mode: matcher.MatchMode,
        best: *?Cand,
        scan_end: *usize,
    ) void {
        const dense = self.dense.ptr;
        const class_of = &self.class_of;
        const limit = lane + @as(usize, self.max_len - 1);

        var h: usize = 0;
        while (h < 4) : (h += 1) {
            if ((hit_n[h] & match_bit) != 0) break;
        }
        std.debug.assert(h < 4);

        // Finish any earlier lanes 0..h-1 from (hit_k + 1, hit_n[l]) up to `limit` without
        // rescanning [0..hit_k]. If an earlier lane matches, it strictly determines the winner.
        for (0..h) |l| {
            const lane_base = pos + l * lane;
            const lane_limit = lane_base + limit;
            var abs_i = lane_base + hit_k + 1;
            var state = hit_n[l];
            std.debug.assert((state & match_bit) == 0);
            while (abs_i < lane_limit) {
                const next = if (state < sparse_bit)
                    dense[state + class_of[haystack[abs_i]]]
                else
                    self.stepSparse(state & payload_mask, haystack[abs_i]);
                abs_i += 1;
                if ((next & match_bit) != 0) {
                    self.recordMatches(next, abs_i, mode, best, scan_end);
                    if (comptime mode == .earliest) return;
                    self.finishLeftmostLane(haystack, abs_i, next & ~match_bit, best, scan_end);
                    return;
                }
                state = next;
            }
        }

        const h_end = pos + h * lane + hit_k + 1;
        self.recordMatches(hit_n[h], h_end, mode, best, scan_end);
        if (comptime mode == .leftmost_first) {
            self.finishLeftmostLane(haystack, h_end, hit_n[h] & ~match_bit, best, scan_end);
        }
    }

    inline fn finishLeftmostLane(
        self: *const Ac,
        haystack: []const u8,
        start_i: usize,
        start_state: u32,
        best: *?Cand,
        scan_end: *usize,
    ) void {
        const dense = self.dense.ptr;
        const class_of = &self.class_of;
        var abs_i = start_i;
        var state = start_state;
        while (abs_i < scan_end.*) {
            const next = if (state < sparse_bit)
                dense[state + class_of[haystack[abs_i]]]
            else
                self.stepSparse(state & payload_mask, haystack[abs_i]);
            abs_i += 1;
            if ((next & match_bit) != 0) {
                self.recordMatches(next, abs_i, .leftmost_first, best, scan_end);
            }
            state = next & ~match_bit;
        }
    }

    inline fn stepSparse(self: *const Ac, start_sparse_idx: u32, raw: u8) u32 {
        const b = if (self.ignore_case) ascii.fold(raw) else raw;
        var s_idx = start_sparse_idx;
        while (true) {
            const st = self.sparse_states[s_idx];
            const len = st.edge_len;
            if (len != 0) {
                const off = st.edge_off;
                if (len == 1) {
                    if (self.sparse_edge_bytes[off] == b) return self.sparse_edge_next[off];
                } else if (len <= 8) {
                    const bytes = self.sparse_edge_bytes[off..][0..len];
                    for (bytes, 0..) |eb, k| {
                        if (eb == b) return self.sparse_edge_next[off + k];
                    }
                } else {
                    const bytes = self.sparse_edge_bytes[off..][0..len];
                    var lo: usize = 0;
                    var hi: usize = len;
                    while (lo < hi) {
                        const mid = lo + (hi - lo) / 2;
                        const eb = bytes[mid];
                        if (eb == b) return self.sparse_edge_next[off + mid];
                        if (eb < b) lo = mid + 1 else hi = mid;
                    }
                }
            }
            const fail = st.fail;
            if (fail < sparse_bit) {
                return self.dense[fail + self.class_of[raw]];
            }
            s_idx = fail & payload_mask;
        }
    }

    inline fn recordMatches(
        self: *const Ac,
        encoded_state: u32,
        end: usize,
        comptime mode: matcher.MatchMode,
        best: *?Cand,
        scan_end: *usize,
    ) void {
        const payload = encoded_state & payload_mask;
        const state_idx: usize = if ((encoded_state & sparse_bit) != 0)
            @as(usize, self.dense_count) + payload
        else
            divNclasses(payload, self.inv_nclasses);
        var link = self.out_head[state_idx];
        while (link != sentinel) {
            const item = self.outs[link - 1];
            consider(best, end - item.len, end, item.id, mode);
            link = item.next;
        }
        if (comptime mode == .leftmost_first) {
            if (best.*) |chosen| {
                const limit = chosen.start +| @as(usize, self.max_len);
                if (limit < scan_end.*) scan_end.* = limit;
            }
        }
    }

    const NibbleSkipResult = struct {
        pos: usize,
        nul_hit: bool = false,
    };

    noinline fn nibbleSkip(
        lo_v: NibbleVec,
        hi_v: NibbleVec,
        haystack: []const u8,
        start_i: usize,
        comptime watch_nul: bool,
        nul_checked: *usize,
        nul_out: *?usize,
    ) NibbleSkipResult {
        const zero: NibbleVec = @splat(0);
        const stride = nibble_lanes * 4;
        var i = start_i;
        while (i + stride <= haystack.len) {
            var accs: [4]NibbleVec = undefined;
            var min_b: NibbleVec = @splat(1);
            inline for (0..4) |w| {
                const b: NibbleVec = haystack[i + w * nibble_lanes ..][0..nibble_lanes].*;
                const lo_idx = b & @as(NibbleVec, @splat(0x0f));
                const hi_idx = b >> @as(NibbleVec, @splat(@as(u8, 4)));
                accs[w] = nibble_isa.lookup(lo_v, lo_idx) & nibble_isa.lookup(hi_v, hi_idx);
                if (watch_nul) {
                    min_b = if (w == 0) b else @min(min_b, b);
                }
            }
            const combined = (accs[0] | accs[1]) | (accs[2] | accs[3]);
            const nul_mask: NibbleVec = if (watch_nul)
                @select(u8, min_b == zero, @as(NibbleVec, @splat(0xFF)), zero)
            else
                zero;
            const check_v = if (watch_nul) combined | nul_mask else combined;
            if (@reduce(.Or, check_v) == 0) {
                i += stride;
                if (watch_nul) nul_checked.* = i;
                continue;
            }
            if (watch_nul and @reduce(.Or, combined) == 0) {
                if (memchr.find(nibble_lanes, haystack[0 .. i + stride], nul_checked.*, 0)) |nul_at| {
                    nul_out.* = nul_at;
                    return .{ .pos = i, .nul_hit = true };
                }
            }
            inline for (0..4) |w| {
                if (@reduce(.Or, accs[w]) != 0) {
                    if (watch_nul and @reduce(.Or, nul_mask) != 0) {
                        if (memchr.find(nibble_lanes, haystack[0 .. i + w * nibble_lanes], nul_checked.*, 0)) |nul_at| {
                            nul_out.* = nul_at;
                            return .{ .pos = i, .nul_hit = true };
                        }
                    }
                    i += w * nibble_lanes;
                    if (watch_nul and i > nul_checked.*) nul_checked.* = i;
                    break;
                }
            }
            return .{ .pos = i };
        }
        return .{ .pos = i };
    }

    noinline fn nibbleSkipAvx2Rt(
        lo: *const [16]u8,
        hi: *const [16]u8,
        haystack: []const u8,
        start_i: usize,
        comptime watch_nul: bool,
        nul_checked: *usize,
        nul_out: *?usize,
    ) NibbleSkipResult {
        if (haystack.len - start_i < 32) return .{ .pos = start_i };
        const limit = haystack.len - 32;
        var acc_buf: [32]u8 = undefined;
        const hit = rt_avx2_mod.skipMissesFp1(watch_nul, haystack.ptr, start_i, limit, lo, hi, &acc_buf);
        if (watch_nul and hit.pos > nul_checked.*) nul_checked.* = hit.pos;
        if (hit.pos > limit) return .{ .pos = hit.pos };
        if (watch_nul and hit.nul_mask != 0) {
            const z_rel: usize = @ctz(hit.nul_mask);
            if (hit.acc_mask == 0 or z_rel < @as(usize, @ctz(hit.acc_mask))) {
                nul_out.* = hit.pos + z_rel;
                return .{ .pos = hit.pos, .nul_hit = true };
            }
        }
        if (hit.acc_mask != 0) {
            const pos = hit.pos + @as(usize, @ctz(hit.acc_mask));
            if (watch_nul and pos > nul_checked.*) nul_checked.* = pos;
            return .{ .pos = pos };
        }
        return .{ .pos = hit.pos };
    }

    noinline fn findAnchored(
        self: *const Ac,
        haystack: []const u8,
        start: usize,
        mode: matcher.MatchMode,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) ?matcher.Match {
        var best: ?Cand = null;
        if (self.empty_id) |id| {
            consider(&best, start, start, id, mode);
            if (mode == .earliest or id == 0) return toMatch(best);
        }
        if (self.min_len == 0 or start == haystack.len) {
            if (watch_nul and best == null and start < haystack.len) {
                if (memchr.find(memchr.native_width, haystack, start, 0)) |nul_at| nul_out.* = nul_at;
            }
            return toMatch(best);
        }

        const restrict = best != null and mode == .leftmost_first;
        var pos = start;
        var nul_checked = start;
        while (pos < haystack.len) {
            if (mode == .leftmost_first) {
                if (best) |chosen| {
                    if (pos > chosen.start + @as(usize, self.max_off)) break;
                }
            } else if (best) |chosen| {
                const back: usize = self.max_off;
                const earliest_start = if (pos > back) pos - back else 0;
                if (@max(earliest_start, start) + @as(usize, self.min_len) > chosen.end) break;
            }
            const at = (if (watch_nul)
                self.members.findWatchingNul(haystack, pos, nul_out)
            else
                self.members.find(haystack, pos)) orelse break;
            if (watch_nul and at > nul_checked) nul_checked = at;
            if (mode == .leftmost_first) {
                if (best) |chosen| {
                    if (at > chosen.start + @as(usize, self.max_off)) break;
                }
            }
            self.noteAnchor(haystack, at, start, mode, &best, restrict);
            if (watch_nul and haystack[at] == 0) {
                if (best == null or at < best.?.end) {
                    nul_out.* = at;
                    return null;
                }
            }
            if (watch_nul and at + 1 > nul_checked) nul_checked = at + 1;
            pos = at + 1;
        }
        if (watch_nul) {
            if (nul_out.*) |nul_at| {
                if (best) |chosen| {
                    if (chosen.end <= nul_at) {
                        nul_out.* = null;
                        return .{ .start = chosen.start, .end = chosen.end, .pattern_id = chosen.id };
                    }
                }
                return null;
            }
        }
        const chosen = best orelse {
            if (watch_nul and nul_checked < haystack.len) {
                if (memchr.find(memchr.native_width, haystack, nul_checked, 0)) |nul_at| nul_out.* = nul_at;
            }
            return null;
        };
        if (watch_nul) {
            const check_end = @min(haystack.len, chosen.end);
            if (nul_checked < check_end) {
                if (memchr.find(memchr.native_width, haystack[0..check_end], nul_checked, 0)) |nul_at| {
                    nul_out.* = nul_at;
                    return null;
                }
            }
        }
        return .{ .start = chosen.start, .end = chosen.end, .pattern_id = chosen.id };
    }

    fn noteAnchor(
        self: *const Ac,
        haystack: []const u8,
        at: usize,
        start: usize,
        mode: matcher.MatchMode,
        best: *?Cand,
        only_here: bool,
    ) void {
        const key = if (self.ignore_case) ascii.fold(haystack[at]) else haystack[at];
        const span = self.spans[key];
        const list = self.anchored[span.begin..][0..span.count];
        for (list) |item| {
            if (at < item.offset) continue;
            const begin = at - @as(usize, item.offset);
            if (begin < start) continue;
            if (only_here and begin != start) continue;
            const pat = self.patterns[item.id];
            if (begin > haystack.len or pat.len > haystack.len - begin) continue;
            if (!equalAt(pat, haystack[begin..][0..pat.len], self.ignore_case)) continue;
            consider(best, begin, begin + pat.len, item.id, mode);
        }
    }

    noinline fn findEndEarliestAc(self: *const Ac, haystack: []const u8, start: usize) ?usize {
        if (self.empty_id != null) return start;
        if (self.max_len == 0 or start >= haystack.len) return null;

        const dense = self.dense.ptr;
        const class_of = &self.class_of;
        const scan_end = haystack.len;
        const ilp_warmup_end = start +| 192;

        var state: u32 = 0;
        var i: usize = start;
        var skip_cooldown: usize = start;
        var skip_backoff: usize = 1024;
        var ilp_lane: usize = ilp_min_lane;
        var dummy_nul_checked: usize = start;
        var dummy_nul_out: ?usize = null;

        while (i < scan_end) {
            if (comptime has_nibble_isa) {
                const nibble_stride: usize = if (comptime runtime_nibble_isa)
                    (if (self.use_avx2_rt) 128 else nibble_lanes * 4)
                else
                    nibble_lanes * 4;
                if (self.use_nibble_skip and state == 0 and
                    i >= skip_cooldown and i + nibble_stride <= scan_end)
                {
                    const before = i;
                    const skip_res = if (comptime runtime_nibble_isa) blk: {
                        if (self.use_avx2_rt) {
                            break :blk nibbleSkipAvx2Rt(&self.start_lo, &self.start_hi, haystack, i, false, &dummy_nul_checked, &dummy_nul_out);
                        }
                        const lo_v: NibbleVec = std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), self.start_lo));
                        const hi_v: NibbleVec = std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), self.start_hi));
                        break :blk nibbleSkip(lo_v, hi_v, haystack, i, false, &dummy_nul_checked, &dummy_nul_out);
                    } else blk: {
                        const lo_v: NibbleVec = std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), self.start_lo));
                        const hi_v: NibbleVec = std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), self.start_hi));
                        break :blk nibbleSkip(lo_v, hi_v, haystack, i, false, &dummy_nul_checked, &dummy_nul_out);
                    };
                    i = skip_res.pos;
                    if (i >= scan_end) return null;
                    if (i >= before + nibble_stride) {
                        skip_backoff = 1024;
                        skip_cooldown = i + 16;
                    } else {
                        skip_cooldown = i + skip_backoff;
                        if (skip_backoff < 65536) skip_backoff *= 2;
                    }
                }
            }

            var step_limit = scan_end;
            if (comptime has_nibble_isa) {
                if (self.use_nibble_skip and skip_cooldown > i and skip_cooldown < step_limit) {
                    step_limit = skip_cooldown;
                }
            }

            if (state == 0 and self.max_len <= ilp_max_pat_len and i >= ilp_warmup_end) {
                const ov: usize = self.max_len - 1;
                if (step_limit - i >= 4 * ilp_min_lane and scan_end - i >= 4 * ilp_min_lane + ov) {
                    const res = self.scan4Stream(haystack, i, step_limit, scan_end, ilp_lane);
                    if (res.hit) {
                        return self.resolve4StreamMatchEnd(haystack, res.pos, res.lane, res.hit_k, res.hit_n);
                    }
                    i = res.pos;
                    ilp_lane = res.lane;
                }
            } else if (self.max_len <= ilp_max_pat_len) {
                if (i < ilp_warmup_end and ilp_warmup_end < step_limit) {
                    step_limit = ilp_warmup_end;
                } else if (state != 0 and i >= ilp_warmup_end) {
                    const resync_limit = i +| 32;
                    if (resync_limit < step_limit) step_limit = resync_limit;
                }
            }

            while (i < step_limit) {
                if (state >= sparse_bit) {
                    const next = self.stepSparse(state & payload_mask, haystack[i]);
                    i += 1;
                    if ((next & match_bit) != 0) return i;
                    state = next;
                    continue;
                }
                while (i + 4 <= step_limit) {
                    const s0 = dense[state + class_of[haystack[i]]];
                    if (s0 >= sparse_bit) {
                        state = s0;
                        break;
                    }
                    const s1 = dense[s0 + class_of[haystack[i + 1]]];
                    if (s1 >= sparse_bit) {
                        state = s1;
                        i += 1;
                        break;
                    }
                    const s2 = dense[s1 + class_of[haystack[i + 2]]];
                    if (s2 >= sparse_bit) {
                        state = s2;
                        i += 2;
                        break;
                    }
                    const s3 = dense[s2 + class_of[haystack[i + 3]]];
                    if (s3 >= sparse_bit) {
                        state = s3;
                        i += 3;
                        break;
                    }
                    state = s3;
                    i += 4;
                }
                if (state < sparse_bit) {
                    while (i < step_limit) {
                        const next = dense[state + class_of[haystack[i]]];
                        if (next >= sparse_bit) {
                            state = next;
                            break;
                        }
                        state = next;
                        i += 1;
                    }
                }
                if (state >= sparse_bit) {
                    i += 1;
                    if ((state & match_bit) != 0) return i;
                }
            }
        }
        return null;
    }

    noinline fn resolve4StreamMatchEnd(
        self: *const Ac,
        haystack: []const u8,
        pos: usize,
        lane: usize,
        hit_k: usize,
        hit_n: [4]u32,
    ) usize {
        const dense = self.dense.ptr;
        const class_of = &self.class_of;
        const limit = lane + @as(usize, self.max_len - 1);

        var h: usize = 0;
        while (h < 4) : (h += 1) {
            if ((hit_n[h] & match_bit) != 0) break;
        }
        std.debug.assert(h < 4);

        for (0..h) |l| {
            const lane_base = pos + l * lane;
            const lane_limit = lane_base + limit;
            var abs_i = lane_base + hit_k + 1;
            var state = hit_n[l];
            while (abs_i < lane_limit) {
                const next = if (state < sparse_bit)
                    dense[state + class_of[haystack[abs_i]]]
                else
                    self.stepSparse(state & payload_mask, haystack[abs_i]);
                abs_i += 1;
                if ((next & match_bit) != 0) return abs_i;
                state = next;
            }
        }
        return pos + h * lane + hit_k + 1;
    }

    fn findGrouped(
        self: *const Ac,
        gt: *const GroupedTeddy,
        haystack: []const u8,
        start: usize,
        comptime mode: matcher.MatchMode,
        comptime end_only: bool,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) if (end_only) ?usize else ?matcher.Match {
        return switch (gt.fp) {
            2 => self.findGroupedFp(2, gt, haystack, start, mode, end_only, watch_nul, nul_out),
            3 => self.findGroupedFp(3, gt, haystack, start, mode, end_only, watch_nul, nul_out),
            else => unreachable,
        };
    }

    const GroupedStatus = enum { cont, done, found_nul };

    noinline fn findGroupedFp(
        self: *const Ac,
        comptime fp: u8,
        gt: *const GroupedTeddy,
        haystack: []const u8,
        start: usize,
        comptime mode: matcher.MatchMode,
        comptime end_only: bool,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) if (end_only) ?usize else ?matcher.Match {
        var lo_tab: [fp]NibbleVec = undefined;
        var hi_tab: [fp]NibbleVec = undefined;
        inline for (0..fp) |k| {
            lo_tab[k] = std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), gt.lo[k]));
            hi_tab[k] = std.simd.repeat(nibble_lanes, @as(@Vector(16, u8), gt.hi[k]));
        }

        var best: ?Cand = null;
        var pos = start;
        var nul_checked = start;

        const status: GroupedStatus = if (comptime runtime_nibble_isa) blk: {
            if (self.use_avx2_rt) {
                break :blk self.scanGroupedAvx2Rt(fp, mode, end_only, watch_nul, gt, haystack, start, &pos, &nul_checked, &best, nul_out);
            }
            if (comptime fp == 3) {
                if (gt.key_count > num_group_buckets) {
                    break :blk self.scanGroupedSimd(fp, true, mode, end_only, watch_nul, gt, haystack, start, &pos, &nul_checked, &best, &lo_tab, &hi_tab, nul_out);
                } else {
                    break :blk self.scanGroupedSimd(fp, false, mode, end_only, watch_nul, gt, haystack, start, &pos, &nul_checked, &best, &lo_tab, &hi_tab, nul_out);
                }
            }
            break :blk self.scanGroupedSimd(fp, false, mode, end_only, watch_nul, gt, haystack, start, &pos, &nul_checked, &best, &lo_tab, &hi_tab, nul_out);
        } else if (comptime fp == 3) blk: {
            if (gt.key_count > num_group_buckets) {
                break :blk self.scanGroupedSimd(fp, true, mode, end_only, watch_nul, gt, haystack, start, &pos, &nul_checked, &best, &lo_tab, &hi_tab, nul_out);
            } else {
                break :blk self.scanGroupedSimd(fp, false, mode, end_only, watch_nul, gt, haystack, start, &pos, &nul_checked, &best, &lo_tab, &hi_tab, nul_out);
            }
        } else self.scanGroupedSimd(fp, false, mode, end_only, watch_nul, gt, haystack, start, &pos, &nul_checked, &best, &lo_tab, &hi_tab, nul_out);

        if (status == .found_nul) return null;

        if (status == .cont) {
            while (pos + fp <= haystack.len) {
                if (best != null and doneGrouped(gt, end_only, best, pos, mode)) break;
                const b0 = haystack[pos];
                var bm = gt.lo[0][b0 & 0x0f] & gt.hi[0][b0 >> 4];
                if (bm != 0) {
                    const b1 = haystack[pos + 1];
                    bm &= gt.lo[1][b1 & 0x0f] & gt.hi[1][b1 >> 4];
                    if (comptime fp == 3) {
                        if (bm != 0) {
                            const b2 = haystack[pos + 2];
                            bm &= gt.lo[2][b2 & 0x0f] & gt.hi[2][b2 >> 4];
                        }
                    }
                    if (bm != 0) {
                        if (self.confirmGroupedAt(fp, end_only, gt, haystack, pos, start, mode, &best, bm)) break;
                    }
                }
                pos += 1;
            }
        }

        const chosen = best orelse {
            if (watch_nul and nul_checked < haystack.len) {
                if (memchr.find(nibble_lanes, haystack, nul_checked, 0)) |nul_at| nul_out.* = nul_at;
            }
            return null;
        };
        if (watch_nul and nul_checked < chosen.end) {
            if (memchr.find(nibble_lanes, haystack[0..chosen.end], nul_checked, 0)) |nul_at| {
                nul_out.* = nul_at;
                return null;
            }
        }
        if (comptime end_only) return chosen.end;
        return .{ .start = chosen.start, .end = chosen.end, .pattern_id = chosen.id };
    }

    fn scanGroupedAvx2Rt(
        self: *const Ac,
        comptime fp: u8,
        comptime mode: matcher.MatchMode,
        comptime end_only: bool,
        comptime watch_nul: bool,
        gt: *const GroupedTeddy,
        haystack: []const u8,
        start: usize,
        pos_ref: *usize,
        nul_checked_ref: *usize,
        best_ref: *?Cand,
        nul_out: *?usize,
    ) GroupedStatus {
        const fast_extra: usize = fp - 1;
        const rt_stride: usize = 32;
        if (haystack.len < rt_stride + fast_extra) return .cont;
        const limit = haystack.len - (rt_stride + fast_extra);
        var pos = pos_ref.*;
        var nul_checked = nul_checked_ref.*;
        var local_best = best_ref.*;
        var acc_bytes: [32]u8 = undefined;
        defer {
            pos_ref.* = pos;
            if (watch_nul) nul_checked_ref.* = nul_checked;
            best_ref.* = local_best;
        }

        // Sub-phase 1A: probe fp0 only in 128B-unrolled AVX2 when fp0 bytes are rare.
        if (local_best == null and gt.fp0_fast_ok) {
            var fp0_hits: u32 = 0;
            while (pos <= limit) {
                const hit = rt_avx2_mod.skipMissesFp1(watch_nul, haystack.ptr, pos, limit, &gt.lo[0], &gt.hi[0], &acc_bytes);
                if (watch_nul and local_best == null and hit.pos > nul_checked) nul_checked = hit.pos;
                if (hit.pos > limit) {
                    pos = hit.pos;
                    return .cont;
                }
                pos = hit.pos;
                if (hit.acc_mask != 0) {
                    fp0_hits += 1;
                    var bits = hit.acc_mask;
                    while (bits != 0) : (bits &= bits - 1) {
                        const lane: usize = @ctz(bits);
                        const at = pos + lane;
                        if (local_best != null and doneGrouped(gt, end_only, local_best, at, mode)) return .done;
                        var bm = acc_bytes[lane];
                        const b1 = haystack[at + 1];
                        bm &= gt.lo[1][b1 & 0x0f] & gt.hi[1][b1 >> 4];
                        if (comptime fp == 3) {
                            if (bm != 0) {
                                const b2 = haystack[at + 2];
                                bm &= gt.lo[2][b2 & 0x0f] & gt.hi[2][b2 >> 4];
                            }
                        }
                        if (bm != 0) {
                            if (self.confirmGroupedAt(fp, end_only, gt, haystack, at, start, mode, &local_best, bm)) return .done;
                        }
                    }
                }
                if (watch_nul and local_best == null) {
                    if (hit.nul_mask != 0) {
                        nul_out.* = pos + @as(usize, @ctz(hit.nul_mask));
                        return .found_nul;
                    }
                    nul_checked = pos + rt_stride;
                }
                pos += rt_stride;
                if (local_best != null or fp0_hits >= 4) break;
            }
        }

        // Sub-phase 1B + Phase 2: full 2B/3B 128B-unrolled AVX2 with direct `acc_mask` dispatch.
        while (pos <= limit) {
            if (local_best != null and doneGrouped(gt, end_only, local_best, pos, mode)) return .done;
            const hit = if (comptime fp == 3)
                rt_avx2_mod.skipMissesFp3(watch_nul, haystack.ptr, pos, limit, &gt.lo, &gt.hi, &acc_bytes)
            else
                rt_avx2_mod.skipMissesFp2(watch_nul, haystack.ptr, pos, limit, &gt.lo, &gt.hi, &acc_bytes);
            if (watch_nul and local_best == null and hit.pos > nul_checked) nul_checked = hit.pos;
            if (hit.pos > limit) {
                pos = hit.pos;
                break;
            }
            pos = hit.pos;
            var bits = hit.acc_mask;
            while (bits != 0) : (bits &= bits - 1) {
                const lane: usize = @ctz(bits);
                const at = pos + lane;
                if (local_best != null and doneGrouped(gt, end_only, local_best, at, mode)) return .done;
                if (self.confirmGroupedAt(fp, end_only, gt, haystack, at, start, mode, &local_best, acc_bytes[lane])) return .done;
            }
            if (watch_nul and local_best == null) {
                if (hit.nul_mask != 0) {
                    nul_out.* = pos + @as(usize, @ctz(hit.nul_mask));
                    return .found_nul;
                }
                nul_checked = pos + rt_stride;
            }
            pos += rt_stride;
        }
        return .cont;
    }

    inline fn scanGroupedSimd(
        self: *const Ac,
        comptime fp: u8,
        comptime inline_fp3: bool,
        comptime mode: matcher.MatchMode,
        comptime end_only: bool,
        comptime watch_nul: bool,
        gt: *const GroupedTeddy,
        haystack: []const u8,
        start: usize,
        pos_ref: *usize,
        nul_checked_ref: *usize,
        best_ref: *?Cand,
        lo_tab: *const [fp]NibbleVec,
        hi_tab: *const [fp]NibbleVec,
        nul_out: *?usize,
    ) GroupedStatus {
        const stride = nibble_lanes * 4;
        const zero: NibbleVec = @splat(0);
        const lo_mask: NibbleVec = @splat(0x0f);
        const hi_shift: NibbleVec = @splat(@as(u8, 4));
        var pos = pos_ref.*;
        var nul_checked = nul_checked_ref.*;
        var local_best = best_ref.*;
        defer {
            pos_ref.* = pos;
            if (watch_nul) nul_checked_ref.* = nul_checked;
            best_ref.* = local_best;
        }

        // Phase 1: fast inner loop while no candidate match has been accepted yet (`local_best == null`).
        if (local_best == null) {
            if (gt.fp0_fast_ok) {
                const fast_extra: usize = fp - 1;
                var fp0_hits: u32 = 0;
                while (pos + stride + fast_extra <= haystack.len) {
                    var r0s: [4]NibbleVec = undefined;
                    var min_b: NibbleVec = @splat(1);
                    inline for (0..4) |w| {
                        const at = pos + w * nibble_lanes;
                        const b0: NibbleVec = haystack[at..][0..nibble_lanes].*;
                        r0s[w] = nibble_isa.lookup(lo_tab[0], b0 & lo_mask) & nibble_isa.lookup(hi_tab[0], b0 >> hi_shift);
                        if (watch_nul) min_b = if (w == 0) b0 else @min(min_b, b0);
                    }
                    const combined0 = (r0s[0] | r0s[1]) | (r0s[2] | r0s[3]);
                    const nul_mask: NibbleVec = if (watch_nul)
                        @select(u8, min_b == zero, @as(NibbleVec, @splat(0xFF)), zero)
                    else
                        zero;
                    const check_v = if (watch_nul) combined0 | nul_mask else combined0;
                    if (@reduce(.Or, check_v) == 0) {
                        @branchHint(.likely);
                        pos += stride;
                        if (watch_nul) nul_checked = pos;
                        continue;
                    }
                    const block_has_nul = watch_nul and @reduce(.Or, nul_mask) != 0;
                    if (watch_nul and !block_has_nul) nul_checked = pos + stride;
                    if (@reduce(.Or, combined0) != 0) {
                        fp0_hits += 1;
                        inline for (0..4) |w| {
                            const at = pos + w * nibble_lanes;
                            if (local_best != null and doneGrouped(gt, end_only, local_best, at, mode)) return .done;
                            if (@reduce(.Or, r0s[w]) != 0) {
                                const b1: NibbleVec = haystack[at + 1 ..][0..nibble_lanes].*;
                                var acc = r0s[w] & (nibble_isa.lookup(lo_tab[1], b1 & lo_mask) & nibble_isa.lookup(hi_tab[1], b1 >> hi_shift));
                                if (comptime fp == 3) {
                                    if (@reduce(.Or, acc) != 0) {
                                        const b2: NibbleVec = haystack[at + 2 ..][0..nibble_lanes].*;
                                        acc &= nibble_isa.lookup(lo_tab[2], b2 & lo_mask) & nibble_isa.lookup(hi_tab[2], b2 >> hi_shift);
                                    }
                                }
                                if (@reduce(.Or, acc) != 0) {
                                    if (self.scanGroupedVec(fp, 0, mode, end_only, gt, haystack, at, start, &local_best, acc)) return .done;
                                }
                            }
                        }
                    }
                    if (watch_nul and local_best == null and block_has_nul) {
                        if (memchr.find(nibble_lanes, haystack[0 .. pos + stride], nul_checked, 0)) |nul_at| {
                            nul_out.* = nul_at;
                            return .found_nul;
                        }
                        nul_checked = pos + stride;
                    }
                    pos += stride;
                    if (local_best != null or fp0_hits >= 4) break;
                }
            }

            if (local_best == null) {
                const shift_back: usize = if (comptime inline_fp3) 2 else 1;
                const extra_load: usize = if (comptime fp == 3 and !inline_fp3) 1 else 0;
                var prev_r0: NibbleVec = zero;
                var prev_r1: NibbleVec = zero;
                const start_1b = pos;
                var cur_pos = pos;
                while (cur_pos + stride + extra_load <= haystack.len) {
                    var accs: [4]NibbleVec = undefined;
                    var min_b: NibbleVec = @splat(1);
                    inline for (0..4) |w| {
                        const at = cur_pos + w * nibble_lanes;
                        const b: NibbleVec = haystack[at..][0..nibble_lanes].*;
                        const lo_idx = b & lo_mask;
                        const hi_idx = b >> hi_shift;
                        const r0 = nibble_isa.lookup(lo_tab[0], lo_idx) & nibble_isa.lookup(hi_tab[0], hi_idx);
                        const r1 = nibble_isa.lookup(lo_tab[1], lo_idx) & nibble_isa.lookup(hi_tab[1], hi_idx);
                        if (comptime inline_fp3) {
                            const r2 = nibble_isa.lookup(lo_tab[2], lo_idx) & nibble_isa.lookup(hi_tab[2], hi_idx);
                            const r0_s2 = nibble_isa.shift(prev_r0, r0, nibble_lanes - 2);
                            const r1_s1 = nibble_isa.shift(prev_r1, r1, nibble_lanes - 1);
                            accs[w] = (r0_s2 & r1_s1) & r2;
                            prev_r0 = r0;
                            prev_r1 = r1;
                        } else {
                            const r0_s1 = nibble_isa.shift(prev_r0, r0, nibble_lanes - 1);
                            accs[w] = r0_s1 & r1;
                            prev_r0 = r0;
                        }
                        if (watch_nul) min_b = if (w == 0) b else @min(min_b, b);
                    }
                    const combined = (accs[0] | accs[1]) | (accs[2] | accs[3]);
                    const nul_mask: NibbleVec = if (watch_nul)
                        @select(u8, min_b == zero, @as(NibbleVec, @splat(0xFF)), zero)
                    else
                        zero;
                    const check_v = if (watch_nul) combined | nul_mask else combined;
                    if (@reduce(.Or, check_v) == 0) {
                        @branchHint(.likely);
                        cur_pos += stride;
                        if (watch_nul) nul_checked = cur_pos;
                        continue;
                    }
                    const block_has_nul = watch_nul and @reduce(.Or, nul_mask) != 0;
                    if (watch_nul and !block_has_nul) nul_checked = cur_pos + stride;
                    inline for (0..4) |w| {
                        const at = cur_pos + w * nibble_lanes;
                        if (local_best != null and doneGrouped(gt, end_only, local_best, at -| shift_back, mode)) {
                            pos = if (cur_pos > start_1b) cur_pos - shift_back else start_1b;
                            return .done;
                        }
                        if (@reduce(.Or, accs[w]) != 0) {
                            const acc = if (comptime fp == 3 and !inline_fp3) blk: {
                                const b2: NibbleVec = haystack[at + 1 ..][0..nibble_lanes].*;
                                break :blk accs[w] & (nibble_isa.lookup(lo_tab[2], b2 & lo_mask) & nibble_isa.lookup(hi_tab[2], b2 >> hi_shift));
                            } else accs[w];
                            if (@reduce(.Or, acc) != 0) {
                                if (self.scanGroupedVec(fp, shift_back, mode, end_only, gt, haystack, at, start, &local_best, acc)) {
                                    pos = if (cur_pos > start_1b) cur_pos - shift_back else start_1b;
                                    return .done;
                                }
                            }
                        }
                    }
                    if (watch_nul and local_best == null and block_has_nul) {
                        if (memchr.find(nibble_lanes, haystack[0 .. cur_pos + stride], nul_checked, 0)) |nul_at| {
                            nul_out.* = nul_at;
                            return .found_nul;
                        }
                        nul_checked = cur_pos + stride;
                    }
                    cur_pos += stride;
                    if (local_best != null) break;
                }
                if (cur_pos > start_1b) pos = cur_pos - shift_back;
            }
        }

        // Phase 2: drain remaining window once `local_best != null` until `doneGrouped()` fires.
        const fast_extra2: usize = fp - 1;
        while (pos + stride + fast_extra2 <= haystack.len) {
            if (doneGrouped(gt, end_only, local_best, pos, mode)) return .done;
            var accs: [4]NibbleVec = undefined;
            inline for (0..4) |w| {
                const at = pos + w * nibble_lanes;
                const b0: NibbleVec = haystack[at..][0..nibble_lanes].*;
                var acc = nibble_isa.lookup(lo_tab[0], b0 & lo_mask) & nibble_isa.lookup(hi_tab[0], b0 >> hi_shift);
                const b1: NibbleVec = haystack[at + 1 ..][0..nibble_lanes].*;
                acc &= nibble_isa.lookup(lo_tab[1], b1 & lo_mask) & nibble_isa.lookup(hi_tab[1], b1 >> hi_shift);
                if (comptime inline_fp3) {
                    const b2: NibbleVec = haystack[at + 2 ..][0..nibble_lanes].*;
                    acc &= nibble_isa.lookup(lo_tab[2], b2 & lo_mask) & nibble_isa.lookup(hi_tab[2], b2 >> hi_shift);
                }
                accs[w] = acc;
            }
            const combined = (accs[0] | accs[1]) | (accs[2] | accs[3]);
            if (@reduce(.Or, combined) == 0) {
                pos += stride;
                continue;
            }
            inline for (0..4) |w| {
                const at = pos + w * nibble_lanes;
                if (doneGrouped(gt, end_only, local_best, at, mode)) return .done;
                if (@reduce(.Or, accs[w]) != 0) {
                    const acc = if (comptime fp == 3 and !inline_fp3) blk: {
                        const b2: NibbleVec = haystack[at + 2 ..][0..nibble_lanes].*;
                        break :blk accs[w] & (nibble_isa.lookup(lo_tab[2], b2 & lo_mask) & nibble_isa.lookup(hi_tab[2], b2 >> hi_shift));
                    } else accs[w];
                    if (@reduce(.Or, acc) != 0) {
                        if (self.scanGroupedVec(fp, 0, mode, end_only, gt, haystack, at, start, &local_best, acc)) return .done;
                    }
                }
            }
            pos += stride;
        }
        return .cont;
    }

    noinline fn scanGroupedVec(
        self: *const Ac,
        comptime fp: u8,
        comptime shift_back: usize,
        comptime mode: matcher.MatchMode,
        comptime end_only: bool,
        gt: *const GroupedTeddy,
        haystack: []const u8,
        pos: usize,
        start: usize,
        best: *?Cand,
        acc: NibbleVec,
    ) bool {
        const acc_bytes: [nibble_lanes]u8 = acc;
        if (comptime builtin.cpu.arch == .aarch64 and nibble_lanes == 16) {
            var bits = nonzero16(acc);
            while (bits != 0) {
                @branchHint(.unlikely);
                const tz = @ctz(bits);
                const lane: usize = tz >> 2;
                bits &= ~(@as(u64, 0xF) << @intCast(tz));
                const at = (pos + lane) - shift_back;
                if (at >= haystack.len) continue;
                if (best.* != null and doneGrouped(gt, end_only, best.*, at, mode)) return true;
                if (self.confirmGroupedAt(fp, end_only, gt, haystack, at, start, mode, best, acc_bytes[lane])) return true;
            }
            return false;
        } else if (comptime builtin.cpu.arch.endian() == .little) {
            const MaskInt = @Int(.unsigned, nibble_lanes);
            const zero: NibbleVec = @splat(0);
            var bits: MaskInt = @bitCast(acc != zero);
            while (bits != 0) {
                @branchHint(.unlikely);
                const lane: usize = @ctz(bits);
                bits &= bits - 1;
                const at = (pos + lane) - shift_back;
                if (at >= haystack.len) continue;
                if (best.* != null and doneGrouped(gt, end_only, best.*, at, mode)) return true;
                if (self.confirmGroupedAt(fp, end_only, gt, haystack, at, start, mode, best, acc_bytes[lane])) return true;
            }
            return false;
        } else if (comptime nibble_lanes == 16) {
            var bits = nonzero16(acc);
            while (bits != 0) {
                @branchHint(.unlikely);
                const tz = @ctz(bits);
                const lane: usize = tz >> 2;
                bits &= ~(@as(u64, 0xF) << @intCast(tz));
                const at = (pos + lane) - shift_back;
                if (at >= haystack.len) continue;
                if (best.* != null and doneGrouped(gt, end_only, best.*, at, mode)) return true;
                if (self.confirmGroupedAt(fp, end_only, gt, haystack, at, start, mode, best, acc_bytes[lane])) return true;
            }
            return false;
        } else {
            const halves: [2]@Vector(16, u8) = @bitCast(acc);
            var half: usize = 0;
            while (half < 2) : (half += 1) {
                var bits = nonzero16(halves[half]);
                while (bits != 0) {
                    @branchHint(.unlikely);
                    const tz = @ctz(bits);
                    const lane: usize = half * 16 + (tz >> 2);
                    bits &= ~(@as(u64, 0xF) << @intCast(tz));
                    const at = (pos + lane) - shift_back;
                    if (at >= haystack.len) continue;
                    if (best.* != null and doneGrouped(gt, end_only, best.*, at, mode)) return true;
                    if (self.confirmGroupedAt(fp, end_only, gt, haystack, at, start, mode, best, acc_bytes[lane])) return true;
                }
            }
            return false;
        }
    }

    inline fn confirmGroupedAt(
        self: *const Ac,
        comptime fp: u8,
        comptime end_only: bool,
        gt: *const GroupedTeddy,
        haystack: []const u8,
        at: usize,
        start: usize,
        comptime mode: matcher.MatchMode,
        best: *?Cand,
        bucket_mask: u8,
    ) bool {
        if (at + fp > haystack.len) return false;
        var key_bits: u32 = 0;
        var bm = bucket_mask;
        while (bm != 0) {
            const bucket = @ctz(bm);
            bm &= bm - 1;
            key_bits |= gt.bucket_keys[bucket];
        }

        var found = false;
        while (key_bits != 0) {
            const g: usize = @ctz(key_bits);
            key_bits &= key_bits - 1;
            const k = &gt.keys[g];

            // O(1) exact fp-byte key verification rejects Teddy ghost-byte false positives immediately.
            if (self.ignore_case) {
                if (ascii.fold(haystack[at]) != k.bytes[0]) continue;
                if (ascii.fold(haystack[at + 1]) != k.bytes[1]) continue;
                if (comptime fp == 3) {
                    if (ascii.fold(haystack[at + 2]) != k.bytes[2]) continue;
                }
            } else {
                if (haystack[at] != k.bytes[0] or haystack[at + 1] != k.bytes[1]) continue;
                if (comptime fp == 3) {
                    if (haystack[at + 2] != k.bytes[2]) continue;
                }
            }

            if (k.count == 1) {
                const a = gt.anchors[k.begin];
                if (at >= a.offset) {
                    const pat_start = at - @as(usize, a.offset);
                    if (pat_start >= start) {
                        const pat = self.patterns[a.id];
                        if (matchesAtFast(pat, haystack, pat_start, self.ignore_case)) {
                            consider(best, pat_start, pat_start + pat.len, a.id, mode);
                            found = true;
                            if (comptime mode == .leftmost_first) {
                                if (gt.max_offset == 0) return true;
                            }
                        }
                    }
                }
                break;
            }

            // Multi-pattern group: verify the shared common slice around the key in O(1).
            if (at < k.common_back) break;
            const c_start = at - @as(usize, k.common_back);
            if (c_start < start) break;
            const c_end = at + fp + @as(usize, k.common_fwd);
            if (c_end > haystack.len) break;
            const sample = self.patterns[k.sample_id];
            const sample_slice = sample[k.sample_off - k.common_back .. k.sample_off + fp + k.common_fwd];
            if (!matchesAtFast(sample_slice, haystack, c_start, self.ignore_case)) break;

            const list = gt.anchors[k.begin..][0..k.count];
            if (!k.has_short_pat) {
                if (c_end >= haystack.len) break;
                const nb = if (self.ignore_case) ascii.fold(haystack[c_end]) else haystack[c_end];
                if ((k.next_byte_mask[nb >> 6] & (@as(u64, 1) << @intCast(nb & 63))) == 0) break;
                if (k.count > 8) {
                    var lo_idx: usize = 0;
                    var hi_idx: usize = list.len;
                    while (lo_idx < hi_idx) {
                        const mid = lo_idx + (hi_idx - lo_idx) / 2;
                        if (list[mid].next_byte < nb) lo_idx = mid + 1 else hi_idx = mid;
                    }
                    var idx = lo_idx;
                    while (idx < list.len and list[idx].next_byte == nb) : (idx += 1) {
                        const a = list[idx];
                        if (at < a.offset) continue;
                        const pat_start = at - @as(usize, a.offset);
                        if (pat_start < start) continue;
                        const pat = self.patterns[a.id];
                        if (!matchesAtFast(pat, haystack, pat_start, self.ignore_case)) continue;
                        consider(best, pat_start, pat_start + pat.len, a.id, mode);
                        found = true;
                    }
                } else {
                    for (list) |a| {
                        if (a.next_byte != nb) continue;
                        if (at < a.offset) continue;
                        const pat_start = at - @as(usize, a.offset);
                        if (pat_start < start) continue;
                        const pat = self.patterns[a.id];
                        if (!matchesAtFast(pat, haystack, pat_start, self.ignore_case)) continue;
                        consider(best, pat_start, pat_start + pat.len, a.id, mode);
                        found = true;
                    }
                }
            } else {
                for (list) |a| {
                    if (at < a.offset) continue;
                    const pat_start = at - @as(usize, a.offset);
                    if (pat_start < start) continue;
                    const pat = self.patterns[a.id];
                    if (!matchesAtFast(pat, haystack, pat_start, self.ignore_case)) continue;
                    consider(best, pat_start, pat_start + pat.len, a.id, mode);
                    found = true;
                }
            }
            break;
        }
        if (found and doneGrouped(gt, end_only, best.*, at + 1, mode)) return true;
        return false;
    }

    inline fn doneGrouped(
        gt: *const GroupedTeddy,
        comptime end_only: bool,
        best: ?Cand,
        at: usize,
        comptime mode: matcher.MatchMode,
    ) bool {
        const chosen = best orelse return false;
        return switch (mode) {
            .leftmost_first => at -| @as(usize, gt.max_offset) > chosen.start,
            .earliest => if (comptime end_only)
                at + @as(usize, gt.min_tail_len) >= chosen.end
            else
                at + @as(usize, gt.min_tail_len) > chosen.end,
        };
    }
};

const BuildNode = struct {
    first_child: u32 = 0,
    next_sibling: u32 = 0,
    fail: u32 = 0,
    out_head: u32 = 0,
    child_count: u16 = 0,
    edge_byte: u8 = 0,
};

const BuildOut = struct {
    len: u32,
    id: u32,
    next: u32,
};

pub fn build(
    allocator: std.mem.Allocator,
    patterns: []const []const u8,
    ignore_case: bool,
) !Ac {
    var max_len: u32 = 0;
    var empty_id: ?u32 = null;
    var total_pat_bytes: usize = 0;
    var non_empty_count: usize = 0;
    for (patterns, 0..) |pat, id_usize| {
        if (pat.len > std.math.maxInt(u32)) return error.OutOfMemory;
        const id: u32 = @intCast(id_usize);
        if (pat.len == 0) {
            if (empty_id == null) empty_id = id;
            continue;
        }
        non_empty_count += 1;
        total_pat_bytes +|= pat.len;
        max_len = @max(max_len, @as(u32, @intCast(pat.len)));
    }

    // Fast path: if all non-empty patterns fit within 16 distinct rarest anchor bytes,
    // search uses SIMD anchor scanning directly and never touches the automaton tables.
    const anchor = try buildAnchor(allocator, patterns, ignore_case);
    if (anchor.use) {
        return .{
            .dense = &.{},
            .dense_count = 0,
            .class_of = @splat(0),
            .nclasses = 1,
            .inv_nclasses = @as(u64, 1) << 32,
            .sparse_states = &.{},
            .sparse_edge_bytes = &.{},
            .sparse_edge_next = &.{},
            .out_head = &.{},
            .outs = &.{},
            .max_len = max_len,
            .empty_id = empty_id,
            .ignore_case = ignore_case,
            .patterns = patterns,
            .anchored = anchor.items,
            .spans = anchor.spans,
            .members = anchor.members,
            .max_off = anchor.max_off,
            .min_len = anchor.min_len,
            .use_anchor = true,
            .use_nibble_skip = false,
            .start_lo = @splat(0),
            .start_hi = @splat(0),
            .grouped = null,
            .allocator = allocator,
        };
    }

    // Fast path 2: when a large pattern set collapses into <= 24 unique rarest 3-byte
    // (or <= 12 unique 2-byte) fingerprints, use a grouped SIMD Teddy prefilter with O(1)
    // key/common-window verification and skip building the full AC tables altogether.
    const rt_feats = if (comptime runtime_nibble_isa) cpuid.detectX86() else cpuid.X86Features{};
    const rt_avx2 = if (comptime runtime_nibble_isa) rt_feats.avx2 else false;
    if (comptime has_nibble_isa) {
        const grouped_isa_ok = if (comptime static_nibble_isa)
            true
        else if (comptime runtime_nibble_isa)
            rt_feats.ssse3
        else
            false;
        if (grouped_isa_ok and empty_id == null and non_empty_count > 0) {
            if (try tryBuildGroupedTeddy(allocator, patterns, non_empty_count, ignore_case)) |gt| {
                return .{
                    .dense = &.{},
                    .dense_count = 0,
                    .class_of = @splat(0),
                    .nclasses = 1,
                    .inv_nclasses = @as(u64, 1) << 32,
                    .sparse_states = &.{},
                    .sparse_edge_bytes = &.{},
                    .sparse_edge_next = &.{},
                    .out_head = &.{},
                    .outs = &.{},
                    .max_len = max_len,
                    .empty_id = empty_id,
                    .ignore_case = ignore_case,
                    .patterns = patterns,
                    .anchored = &.{},
                    .spans = @splat(.{}),
                    .members = .{},
                    .max_off = gt.max_offset,
                    .min_len = gt.min_tail_len,
                    .use_anchor = false,
                    .use_nibble_skip = false,
                    .use_avx2_rt = rt_avx2,
                    .start_lo = @splat(0),
                    .start_hi = @splat(0),
                    .grouped = gt,
                    .allocator = allocator,
                };
            }
        }
    }

    // 1. Build compact linked-edge trie (20 bytes/node, zero per-node heap allocations).
    var nodes: std.ArrayList(BuildNode) = .empty;
    defer nodes.deinit(allocator);
    try nodes.ensureTotalCapacity(allocator, @min(total_pat_bytes +| 1, 65_536));
    try nodes.append(allocator, .{});

    var build_outs: std.ArrayList(BuildOut) = .empty;
    defer build_outs.deinit(allocator);
    try build_outs.ensureTotalCapacity(allocator, @min(non_empty_count, 65_536));

    var root_children: [256]u32 = @splat(0);
    var used_bytes: [256]bool = @splat(false);

    for (patterns, 0..) |pat, id_usize| {
        if (pat.len == 0) continue;
        const id: u32 = @intCast(id_usize);
        var state: u32 = 0;
        for (pat) |raw| {
            const byte = if (ignore_case) ascii.fold(raw) else raw;
            used_bytes[byte] = true;
            if (state == 0) {
                const child = root_children[byte];
                if (child == 0) {
                    if (nodes.items.len > payload_mask) return error.OutOfMemory;
                    const created: u32 = @intCast(nodes.items.len);
                    try nodes.append(allocator, .{ .edge_byte = byte });
                    root_children[byte] = created;
                    nodes.items[0].child_count += 1;
                    state = created;
                } else {
                    state = child;
                }
            } else {
                if (findChild(nodes.items, state, byte)) |child| {
                    state = child;
                } else {
                    if (nodes.items.len > payload_mask) return error.OutOfMemory;
                    const created: u32 = @intCast(nodes.items.len);
                    const prev_first = nodes.items[state].first_child;
                    try nodes.append(allocator, .{
                        .next_sibling = prev_first,
                        .edge_byte = byte,
                    });
                    nodes.items[state].first_child = created;
                    nodes.items[state].child_count += 1;
                    state = created;
                }
            }
        }
        const prev_out = nodes.items[state].out_head;
        try build_outs.append(allocator, .{
            .len = @intCast(pat.len),
            .id = id,
            .next = prev_out,
        });
        nodes.items[state].out_head = @intCast(build_outs.items.len);
    }

    const nstates: usize = nodes.items.len;

    // 2. BFS traversal: compute failure links in O(nstates) and establish BFS state numbering
    //    (depth 0, then all depth 1, then all depth 2, ...).
    const bfs_order = try allocator.alloc(u32, nstates);
    defer allocator.free(bfs_order);
    const old_to_new = try allocator.alloc(u32, nstates);
    defer allocator.free(old_to_new);

    bfs_order[0] = 0;
    old_to_new[0] = 0;
    var q_len: usize = 1;
    // Enqueue depth-1 states ordered by byte frequency descending so hot text prefixes claim dense slots first.
    for (bytes_by_freq_desc) |b| {
        const cid = root_children[b];
        if (cid != 0) {
            nodes.items[cid].fail = 0;
            old_to_new[cid] = @intCast(q_len);
            bfs_order[q_len] = cid;
            q_len += 1;
        }
    }
    const depth1_end: usize = q_len;

    // Expand depth-1 states with their children also sorted by byte frequency descending.
    var q_at: usize = 1;
    var d1_children: [256]u32 = undefined;
    while (q_at < depth1_end) : (q_at += 1) {
        const u = bfs_order[q_at];
        var cnt: usize = 0;
        var v = nodes.items[u].first_child;
        while (v != 0) : (v = nodes.items[v].next_sibling) {
            d1_children[cnt] = v;
            cnt += 1;
        }
        if (cnt > 1) {
            var a: usize = 1;
            while (a < cnt) : (a += 1) {
                const kv = d1_children[a];
                const kb = nodes.items[kv].edge_byte;
                const kr = frequency.default_rank[kb];
                var j = a;
                while (j > 0) : (j -= 1) {
                    const pv = d1_children[j - 1];
                    const pb = nodes.items[pv].edge_byte;
                    const pr = frequency.default_rank[pb];
                    if (pr > kr or (pr == kr and pb < kb)) break;
                    d1_children[j] = pv;
                }
                d1_children[j] = kv;
            }
        }
        for (d1_children[0..cnt]) |child| {
            const b = nodes.items[child].edge_byte;
            // Depth-1 nodes always have fail == 0, so a depth-2 child's failure link is root_children[b].
            nodes.items[child].fail = root_children[b];
            old_to_new[child] = @intCast(q_len);
            bfs_order[q_len] = child;
            q_len += 1;
        }
    }
    const depth2_end: usize = q_len;

    while (q_at < q_len) : (q_at += 1) {
        const u = bfs_order[q_at];
        var v = nodes.items[u].first_child;
        while (v != 0) : (v = nodes.items[v].next_sibling) {
            const b = nodes.items[v].edge_byte;
            var f = nodes.items[u].fail;
            var dest: u32 = 0;
            while (true) {
                if (f == 0) {
                    dest = root_children[b];
                    break;
                }
                if (findChild(nodes.items, f, b)) |hit| {
                    dest = hit;
                    break;
                }
                f = nodes.items[f].fail;
            }
            nodes.items[v].fail = dest;
            old_to_new[v] = @intCast(q_len);
            bfs_order[q_len] = v;
            q_len += 1;
        }
    }
    std.debug.assert(q_len == nstates);

    // 3. O(256) exact byte equivalence classes: in an AC trie every active byte has a unique
    //    incoming edge label so no two active bytes can merge; all unused bytes share dead class 0.
    var used_count: usize = 0;
    for (used_bytes) |u_flag| {
        if (u_flag) used_count += 1;
    }
    var class_of: [256]u8 = @splat(0);
    var nclasses: u16 = 1;
    if (used_count == 256) {
        for (0..256) |b| class_of[b] = @intCast(b);
        nclasses = 256;
    } else {
        var next_cls: u8 = 1;
        for (0..256) |b| {
            if (used_bytes[b]) {
                class_of[b] = next_cls;
                next_cls +%= 1;
            }
        }
        nclasses = @intCast(used_count + 1);
    }
    if (ignore_case) {
        for ('A'..'Z' + 1) |b| class_of[b] = class_of[b + 32];
    }
    const inv_nclasses: u64 = ((@as(u64, 1) << 32) + @as(u64, nclasses) - 1) / @as(u64, nclasses);

    // 4. Shared suffix-linked output lists in BFS order: O(patterns) space, never quadratic.
    const out_head = try allocator.alloc(u32, nstates);
    errdefer allocator.free(out_head);
    const outs = if (build_outs.items.len != 0)
        try allocator.alloc(Out, build_outs.items.len)
    else
        @as([]Out, &.{});
    errdefer if (outs.len != 0) allocator.free(outs);

    out_head[0] = sentinel;
    var out_cursor: usize = 0;
    for (1..nstates) |new_s| {
        const old_s = bfs_order[new_s];
        const fail_new = old_to_new[nodes.items[old_s].fail];
        const inherited = out_head[fail_new];
        var b_link = nodes.items[old_s].out_head;
        if (b_link == sentinel) {
            out_head[new_s] = inherited;
        } else {
            out_head[new_s] = @intCast(out_cursor + 1);
            while (b_link != sentinel) {
                const bo = build_outs.items[b_link - 1];
                const next_b = bo.next;
                outs[out_cursor] = .{
                    .len = bo.len,
                    .id = bo.id,
                    .next = if (next_b != sentinel) @intCast(out_cursor + 2) else inherited,
                };
                out_cursor += 1;
                b_link = next_b;
            }
        }
    }
    std.debug.assert(out_cursor == build_outs.items.len);

    // 5. Build cache-resident dense prefix (BFS states 0..dense_count-1) + compact sparse NFA tail.
    const base_dense_cap = dense_budget_cells / @as(usize, nclasses);
    const depth2_dense_cap = @min(depth2_end, dense_depth2_budget_cells / @as(usize, nclasses));
    const dense_count_usize: usize = @max(@as(usize, 1), @min(nstates, @max(base_dense_cap, depth2_dense_cap)));
    const dense_count: u32 = @intCast(dense_count_usize);
    const dense_cells = dense_count_usize * @as(usize, nclasses);
    const dense = try allocator.alloc(u32, dense_cells);
    errdefer allocator.free(dense);

    // Root row (state 0)
    @memset(dense[0..nclasses], 0);
    for (0..256) |b| {
        const cid = root_children[b];
        if (cid != 0) {
            dense[class_of[b]] = encodeState(old_to_new[cid], dense_count, nclasses, out_head);
        }
    }

    // Dense rows 1..dense_count-1: in BFS order fail[s] < s < dense_count ALWAYS, so inheriting
    // failure transitions is a single row memcpy followed by direct trie child overwrites.
    for (1..dense_count_usize) |new_s| {
        const old_s = bfs_order[new_s];
        const fail_new: usize = old_to_new[nodes.items[old_s].fail];
        std.debug.assert(fail_new < new_s);
        const dst_off = new_s * @as(usize, nclasses);
        const src_off = fail_new * @as(usize, nclasses);
        @memcpy(dense[dst_off..][0..nclasses], dense[src_off..][0..nclasses]);
        var v = nodes.items[old_s].first_child;
        while (v != 0) : (v = nodes.items[v].next_sibling) {
            dense[dst_off + class_of[nodes.items[v].edge_byte]] =
                encodeState(old_to_new[v], dense_count, nclasses, out_head);
        }
    }

    // Compact sparse NFA states (dense_count..nstates-1)
    const sparse_count = nstates - dense_count_usize;
    var sparse_states: []SparseState = &.{};
    var sparse_edge_bytes: []u8 = &.{};
    var sparse_edge_next: []u32 = &.{};

    if (sparse_count != 0) {
        var total_sparse_edges: usize = 0;
        for (dense_count_usize..nstates) |new_s| {
            total_sparse_edges += nodes.items[bfs_order[new_s]].child_count;
        }
        sparse_states = try allocator.alloc(SparseState, sparse_count);
        errdefer allocator.free(sparse_states);
        if (total_sparse_edges != 0) {
            sparse_edge_bytes = try allocator.alloc(u8, total_sparse_edges);
            errdefer allocator.free(sparse_edge_bytes);
            sparse_edge_next = try allocator.alloc(u32, total_sparse_edges);
            errdefer allocator.free(sparse_edge_next);
        }

        var edge_cursor: usize = 0;
        var tmp_bytes: [256]u8 = undefined;
        var tmp_next: [256]u32 = undefined;

        for (0..sparse_count) |s_idx| {
            const new_s = dense_count_usize + s_idx;
            const old_s = bfs_order[new_s];
            const fail_new = old_to_new[nodes.items[old_s].fail];
            const fail_enc: u32 = if (fail_new < dense_count)
                fail_new * @as(u32, nclasses)
            else
                sparse_bit | (fail_new - dense_count);

            var cnt: usize = 0;
            var v = nodes.items[old_s].first_child;
            while (v != 0) : (v = nodes.items[v].next_sibling) {
                tmp_bytes[cnt] = nodes.items[v].edge_byte;
                tmp_next[cnt] = encodeState(old_to_new[v], dense_count, nclasses, out_head);
                cnt += 1;
            }
            // Insertion sort edges by byte ascending for binary search when cnt > 8.
            if (cnt > 1) {
                var a: usize = 1;
                while (a < cnt) : (a += 1) {
                    const kb = tmp_bytes[a];
                    const kn = tmp_next[a];
                    var j = a;
                    while (j > 0 and tmp_bytes[j - 1] > kb) : (j -= 1) {
                        tmp_bytes[j] = tmp_bytes[j - 1];
                        tmp_next[j] = tmp_next[j - 1];
                    }
                    tmp_bytes[j] = kb;
                    tmp_next[j] = kn;
                }
            }
            if (cnt != 0) {
                @memcpy(sparse_edge_bytes[edge_cursor..][0..cnt], tmp_bytes[0..cnt]);
                @memcpy(sparse_edge_next[edge_cursor..][0..cnt], tmp_next[0..cnt]);
            }
            sparse_states[s_idx] = .{
                .fail = fail_enc,
                .edge_off = @intCast(edge_cursor),
                .edge_len = @intCast(cnt),
            };
            edge_cursor += cnt;
        }
        std.debug.assert(edge_cursor == total_sparse_edges);
    }

    // 6. Start-byte nibble SIMD prefilter tables.
    var start_lo: [16]u8 = @splat(0);
    var start_hi: [16]u8 = @splat(0);
    for (0..256) |b| {
        if (dense[class_of[b]] != 0) {
            const bit: u8 = @as(u8, 1) << @as(u3, @truncate(b >> 4));
            start_lo[b & 0x0f] |= bit;
            start_hi[b >> 4] |= bit;
        }
    }
    var nibble_pass: usize = 0;
    for (0..256) |b| {
        if ((start_lo[b & 0x0f] & start_hi[b >> 4]) != 0) nibble_pass += 1;
    }

    const isa_ok = if (comptime static_nibble_isa)
        true
    else if (comptime runtime_nibble_isa)
        rt_feats.ssse3
    else
        false;
    const use_nibble_skip = isa_ok and nibble_pass <= 160;

    return .{
        .dense = dense,
        .dense_count = dense_count,
        .class_of = class_of,
        .nclasses = nclasses,
        .inv_nclasses = inv_nclasses,
        .sparse_states = sparse_states,
        .sparse_edge_bytes = sparse_edge_bytes,
        .sparse_edge_next = sparse_edge_next,
        .out_head = out_head,
        .outs = outs,
        .max_len = max_len,
        .empty_id = empty_id,
        .ignore_case = ignore_case,
        .patterns = patterns,
        .anchored = anchor.items,
        .spans = anchor.spans,
        .members = anchor.members,
        .max_off = anchor.max_off,
        .min_len = anchor.min_len,
        .use_anchor = false,
        .use_nibble_skip = use_nibble_skip,
        .use_avx2_rt = rt_avx2,
        .start_lo = start_lo,
        .start_hi = start_hi,
        .allocator = allocator,
    };
}

inline fn findChild(nodes: []const BuildNode, parent: u32, byte: u8) ?u32 {
    var cur = nodes[parent].first_child;
    while (cur != 0) : (cur = nodes[cur].next_sibling) {
        if (nodes[cur].edge_byte == byte) return cur;
    }
    return null;
}

inline fn encodeState(new_s: u32, dense_count: u32, nclasses: u16, out_head: []const u32) u32 {
    const match_flag: u32 = if (out_head[new_s] != sentinel) match_bit else 0;
    if (new_s < dense_count) {
        return match_flag | (new_s * @as(u32, nclasses));
    }
    return match_flag | sparse_bit | (new_s - dense_count);
}

inline fn divNclasses(row_off: u32, inv_nclasses: u64) usize {
    return @intCast((@as(u64, row_off) * inv_nclasses) >> 32);
}

fn consider(best: *?Cand, start: usize, end: usize, id: u32, mode: matcher.MatchMode) void {
    const cand = Cand{ .start = start, .end = end, .id = id };
    if (best.*) |cur| {
        if (prefer(cand, cur, mode)) best.* = cand;
    } else best.* = cand;
}

fn prefer(a: Cand, b: Cand, mode: matcher.MatchMode) bool {
    switch (mode) {
        .earliest => {
            if (a.end != b.end) return a.end < b.end;
            if (a.start != b.start) return a.start < b.start;
            return a.id < b.id;
        },
        .leftmost_first => {
            if (a.start != b.start) return a.start < b.start;
            return a.id < b.id;
        },
    }
}

fn toMatch(best: ?Cand) ?matcher.Match {
    const cand = best orelse return null;
    return .{ .start = cand.start, .end = cand.end, .pattern_id = cand.id };
}

fn equalAt(pat: []const u8, hay: []const u8, ignore: bool) bool {
    return if (ignore) std.ascii.eqlIgnoreCase(pat, hay) else std.mem.eql(u8, pat, hay);
}

inline fn matchesAtFast(pat: []const u8, haystack: []const u8, at: usize, ignore: bool) bool {
    const m = pat.len;
    if (at > haystack.len or m > haystack.len - at) return false;
    const slice = haystack[at..][0..m];
    if (!ignore) {
        if (m <= 16) {
            if (m >= 8) {
                const a0: u64 = @bitCast(pat[0..8].*);
                const b0: u64 = @bitCast(slice[0..8].*);
                const a1: u64 = @bitCast(pat[m - 8 ..][0..8].*);
                const b1: u64 = @bitCast(slice[m - 8 ..][0..8].*);
                return ((a0 ^ b0) | (a1 ^ b1)) == 0;
            }
            if (m >= 4) {
                const a0: u32 = @bitCast(pat[0..4].*);
                const b0: u32 = @bitCast(slice[0..4].*);
                const a1: u32 = @bitCast(pat[m - 4 ..][0..4].*);
                const b1: u32 = @bitCast(slice[m - 4 ..][0..4].*);
                return ((a0 ^ b0) | (a1 ^ b1)) == 0;
            }
            if (m >= 2) {
                const a0: u16 = @bitCast(pat[0..2].*);
                const b0: u16 = @bitCast(slice[0..2].*);
                const a1: u16 = @bitCast(pat[m - 2 ..][0..2].*);
                const b1: u16 = @bitCast(slice[m - 2 ..][0..2].*);
                return ((a0 ^ b0) | (a1 ^ b1)) == 0;
            }
            return m == 0 or pat[0] == slice[0];
        }
        return std.mem.eql(u8, pat, slice);
    }
    return std.ascii.eqlIgnoreCase(pat, slice);
}

fn nonzero16(block: @Vector(16, u8)) u64 {
    const hits = block != @as(@Vector(16, u8), @splat(0));
    const flags: @Vector(16, u8) = @select(u8, hits, @as(@Vector(16, u8), @splat(@as(u8, 0xFF))), @as(@Vector(16, u8), @splat(@as(u8, 0))));
    return memchr.nibbleMask(flags);
}

fn pickGroupWindow(pat: []const u8, fp: u8, ignore_case: bool) struct { off: u32, key: [3]u8 } {
    const max_scan = @min(pat.len - fp + 1, 64);
    var best_off: usize = 0;
    var best_score: u32 = std.math.maxInt(u32);
    for (0..max_scan) |off| {
        const w = pat[off .. off + fp];
        var score: u32 = 0;
        for (0..fp) |k| {
            const raw = w[k];
            const b = if (ignore_case) ascii.fold(raw) else raw;
            const forms = ascii.caseVariants(b);
            const r: u32 = if (ignore_case)
                @max(frequency.default_rank[forms[0]], frequency.default_rank[forms[1]])
            else
                frequency.default_rank[b];
            score += r;
            if (b == '=' or b == ':') score += 120;
        }
        // Penalize all-digit runs (common in timestamps/counters), while keeping mixed hex/alnum rare.
        if (fp >= 2 and std.ascii.isDigit(w[0]) and std.ascii.isDigit(w[1])) {
            if (fp == 3 and std.ascii.isDigit(w[2])) {
                score += 380;
            } else {
                score += 140;
            }
        } else if (fp == 3 and std.ascii.isDigit(w[1]) and std.ascii.isDigit(w[2])) {
            score += 140;
        }
        // Only penalize adjacent repeated common bytes; keep rare repeats like "ZZZ" intact so
        // shared-prefix missing patterns collapse into a single rare key.
        if (fp >= 2 and ascii.eq(w[0], w[1], ignore_case)) {
            const b0 = if (ignore_case) ascii.fold(w[0]) else w[0];
            if (frequency.default_rank[b0] > 100) score += 100;
        }
        if (fp == 3 and ascii.eq(w[1], w[2], ignore_case)) {
            const b1 = if (ignore_case) ascii.fold(w[1]) else w[1];
            if (frequency.default_rank[b1] > 100) score += 100;
        }
        score = score * 64 + @as(u32, @intCast(off));
        if (score < best_score) {
            best_score = score;
            best_off = off;
        }
    }
    var key: [3]u8 = .{ 0, 0, 0 };
    for (0..fp) |k| {
        const raw = pat[best_off + k];
        key[k] = if (ignore_case) ascii.fold(raw) else raw;
    }
    return .{ .off = @intCast(best_off), .key = key };
}

fn tryBuildGroupedTeddy(
    allocator: std.mem.Allocator,
    patterns: []const []const u8,
    non_empty_count: usize,
    ignore_case: bool,
) !?*GroupedTeddy {
    var min_len: usize = std.math.maxInt(usize);
    for (patterns) |pat| {
        if (pat.len < 2) return null;
        min_len = @min(min_len, pat.len);
    }
    const fp: u8 = @intCast(@min(min_len, 3));
    const key_cap: usize = if (fp == 3) max_group_keys else 12;

    const DraftItem = struct { offset: u32, id: u32, key_idx: u8 };
    const draft = try allocator.alloc(DraftItem, non_empty_count);
    defer allocator.free(draft);

    var unique_keys: [max_group_keys][3]u8 = undefined;
    var key_counts: [max_group_keys]u32 = @splat(0);
    var num_keys: usize = 0;
    var max_offset: u32 = 0;
    var min_tail_len: u32 = std.math.maxInt(u32);
    var filled: usize = 0;

    for (patterns, 0..) |pat, id_usize| {
        const pick = pickGroupWindow(pat, fp, ignore_case);
        var found_idx: ?usize = null;
        for (0..num_keys) |g| {
            const uk = unique_keys[g];
            if (uk[0] == pick.key[0] and uk[1] == pick.key[1] and (fp == 2 or uk[2] == pick.key[2])) {
                found_idx = g;
                break;
            }
        }
        const g_idx = found_idx orelse blk: {
            if (num_keys >= key_cap) return null;
            const created = num_keys;
            unique_keys[created] = pick.key;
            num_keys += 1;
            break :blk created;
        };
        key_counts[g_idx] += 1;
        draft[filled] = .{ .offset = pick.off, .id = @intCast(id_usize), .key_idx = @intCast(g_idx) };
        filled += 1;
        max_offset = @max(max_offset, pick.off);
        min_tail_len = @min(min_tail_len, @as(u32, @intCast(pat.len)) - pick.off);
    }
    if (num_keys == 0) return null;

    const anchors = try allocator.alloc(GroupAnchor, filled);
    errdefer allocator.free(anchors);
    const gt = try allocator.create(GroupedTeddy);
    errdefer allocator.destroy(gt);

    gt.* = .{
        .fp = fp,
        .key_count = @intCast(num_keys),
        .fp0_fast_ok = false,
        .max_offset = max_offset,
        .min_tail_len = min_tail_len,
        .lo = @splat(@splat(0)),
        .hi = @splat(@splat(0)),
        .bucket_keys = @splat(0),
        .keys = @splat(.{}),
        .anchors = anchors,
    };

    var cursor: u32 = 0;
    for (0..num_keys) |g| {
        gt.keys[g] = .{
            .bytes = unique_keys[g],
            .begin = cursor,
            .count = key_counts[g],
        };
        cursor += key_counts[g];
    }
    var placed: [max_group_keys]u32 = @splat(0);
    for (draft[0..filled]) |item| {
        const g = item.key_idx;
        const dst = gt.keys[g].begin + placed[g];
        anchors[dst] = .{ .offset = item.offset, .id = item.id };
        placed[g] += 1;
    }

    // Compute per-group common slice around the fingerprint key and optional next-byte filter/sorting.
    const AnchorSort = struct {
        fn lessThan(_: void, a: GroupAnchor, b: GroupAnchor) bool {
            if (a.next_byte != b.next_byte) return a.next_byte < b.next_byte;
            return a.id < b.id;
        }
    };
    for (0..num_keys) |g| {
        const k = &gt.keys[g];
        const list = anchors[k.begin..][0..k.count];
        const first = list[0];
        const p0 = patterns[first.id];
        k.sample_id = first.id;
        k.sample_off = first.offset;
        if (k.count == 1) continue;

        var c_back: usize = first.offset;
        var c_fwd: usize = p0.len - first.offset - fp;
        for (list[1..]) |a| {
            const p = patterns[a.id];
            const max_b = @min(c_back, @as(usize, a.offset));
            var b_len: usize = 0;
            while (b_len < max_b) : (b_len += 1) {
                if (!ascii.eq(p0[first.offset - 1 - b_len], p[a.offset - 1 - b_len], ignore_case)) break;
            }
            c_back = b_len;

            const max_f = @min(c_fwd, p.len - a.offset - fp);
            var f_len: usize = 0;
            while (f_len < max_f) : (f_len += 1) {
                if (!ascii.eq(p0[first.offset + fp + f_len], p[a.offset + fp + f_len], ignore_case)) break;
            }
            c_fwd = f_len;
        }
        k.common_back = @intCast(c_back);
        k.common_fwd = @intCast(c_fwd);

        var any_short = false;
        for (list) |a| {
            const p = patterns[a.id];
            if (p.len <= @as(usize, a.offset) + fp + c_fwd) {
                any_short = true;
                break;
            }
        }
        k.has_short_pat = any_short;
        if (!any_short) {
            var nb_counts: [256]u32 = @splat(0);
            var max_nb_count: u32 = 0;
            for (list) |*a| {
                const p = patterns[a.id];
                const raw = p[@as(usize, a.offset) + fp + c_fwd];
                const nb = if (ignore_case) ascii.fold(raw) else raw;
                a.next_byte = nb;
                k.next_byte_mask[nb >> 6] |= (@as(u64, 1) << @intCast(nb & 63));
                nb_counts[nb] += 1;
                if (nb_counts[nb] > max_nb_count) max_nb_count = nb_counts[nb];
            }
            // Guard against large groups with only a short shared substring (< 8 bytes) and many
            // patterns per next-byte bucket, where the hybrid AC automaton guarantees O(1)/byte.
            const common_len = c_back + fp + c_fwd;
            if (k.count > 16 and max_nb_count > 16 and common_len < 8) {
                allocator.free(anchors);
                allocator.destroy(gt);
                return null;
            }
            if (k.count > 8) {
                std.sort.pdq(GroupAnchor, list, {}, AnchorSort.lessThan);
            }
        } else {
            const common_len = c_back + fp + c_fwd;
            if (k.count > 16 and common_len < 8) {
                allocator.free(anchors);
                allocator.destroy(gt);
                return null;
            }
        }
    }

    // Balanced ghost-byte-aware bucket assignment for the `num_keys` unique fingerprints.
    var bucket_cnt: [num_group_buckets]u8 = @splat(0);
    var bucket_bytes: [num_group_buckets][3][8]u8 = undefined;
    var bucket_byte_len: [num_group_buckets][3]u8 = @splat(@splat(0));

    for (0..num_keys) |g| {
        const uk = unique_keys[g];
        var min_cnt: u8 = std.math.maxInt(u8);
        for (bucket_cnt) |c| min_cnt = @min(min_cnt, c);

        var best_bucket: u3 = 0;
        var best_score: u32 = std.math.maxInt(u32);
        for (0..num_group_buckets) |b_usize| {
            if (bucket_cnt[b_usize] != min_cnt) continue;
            var score: u32 = 0;
            for (0..fp) |k_idx| {
                const ch = uk[k_idx];
                const prev_len = bucket_byte_len[b_usize][k_idx];
                if (prev_len > 0) {
                    const forms = if (ignore_case) ascii.caseVariants(ch) else [2]u8{ ch, ch };
                    const prevs = bucket_bytes[b_usize][k_idx][0..prev_len];
                    for (prevs) |prev| {
                        for (forms, 0..) |fch, fi| {
                            if (fi == 1 and forms[1] == forms[0]) continue;
                            if (prev == fch) {
                                score += 180;
                            } else {
                                const g1: u8 = (prev & 0xF0) | (fch & 0x0F);
                                const g2: u8 = (fch & 0xF0) | (prev & 0x0F);
                                score += (@as(u32, frequency.default_rank[g1]) + @as(u32, frequency.default_rank[g2])) / 2;
                            }
                        }
                    }
                }
            }
            if (score < best_score) {
                best_score = score;
                best_bucket = @intCast(b_usize);
            }
        }

        const bucket = best_bucket;
        const bit: u8 = @as(u8, 1) << bucket;
        gt.bucket_keys[bucket] |= @as(u32, 1) << @intCast(g);
        bucket_cnt[bucket] += 1;

        for (0..fp) |k_idx| {
            const b = uk[k_idx];
            const forms = if (ignore_case) ascii.caseVariants(b) else [2]u8{ b, b };
            gt.lo[k_idx][forms[0] & 0x0f] |= bit;
            gt.hi[k_idx][forms[0] >> 4] |= bit;
            const idx0 = bucket_byte_len[bucket][k_idx];
            if (idx0 < 8) {
                bucket_bytes[bucket][k_idx][idx0] = forms[0];
                bucket_byte_len[bucket][k_idx] = idx0 + 1;
            }
            if (forms[1] != forms[0]) {
                gt.lo[k_idx][forms[1] & 0x0f] |= bit;
                gt.hi[k_idx][forms[1] >> 4] |= bit;
                const idx1 = bucket_byte_len[bucket][k_idx];
                if (idx1 < 8) {
                    bucket_bytes[bucket][k_idx][idx1] = forms[1];
                    bucket_byte_len[bucket][k_idx] = idx1 + 1;
                }
            }
        }
    }

    var fp0_ascii_pass: u32 = 0;
    var fp0_rank_sum: u32 = 0;
    for (0..256) |b| {
        if ((gt.lo[0][b & 0x0f] & gt.hi[0][b >> 4]) != 0) {
            fp0_rank_sum += frequency.default_rank[b];
            if (b >= 0x20 and b <= 0x7E) fp0_ascii_pass += 1;
        }
    }
    gt.fp0_fast_ok = (fp0_ascii_pass == 0 or fp0_rank_sum <= 100);
    return gt;
}

fn buildAnchor(allocator: std.mem.Allocator, patterns: []const []const u8, ignore: bool) !AnchorSet {
    var n: usize = 0;
    for (patterns) |pat| {
        if (pat.len != 0) n += 1;
    }
    // Linear per-anchor verification is only faster than the hybrid dense+sparse automaton on
    // small pattern sets; large sets (>64 patterns) would verify too many candidates per hit.
    if (n == 0 or n > 64) return .{};

    const Draft = struct { byte: u8, offset: u32, id: u32 };
    const draft = try allocator.alloc(Draft, n);
    defer allocator.free(draft);
    var min_len: u32 = std.math.maxInt(u32);
    var max_off: u32 = 0;
    var filled: usize = 0;
    for (patterns, 0..) |pat, id_usize| {
        if (pat.len == 0) continue;
        const pick = rarest(pat, ignore);
        draft[filled] = .{ .byte = pick.byte, .offset = pick.offset, .id = @intCast(id_usize) };
        filled += 1;
        min_len = @min(min_len, @as(u32, @intCast(pat.len)));
        max_off = @max(max_off, pick.offset);
    }

    var counts: [256]u32 = @splat(0);
    for (draft[0..filled]) |item| counts[item.byte] += 1;
    var member_buf: [16]u8 = undefined;
    var member_n: usize = 0;
    for (counts, 0..) |count, byte| {
        if (count == 0) continue;
        const forms = if (ignore) ascii.caseVariants(@intCast(byte)) else [2]u8{ @intCast(byte), @intCast(byte) };
        for (forms) |form| {
            if (std.mem.findScalar(u8, member_buf[0..member_n], form) != null) continue;
            if (member_n == member_buf.len) return .{};
            member_buf[member_n] = form;
            member_n += 1;
        }
    }

    var spans: [256]Span = @splat(.{});
    var cursor: u32 = 0;
    for (counts, 0..) |count, byte| {
        spans[byte] = .{ .begin = cursor, .count = count };
        cursor += count;
    }
    const items = try allocator.alloc(Anchor, filled);
    errdefer allocator.free(items);
    var placed: [256]u32 = @splat(0);
    for (draft[0..filled]) |item| {
        const index = spans[item.byte].begin + placed[item.byte];
        items[index] = .{ .offset = item.offset, .id = item.id };
        placed[item.byte] += 1;
    }
    return .{
        .use = true,
        .items = items,
        .spans = spans,
        .members = byteset.Set.initBytes(member_buf[0..member_n]),
        .max_off = max_off,
        .min_len = min_len,
    };
}

fn rarest(pat: []const u8, ignore: bool) struct { byte: u8, offset: u32 } {
    var best_i: usize = 0;
    var best_rank: u8 = 255;
    for (pat, 0..) |raw, i| {
        const byte = if (ignore) ascii.fold(raw) else raw;
        const rank = frequency.default_rank[byte];
        if (rank < best_rank) {
            best_rank = rank;
            best_i = i;
        }
    }
    const byte = if (ignore) ascii.fold(pat[best_i]) else pat[best_i];
    return .{ .byte = byte, .offset = @intCast(best_i) };
}

test "anchor prefilter matches dense automaton at the same position" {
    const alloc = std.testing.allocator;
    const pats = [_][]const u8{ "abcdef", "de", "xxqz", "alpha", "zq0004miss" };
    var engine = try build(alloc, &pats, false);
    defer engine.deinit();
    try std.testing.expect(engine.use_anchor);
    const hay = "....abcdef....de..xxqz..alpha";
    const left = engine.find(hay, 0, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 4), left.start);
    try std.testing.expectEqual(@as(usize, 10), left.end);
    const early = engine.find(hay, 0, .earliest).?;
    try std.testing.expectEqual(@as(usize, 7), early.start);
    try std.testing.expectEqual(@as(usize, 9), early.end);
    const tail = engine.find(hay, 10, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 14), tail.start);

    var folded = try build(alloc, &.{ "AbC", "zzz" }, true);
    defer folded.deinit();
    const hit = folded.find("xxabcYY", 0, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 2), hit.start);
    try std.testing.expectEqual(@as(usize, 5), hit.end);

    var many_buf: [20][1]u8 = undefined;
    var many: [20][]const u8 = undefined;
    for (&many_buf, 0..) |*slot, i| {
        slot[0] = @intCast(i + 1);
        many[i] = slot;
    }
    var wide = try build(alloc, &many, false);
    defer wide.deinit();
    try std.testing.expect(!wide.use_anchor);
    const raw = [_]u8{ 0, 9, 0 };
    const found = wide.find(&raw, 0, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 1), found.start);
}

fn scalarAc(hay: []const u8, start: usize, pats: []const []const u8, mode: matcher.MatchMode) ?matcher.Match {
    return scalarAcCase(hay, start, pats, false, mode);
}

fn scalarAcCase(
    hay: []const u8,
    start: usize,
    pats: []const []const u8,
    ignore_case: bool,
    mode: matcher.MatchMode,
) ?matcher.Match {
    const Pick = struct { start: usize, end: usize, id: u32 };
    var best: ?Pick = null;
    var i = start;
    while (i <= hay.len) : (i += 1) {
        for (pats, 0..) |pat, id_usize| {
            if (i + pat.len > hay.len) continue;
            if (!equalAt(pat, hay[i..][0..pat.len], ignore_case)) continue;
            const cand = Pick{ .start = i, .end = i + pat.len, .id = @intCast(id_usize) };
            if (best) |cur| {
                const replace = switch (mode) {
                    .earliest => cand.end < cur.end or (cand.end == cur.end and (cand.start < cur.start or (cand.start == cur.start and cand.id < cur.id))),
                    .leftmost_first => cand.start < cur.start or (cand.start == cur.start and cand.id < cur.id),
                };
                if (replace) best = cand;
            } else best = cand;
        }
    }
    const chosen = best orelse return null;
    return .{ .start = chosen.start, .end = chosen.end, .pattern_id = chosen.id };
}

test "anchor prefilter skips first stride and matches naive search on second stride" {
    const stride = @import("memchr.zig").native_width * 4;
    const pats = [_][]const u8{ "abcdef", "de", "xxqz", "alpha", "zq0004miss" };
    var engine = try build(std.testing.allocator, &pats, false);
    defer engine.deinit();
    try std.testing.expect(engine.use_anchor);

    var hay: [stride * 2 + 8]u8 = @splat('y');
    const at = stride + 2;
    @memcpy(hay[at..][0.."abcdef".len], "abcdef");
    inline for (.{ .earliest, .leftmost_first }) |mode| {
        const got = engine.find(&hay, 0, mode).?;
        const want = scalarAc(&hay, 0, &pats, mode).?;
        try std.testing.expectEqual(want.start, got.start);
        try std.testing.expectEqual(want.end, got.end);
    }
    try std.testing.expectEqual(at, engine.find(&hay, 0, .leftmost_first).?.start);
    try std.testing.expectEqual(at + 3, engine.find(&hay, 0, .earliest).?.start);

    var dense_buf: [20][1]u8 = undefined;
    var dense_pats: [20][]const u8 = undefined;
    for (&dense_buf, 0..) |*slot, i| {
        slot[0] = @intCast(i + 1);
        dense_pats[i] = slot;
    }
    var dense = try build(std.testing.allocator, &dense_pats, false);
    defer dense.deinit();
    try std.testing.expect(!dense.use_anchor);
    var long: [stride * 2 + 4]u8 = @splat(0);
    long[stride + 1] = 9;
    const dense_hit = dense.find(&long, 0, .leftmost_first).?;
    try std.testing.expectEqual(stride + 1, dense_hit.start);
    try std.testing.expectEqual(scalarAc(&long, 0, &dense_pats, .leftmost_first).?.end, dense_hit.end);
}

test "large 500-pattern hybrid dense+sparse automaton: modes, overlaps, ignore_case, and findWatchingNul" {
    const alloc = std.testing.allocator;
    const n_pats = 520;
    var storage = try alloc.alloc([24]u8, n_pats);
    defer alloc.free(storage);
    var pats = try alloc.alloc([]const u8, n_pats);
    defer alloc.free(pats);

    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_-";
    for (0..500) |i| {
        const c0 = alphabet[i % alphabet.len];
        const c1 = alphabet[(i * 7 + 3) % alphabet.len];
        const c2 = alphabet[(i * 13 + 5) % alphabet.len];
        const slice = try std.fmt.bufPrint(&storage[i], "{c}{c}{c}_tok{d:0>4}end", .{ c0, c1, c2, i });
        pats[i] = slice;
    }
    // Overlapping patterns at various depths (testing leftmost_first vs earliest & suffix links)
    pats[500] = "alpha_overlap_long";
    pats[501] = "overlap";
    pats[502] = "alpha_overlap";
    pats[503] = "lap_lo";
    // Shared prefix with >8 branching children in sparse region (triggers binary search in stepSparse)
    for (0..16) |k| {
        const slice = try std.fmt.bufPrint(&storage[504 + k], "shared_deep_pfx_{c}", .{@as(u8, 'a' + @as(u8, @intCast(k)))});
        pats[504 + k] = slice;
    }

    inline for (.{ false, true }) |ignore_case| {
        var ac = try build(alloc, pats, ignore_case);
        defer ac.deinit();
        try std.testing.expect(!ac.use_anchor);
        try std.testing.expect(ac.sparse_states.len > 0);

        // 1. Overlapping match ordering: earliest vs leftmost_first
        const overlap_hay = if (ignore_case)
            "xxxx ALPHA_OVERLAP_LONG yyyy"
        else
            "xxxx alpha_overlap_long yyyy";
        inline for (.{ .earliest, .leftmost_first }) |mode| {
            const got = ac.find(overlap_hay, 0, mode).?;
            const want = scalarAcCase(overlap_hay, 0, pats, ignore_case, mode).?;
            try std.testing.expectEqual(want.start, got.start);
            try std.testing.expectEqual(want.end, got.end);
            try std.testing.expectEqual(want.pattern_id, got.pattern_id);
        }

        // 2. Deep sparse binary-search branch hit (branch index 11 -> 'l')
        const deep_hay = if (ignore_case)
            "noise SHARED_DEEP_PFX_L tail"
        else
            "noise shared_deep_pfx_l tail";
        const deep_hit = ac.find(deep_hay, 0, .earliest).?;
        try std.testing.expectEqual(@as(usize, 6), deep_hit.start);
        try std.testing.expectEqual(@as(?u32, 504 + 11), deep_hit.pattern_id);

        // 3. findWatchingNul: NUL before match vs NUL after match vs NUL inside chunk (> 32 KiB)
        var nul_before: ?usize = null;
        const hay_nul_before = "prefix\x00noise shared_deep_pfx_a tail";
        try std.testing.expect(ac.findWatchingNul(hay_nul_before, 0, .earliest, &nul_before) == null);
        try std.testing.expectEqual(@as(?usize, 6), nul_before);

        var nul_after: ?usize = null;
        const hay_nul_after = "prefix shared_deep_pfx_a\x00tail";
        const after_hit = ac.findWatchingNul(hay_nul_after, 0, .earliest, &nul_after).?;
        try std.testing.expectEqual(@as(usize, 7), after_hit.start);
        try std.testing.expectEqual(@as(?usize, null), nul_after);
    }
}

test "large 2000-pattern hybrid automaton: deep sparse matches, chunk-boundary NUL, and start offset" {
    const alloc = std.testing.allocator;
    const n_pats = 2000;
    var storage = try alloc.alloc([20]u8, n_pats);
    defer alloc.free(storage);
    var pats = try alloc.alloc([]const u8, n_pats);
    defer alloc.free(pats);

    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_-./:";
    const n_alpha = alphabet.len;
    for (0..n_pats) |i| {
        const c0 = alphabet[i % n_alpha];
        const c1 = alphabet[(i / n_alpha) % n_alpha];
        const c2 = alphabet[(i * 17 + i / n_alpha + 7) % n_alpha];
        const c3 = alphabet[(i * 31 + (i / 13) + 13) % n_alpha];
        const c4 = alphabet[(i * 43 + (i / 29) + 19) % n_alpha];
        const slice = try std.fmt.bufPrint(&storage[i], "{c}{c}{c}{c}_pat_{d:0>4}_{c}", .{ c0, c1, c2, c3, i, c4 });
        pats[i] = slice;
    }

    var ac = try build(alloc, pats, false);
    defer ac.deinit();
    try std.testing.expect(!ac.use_anchor);
    try std.testing.expect(ac.sparse_states.len > 10_000);
    // Dense prefix stays bounded within the depth-2 L2 budget (~524 KiB) while covering hot depth-2 states.
    try std.testing.expect(ac.dense.len <= dense_depth2_budget_cells);
    try std.testing.expect(ac.dense_count > dense_budget_cells / ac.nclasses);
    // Frequency-ordered BFS keeps high-frequency lowercase depth-2 prefixes (e.g. "et") dense.
    const d1_e = ac.dense[ac.class_of['e']];
    try std.testing.expect(d1_e < sparse_bit);
    const d2_et = ac.dense[d1_e + ac.class_of['t']];
    try std.testing.expect(d2_et < sparse_bit);

    // Build a >64 KiB haystack spanning multiple nul_chunk_bytes boundaries
    const hay_len = nul_chunk_bytes * 2 + 1024;
    const hay = try alloc.alloc(u8, hay_len);
    defer alloc.free(hay);
    @memset(hay, ' ');
    // Plant a match straddling the 32 KiB chunk boundary and another near the end
    const target_a = pats[1999];
    const pos_a = nul_chunk_bytes - 4;
    @memcpy(hay[pos_a..][0..target_a.len], target_a);
    const target_b = pats[777];
    const pos_b = hay_len - 64;
    @memcpy(hay[pos_b..][0..target_b.len], target_b);

    // 1. Both modes find exact boundary-straddling match and second match from start > pos_a
    inline for (.{ .earliest, .leftmost_first }) |mode| {
        const h1 = ac.find(hay, 0, mode).?;
        try std.testing.expectEqual(pos_a, h1.start);
        try std.testing.expectEqual(pos_a + target_a.len, h1.end);
        try std.testing.expectEqual(@as(?u32, 1999), h1.pattern_id);

        const h2 = ac.find(hay, pos_a + 1, mode).?;
        try std.testing.expectEqual(pos_b, h2.start);
        try std.testing.expectEqual(pos_b + target_b.len, h2.end);
        try std.testing.expectEqual(@as(?u32, 777), h2.pattern_id);
    }

    // 2. NUL placed AFTER pos_a (after boundary-straddling match) must NOT suppress pos_a
    hay[pos_a + target_a.len + 2] = 0;
    var nul_pos: ?usize = null;
    const watched_ok = ac.findWatchingNul(hay, 0, .earliest, &nul_pos).?;
    try std.testing.expectEqual(pos_a, watched_ok.start);
    try std.testing.expectEqual(@as(?usize, null), nul_pos);

    // 3. Starting after pos_a hits the NUL before pos_b
    const watched_nul = ac.findWatchingNul(hay, pos_a + 1, .earliest, &nul_pos);
    try std.testing.expect(watched_nul == null);
    try std.testing.expectEqual(@as(?usize, pos_a + target_a.len + 2), nul_pos);

    // 4. NUL in first chunk suppresses everything after it
    hay[17] = 0;
    nul_pos = null;
    try std.testing.expect(ac.findWatchingNul(hay, 0, .earliest, &nul_pos) == null);
    try std.testing.expectEqual(@as(?usize, 17), nul_pos);
}

test "divNclasses exactness across all nclasses 1..256 and OOM safety" {
    for (1..257) |d_usize| {
        const d: u32 = @intCast(d_usize);
        const inv: u64 = ((@as(u64, 1) << 32) + @as(u64, d) - 1) / @as(u64, d);
        const max_q: u32 = @intCast(dense_depth2_budget_cells / d_usize);
        var q: u32 = 0;
        while (q <= max_q) : (q += 1) {
            try std.testing.expectEqual(@as(usize, q), divNclasses(q * d, inv));
        }
    }

    // OOM safety across every allocation point in hybrid dense+sparse build
    var storage: [64][8]u8 = undefined;
    var pats: [64][]const u8 = undefined;
    for (0..64) |i| {
        pats[i] = try std.fmt.bufPrint(&storage[i], "{c}{c}_x{d:0>2}y", .{
            @as(u8, 'a' + @as(u8, @intCast(i % 26))),
            @as(u8, 'A' + @as(u8, @intCast((i * 7) % 26))),
            i,
        });
    }
    var fail_idx: usize = 0;
    while (fail_idx < 32) : (fail_idx += 1) {
        var fa = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = fail_idx });
        if (build(fa.allocator(), &pats, false)) |*built| {
            var mut = built.*;
            mut.deinit();
            break;
        } else |_| {}
    }
}

test "4-stream ILP parity: lane boundaries, cross-lane overlaps, and sparse transitions" {
    const alloc = std.testing.allocator;
    // Build >1,000 patterns with deep shared prefixes so sparse_states is non-empty and
    // max_len <= ilp_max_pat_len, exercising both dense and sparse transitions inside 4-stream ILP.
    const base_pats = 1000;
    const extra_pats = 6;
    const n_pats = base_pats + extra_pats;
    var storage = try alloc.alloc([40]u8, base_pats);
    defer alloc.free(storage);
    var pats = try alloc.alloc([]const u8, n_pats);
    defer alloc.free(pats);

    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_-";
    for (0..base_pats) |i| {
        const c0 = alphabet[i % alphabet.len];
        const c1 = alphabet[(i * 7 + 3) % alphabet.len];
        const c2 = alphabet[(i * 13 + 5) % alphabet.len];
        const c3 = alphabet[(i * 19 + 11) % alphabet.len];
        pats[i] = try std.fmt.bufPrint(&storage[i], "{c}{c}{c}{c}_tok_{d:0>4}_tail", .{ c0, c1, c2, c3, i });
    }
    // Overlapping patterns (note lower id for longer pattern to stress leftmost_first tie-breaking)
    pats[base_pats + 0] = "zzzz_alpha_beta_gamma";
    pats[base_pats + 1] = "alpha_beta";
    pats[base_pats + 2] = "beta_ga";
    pats[base_pats + 3] = "short_hit";
    // Deep sparse chain (depth > 25, guaranteed to live in sparse_states)
    pats[base_pats + 4] = "deep_sparse_chain_0123456789_alpha_end";
    pats[base_pats + 5] = "deep_sparse_chain_0123456789_beta_end";

    inline for (.{ false, true }) |ignore_case| {
        var ac = try build(alloc, pats, ignore_case);
        defer ac.deinit();
        try std.testing.expect(!ac.use_anchor);
        try std.testing.expect(ac.sparse_states.len > 0);
        try std.testing.expect(ac.max_len <= ilp_max_pat_len);

        const ov: usize = ac.max_len - 1;
        const lane: usize = ilp_min_lane;
        const hay_len = 16 * 1024 + 512;
        const hay = try alloc.alloc(u8, hay_len);
        defer alloc.free(hay);

        const extra_slice = pats[base_pats..];

        // 1. Matches straddling every lane boundary (lane-1, lane, 2*lane, 3*lane, 4*lane-1)
        //    plus a boundary after adaptive lane doubling (at 7168 -> lane = 2048).
        const boundary_offsets = [_]usize{
            lane - 1,
            lane,
            lane - 5,
            2 * lane - 3,
            2 * lane,
            3 * lane - 2,
            3 * lane,
            4 * lane - 1,
            4 * lane,
            // After 1024 + 2048 + 4096 = 7168 bytes, adaptive lane reaches 2048:
            7168 + ilp_max_lane - 1,
            7168 + 2 * ilp_max_lane - 4,
            7168 + 3 * ilp_max_lane,
            7168 + 4 * ilp_max_lane - 1,
        };
        for (boundary_offsets) |off| {
            @memset(hay, 'a'); // 'a' is a start byte, forcing immediate 4-stream entry
            const pat = if (ignore_case) "ZZZZ_ALPHA_BETA_GAMMA" else "zzzz_alpha_beta_gamma";
            @memcpy(hay[off..][0..pat.len], pat);
            inline for (.{ .earliest, .leftmost_first }) |mode| {
                const got = ac.find(hay, 0, mode).?;
                const want = scalarAcCase(hay, 0, extra_slice, ignore_case, mode).?;
                try std.testing.expectEqual(want.start, got.start);
                try std.testing.expectEqual(want.end, got.end);
                try std.testing.expectEqual(@as(?u32, base_pats + want.pattern_id.?), got.pattern_id);
            }
        }

        // 2. Lane 1 matches at small k while lane 0 matches at k' > k (both before and in overlap zone)
        {
            @memset(hay, 'a');
            // Lane 1 fires early at k = 10 + 9 - 1 = 18; lane 0 matches later at k' = 200 + 10 - 1 = 209
            @memcpy(hay[lane + 10 ..][0.."short_hit".len], "short_hit");
            @memcpy(hay[200..][0.."alpha_beta".len], "alpha_beta");
            inline for (.{ .earliest, .leftmost_first }) |mode| {
                const got = ac.find(hay, 0, mode).?;
                const want = scalarAcCase(hay, 0, extra_slice, ignore_case, mode).?;
                try std.testing.expectEqual(want.start, got.start);
                try std.testing.expectEqual(want.end, got.end);
                try std.testing.expectEqual(@as(?u32, base_pats + want.pattern_id.?), got.pattern_id);
            }

            // Lane 0 starts at lane - 4 ("zzzz_alpha_beta_gamma", ends at lane + 17);
            // lane 1 sees "alpha_beta" (ends at lane + 11) and "beta_ga" earlier at k < lane!
            @memset(hay, 'a');
            @memcpy(hay[lane - 4 ..][0.."zzzz_alpha_beta_gamma".len], "zzzz_alpha_beta_gamma");
            inline for (.{ .earliest, .leftmost_first }) |mode| {
                const got = ac.find(hay, 0, mode).?;
                const want = scalarAcCase(hay, 0, extra_slice, ignore_case, mode).?;
                try std.testing.expectEqual(want.start, got.start);
                try std.testing.expectEqual(want.end, got.end);
                try std.testing.expectEqual(@as(?u32, base_pats + want.pattern_id.?), got.pattern_id);
            }

            // Lane 3 match near limit = 4*lane + ov where "alpha_beta" ends inside chunk 1 while
            // the longer leftmost_first winner "zzzz_alpha_beta_gamma" extends PAST 4*lane + ov.
            @memset(hay, 'a');
            const edge_off = 4 * lane + ov - 16;
            @memcpy(hay[edge_off..][0.."zzzz_alpha_beta_gamma".len], "zzzz_alpha_beta_gamma");
            inline for (.{ .earliest, .leftmost_first }) |mode| {
                const got = ac.find(hay, 0, mode).?;
                const want = scalarAcCase(hay, 0, extra_slice, ignore_case, mode).?;
                try std.testing.expectEqual(want.start, got.start);
                try std.testing.expectEqual(want.end, got.end);
                try std.testing.expectEqual(@as(?u32, base_pats + want.pattern_id.?), got.pattern_id);
            }
        }

        // 3. Sparse transitions inside 4-stream ILP (both non-matching deep sparse decoys and real deep sparse matches)
        {
            @memset(hay, 'a');
            const decoy = "deep_sparse_chain_0123456789_XXXXX";
            // Plant decoys in every lane at staggered offsets so sparse lockstep triggers repeatedly
            @memcpy(hay[15..][0..decoy.len], decoy);
            @memcpy(hay[lane + 15 ..][0..decoy.len], decoy);
            @memcpy(hay[2 * lane + 35 ..][0..decoy.len], decoy);
            @memcpy(hay[3 * lane + 55 ..][0..decoy.len], decoy);
            // Plant a real deep sparse match in lane 2 after the decoys, plus a lane 3 hit
            const sparse_hit = "deep_sparse_chain_0123456789_beta_end";
            @memcpy(hay[2 * lane + 110 ..][0..sparse_hit.len], sparse_hit);
            @memcpy(hay[3 * lane + 120 ..][0.."short_hit".len], "short_hit");
            inline for (.{ .earliest, .leftmost_first }) |mode| {
                const got = ac.find(hay, 0, mode).?;
                const want = scalarAcCase(hay, 0, extra_slice, ignore_case, mode).?;
                try std.testing.expectEqual(want.start, got.start);
                try std.testing.expectEqual(want.end, got.end);
                try std.testing.expectEqual(@as(?u32, base_pats + want.pattern_id.?), got.pattern_id);
            }
        }
    }
}

test "4-stream ILP findWatchingNul: before lane 0, between lanes, inside match, and 32 KiB chunks" {
    const alloc = std.testing.allocator;
    const base_pats = 120;
    const n_pats = base_pats + 2;
    var storage = try alloc.alloc([20]u8, base_pats);
    defer alloc.free(storage);
    var pats = try alloc.alloc([]const u8, n_pats);
    defer alloc.free(pats);

    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_-";
    for (0..base_pats) |i| {
        const c0 = alphabet[i % alphabet.len];
        const c1 = alphabet[(i * 7 + 1) % alphabet.len];
        pats[i] = try std.fmt.bufPrint(&storage[i], "{c}{c}_watch_{d:0>3}_end", .{ c0, c1, i });
    }
    const nul_pat = "nul_pat_\x00_mid";
    const ascii_pat = "target_watch_hit";
    pats[base_pats] = nul_pat;
    pats[base_pats + 1] = ascii_pat;

    var ac = try build(alloc, pats, false);
    defer ac.deinit();
    try std.testing.expect(!ac.use_anchor);
    try std.testing.expect(ac.max_len <= ilp_max_pat_len);

    const lane: usize = ilp_min_lane;
    const hay_len = nul_chunk_bytes * 2 + 4096;
    const hay = try alloc.alloc(u8, hay_len);
    defer alloc.free(hay);

    inline for (.{ .earliest, .leftmost_first }) |mode| {
        // 1. NUL placed before lane 0 match suppresses match
        @memset(hay, 'a');
        hay[42] = 0;
        @memcpy(hay[100..][0..ascii_pat.len], ascii_pat);
        var nul_at: ?usize = null;
        try std.testing.expect(ac.findWatchingNul(hay, 0, mode, &nul_at) == null);
        try std.testing.expectEqual(@as(?usize, 42), nul_at);

        // 2. NUL placed between lane 0 and lane 2 when only lane 2 matches -> NUL wins
        @memset(hay, 'a');
        hay[lane + 77] = 0;
        @memcpy(hay[2 * lane + 20 ..][0..ascii_pat.len], ascii_pat);
        nul_at = null;
        try std.testing.expect(ac.findWatchingNul(hay, 0, mode, &nul_at) == null);
        try std.testing.expectEqual(@as(?usize, lane + 77), nul_at);

        // 3. Match in lane 0, NUL between lane 0 and lane 2, match in lane 2 -> lane 0 match wins
        @memset(hay, 'a');
        @memcpy(hay[80..][0..ascii_pat.len], ascii_pat);
        hay[lane + 77] = 0;
        @memcpy(hay[2 * lane + 20 ..][0..ascii_pat.len], ascii_pat);
        nul_at = null;
        const l0_hit = ac.findWatchingNul(hay, 0, mode, &nul_at).?;
        try std.testing.expectEqual(@as(usize, 80), l0_hit.start);
        try std.testing.expectEqual(@as(?usize, null), nul_at);

        // 4. NUL inside a matching pattern (in lane 1) -> NUL wins
        @memset(hay, 'a');
        const nul_pat_pos = lane + 30;
        @memcpy(hay[nul_pat_pos..][0..nul_pat.len], nul_pat);
        nul_at = null;
        try std.testing.expect(ac.findWatchingNul(hay, 0, mode, &nul_at) == null);
        try std.testing.expectEqual(@as(?usize, nul_pat_pos + 8), nul_at);

        // 5. NUL immediately AFTER match end in lane 2 does NOT suppress the match
        @memset(hay, 'a');
        const l2_pos = 2 * lane + 20;
        @memcpy(hay[l2_pos..][0..ascii_pat.len], ascii_pat);
        hay[l2_pos + ascii_pat.len] = 0;
        nul_at = null;
        const l2_hit = ac.findWatchingNul(hay, 0, mode, &nul_at).?;
        try std.testing.expectEqual(l2_pos, l2_hit.start);
        try std.testing.expectEqual(@as(?usize, null), nul_at);

        // 6. Across 32 KiB chunk boundaries: NUL in second chunk before match
        @memset(hay, 'a');
        const chunk2_nul = nul_chunk_bytes + 500;
        const chunk2_match = nul_chunk_bytes + 5000;
        hay[chunk2_nul] = 0;
        @memcpy(hay[chunk2_match..][0..ascii_pat.len], ascii_pat);
        nul_at = null;
        try std.testing.expect(ac.findWatchingNul(hay, 0, mode, &nul_at) == null);
        try std.testing.expectEqual(@as(?usize, chunk2_nul), nul_at);

        // 7. Across 32 KiB chunk boundary: match straddling 32 KiB before NUL in second chunk
        @memset(hay, 'a');
        const straddle_pos = nul_chunk_bytes - 5;
        @memcpy(hay[straddle_pos..][0..ascii_pat.len], ascii_pat);
        hay[nul_chunk_bytes + 500] = 0;
        nul_at = null;
        const straddle_hit = ac.findWatchingNul(hay, 0, mode, &nul_at).?;
        try std.testing.expectEqual(straddle_pos, straddle_hit.start);
        try std.testing.expectEqual(@as(?usize, null), nul_at);
    }
}

test "GroupedTeddy: 500-pattern dense/rare sets, binary-search group verify, short-pat groups, findEnd, NUL, and OOM" {
    if (comptime !has_nibble_isa) return;
    const alloc = std.testing.allocator;

    // 1. 500-pattern set matching p500_dense shape: 5 active + 495 shared-prefix missing patterns
    const n_pats = 500;
    var storage = try alloc.alloc([32]u8, n_pats);
    defer alloc.free(storage);
    var pats = try alloc.alloc([]const u8, n_pats);
    defer alloc.free(pats);

    pats[0] = "ERROR [http]";
    pats[1] = "WARN  [cache]";
    pats[2] = "DEBUG [db]";
    pats[3] = "FATAL [auth]";
    pats[4] = "DEADLOCK [tx]";
    for (5..n_pats) |i| {
        pats[i] = try std.fmt.bufPrint(&storage[i], "ZZZ_MISSING_PATTERN_{d:0>5}_TOKEN", .{i});
    }

    inline for (.{ false, true }) |ignore_case| {
        var ac = try build(alloc, pats, ignore_case);
        defer ac.deinit();
        try std.testing.expect(ac.grouped != null);

        var buf: [256]u8 = @splat(' ');
        // Decoys: partial key / partial common prefix / bad next_byte + real match in group #499
        const hay_items = [_]struct { off: usize, text: []const u8, expect_id: u32 }{
            .{ .off = 0, .text = if (ignore_case) "error [http]" else "ERROR [http]", .expect_id = 0 },
            .{ .off = 1, .text = if (ignore_case) "debug [db]" else "DEBUG [db]", .expect_id = 2 },
            .{ .off = 15, .text = if (ignore_case) "warn  [cache]" else "WARN  [cache]", .expect_id = 1 },
            .{ .off = 62, .text = if (ignore_case) "fatal [auth]" else "FATAL [auth]", .expect_id = 3 },
            .{ .off = 63, .text = if (ignore_case) "deadlock [tx]" else "DEADLOCK [tx]", .expect_id = 4 },
            .{ .off = 126, .text = if (ignore_case) "zzz_missing_pattern_00499_token" else "ZZZ_MISSING_PATTERN_00499_TOKEN", .expect_id = 499 },
            .{ .off = 220, .text = if (ignore_case) "zzz_missing_pattern_00005_token" else "ZZZ_MISSING_PATTERN_00005_TOKEN", .expect_id = 5 },
        };
        for (hay_items) |tc| {
            @memset(&buf, ' ');
            // Plant decoys before the target when space permits: "ZZZ ", "ZZZ_MISSING_PATTERN_00999", "DEBUG [cache]"
            if (tc.off >= 80) {
                @memcpy(buf[4..8], "ZZZ ");
                @memcpy(buf[12..37], "ZZZ_MISSING_PATTERN_00999");
                @memcpy(buf[42..55], "DEBUG [cache]");
            }
            @memcpy(buf[tc.off..][0..tc.text.len], tc.text);
            inline for (.{ .earliest, .leftmost_first }) |mode| {
                const got = ac.find(&buf, 0, mode).?;
                const want = scalarAcCase(&buf, 0, pats, ignore_case, mode).?;
                try std.testing.expectEqual(want.start, got.start);
                try std.testing.expectEqual(want.end, got.end);
                try std.testing.expectEqual(@as(?u32, tc.expect_id), got.pattern_id);
                try std.testing.expectEqual(@as(?usize, want.end), ac.findEnd(&buf, 0, mode));
            }
        }

        // NUL handling: before match, inside match, immediately after match, and in tail
        @memset(&buf, ' ');
        @memcpy(buf[80..92], if (ignore_case) "error [http]" else "ERROR [http]");
        var nul_at: ?usize = null;
        buf[40] = 0;
        try std.testing.expect(ac.findWatchingNul(&buf, 0, .earliest, &nul_at) == null);
        try std.testing.expectEqual(@as(?usize, 40), nul_at);

        buf[40] = ' ';
        buf[92] = 0; // immediately after match.end -> match succeeds
        nul_at = null;
        const ok_hit = ac.findWatchingNul(&buf, 0, .earliest, &nul_at).?;
        try std.testing.expectEqual(@as(usize, 80), ok_hit.start);
        try std.testing.expectEqual(@as(?usize, null), nul_at);

        // Tail NUL with no match
        @memset(&buf, ' ');
        buf[250] = 0;
        nul_at = null;
        try std.testing.expect(ac.findWatchingNul(&buf, 0, .earliest, &nul_at) == null);
        try std.testing.expectEqual(@as(?usize, 250), nul_at);
    }

    // 2. Group with has_short_pat == true (shorter pattern is prefix of longer group members, >64 patterns to bypass buildAnchor)
    {
        var short_storage: [70][28]u8 = undefined;
        var short_pats: [71][]const u8 = undefined;
        short_pats[0] = "ZZZ_COMMON_PFX";
        for (0..70) |i| {
            short_pats[i + 1] = try std.fmt.bufPrint(&short_storage[i], "ZZZ_COMMON_PFX_EXT_{d:0>2}", .{i});
        }
        var ac_short = try build(alloc, &short_pats, false);
        defer ac_short.deinit();
        try std.testing.expect(ac_short.grouped != null);

        var hay: [160]u8 = @splat(' ');
        @memcpy(hay[70 .. 70 + "ZZZ_COMMON_PFX_EXT_69".len], "ZZZ_COMMON_PFX_EXT_69");
        inline for (.{ .earliest, .leftmost_first }) |mode| {
            const got = ac_short.find(&hay, 0, mode).?;
            const want = scalarAcCase(&hay, 0, &short_pats, false, mode).?;
            try std.testing.expectEqual(want.start, got.start);
            try std.testing.expectEqual(want.end, got.end);
            try std.testing.expectEqual(want.pattern_id, got.pattern_id);
            try std.testing.expectEqual(@as(?usize, want.end), ac_short.findEnd(&hay, 0, mode));
        }
    }

    // 3. OOM safety across every allocation point in GroupedTeddy build
    var fail_idx: usize = 0;
    while (fail_idx < 16) : (fail_idx += 1) {
        var fa = std.testing.FailingAllocator.init(alloc, .{ .fail_index = fail_idx });
        if (build(fa.allocator(), pats[0..100], false)) |*built| {
            var mut = built.*;
            mut.deinit();
            break;
        } else |_| {}
    }
}

test "Ac.findEnd parity across pure hybrid dense+sparse AC (warmup and 4-stream ILP)" {
    const alloc = std.testing.allocator;
    const n_pats = 120;
    var storage = try alloc.alloc([24]u8, n_pats);
    defer alloc.free(storage);
    var pats = try alloc.alloc([]const u8, n_pats);
    defer alloc.free(pats);

    const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    for (0..n_pats) |i| {
        const c0 = alphabet[i % alphabet.len];
        const c1 = alphabet[(i * 7 + 3) % alphabet.len];
        const c2 = alphabet[(i * 13 + 5) % alphabet.len];
        pats[i] = try std.fmt.bufPrint(&storage[i], "{c}{c}{c}val{d:0>3}", .{ c0, c1, c2, i });
    }
    var ac = try build(alloc, pats, false);
    defer ac.deinit();
    try std.testing.expect(ac.grouped == null);

    const hay = try alloc.alloc(u8, 8192);
    defer alloc.free(hay);

    // Match inside warmup (<192B) and match deep inside 4-stream ILP (>2048B)
    for ([_]usize{ 42, 185, 3500 }) |off| {
        @memset(hay, 'a');
        @memcpy(hay[off..][0..pats[99].len], pats[99]);
        inline for (.{ .earliest, .leftmost_first }) |mode| {
            const want = ac.find(hay, 0, mode).?;
            try std.testing.expectEqual(@as(?usize, want.end), ac.findEnd(hay, 0, mode));
        }
    }
}

test "P1-13: Ac.findAnchored findWatchingNul catches embedded NUL inside matched pattern" {
    const alloc = std.testing.allocator;
    const n_pats = 33;
    var storage: [n_pats][6]u8 = undefined;
    var pats: [n_pats][]const u8 = undefined;
    for (0..n_pats) |i| {
        storage[i] = .{ 0x01, 0x00, 'a' + @as(u8, @intCast(i % 26)), 'a' + @as(u8, @intCast((i / 26) % 26)), 'x', 'y' };
        pats[i] = &storage[i];
    }
    var ac = try build(alloc, &pats, false);
    defer ac.deinit();
    try std.testing.expect(ac.use_anchor);

    var nul_at: ?usize = null;
    try std.testing.expect(ac.findWatchingNul(pats[0], 0, .earliest, &nul_at) == null);
    try std.testing.expectEqual(@as(?usize, 1), nul_at);

    var buf: [64]u8 = @splat(' ');
    @memcpy(buf[10..][0..pats[5].len], pats[5]);
    nul_at = null;
    try std.testing.expect(ac.findWatchingNul(&buf, 0, .leftmost_first, &nul_at) == null);
    try std.testing.expectEqual(@as(?usize, 11), nul_at);
}
