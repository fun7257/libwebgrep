//! Vectorized prefilter over adjacent byte pairs.
//!
//! For each pattern of length at least 2, selects the rarest byte and its rarer immediate neighbor.
//! When the total number of distinct `(offset_direction, anchor, partner)` rules is at most 16,
//! `@Vector` compares both bytes simultaneously.
//! Single-byte anchors would stop on common letters; a byte pair defers verification until a likely hit.
//! Because per-pair vector arithmetic can grow large, adjacent byte pairs are hashed into a single byte
//! and compared against a small set of buckets when more than 2 rules exist, followed by exact verification on a hit.
//! False positives are acceptable; false negatives are not.
//! Allocates a small pattern-indexed table at construction time; searches do not allocate.
//! When rules exceed capacity, or when any pattern is empty or single-byte, the caller falls back to Teddy or Aho-Corasick.

const std = @import("std");
const ascii = @import("ascii.zig");
const frequency = @import("frequency.zig");
const matcher = @import("../matcher.zig");
const memchr = @import("memchr.zig");

const width = memchr.native_width;
const max_rules: u8 = 16;
const windows: usize = 4;
const fp_windows: usize = 8;

const Rule = struct {
    anchor: u8,
    partner: u8,
};

const Item = struct {
    offset: u32,
    id: u32,
};

const Span = struct {
    begin: u32 = 0,
    count: u32 = 0,
};

const Cand = struct {
    start: usize,
    end: usize,
    id: u32,
};

pub const Engine = struct {
    patterns: []const []const u8,
    ignore_case: bool,
    min_len: u32,
    max_off: u32,
    npos: u8,
    nneg: u8,
    pos_rules: [max_rules]Rule,
    neg_rules: [max_rules]Rule,
    spans: [256]Span,
    items: []Item,
    allocator: std.mem.Allocator,

    /// Returns an engine when all patterns can be covered by at most 16 adjacent-pair rules, or null otherwise.
    pub fn create(
        allocator: std.mem.Allocator,
        patterns: []const []const u8,
        ignore: bool,
    ) error{OutOfMemory}!?Engine {
        if (patterns.len == 0) return null;
        if (ignore) return build(allocator, patterns, true);
        return build(allocator, patterns, false);
    }

    fn build(
        allocator: std.mem.Allocator,
        patterns: []const []const u8,
        comptime ignore: bool,
    ) error{OutOfMemory}!?Engine {
        var pos_rules: [max_rules]Rule = undefined;
        var neg_rules: [max_rules]Rule = undefined;
        var npos: u8 = 0;
        var nneg: u8 = 0;
        var min_len: u32 = std.math.maxInt(u32);
        var max_off: u32 = 0;
        var counts: [256]u32 = @splat(0);
        for (patterns) |pat| {
            if (pat.len < 2) return null;
            const pick = rarestPair(ignore, pat);
            if (!addForms(ignore, &pos_rules, &npos, &neg_rules, &nneg, pat[pick.offset], pick.partner, pick.delta)) return null;
            counts[pick.anchor] += 1;
            min_len = @min(min_len, @as(u32, @intCast(pat.len)));
            max_off = @max(max_off, pick.offset);
        }

        var spans: [256]Span = @splat(.{});
        var cursor: u32 = 0;
        for (counts, 0..) |count, byte| {
            spans[byte] = .{ .begin = cursor, .count = count };
            cursor += count;
        }
        const items = try allocator.alloc(Item, patterns.len);
        errdefer allocator.free(items);
        var placed: [256]u32 = @splat(0);
        for (patterns, 0..) |pat, id_usize| {
            const pick = rarestPair(ignore, pat);
            const index = spans[pick.anchor].begin + placed[pick.anchor];
            items[index] = .{ .offset = pick.offset, .id = @intCast(id_usize) };
            placed[pick.anchor] += 1;
        }
        return .{
            .patterns = patterns,
            .ignore_case = ignore,
            .min_len = min_len,
            .max_off = max_off,
            .npos = npos,
            .nneg = nneg,
            .pos_rules = pos_rules,
            .neg_rules = neg_rules,
            .spans = spans,
            .items = items,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *Engine) void {
        self.allocator.free(self.items);
        self.* = undefined;
    }

    pub fn find(self: *const Engine, haystack: []const u8, start: usize, mode: matcher.MatchMode) ?matcher.Match {
        return self.findInner(haystack, start, mode, false, undefined);
    }

    pub fn findWatchingNul(
        self: *const Engine,
        haystack: []const u8,
        start: usize,
        mode: matcher.MatchMode,
        nul_out: *?usize,
    ) ?matcher.Match {
        return self.findInner(haystack, start, mode, true, nul_out);
    }

    fn findInner(
        self: *const Engine,
        haystack: []const u8,
        start: usize,
        mode: matcher.MatchMode,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) ?matcher.Match {
        if (start > haystack.len) return null;
        var best: ?Cand = null;
        var pos = start;
        var nul_checked: usize = start;
        while (pos < haystack.len) {
            // Adjacent pairs are rare. Bound the scan once a match is confirmed so line-by-line callers do not rescan the rest of the buffer.
            const limit = anchorLimit(haystack.len, pos, start, self.max_off, self.min_len, mode, best) orelse break;
            const at = self.findCandidate(haystack, pos, limit, watch_nul, &nul_checked, nul_out) orelse break;
            if (watch_nul and nul_out.* != null) break;
            self.note(haystack, at, start, mode, &best);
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
                if (memchr.find(width, haystack, nul_checked, 0)) |at| nul_out.* = at;
            }
            return null;
        };
        if (watch_nul and nul_checked < chosen.end) {
            const check_end = @min(haystack.len, chosen.end);
            if (memchr.find(width, haystack[0..check_end], nul_checked, 0)) |at| {
                nul_out.* = at;
                return null;
            }
        }
        return .{ .start = chosen.start, .end = chosen.end, .pattern_id = chosen.id };
    }

    /// Scans to the end of the text before any hit is found; once a match exists, bounds how far right an anchor can still improve the result.
    fn anchorLimit(
        hay_len: usize,
        pos: usize,
        start: usize,
        max_off: u32,
        min_len: u32,
        mode: matcher.MatchMode,
        best: ?Cand,
    ) ?usize {
        const chosen = best orelse return hay_len;
        const back: usize = max_off;
        switch (mode) {
            .leftmost_first => {
                const last = chosen.start + back;
                if (pos > last) return null;
                return @min(hay_len, last + 1);
            },
            .earliest => {
                const earliest_start = if (pos > back) pos - back else 0;
                if (@max(earliest_start, start) + @as(usize, min_len) > chosen.end) return null;
                const last = (chosen.end - @as(usize, min_len)) + back;
                if (pos > last) return null;
                return @min(hay_len, last + 1);
            },
        }
    }

    fn findCandidate(
        self: *const Engine,
        hay: []const u8,
        pos: usize,
        limit: usize,
        comptime watch_nul: bool,
        nul_checked: *usize,
        nul_out: *?usize,
    ) ?usize {
        const end = @min(limit, hay.len);
        if (pos >= end) return null;
        const fwd: usize = if (self.npos != 0) 1 else 0;
        var i = pos;
        if (self.nneg != 0 and i > 0 and i < end) {
            if (watch_nul and hay[i] == 0) {
                if (nul_checked.* < i) {
                    if (memchr.find(width, hay[0..i], nul_checked.*, 0)) |earlier| {
                        nul_out.* = earlier;
                        return null;
                    }
                }
                nul_out.* = i;
                return null;
            }
            if (sideHit(self.neg_rules[0..self.nneg], hay, i, hay[i], -1)) {
                return i;
            }
        }
        if (self.scan(hay, &i, end, fwd, watch_nul, nul_checked, nul_out)) |at| return at;
        if (watch_nul and nul_out.* != null) return null;
        while (i < end) : (i += 1) {
            if (watch_nul and hay[i] == 0) {
                if (nul_checked.* < i) {
                    if (memchr.find(width, hay[0..i], nul_checked.*, 0)) |earlier| {
                        nul_out.* = earlier;
                        return null;
                    }
                }
                nul_out.* = i;
                return null;
            }
            if (watch_nul and nul_checked.* == i) nul_checked.* = i + 1;
            if (self.hitScalar(hay, i)) {
                return i;
            }
        }
        return null;
    }

    /// Compares vectors directly when there are at most 2 forward byte pairs, avoiding shift-add hashing;
    /// uses hash buckets for up to 8 buckets, and falls back to per-pair comparisons beyond that.
    noinline fn scan(
        self: *const Engine,
        hay: []const u8,
        i: *usize,
        end: usize,
        fwd: usize,
        comptime watch_nul: bool,
        nul_checked: *usize,
        nul_out: *?usize,
    ) ?usize {
        if (self.collectDirect()) |direct| {
            switch (direct.n) {
                inline 1...8 => |n| return self.scanDirect(hay, i, end, &direct.rules, n, watch_nul, nul_checked, nul_out),
                else => {},
            }
        }
        if (self.collectBuckets()) |pack| {
            switch (pack.n) {
                inline 1...8 => |n| return self.scanBuckets(hay, i, end, &pack.bytes, n, watch_nul, nul_checked, nul_out),
                else => {},
            }
        }
        if (self.nneg != 0 and i.* == 0 and i.* < end) {
            if (watch_nul and hay[0] == 0) {
                nul_out.* = 0;
                return null;
            }
            if (watch_nul and nul_checked.* == 0) nul_checked.* = 1;
            if (self.hitScalar(hay, 0)) return 0;
            i.* = 1;
        }
        @setEvalBranchQuota(4000);
        if (comptime watch_nul) {
            return self.scanChunkedNul(hay, i, end, fwd, nul_checked, nul_out);
        }
        return self.scanFallbackRange(hay, i, end, fwd);
    }

    inline fn scanFallbackRange(
        self: *const Engine,
        hay: []const u8,
        i: *usize,
        end: usize,
        fwd: usize,
    ) ?usize {
        @setEvalBranchQuota(4000);
        switch (self.npos) {
            inline 0...8 => |npos| switch (self.nneg) {
                inline 0...4 => |nneg| return scanFixed(self, hay, i, end, fwd, npos, nneg),
                else => return scanSlow(self, hay, i, end, fwd),
            },
            else => return scanSlow(self, hay, i, end, fwd),
        }
    }

    noinline fn scanChunkedNul(
        self: *const Engine,
        hay: []const u8,
        i: *usize,
        end: usize,
        fwd: usize,
        nul_checked: *usize,
        nul_out: *?usize,
    ) ?usize {
        const chunk_size: usize = 32 * 1024;
        var win_end = @min(end, i.* +| chunk_size);
        while (true) {
            if (nul_checked.* < win_end) {
                if (memchr.find(width, hay[0..win_end], nul_checked.*, 0)) |nul_at| {
                    if (nul_at > nul_checked.*) nul_checked.* = nul_at;
                    if (nul_at < i.*) {
                        nul_out.* = nul_at;
                        return null;
                    }
                    if (self.scanFallbackRange(hay, i, nul_at, fwd)) |found| {
                        return found;
                    }
                    while (i.* < nul_at) : (i.* += 1) {
                        if (self.hitScalar(hay, i.*)) return i.*;
                    }
                    nul_out.* = nul_at;
                    return null;
                }
                nul_checked.* = win_end;
            }
            if (self.scanFallbackRange(hay, i, win_end, fwd)) |found| {
                return found;
            }
            if (win_end >= end) return null;
            win_end = @min(end, win_end +| chunk_size);
        }
    }

    noinline fn scanDirect(
        self: *const Engine,
        hay: []const u8,
        i: *usize,
        end: usize,
        rules: *const [8]Rule,
        comptime n: u8,
        comptime watch_nul: bool,
        nul_checked: *usize,
        nul_out: *?usize,
    ) ?usize {
        const V = @Vector(width, u8);
        const zero: V = @splat(0);
        var f_splat: [n]V = undefined;
        var s_splat: [n]V = undefined;
        inline for (0..n) |k| {
            f_splat[k] = @splat(rules[k].anchor);
            s_splat[k] = @splat(rules[k].partner);
        }
        var at = i.*;
        const direct_windows: usize = 4;
        const stride = width * direct_windows;
        while (at + stride + 1 <= hay.len and at + stride <= end) {
            var m0: [direct_windows]@Vector(width, bool) = undefined;
            inline for (0..direct_windows) |w| {
                const base = at + w * width;
                const v0: V = hay[base..][0..width].*;
                const v1: V = hay[base + 1 ..][0..width].*;
                var m: @Vector(width, bool) = (v0 == f_splat[0]) & (v1 == s_splat[0]);
                inline for (1..n) |k| m = m | ((v0 == f_splat[k]) & (v1 == s_splat[k]));
                if (watch_nul) m = m | (v0 == zero);
                m0[w] = m;
            }
            const any = (m0[0] | m0[1]) | (m0[2] | m0[3]);
            if (!@reduce(.Or, any)) {
                at += stride;
                if (watch_nul and at > nul_checked.*) nul_checked.* = at;
                continue;
            }
            inline for (0..direct_windows) |w| {
                if (@reduce(.Or, m0[w])) {
                    const base = at + w * width;
                    if (self.verifySpan(hay, base, end)) |found| {
                        if (watch_nul) {
                            if (memchr.find(width, hay[0 .. found + 1], nul_checked.*, 0)) |nul_at| {
                                nul_out.* = nul_at;
                                return null;
                            }
                            if (found + 1 > nul_checked.*) nul_checked.* = found + 1;
                        }
                        i.* = found;
                        return found;
                    }
                    if (watch_nul) {
                        const v0: V = hay[base..][0..width].*;
                        if (memchr.firstTrueLane(width, v0 == zero)) |zrel| {
                            nul_out.* = base + zrel;
                            return null;
                        }
                    }
                }
                if (watch_nul and at + (w + 1) * width > nul_checked.*) nul_checked.* = at + (w + 1) * width;
            }
            at += stride;
        }
        while (at + width + 1 <= hay.len and at + width <= end) {
            const v0: V = hay[at..][0..width].*;
            const v1: V = hay[at + 1 ..][0..width].*;
            var m: @Vector(width, bool) = @splat(false);
            inline for (0..n) |k| m = m | ((v0 == f_splat[k]) & (v1 == s_splat[k]));
            const z = if (watch_nul) (v0 == zero) else @as(@Vector(width, bool), @splat(false));
            if (@reduce(.Or, m | z)) {
                if (self.verifySpan(hay, at, end)) |found| {
                    if (watch_nul) {
                        if (memchr.find(width, hay[0 .. found + 1], nul_checked.*, 0)) |nul_at| {
                            nul_out.* = nul_at;
                            return null;
                        }
                        if (found + 1 > nul_checked.*) nul_checked.* = found + 1;
                    }
                    i.* = found;
                    return found;
                }
                if (watch_nul) {
                    if (memchr.firstTrueLane(width, z)) |zrel| {
                        nul_out.* = at + zrel;
                        return null;
                    }
                }
            }
            at += width;
            if (watch_nul and at > nul_checked.*) nul_checked.* = at;
        }
        i.* = at;
        return null;
    }

    /// `h = first + (second << 7)`. Every rule's hash is placed in a bucket, so no match can be missed.
    /// Negative-offset rules hash the forward byte pair formed by the preceding byte and the anchor.
    noinline fn scanBuckets(
        self: *const Engine,
        hay: []const u8,
        i: *usize,
        end: usize,
        buckets: *const [8]u8,
        comptime n: u8,
        comptime watch_nul: bool,
        nul_checked: *usize,
        nul_out: *?usize,
    ) ?usize {
        const V = @Vector(width, u8);
        var splats: [n]V = undefined;
        inline for (0..n) |k| splats[k] = @splat(buckets[k]);
        var at = i.*;
        const stride = width * fp_windows;
        while (at + stride + 1 <= hay.len and at + stride <= end) {
            var acc: @Vector(width, bool) = @splat(false);
            inline for (0..fp_windows) |w| {
                acc = acc | fpWindow(n, hay, at + w * width, &splats, watch_nul);
            }
            if (!@reduce(.Or, acc)) {
                at += stride;
                if (watch_nul and at > nul_checked.*) nul_checked.* = at;
                continue;
            }
            inline for (0..fp_windows) |w| {
                const base = at + w * width;
                if (@reduce(.Or, fpWindow(n, hay, base, &splats, watch_nul))) {
                    if (self.verifySpan(hay, base, end)) |found| {
                        if (watch_nul) {
                            if (memchr.find(width, hay[0 .. found + 1], nul_checked.*, 0)) |nul_at| {
                                nul_out.* = nul_at;
                                return null;
                            }
                            if (found + 1 > nul_checked.*) nul_checked.* = found + 1;
                        }
                        i.* = found;
                        return found;
                    }
                    if (watch_nul) {
                        const v0: V = hay[base..][0..width].*;
                        if (memchr.firstTrueLane(width, v0 == @as(V, @splat(0)))) |zrel| {
                            nul_out.* = base + zrel;
                            return null;
                        }
                    }
                }
                if (watch_nul and base + width > nul_checked.*) nul_checked.* = base + width;
            }
            at += stride;
        }
        while (at + width + 1 <= hay.len and at + width <= end) {
            if (@reduce(.Or, fpWindow(n, hay, at, &splats, watch_nul))) {
                if (self.verifySpan(hay, at, end)) |found| {
                    if (watch_nul) {
                        if (memchr.find(width, hay[0 .. found + 1], nul_checked.*, 0)) |nul_at| {
                            nul_out.* = nul_at;
                            return null;
                        }
                        if (found + 1 > nul_checked.*) nul_checked.* = found + 1;
                    }
                    i.* = found;
                    return found;
                }
                if (watch_nul) {
                    const v0: V = hay[at..][0..width].*;
                    if (memchr.firstTrueLane(width, v0 == @as(V, @splat(0)))) |zrel| {
                        nul_out.* = at + zrel;
                        return null;
                    }
                }
            }
            at += width;
            if (watch_nul and at > nul_checked.*) nul_checked.* = at;
        }
        i.* = at;
        return null;
    }

    fn verifySpan(self: *const Engine, hay: []const u8, at: usize, end: usize) ?usize {
        const stop = @min(at + width, end);
        var j = at;
        while (j < stop) : (j += 1) {
            if (self.hitScalar(hay, j)) return j;
        }
        // A negative-offset anchor may land on the first byte past the window while its forward digram hash was in the current window.
        if (self.nneg != 0) {
            const edge = at + width;
            if (edge < end and edge < hay.len and self.hitScalar(hay, edge)) return edge;
        }
        return null;
    }

    fn collectDirect(self: *const Engine) ?struct { n: u8, rules: [8]Rule } {
        var rules: [8]Rule = undefined;
        var n: u8 = 0;
        for (self.pos_rules[0..self.npos]) |rule| {
            if (!noteDirect(&rules, &n, rule.anchor, rule.partner)) return null;
        }
        for (self.neg_rules[0..self.nneg]) |rule| {
            if (!noteDirect(&rules, &n, rule.partner, rule.anchor)) return null;
        }
        if (n == 0) return null;
        return .{ .n = n, .rules = rules };
    }

    fn collectBuckets(self: *const Engine) ?struct { n: u8, bytes: [8]u8 } {
        var bytes: [8]u8 = undefined;
        var n: u8 = 0;
        for (self.pos_rules[0..self.npos]) |rule| {
            if (!noteBucket(&bytes, &n, digramHash(rule.anchor, rule.partner))) return null;
        }
        for (self.neg_rules[0..self.nneg]) |rule| {
            if (!noteBucket(&bytes, &n, digramHash(rule.partner, rule.anchor))) return null;
        }
        if (n == 0) return null;
        return .{ .n = n, .bytes = bytes };
    }

    noinline fn scanFixed(
        self: *const Engine,
        hay: []const u8,
        i: *usize,
        end: usize,
        fwd: usize,
        comptime npos: u8,
        comptime nneg: u8,
    ) ?usize {
        const V = @Vector(width, u8);
        const Pos = struct { anchor: V, partner: V };
        var pos_rules: [if (npos == 0) 1 else npos]Pos = undefined;
        if (comptime npos != 0) {
            inline for (0..npos) |k| {
                const rule = self.pos_rules[k];
                pos_rules[k] = .{ .anchor = @splat(rule.anchor), .partner = @splat(rule.partner) };
            }
        }
        var neg_rules: [if (nneg == 0) 1 else nneg]Pos = undefined;
        if (comptime nneg != 0) {
            inline for (0..nneg) |k| {
                const rule = self.neg_rules[k];
                neg_rules[k] = .{ .anchor = @splat(rule.anchor), .partner = @splat(rule.partner) };
            }
        }
        const need = width + fwd;
        if (hay.len < need or end < width) return null;
        const max_i = @min(hay.len - need, end - width);
        var at = i.*;
        if (at > max_i) return null;
        const group = width * (windows - 1);
        if (at <= max_i and max_i - at >= group) {
            const fence = max_i - group;
            while (at <= fence) {
                var acc: @Vector(width, bool) = @splat(false);
                inline for (0..windows) |w| {
                    acc = acc | windowHits(hay, at + w * width, &pos_rules, &neg_rules, npos, nneg);
                }
                if (!@reduce(.Or, acc)) {
                    at += width * windows;
                    continue;
                }
                inline for (0..windows) |w| {
                    const base = at + w * width;
                    if (firstTrue(windowHits(hay, base, &pos_rules, &neg_rules, npos, nneg))) |rel| {
                        const found = base + rel;
                        i.* = found;
                        return found;
                    }
                }
                at += width * windows;
            }
        }
        while (at <= max_i) {
            if (firstTrue(windowHits(hay, at, &pos_rules, &neg_rules, npos, nneg))) |rel| {
                @branchHint(.unlikely);
                const found = at + rel;
                i.* = found;
                return found;
            }
            at += width;
        }
        i.* = at;
        return null;
    }

    noinline fn scanSlow(self: *const Engine, hay: []const u8, i: *usize, end: usize, fwd: usize) ?usize {
        const V = @Vector(width, u8);
        const need = width + fwd;
        if (hay.len < need or end < width) return null;
        const max_i = @min(hay.len - need, end - width);
        var at = i.*;
        if (at > max_i) return null;
        while (at <= max_i) {
            const v0: V = hay[at..][0..width].*;
            var hits: @Vector(width, bool) = @splat(false);
            if (self.npos != 0) {
                const plus: V = hay[at + 1 ..][0..width].*;
                var k: usize = 0;
                while (k < self.npos) : (k += 1) {
                    const rule = self.pos_rules[k];
                    hits = hits | ((v0 == @as(V, @splat(rule.anchor))) & (plus == @as(V, @splat(rule.partner))));
                }
            }
            if (self.nneg != 0) {
                const minus: V = hay[at - 1 ..][0..width].*;
                var k: usize = 0;
                while (k < self.nneg) : (k += 1) {
                    const rule = self.neg_rules[k];
                    hits = hits | ((v0 == @as(V, @splat(rule.anchor))) & (minus == @as(V, @splat(rule.partner))));
                }
            }
            if (firstTrue(hits)) |rel| {
                @branchHint(.unlikely);
                const found = at + rel;
                i.* = found;
                return found;
            }
            at += width;
        }
        i.* = at;
        return null;
    }

    fn hitScalar(self: *const Engine, hay: []const u8, i: usize) bool {
        const anchor = hay[i];
        if (sideHit(self.pos_rules[0..self.npos], hay, i, anchor, 1)) return true;
        if (sideHit(self.neg_rules[0..self.nneg], hay, i, anchor, -1)) return true;
        return false;
    }

    fn note(
        self: *const Engine,
        hay: []const u8,
        at: usize,
        start: usize,
        mode: matcher.MatchMode,
        best: *?Cand,
    ) void {
        if (self.ignore_case) {
            confirm(self, hay, at, start, mode, best, true);
        } else {
            confirm(self, hay, at, start, mode, best, false);
        }
    }
};

fn confirm(
    self: *const Engine,
    hay: []const u8,
    at: usize,
    start: usize,
    mode: matcher.MatchMode,
    best: *?Cand,
    comptime ignore: bool,
) void {
    const key = if (ignore) ascii.fold(hay[at]) else hay[at];
    const span = self.spans[key];
    const list = self.items[span.begin..][0..span.count];
    for (list) |item| {
        if (at < item.offset) continue;
        const begin = at - @as(usize, item.offset);
        if (begin < start) continue;
        const pat = self.patterns[item.id];
        if (begin > hay.len or pat.len > hay.len - begin) continue;
        if (!equalAt(pat, hay[begin..][0..pat.len], ignore)) continue;
        consider(best, begin, begin + pat.len, item.id, mode);
    }
}

fn digramHash(first: u8, second: u8) u8 {
    return first +% @as(u8, @truncate(@as(u16, second) << 7));
}

fn noteBucket(bytes: *[8]u8, n: *u8, hash: u8) bool {
    for (bytes[0..n.*]) |have| if (have == hash) return true;
    if (n.* == 8) return false;
    bytes[n.*] = hash;
    n.* += 1;
    return true;
}

fn noteDirect(rules: *[8]Rule, n: *u8, first: u8, second: u8) bool {
    for (rules[0..n.*]) |have| if (have.anchor == first and have.partner == second) return true;
    if (n.* == 8) return false;
    rules[n.*] = .{ .anchor = first, .partner = second };
    n.* += 1;
    return true;
}

fn fpWindow(comptime n: u8, hay: []const u8, at: usize, splats: *const [n]@Vector(width, u8), comptime watch_nul: bool) @Vector(width, bool) {
    const V = @Vector(width, u8);
    const v0: V = hay[at..][0..width].*;
    const v1: V = hay[at + 1 ..][0..width].*;
    const h = v0 +% (v1 << @as(V, @splat(@as(u8, 7))));
    var hits: @Vector(width, bool) = @splat(false);
    inline for (0..n) |k| hits = hits | (h == splats[k]);
    if (watch_nul) hits = hits | (v0 == @as(V, @splat(@as(u8, 0))));
    return hits;
}

fn addForms(
    comptime ignore: bool,
    pos_rules: *[max_rules]Rule,
    npos: *u8,
    neg_rules: *[max_rules]Rule,
    nneg: *u8,
    anchor: u8,
    partner: u8,
    delta: i8,
) bool {
    const rules = if (delta == 1) pos_rules else neg_rules;
    const n = if (delta == 1) npos else nneg;
    if (ignore) {
        const anchors = ascii.caseVariants(anchor);
        const partners = ascii.caseVariants(partner);
        for (anchors) |a| {
            for (partners) |b| {
                if (!pushRule(rules, n, npos, nneg, a, b)) return false;
            }
        }
        return true;
    }
    return pushRule(rules, n, npos, nneg, anchor, partner);
}

fn pushRule(
    rules: *[max_rules]Rule,
    n: *u8,
    npos: *u8,
    nneg: *u8,
    anchor: u8,
    partner: u8,
) bool {
    for (rules[0..n.*]) |have| {
        if (have.anchor == anchor and have.partner == partner) return true;
    }
    if (npos.* + nneg.* == max_rules) return false;
    rules[n.*] = .{ .anchor = anchor, .partner = partner };
    n.* += 1;
    return true;
}

fn sideHit(rules: []const Rule, hay: []const u8, i: usize, anchor: u8, delta: i8) bool {
    for (rules) |rule| {
        if (rule.anchor != anchor) continue;
        const j = @as(isize, @intCast(i)) + delta;
        if (j < 0 or j >= @as(isize, @intCast(hay.len))) continue;
        if (hay[@intCast(j)] == rule.partner) return true;
    }
    return false;
}

const PairPick = struct {
    anchor: u8,
    partner: u8,
    offset: u32,
    delta: i8,
};

fn rarestPair(comptime ignore: bool, pat: []const u8) PairPick {
    var best_i: usize = 0;
    var best_sum: u16 = std.math.maxInt(u16);
    var best_anchor_rank: u8 = std.math.maxInt(u8);
    var i: usize = 0;
    while (i + 1 < pat.len) : (i += 1) {
        const a = if (ignore) ascii.fold(pat[i]) else pat[i];
        const b = if (ignore) ascii.fold(pat[i + 1]) else pat[i + 1];
        const ra = frequency.default_rank[a];
        const rb = frequency.default_rank[b];
        const sum: u16 = @as(u16, ra) + @as(u16, rb);
        const min_r = @min(ra, rb);
        if (sum < best_sum or (sum == best_sum and min_r < best_anchor_rank)) {
            best_sum = sum;
            best_anchor_rank = min_r;
            best_i = i;
        }
    }
    const a_raw = pat[best_i];
    const b_raw = pat[best_i + 1];
    const a = if (ignore) ascii.fold(a_raw) else a_raw;
    const b = if (ignore) ascii.fold(b_raw) else b_raw;
    if (frequency.default_rank[a] <= frequency.default_rank[b]) {
        return .{
            .anchor = a,
            .partner = b_raw,
            .offset = @intCast(best_i),
            .delta = 1,
        };
    } else {
        return .{
            .anchor = b,
            .partner = a_raw,
            .offset = @intCast(best_i + 1),
            .delta = -1,
        };
    }
}

inline fn windowHits(
    hay: []const u8,
    at: usize,
    pos_rules: anytype,
    neg_rules: anytype,
    comptime npos: u8,
    comptime nneg: u8,
) @Vector(width, bool) {
    const V = @Vector(width, u8);
    const v0: V = hay[at..][0..width].*;
    const plus: V = if (comptime npos != 0) hay[at + 1 ..][0..width].* else @splat(0);
    const minus: V = if (comptime nneg != 0) hay[at - 1 ..][0..width].* else @splat(0);
    var hits: @Vector(width, bool) = @splat(false);
    if (comptime npos != 0) {
        inline for (0..npos) |k| {
            const rule = pos_rules[k];
            hits = hits | ((v0 == rule.anchor) & (plus == rule.partner));
        }
    }
    if (comptime nneg != 0) {
        inline for (0..nneg) |k| {
            const rule = neg_rules[k];
            hits = hits | ((v0 == rule.anchor) & (minus == rule.partner));
        }
    }
    return hits;
}

inline fn firstTrue(hits: @Vector(width, bool)) ?usize {
    return memchr.firstTrueLane(width, hits);
}

fn equalAt(pat: []const u8, hay: []const u8, comptime ignore: bool) bool {
    return if (ignore) std.ascii.eqlIgnoreCase(pat, hay) else std.mem.eql(u8, pat, hay);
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

test "adjacent pairs match automaton at the same position" {
    const alloc = std.testing.allocator;
    const pats = [_][]const u8{ "abcdef", "de", "xxqz", "alpha" };
    var engine = (try Engine.create(alloc, &pats, false)).?;
    defer engine.deinit();
    const hay = "....abcdef....de..xxqz..alpha";
    const left = engine.find(hay, 0, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 4), left.start);
    try std.testing.expectEqual(@as(usize, 10), left.end);
    const early = engine.find(hay, 0, .earliest).?;
    try std.testing.expectEqual(@as(usize, 7), early.start);
    try std.testing.expectEqual(@as(usize, 9), early.end);

    var folded = (try Engine.create(alloc, &.{ "AbC", "zzz" }, true)).?;
    defer folded.deinit();
    const hit = folded.find("xxabcYY", 0, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 2), hit.start);
    try std.testing.expectEqual(@as(usize, 5), hit.end);

    var wide_buf: [17][2]u8 = undefined;
    var wide: [17][]const u8 = undefined;
    for (&wide_buf, 0..) |*slot, i| {
        slot[0] = @intCast(32 + i);
        slot[1] = @intCast(160 + i);
        wide[i] = slot;
    }
    try std.testing.expect(try Engine.create(alloc, &wide, false) == null);
}

test "adjacent pairs in long text, including window boundaries" {
    const alloc = std.testing.allocator;
    var buf: [200]u8 = undefined;
    @memset(&buf, 'x');
    // For "lp", the rarer byte is 'p', placing the anchor on the first byte after the window boundary.
    buf[16] = 'l';
    buf[17] = 'p';
    buf[100] = 'b';
    buf[101] = 'e';
    var engine = (try Engine.create(alloc, &.{ "lp", "be" }, false)).?;
    defer engine.deinit();
    const first = engine.find(&buf, 0, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 16), first.start);
    try std.testing.expectEqual(@as(usize, 18), first.end);
    const second = engine.find(&buf, first.end, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 100), second.start);
    try std.testing.expectEqual(@as(usize, 102), second.end);
}

test "P2-Perf-6: pairs.Engine >8-bucket fallback watches NUL in 32 KiB windows" {
    const alloc = std.testing.allocator;
    // 12 short distinct patterns producing >8 digram hash buckets -> scanFixed/scanSlow path
    const pats = [_][]const u8{
        "q1", "w2", "e3", "r4", "t5", "y6",
        "u7", "i8", "o9", "p0", "z!", "x@",
    };
    var engine = (try Engine.create(alloc, &pats, false)).?;
    defer engine.deinit();
    try std.testing.expect(engine.collectDirect() == null);
    try std.testing.expect(engine.collectBuckets() == null);

    const buf = try alloc.alloc(u8, 80 * 1024);
    defer alloc.free(buf);
    @memset(buf, 'a');

    // 1. NUL at byte 0 reports immediately
    buf[0] = 0;
    var nul_at: ?usize = null;
    try std.testing.expect(engine.findWatchingNul(buf, 0, .earliest, &nul_at) == null);
    try std.testing.expectEqual(@as(?usize, 0), nul_at);

    // 2. NUL in second 32 KiB window with no match
    buf[0] = 'a';
    buf[40_000] = 0;
    nul_at = null;
    try std.testing.expect(engine.findWatchingNul(buf, 0, .earliest, &nul_at) == null);
    try std.testing.expectEqual(@as(?usize, 40_000), nul_at);

    // 3. Valid match just before NUL inside tail of chunk wins over NUL
    buf[39_995] = 'q';
    buf[39_996] = '1';
    nul_at = null;
    const hit = engine.findWatchingNul(buf, 0, .earliest, &nul_at) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 39_995), hit.start);
    try std.testing.expectEqual(@as(usize, 39_997), hit.end);
    try std.testing.expect(nul_at == null);
}
