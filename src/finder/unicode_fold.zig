//! [Module] finder/unicode_fold.zig
//! [Layer] Layer 2 — Pattern Matchers (Unicode Case Folding & Word Boundary Engine)
//! [Role] SIMD-prefiltered UTF-8 substring search, prefix equivalence, pattern variant expansion,
//!        and slice-level word boundary verification under Unicode Simple Case Folding.
//! [Invariants]
//!   1. Pure ASCII patterns without cross-ASCII folding codepoints (`k`/`K` with U+212A, `s`/`S` with U+017F)
//!      remain on the branchless ASCII SIMD fast path.
//!   2. Cross-byte-length equivalence pairs (such as `ß` [2 bytes] <-> `ẞ` [3 bytes]) return the actual matched
//!      haystack byte span rather than `pattern.len`.
//! [HotPath] `findFolded` -> `findNextLead` (`memchr.find` / `findEither` / `findAny`) -> `matchFoldedPrefix`.

const builtin = @import("builtin");
const std = @import("std");
const memchr = @import("memchr.zig");
const case_table = @import("../tables/unicode_case_table.zig");

pub const FoldGroup = case_table.FoldGroup;
pub const isUpperCodepoint = case_table.isUpperCodepoint;
pub const foldEquivalents = case_table.foldEquivalents;
pub const toLowerSimple = case_table.toLowerSimple;
pub const toFoldedLower = case_table.toFoldedLower;
pub const isUnicodeWordCodepoint = case_table.isUnicodeWordCodepoint;

const Step = struct {
    cp: u21,
    len: usize,
};

inline fn decodeUtf8(bytes: []const u8) !u21 {
    return switch (bytes.len) {
        1 => bytes[0],
        2 => std.unicode.utf8Decode2(bytes[0..2].*),
        3 => std.unicode.utf8Decode3(bytes[0..3].*),
        4 => std.unicode.utf8Decode4(bytes[0..4].*),
        else => unreachable,
    };
}

fn nextCodepoint(bytes: []const u8, pos: usize) ?Step {
    if (pos >= bytes.len) return null;
    const b = bytes[pos];
    if (b < 0x80) return .{ .cp = b, .len = 1 };
    const seq_len = std.unicode.utf8ByteSequenceLength(b) catch {
        @branchHint(.cold);
        return .{ .cp = 0x110000 + @as(u21, b), .len = 1 };
    };
    if (pos + seq_len > bytes.len) {
        @branchHint(.cold);
        return .{ .cp = 0x110000 + @as(u21, b), .len = 1 };
    }
    const cp = decodeUtf8(bytes[pos .. pos + seq_len]) catch {
        @branchHint(.cold);
        return .{ .cp = 0x110000 + @as(u21, b), .len = 1 };
    };
    return .{ .cp = cp, .len = seq_len };
}

/// Returns whether `pattern` contains any ASCII or Unicode uppercase codepoints.
pub fn patternHasUnicodeUpper(pattern: []const u8) bool {
    var i: usize = 0;
    while (i < pattern.len) {
        const b = pattern[i];
        if (b < 0x80) {
            if (std.ascii.isUpper(b)) return true;
            i += 1;
            continue;
        }
        const len = std.unicode.utf8ByteSequenceLength(b) catch {
            i += 1;
            continue;
        };
        if (i + len > pattern.len) break;
        const cp = decodeUtf8(pattern[i .. i + len]) catch {
            i += 1;
            continue;
        };
        if (isUpperCodepoint(cp)) return true;
        i += len;
    }
    return false;
}

/// Compares `a` and `b` for equality under Unicode Simple Case Folding without allocating.
pub fn eqlFolded(a: []const u8, b: []const u8) bool {
    var ia: usize = 0;
    var ib: usize = 0;
    while (ia < a.len and ib < b.len) {
        const sa = nextCodepoint(a, ia).?;
        const sb = nextCodepoint(b, ib).?;
        if (toLowerSimple(sa.cp) != toLowerSimple(sb.cp)) return false;
        ia += sa.len;
        ib += sb.len;
    }
    return ia == a.len and ib == b.len;
}

/// If `haystack` starts with a prefix equal to `pattern` under Unicode Simple Case Folding,
/// returns the matched byte length in `haystack` (which may differ from `pattern.len` for cross-byte-length pairs like `ß`/`ẞ`).
pub fn matchFoldedPrefix(pattern: []const u8, haystack: []const u8) ?usize {
    var ip: usize = 0;
    var ih: usize = 0;
    while (ip < pattern.len) {
        const sp = nextCodepoint(pattern, ip) orelse return null;
        const sh = nextCodepoint(haystack, ih) orelse return null;
        if (toLowerSimple(sp.cp) != toLowerSimple(sh.cp)) return null;
        ip += sp.len;
        ih += sh.len;
    }
    return ih;
}

fn leadBytesForCodepoint(cp: u21, leads: *[4]u8) usize {
    var eq: [4]u21 = undefined;
    const n_eq = foldEquivalents(cp, &eq);
    var n_leads: usize = 0;
    for (eq[0..n_eq]) |alt_cp| {
        var utf8_buf: [4]u8 = undefined;
        const enc_len = std.unicode.utf8Encode(alt_cp, &utf8_buf) catch return 5;
        if (enc_len == 0) continue;
        const lb = utf8_buf[0];
        if (std.mem.findScalar(u8, leads[0..n_leads], lb) == null) {
            if (n_leads >= 4) return 5;
            leads[n_leads] = lb;
            n_leads += 1;
        }
    }
    return n_leads;
}

inline fn findNextLead(haystack: []const u8, pos: usize, leads: [4]u8, n_leads: usize) ?usize {
    return switch (n_leads) {
        1 => memchr.find(memchr.native_width, haystack, pos, leads[0]),
        2 => memchr.findEither(memchr.native_width, haystack, pos, leads[0], leads[1]),
        3 => if (memchr.findAny(memchr.native_width, haystack, pos, leads[0], leads[1], leads[2])) |h| h.index else null,
        else => if (pos < haystack.len) pos else null,
    };
}

/// Zero-allocation SIMD-accelerated substring search under Unicode Simple Case Folding.
pub fn findFolded(haystack: []const u8, pattern: []const u8, start: usize) ?struct { start: usize, end: usize } {
    if (start > haystack.len) return null;
    if (pattern.len == 0) return .{ .start = start, .end = start };
    const first_pat = nextCodepoint(pattern, 0).?;

    var anchor_idx: usize = 0;
    var anchor_folded: u21 = toLowerSimple(first_pat.cp);
    var anchor_leads: [4]u8 = undefined;
    var anchor_n_leads: usize = leadBytesForCodepoint(first_pat.cp, &anchor_leads);

    // If the pattern starts with an ASCII character (e.g., 's' in "strasse"), check whether one of the
    // first 16 codepoints is a non-ASCII codepoint whose folded variants all have non-ASCII lead bytes.
    if (first_pat.cp < 0x80) {
        var scan_pos: usize = first_pat.len;
        var cp_idx: usize = 1;
        while (scan_pos < pattern.len and cp_idx < 16) : (cp_idx += 1) {
            const sp = nextCodepoint(pattern, scan_pos) orelse break;
            scan_pos += sp.len;
            if (sp.cp >= 0x80) {
                var cand_leads: [4]u8 = undefined;
                const cand_n = leadBytesForCodepoint(sp.cp, &cand_leads);
                if (cand_n >= 1 and cand_n <= 3) {
                    var all_non_ascii = true;
                    for (cand_leads[0..cand_n]) |lb| {
                        if (lb < 0x80) {
                            all_non_ascii = false;
                            break;
                        }
                    }
                    if (all_non_ascii) {
                        anchor_idx = cp_idx;
                        anchor_folded = toLowerSimple(sp.cp);
                        anchor_leads = cand_leads;
                        anchor_n_leads = cand_n;
                        break;
                    }
                }
            }
        }
    }

    if (anchor_idx == 0 and anchor_n_leads >= 1 and anchor_n_leads <= 3) {
        var pos = start;
        while (pos < haystack.len) {
            pos = findNextLead(haystack, pos, anchor_leads, anchor_n_leads) orelse return null;
            if (matchFoldedPrefix(pattern, haystack[pos..])) |match_len| {
                return .{ .start = pos, .end = pos + match_len };
            }
            pos += 1;
        }
        return null;
    }

    if (anchor_idx > 0 and anchor_n_leads >= 1 and anchor_n_leads <= 3) {
        var search_pos = start +| anchor_idx;
        var checked_up_to = start;
        while (search_pos < haystack.len) {
            const hit_pos = findNextLead(haystack, search_pos, anchor_leads, anchor_n_leads) orelse return null;
            const sh = nextCodepoint(haystack, hit_pos).?;
            if (toLowerSimple(sh.cp) == anchor_folded) {
                const win_start = @max(checked_up_to, hit_pos -| (4 * anchor_idx));
                const win_end = hit_pos -| anchor_idx;
                var cand = win_start;
                while (cand <= win_end and cand < haystack.len) : (cand += 1) {
                    if ((haystack[cand] & 0xC0) == 0x80) continue;
                    if (matchFoldedPrefix(pattern, haystack[cand..])) |match_len| {
                        return .{ .start = cand, .end = cand + match_len };
                    }
                }
                checked_up_to = win_end + 1;
            }
            search_pos = hit_pos + 1;
        }
        return null;
    }

    var pos = start;
    while (pos < haystack.len) {
        const sh = nextCodepoint(haystack, pos).?;
        if (matchFoldedPrefix(pattern, haystack[pos..])) |match_len| {
            return .{ .start = pos, .end = pos + match_len };
        }
        pos += sh.len;
    }
    return null;
}

const ascii_word_lut: [256]bool = blk: {
    var lut: [256]bool = @splat(false);
    for ('0'..'9' + 1) |c| lut[c] = true;
    for ('A'..'Z' + 1) |c| lut[c] = true;
    for ('a'..'z' + 1) |c| lut[c] = true;
    lut['_'] = true;
    break :blk lut;
};

/// Branchless ASCII word-byte check (`[0-9A-Za-z_]`; returns false for non-ASCII bytes >= 0x80).
pub inline fn isAsciiWordByte(b: u8) bool {
    return ascii_word_lut[b];
}

pub noinline fn isWordBeforeNonAscii(haystack: []const u8, pos: usize) bool {
    @branchHint(.cold);
    if (pos == 0 or pos > haystack.len) return false;
    // Walk back up to 4 bytes to find the UTF-8 lead byte
    var start = pos - 1;
    const min_start = pos -| 4;
    while (start > min_start and (haystack[start] & 0xC0) == 0x80) {
        start -= 1;
    }
    const seq_len = std.unicode.utf8ByteSequenceLength(haystack[start]) catch return false;
    if (start + seq_len != pos) return false;
    const cp = decodeUtf8(haystack[start..pos]) catch return false;
    return isUnicodeWordCodepoint(cp);
}

pub noinline fn isWordAtNonAscii(haystack: []const u8, pos: usize) bool {
    @branchHint(.cold);
    if (pos >= haystack.len) return false;
    const b = haystack[pos];
    const seq_len = std.unicode.utf8ByteSequenceLength(b) catch return false;
    if (pos + seq_len > haystack.len) return false;
    const cp = decodeUtf8(haystack[pos .. pos + seq_len]) catch return false;
    return isUnicodeWordCodepoint(cp);
}

/// Returns whether the character immediately ending at `pos` in `haystack` is a word character (ASCII or UTF-8).
pub inline fn isWordBefore(haystack: []const u8, pos: usize) bool {
    if (pos == 0 or pos > haystack.len) return false;
    const b = haystack[pos - 1];
    if (b < 0x80) return isAsciiWordByte(b);
    return isWordBeforeNonAscii(haystack, pos);
}

/// Returns whether the character starting at `pos` in `haystack` is a word character (ASCII or UTF-8).
pub inline fn isWordAt(haystack: []const u8, pos: usize) bool {
    if (pos >= haystack.len) return false;
    const b = haystack[pos];
    if (b < 0x80) return isAsciiWordByte(b);
    return isWordAtNonAscii(haystack, pos);
}

/// Checks whether `pattern` contains codepoints that require folding beyond plain ASCII (such as non-ASCII letters or cross-ASCII `k`/`s`).
pub fn needsUnicodeExpansion(pattern: []const u8) bool {
    var i: usize = 0;
    while (i < pattern.len) {
        const b = pattern[i];
        if (b < 0x80) {
            if (b == 'k' or b == 'K' or b == 's' or b == 'S') return true;
            i += 1;
            continue;
        }
        const len = std.unicode.utf8ByteSequenceLength(b) catch {
            i += 1;
            continue;
        };
        if (i + len > pattern.len) break;
        const cp = decodeUtf8(pattern[i .. i + len]) catch {
            i += 1;
            continue;
        };
        var eq: [4]u21 = undefined;
        if (foldEquivalents(cp, &eq) > 1) return true;
        i += len;
    }
    return false;
}

/// Expands a single pattern under Unicode Simple Case Folding into UTF-8 variants and appends them to `out_list`.
/// To prevent combinatorial explosion, at most `max_variants` variants are generated per pattern (falling back to expanding only non-ASCII case variants when exceeded).
pub fn expandPatternVariants(
    allocator: std.mem.Allocator,
    pattern: []const u8,
    out_list: *std.ArrayList([]u8),
    max_variants: usize,
) error{OutOfMemory}!void {
    const include_cross_ascii = countBranches(pattern, true) <= max_variants;
    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(allocator);
    const limit = out_list.items.len +| max_variants;
    try expandRecursive(allocator, pattern, 0, include_cross_ascii, &buf, out_list, limit);
}

pub fn countBranches(pattern: []const u8, include_cross_ascii: bool) usize {
    var total: usize = 1;
    var i: usize = 0;
    while (i < pattern.len) {
        const b = pattern[i];
        if (b < 0x80) {
            if (include_cross_ascii and (b == 'k' or b == 'K' or b == 's' or b == 'S')) {
                total = std.math.mul(usize, total, 2) catch return std.math.maxInt(usize);
            }
            i += 1;
            continue;
        }
        const len = std.unicode.utf8ByteSequenceLength(b) catch {
            i += 1;
            continue;
        };
        if (i + len > pattern.len) break;
        const cp = decodeUtf8(pattern[i .. i + len]) catch {
            i += 1;
            continue;
        };
        var eq: [4]u21 = undefined;
        const n = foldEquivalents(cp, &eq);
        if (n > 1) {
            total = std.math.mul(usize, total, n) catch return std.math.maxInt(usize);
        }
        i += len;
    }
    return total;
}

fn expandRecursive(
    allocator: std.mem.Allocator,
    pattern: []const u8,
    pos: usize,
    include_cross_ascii: bool,
    prefix: *std.ArrayList(u8),
    out_list: *std.ArrayList([]u8),
    limit: usize,
) error{OutOfMemory}!void {
    if (out_list.items.len >= limit) return;
    if (pos >= pattern.len) {
        const copy = try allocator.dupe(u8, prefix.items);
        errdefer allocator.free(copy);
        try out_list.append(allocator, copy);
        return;
    }

    const saved_len = prefix.items.len;
    const b = pattern[pos];
    if (b < 0x80) {
        if (include_cross_ascii and (b == 'k' or b == 'K')) {
            // Original ASCII byte (handled by ASCII case-folding or case-sensitive matching) + U+212A
            try prefix.append(allocator, b);
            try expandRecursive(allocator, pattern, pos + 1, include_cross_ascii, prefix, out_list, limit);
            prefix.shrinkRetainingCapacity(saved_len);

            var utf8_buf: [4]u8 = undefined;
            const n = std.unicode.utf8Encode(0x212A, &utf8_buf) catch unreachable;
            try prefix.appendSlice(allocator, utf8_buf[0..n]);
            try expandRecursive(allocator, pattern, pos + 1, include_cross_ascii, prefix, out_list, limit);
            prefix.shrinkRetainingCapacity(saved_len);
            return;
        }
        if (include_cross_ascii and (b == 's' or b == 'S')) {
            try prefix.append(allocator, b);
            try expandRecursive(allocator, pattern, pos + 1, include_cross_ascii, prefix, out_list, limit);
            prefix.shrinkRetainingCapacity(saved_len);

            var utf8_buf: [4]u8 = undefined;
            const n = std.unicode.utf8Encode(0x017F, &utf8_buf) catch unreachable;
            try prefix.appendSlice(allocator, utf8_buf[0..n]);
            try expandRecursive(allocator, pattern, pos + 1, include_cross_ascii, prefix, out_list, limit);
            prefix.shrinkRetainingCapacity(saved_len);
            return;
        }
        try prefix.append(allocator, b);
        try expandRecursive(allocator, pattern, pos + 1, include_cross_ascii, prefix, out_list, limit);
        prefix.shrinkRetainingCapacity(saved_len);
        return;
    }

    const len = std.unicode.utf8ByteSequenceLength(b) catch {
        try prefix.append(allocator, b);
        try expandRecursive(allocator, pattern, pos + 1, include_cross_ascii, prefix, out_list, limit);
        prefix.shrinkRetainingCapacity(saved_len);
        return;
    };
    if (pos + len > pattern.len) {
        try prefix.appendSlice(allocator, pattern[pos..]);
        try expandRecursive(allocator, pattern, pattern.len, include_cross_ascii, prefix, out_list, limit);
        prefix.shrinkRetainingCapacity(saved_len);
        return;
    }
    const cp = decodeUtf8(pattern[pos .. pos + len]) catch {
        try prefix.appendSlice(allocator, pattern[pos .. pos + len]);
        try expandRecursive(allocator, pattern, pos + len, include_cross_ascii, prefix, out_list, limit);
        prefix.shrinkRetainingCapacity(saved_len);
        return;
    };

    var eq: [4]u21 = undefined;
    const n_eq = foldEquivalents(cp, &eq);
    for (eq[0..n_eq]) |alt_cp| {
        var utf8_buf: [4]u8 = undefined;
        const enc_len = std.unicode.utf8Encode(alt_cp, &utf8_buf) catch continue;
        try prefix.appendSlice(allocator, utf8_buf[0..enc_len]);
        try expandRecursive(allocator, pattern, pos + len, include_cross_ascii, prefix, out_list, limit);
        prefix.shrinkRetainingCapacity(saved_len);
    }
}

/// Exact SIMD packed-pair matcher for Unicode case-folded literals where every codepoint has
/// constant UTF-8 byte length across all of its Simple Case Folding equivalents (length 2..64 bytes).
///
/// Examples: Cyrillic (`кириллица` / `Кириллица`, including `р`/`Р` (`0xD1 0x80`/`0xD0 0xA0`) and
/// `ц`/`Ц` (`0xD1 0x86`/`0xD0 0xA6`)), Greek (`σίγμα` / `Σίγμα` / `ςίγμα`), Latin-1 (`café`, `naïve`),
/// and mixed ASCII + non-ASCII literals.
///
/// Uses per-byte OR-masks (`(h | mask) == val`) for zero-false-negative SIMD scanning + SIMD/SWAR
/// full-window check, followed by O(1) exact checks for the few codepoints whose equivalents differ
/// in > 1 bit (e.g., 2 `u16` comparisons for `р` and `ц` in `кириллица`).
/// Prefers rare UTF-8 continuation bytes (`0x80..0xBF`) over common lead bytes (`0xC2..0xF4`) as SIMD anchors.
pub const UnicodeFixedMatcher = struct {
    pub const max_len: usize = 64;
    pub const max_extras: usize = 16;

    pub const ExtraCheck = struct {
        offset: u8,
        len: u8,
        n_alts: u8,
        u16_alt0: u16 = 0,
        u16_alt1: u16 = 0,
        alts: [4][4]u8 = @splat(@splat(0)),
    };

    len: u8,
    values: [max_len]u8,
    masks: [max_len]u8,
    anchor_index: u8,
    other_index: u8,
    anchor_val: u8,
    anchor_mask: u8,
    other_val: u8,
    other_mask: u8,
    extra_count: u8,
    can_match_nul: bool,
    extras: [max_extras]ExtraCheck,

    pub fn tryInit(pattern: []const u8, rank: *const [256]u8) ?UnicodeFixedMatcher {
        if (pattern.len < 2 or pattern.len > max_len) return null;
        var values: [max_len]u8 = @splat(0);
        var masks: [max_len]u8 = @splat(0);
        var is_lead: [max_len]bool = @splat(false);
        var extras: [max_extras]ExtraCheck = undefined;
        var extra_count: usize = 0;

        var out_len: usize = 0;
        var i: usize = 0;
        while (i < pattern.len) {
            const b = pattern[i];
            const slen: usize = if (b < 0x80) 1 else (std.unicode.utf8ByteSequenceLength(b) catch return null);
            if (i + slen > pattern.len) return null;
            const cp: u21 = decodeUtf8(pattern[i .. i + slen]) catch return null;

            var eq: [4]u21 = undefined;
            const n_eq = foldEquivalents(cp, &eq);
            if (n_eq == 0 or n_eq > 4) return null;

            var encs: [4][4]u8 = @splat(@splat(0));
            for (0..n_eq) |e_idx| {
                const l = std.unicode.utf8Encode(eq[e_idx], &encs[e_idx]) catch return null;
                if (l != slen) return null; // cross-byte-length folding (e.g. ß/ẞ, k/K, s/ſ)
            }
            if (out_len + slen > max_len) return null;

            var total_diff_bits: u32 = 0;
            for (0..slen) |k| {
                var or_all: u8 = 0;
                var and_all: u8 = 0xFF;
                for (0..n_eq) |e_idx| {
                    or_all |= encs[e_idx][k];
                    and_all &= encs[e_idx][k];
                }
                const diff_mask = or_all ^ and_all;
                values[out_len + k] = or_all;
                masks[out_len + k] = diff_mask;
                is_lead[out_len + k] = (slen > 1 and k == 0);
                total_diff_bits += @popCount(diff_mask);
            }

            // (h | diff_mask) == or_all is exact iff n_eq == 1 or (n_eq == 2 and total_diff_bits == 1).
            const is_exact_cp = (n_eq == 1) or (n_eq == 2 and total_diff_bits == 1);
            if (!is_exact_cp) {
                if (extra_count >= max_extras) return null;
                var ex = ExtraCheck{
                    .offset = @intCast(out_len),
                    .len = @intCast(slen),
                    .n_alts = @intCast(n_eq),
                    .alts = encs,
                };
                if (slen == 2 and n_eq == 2) {
                    ex.u16_alt0 = @bitCast(encs[0][0..2].*);
                    ex.u16_alt1 = @bitCast(encs[1][0..2].*);
                }
                extras[extra_count] = ex;
                extra_count += 1;
            }

            out_len += slen;
            i += slen;
        }
        if (out_len != pattern.len) return null;

        var can_match_nul = false;
        var eff_ranks: [max_len]u16 = undefined;
        for (0..out_len) |idx| {
            const v = values[idx];
            const m = masks[idx];
            if ((0 | m) == v) can_match_nul = true;
            var r: u16 = if (m == 0)
                rank[v]
            else if (@popCount(m) == 1)
                @as(u16, @max(rank[v], rank[v ^ m])) + 15
            else
                @as(u16, 150) + @as(u16, @popCount(m)) * 30;
            // UTF-8 lead bytes (e.g. 0xD0/0xD1 for Cyrillic, 0xCE/0xCF for Greek, 0xE4..0xE9 for CJK)
            // occur on every character of that script; continuation bytes are ~20x rarer.
            if (is_lead[idx]) r += 200;
            eff_ranks[idx] = r;
        }

        var best: usize = 0;
        var second: usize = 1;
        if (eff_ranks[second] < eff_ranks[best]) {
            best = 1;
            second = 0;
        }
        var idx: usize = 2;
        while (idx < out_len) : (idx += 1) {
            const r = eff_ranks[idx];
            if (r < eff_ranks[best]) {
                second = best;
                best = idx;
            } else if (r < eff_ranks[second]) {
                second = idx;
            } else if (r == eff_ranks[second]) {
                const cur_dist = if (second > best) second - best else best - second;
                const new_dist = if (idx > best) idx - best else best - idx;
                if (new_dist > cur_dist) second = idx;
            }
        }

        return .{
            .len = @intCast(out_len),
            .values = values,
            .masks = masks,
            .anchor_index = @intCast(best),
            .other_index = @intCast(second),
            .anchor_val = values[best],
            .anchor_mask = masks[best],
            .other_val = values[second],
            .other_mask = masks[second],
            .extra_count = @intCast(extra_count),
            .can_match_nul = can_match_nul,
            .extras = extras,
        };
    }

    pub inline fn confirmAt(self: *const UnicodeFixedMatcher, haystack: []const u8, origin: usize) bool {
        const m: usize = self.len;
        const win = haystack[origin..][0..m];
        const vals = &self.values;
        const msks = &self.masks;

        const mask_ok: bool = blk: {
            if (m >= 16) {
                const V16 = @Vector(16, u8);
                if (m <= 32) {
                    const w0: V16 = win[0..16].*;
                    const m0: V16 = msks[0..16].*;
                    const v0: V16 = vals[0..16].*;
                    const w1: V16 = win[m - 16 ..][0..16].*;
                    const m1: V16 = msks[m - 16 ..][0..16].*;
                    const v1: V16 = vals[m - 16 ..][0..16].*;
                    break :blk @reduce(.Or, ((w0 | m0) ^ v0) | ((w1 | m1) ^ v1)) == 0;
                }
                const w0: V16 = win[0..16].*;
                const m0: V16 = msks[0..16].*;
                const v0: V16 = vals[0..16].*;
                const w1: V16 = win[16..32].*;
                const m1: V16 = msks[16..32].*;
                const v1: V16 = vals[16..32].*;
                const w2: V16 = win[m - 32 ..][0..16].*;
                const m2: V16 = msks[m - 32 ..][0..16].*;
                const v2: V16 = vals[m - 32 ..][0..16].*;
                const w3: V16 = win[m - 16 ..][0..16].*;
                const m3: V16 = msks[m - 16 ..][0..16].*;
                const v3: V16 = vals[m - 16 ..][0..16].*;
                const d = (((w0 | m0) ^ v0) | ((w1 | m1) ^ v1)) | (((w2 | m2) ^ v2) | ((w3 | m3) ^ v3));
                break :blk @reduce(.Or, d) == 0;
            }
            if (m >= 8) {
                const w0: u64 = @bitCast(win[0..8].*);
                const m0: u64 = @bitCast(msks[0..8].*);
                const v0: u64 = @bitCast(vals[0..8].*);
                const w1: u64 = @bitCast(win[m - 8 ..][0..8].*);
                const m1: u64 = @bitCast(msks[m - 8 ..][0..8].*);
                const v1: u64 = @bitCast(vals[m - 8 ..][0..8].*);
                break :blk (((w0 | m0) ^ v0) | ((w1 | m1) ^ v1)) == 0;
            }
            if (m >= 4) {
                const w0: u32 = @bitCast(win[0..4].*);
                const m0: u32 = @bitCast(msks[0..4].*);
                const v0: u32 = @bitCast(vals[0..4].*);
                const w1: u32 = @bitCast(win[m - 4 ..][0..4].*);
                const m1: u32 = @bitCast(msks[m - 4 ..][0..4].*);
                const v1: u32 = @bitCast(vals[m - 4 ..][0..4].*);
                break :blk (((w0 | m0) ^ v0) | ((w1 | m1) ^ v1)) == 0;
            }
            const w0: u16 = @bitCast(win[0..2].*);
            const m0: u16 = @bitCast(msks[0..2].*);
            const v0: u16 = @bitCast(vals[0..2].*);
            const w1: u16 = @bitCast(win[m - 2 ..][0..2].*);
            const m1: u16 = @bitCast(msks[m - 2 ..][0..2].*);
            const v1: u16 = @bitCast(vals[m - 2 ..][0..2].*);
            break :blk (((w0 | m0) ^ v0) | ((w1 | m1) ^ v1)) == 0;
        };
        if (!mask_ok) return false;

        if (self.extra_count == 0) return true;
        for (self.extras[0..self.extra_count]) |ex| {
            const off: usize = ex.offset;
            if (ex.len == 2 and ex.n_alts == 2) {
                const w: u16 = @bitCast(win[off..][0..2].*);
                if (w != ex.u16_alt0 and w != ex.u16_alt1) return false;
            } else {
                const seg = win[off..][0..ex.len];
                var ok = false;
                for (0..ex.n_alts) |a| {
                    if (std.mem.eql(u8, seg, ex.alts[a][0..ex.len])) {
                        ok = true;
                        break;
                    }
                }
                if (!ok) return false;
            }
        }
        return true;
    }

    pub fn find(self: *const UnicodeFixedMatcher, haystack: []const u8, start: usize) ?usize {
        var unused: ?usize = null;
        return self.findInner(memchr.native_width, haystack, start, false, &unused);
    }

    pub fn findWatchingNul(self: *const UnicodeFixedMatcher, haystack: []const u8, start: usize, nul_out: *?usize) ?usize {
        return self.findInner(memchr.native_width, haystack, start, true, nul_out);
    }

    fn findInner(
        self: *const UnicodeFixedMatcher,
        comptime width: comptime_int,
        haystack: []const u8,
        start: usize,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) ?usize {
        const m: usize = self.len;
        if (m > haystack.len or start > haystack.len - m) {
            if (watch_nul and start < haystack.len) {
                if (memchr.find(width, haystack, start, 0)) |z| nul_out.* = z;
            }
            return null;
        }
        const last = haystack.len - m;
        if (self.anchor_mask == 0) {
            if (self.other_mask == 0) {
                return self.findLoop(width, haystack, start, last, false, false, watch_nul, nul_out);
            }
            return self.findLoop(width, haystack, start, last, false, true, watch_nul, nul_out);
        } else {
            if (self.other_mask == 0) {
                return self.findLoop(width, haystack, start, last, true, false, watch_nul, nul_out);
            }
            return self.findLoop(width, haystack, start, last, true, true, watch_nul, nul_out);
        }
    }

    inline fn maskedEqVec(
        comptime width: comptime_int,
        block: @Vector(width, u8),
        val: u8,
        mask: u8,
        comptime use_mask: bool,
    ) @Vector(width, bool) {
        if (!use_mask) return block == @as(@Vector(width, u8), @splat(val));
        return (block | @as(@Vector(width, u8), @splat(mask))) == @as(@Vector(width, u8), @splat(val));
    }

    const VecConfirm = union(enum) {
        none,
        match: usize,
        nul,
    };

    inline fn checkVecBlock(
        self: *const UnicodeFixedMatcher,
        comptime width: comptime_int,
        haystack: []const u8,
        origin: usize,
        last: usize,
        cover_index: usize,
        comptime a_masked: bool,
        comptime o_masked: bool,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) VecConfirm {
        const V = @Vector(width, u8);
        const left: V = haystack[origin + self.anchor_index ..][0..width].*;
        const right: V = haystack[origin + self.other_index ..][0..width].*;
        const hits_bool = maskedEqVec(width, left, self.anchor_val, self.anchor_mask, a_masked) &
            maskedEqVec(width, right, self.other_val, self.other_mask, o_masked);
        const cover = if (self.anchor_index <= self.other_index) left else right;
        const zeros_bool = if (watch_nul) (cover == @as(V, @splat(0))) else @as(@Vector(width, bool), @splat(false));

        if (comptime width == 16 and builtin.cpu.arch.endian() == .little) {
            const hits_u8: V = @select(u8, hits_bool, @as(V, @splat(0xFF)), @as(V, @splat(0)));
            const halves: [2]u64 = @bitCast(hits_u8);
            if ((halves[0] | halves[1]) != 0) {
                inline for (0..2) |half_idx| {
                    var word: u64 = halves[half_idx];
                    while (word != 0) {
                        const lane: usize = @as(usize, @ctz(word)) >> 3;
                        word &= ~(@as(u64, 0xFF) << @intCast(lane * 8));
                        const rel = half_idx * 8 + lane;
                        const at = origin + rel;
                        if (at > last) break;
                        if (self.confirmAt(haystack, at)) {
                            if (watch_nul) {
                                const check_start = origin + cover_index;
                                const check_end = at + self.len;
                                const z_u8: V = @select(u8, zeros_bool, @as(V, @splat(0xFF)), @as(V, @splat(0)));
                                const zh: [2]u64 = @bitCast(z_u8);
                                if ((zh[0] | zh[1]) != 0) {
                                    @branchHint(.cold);
                                    const zrel: usize = if (zh[0] != 0)
                                        @as(usize, @ctz(zh[0])) >> 3
                                    else
                                        8 + (@as(usize, @ctz(zh[1])) >> 3);
                                    const zpos = check_start + zrel;
                                    if (zpos < check_end) {
                                        nul_out.* = zpos;
                                        return .nul;
                                    }
                                }
                                if (self.can_match_nul and check_end > check_start + width) {
                                    @branchHint(.cold);
                                    if (memchr.find(width, haystack[0..check_end], check_start + width, 0)) |z| {
                                        nul_out.* = z;
                                        return .nul;
                                    }
                                }
                            }
                            return .{ .match = at };
                        }
                    }
                }
            }
            if (watch_nul) {
                const z_u8: V = @select(u8, zeros_bool, @as(V, @splat(0xFF)), @as(V, @splat(0)));
                const zh: [2]u64 = @bitCast(z_u8);
                if ((zh[0] | zh[1]) != 0) {
                    @branchHint(.cold);
                    const zrel: usize = if (zh[0] != 0)
                        @as(usize, @ctz(zh[0])) >> 3
                    else
                        8 + (@as(usize, @ctz(zh[1])) >> 3);
                    nul_out.* = origin + cover_index + zrel;
                    return .nul;
                }
            }
            return .none;
        }

        const MaskInt = @Int(.unsigned, width);
        if (comptime builtin.cpu.arch.endian() == .little) {
            var bits: MaskInt = @bitCast(hits_bool);
            while (bits != 0) : (bits &= bits - 1) {
                const rel: usize = @ctz(bits);
                const at = origin + rel;
                if (at > last) break;
                if (self.confirmAt(haystack, at)) {
                    if (watch_nul) {
                        const check_start = origin + cover_index;
                        const check_end = at + self.len;
                        const zmask: MaskInt = @bitCast(zeros_bool);
                        if (zmask != 0) {
                            @branchHint(.cold);
                            const zpos = check_start + @as(usize, @ctz(zmask));
                            if (zpos < check_end) {
                                nul_out.* = zpos;
                                return .nul;
                            }
                        }
                        if (self.can_match_nul and check_end > check_start + width) {
                            @branchHint(.cold);
                            if (memchr.find(width, haystack[0..check_end], check_start + width, 0)) |z| {
                                nul_out.* = z;
                                return .nul;
                            }
                        }
                    }
                    return .{ .match = at };
                }
            }
            if (watch_nul) {
                const zmask: MaskInt = @bitCast(zeros_bool);
                if (zmask != 0) {
                    @branchHint(.cold);
                    nul_out.* = origin + cover_index + @as(usize, @ctz(zmask));
                    return .nul;
                }
            }
            return .none;
        }

        // Big-endian fallback
        var rem_hits = hits_bool;
        const Index = std.simd.VectorIndex(@TypeOf(rem_hits));
        const indices = comptime std.simd.iota(Index, width);
        while (std.simd.firstTrue(rem_hits)) |rel| {
            rem_hits = @select(bool, indices == @as(@Vector(width, Index), @splat(rel)), @as(@Vector(width, bool), @splat(false)), rem_hits);
            const at = origin + @as(usize, rel);
            if (at > last) break;
            if (self.confirmAt(haystack, at)) {
                if (watch_nul) {
                    const check_start = origin + cover_index;
                    const check_end = at + self.len;
                    if (std.simd.firstTrue(zeros_bool)) |zrel| {
                        const zpos = check_start + @as(usize, zrel);
                        if (zpos < check_end) {
                            nul_out.* = zpos;
                            return .nul;
                        }
                    }
                    if (self.can_match_nul and check_end > check_start + width) {
                        if (memchr.find(width, haystack[0..check_end], check_start + width, 0)) |z| {
                            nul_out.* = z;
                            return .nul;
                        }
                    }
                }
                return .{ .match = at };
            }
        }
        if (watch_nul) {
            if (std.simd.firstTrue(zeros_bool)) |zrel| {
                nul_out.* = origin + cover_index + @as(usize, zrel);
                return .nul;
            }
        }
        return .none;
    }

    inline fn hotMaskU8(
        self: *const UnicodeFixedMatcher,
        comptime width: comptime_int,
        haystack: []const u8,
        origin: usize,
        comptime a_masked: bool,
        comptime o_masked: bool,
        comptime watch_nul: bool,
    ) @Vector(width, u8) {
        const V = @Vector(width, u8);
        const left: V = haystack[origin + self.anchor_index ..][0..width].*;
        const right: V = haystack[origin + self.other_index ..][0..width].*;
        var m = maskedEqVec(width, left, self.anchor_val, self.anchor_mask, a_masked) &
            maskedEqVec(width, right, self.other_val, self.other_mask, o_masked);
        if (watch_nul) {
            const cover = if (self.anchor_index <= self.other_index) left else right;
            m = m | (cover == @as(V, @splat(0)));
        }
        return @select(u8, m, @as(V, @splat(0xFF)), @as(V, @splat(0)));
    }

    fn findLoop(
        self: *const UnicodeFixedMatcher,
        comptime width: comptime_int,
        haystack: []const u8,
        start: usize,
        last: usize,
        comptime a_masked: bool,
        comptime o_masked: bool,
        comptime watch_nul: bool,
        nul_out: *?usize,
    ) ?usize {
        const max_index: usize = @max(self.anchor_index, self.other_index);
        const cover_index: usize = @min(self.anchor_index, self.other_index);
        if (watch_nul and cover_index > 0) {
            const prefix_end = @min(haystack.len, start + cover_index);
            if (memchr.find(width, haystack[0..prefix_end], start, 0)) |z| {
                nul_out.* = z;
                return null;
            }
        }

        var origin = start;

        // Probe one `width`-byte vector first so dense hits resolve in 2 vector loads instead of 8.
        if (origin <= last and origin + max_index + width <= haystack.len) {
            const probe = self.hotMaskU8(width, haystack, origin, a_masked, o_masked, watch_nul);
            const has_hit = if (comptime width == 16 and builtin.cpu.arch.endian() == .little) blk: {
                const h: [2]u64 = @bitCast(probe);
                break :blk (h[0] | h[1]) != 0;
            } else @reduce(.Or, probe) != 0;
            if (has_hit) {
                switch (self.checkVecBlock(width, haystack, origin, last, cover_index, a_masked, o_masked, watch_nul, nul_out)) {
                    .match => |at| return at,
                    .nul => return null,
                    .none => {},
                }
            }
            origin += width;
        }

        const stride = width * 4;
        while (origin <= last and origin + max_index + stride <= haystack.len) {
            var masks: [4]@Vector(width, u8) = undefined;
            inline for (0..4) |k| {
                masks[k] = self.hotMaskU8(width, haystack, origin + k * width, a_masked, o_masked, watch_nul);
            }
            const combined = (masks[0] | masks[1]) | (masks[2] | masks[3]);
            const any_hit = if (comptime width == 16 and builtin.cpu.arch.endian() == .little) blk: {
                const h: [2]u64 = @bitCast(combined);
                break :blk (h[0] | h[1]) != 0;
            } else @reduce(.Or, combined) != 0;
            if (any_hit) {
                @branchHint(.unlikely);
                inline for (0..4) |k| {
                    const k_hit = if (comptime width == 16 and builtin.cpu.arch.endian() == .little) blk: {
                        const hk: [2]u64 = @bitCast(masks[k]);
                        break :blk (hk[0] | hk[1]) != 0;
                    } else @reduce(.Or, masks[k]) != 0;
                    if (k_hit) {
                        switch (self.checkVecBlock(width, haystack, origin + k * width, last, cover_index, a_masked, o_masked, watch_nul, nul_out)) {
                            .match => |at| return at,
                            .nul => return null,
                            .none => {},
                        }
                    }
                }
            }
            origin += stride;
        }

        while (origin <= last and origin + max_index + width <= haystack.len) {
            const vec_m = self.hotMaskU8(width, haystack, origin, a_masked, o_masked, watch_nul);
            const has_hit = if (comptime width == 16 and builtin.cpu.arch.endian() == .little) blk: {
                const h: [2]u64 = @bitCast(vec_m);
                break :blk (h[0] | h[1]) != 0;
            } else @reduce(.Or, vec_m) != 0;
            if (has_hit) {
                @branchHint(.unlikely);
                switch (self.checkVecBlock(width, haystack, origin, last, cover_index, a_masked, o_masked, watch_nul, nul_out)) {
                    .match => |at| return at,
                    .nul => return null,
                    .none => {},
                }
            }
            origin += width;
        }

        var tail_hit: ?usize = null;
        var i = origin;
        while (i <= last) : (i += 1) {
            if ((haystack[i + self.anchor_index] | self.anchor_mask) != self.anchor_val) continue;
            if ((haystack[i + self.other_index] | self.other_mask) != self.other_val) continue;
            if (self.confirmAt(haystack, i)) {
                tail_hit = i;
                break;
            }
        }
        if (watch_nul) {
            const from = @min(haystack.len, origin + cover_index);
            const nul_limit = if (tail_hit) |pos| @min(haystack.len, @max(from, pos + self.len)) else haystack.len;
            if (from < nul_limit) {
                if (memchr.find(width, haystack[0..nul_limit], from, 0)) |z| {
                    nul_out.* = z;
                    return null;
                }
            }
        }
        return tail_hit;
    }
};

test "BMP Unicode Simple Case Folding across scripts and cross-byte-length pairs" {
    try std.testing.expectEqual(@as(u21, 'a'), toLowerSimple('A'));
    try std.testing.expectEqual(@as(u21, 0x00DF), toLowerSimple(0x1E9E)); // U+1E9E -> U+00DF
    try std.testing.expectEqual(@as(u21, 0x03C3), toLowerSimple(0x03A3)); // U+03A3 -> U+03C3
    try std.testing.expectEqual(@as(u21, 0x03C3), toLowerSimple(0x03C2)); // U+03C2 -> U+03C3
    try std.testing.expectEqual(@as(u21, 0x044F), toLowerSimple(0x042F)); // U+042F -> U+044F
    try std.testing.expectEqual(@as(u21, 0x0451), toLowerSimple(0x0401)); // U+0401 -> U+0451
    try std.testing.expectEqual(@as(u21, 0xFF41), toLowerSimple(0xFF21)); // U+FF21 -> U+FF41
    try std.testing.expectEqual(@as(u21, 0x2D00), toLowerSimple(0x10A0)); // Georgian Asomtavruli -> Nuskhuri

    try std.testing.expect(patternHasUnicodeUpper("Δelta"));
    try std.testing.expect(patternHasUnicodeUpper("Привет"));
    try std.testing.expect(!patternHasUnicodeUpper("δelta привет 你好"));

    // Cross-byte-length eqlFolded, matchFoldedPrefix, & findFolded: "straße" (7 bytes) vs "STRAẞE" (8 bytes, U+1E9E is 3 bytes)
    try std.testing.expect(eqlFolded("straße", "STRA\u{1E9E}E"));
    try std.testing.expectEqual(@as(?usize, "STRA\u{1E9E}E".len), matchFoldedPrefix("straße", "STRA\u{1E9E}Eyy"));
    const hit = findFolded("xxSTRA\u{1E9E}Eyy", "straße", 0).?;
    try std.testing.expectEqual(@as(usize, 2), hit.start);
    try std.testing.expectEqual(@as(usize, 2 + "STRA\u{1E9E}E".len), hit.end);

    // Unicode word boundary checks
    const text = " (你好_мир) ";
    try std.testing.expect(!isWordBefore(text, 2)); // '(' before U+4F60
    try std.testing.expect(isWordAt(text, 2)); // U+4F60 at index 2
    try std.testing.expect(isWordBefore(text, 2 + "你好_мир".len)); // Cyrillic 'r' before ')'
    try std.testing.expect(!isWordAt(text, 2 + "你好_мир".len)); // ')'
}
