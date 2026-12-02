//! [Module] regex/inst.zig
//! [Layer] Layer 2 — Regex Bytecode Instructions, Diagnostics & Assertion Helpers
//! [Role] Defines NFA bytecode instructions (`Inst`), 256-bit byte classes (`ByteSet`),
//!        Unicode codepoint range classes (`UnicodeRangeList`), compile diagnostics (`CompileDiagnostic`, `DiagnosticCode`),
//!        zero-width assertions (`AssertKind`), submatch `Captures`, and UTF-8 boundary helpers.
//! [Invariants]
//!   1. `ByteSet` is a 256-bit inline bitmap (`[4]u64`) with O(1) membership lookup (`contains`).
//!   2. `unicode_class` decodes a single valid UTF-8 scalar value and binary-searches sorted `CodepointRange` tables.
//!   3. Zero-width assertions (`checkAssert`) inspect surrounding bytes without consuming input.
//! [HotPath] `ByteSet.contains`, `inRanges`, and `checkAssert`.

const std = @import("std");
const matcher = @import("../matcher.zig");
const memchr = @import("../finder/memchr.zig");
const unicode_fold = @import("../finder/unicode_fold.zig");
const prop_table = @import("../tables/unicode_prop_table.zig");

pub const Match = matcher.Match;
pub const MatchMode = matcher.MatchMode;
pub const CaseMode = matcher.CaseMode;
pub const RequiredLiteral = matcher.RequiredLiteral;
pub const CodepointRange = prop_table.CodepointRange;
pub const inRanges = prop_table.inRanges;

pub const UnicodeRangeList = struct {
    ranges: []const CodepointRange,
    owned: bool = false,
};

/// Maximum numbered or named submatch capture groups supported per regex.
pub const max_capture_groups: usize = 32;
/// Maximum submatch capture boundary slots (`start` and `end` per group).
pub const max_capture_slots: usize = max_capture_groups * 2;

/// Submatch capture spans for a regex match. `groups[0]` corresponds to `$1`, up to `groups[31]` for `$32`.
pub const Captures = struct {
    match: Match,
    groups: [max_capture_groups]?Match = @splat(null),

    pub fn fullMatch(self: Captures) Match {
        return self.match;
    }

    pub fn group(self: Captures, index: usize) ?Match {
        if (index == 0) return self.match;
        if (index > max_capture_groups) return null;
        return self.groups[index - 1];
    }

    pub fn span(self: Captures, index: usize) ?Match {
        return self.group(index);
    }

    /// Returns the captured span for named group `name` using `re.groupIndexByName(name)`.
    pub fn byName(self: Captures, re: anytype, name: []const u8) ?Match {
        const idx = re.groupIndexByName(name) orelse return null;
        return self.group(idx);
    }

    pub fn slice(self: Captures, haystack: []const u8, index: usize) ?[]const u8 {
        const g = self.group(index) orelse return null;
        return haystack[g.start..g.end];
    }
};

/// Default compiled NFA instruction limit.
pub const default_max_inst: usize = 8192;
/// Default bounded repeat count `{m,n}` per quantifier.
pub const default_max_repeat: usize = 1000;
/// Default group nesting recursion depth.
pub const default_max_recursion_depth: usize = 64;
/// Default bounded multiline match window (64 KiB).
pub const default_multiline_window: usize = 64 * 1024;

/// Server hard cap on compiled NFA instruction count (compatibility alias for default_max_inst).
pub const max_inst_hard_cap: usize = default_max_inst;
/// Server hard cap on bounded repeat count `{m,n}` per quantifier (compatibility alias for default_max_repeat).
pub const max_repeat_hard_cap: usize = default_max_repeat;
/// Server hard cap on group nesting recursion depth (compatibility alias for default_max_recursion_depth).
pub const max_recursion_depth: usize = default_max_recursion_depth;
/// Server hard cap on bounded multiline match window (8 MiB) (compatibility alias).
pub const max_multiline_window_hard_cap: usize = 8 * 1024 * 1024;

pub const Error = error{
    RegexSyntax,
    RegexTooLarge,
    PatternHasNewline,
    PatternCountExceeded,
    PatternBytesExceeded,
    InvalidMultilineWindow,
    OutOfMemory,
};

pub const DiagnosticCode = enum {
    none,
    empty_pattern,
    unclosed_group,
    unmatched_close_paren,
    unclosed_char_class,
    invalid_char_range,
    dangling_quantifier,
    invalid_repeat_bounds,
    unclosed_repeat_braces,
    invalid_escape,
    unknown_unicode_property,
    unclosed_unicode_property,
    invalid_inline_flags,
    invalid_group_name,
    duplicate_group_name,
    invalid_posix_class,
    trailing_backslash,
    invalid_utf8,
    recursion_depth_exceeded,
    instruction_limit_exceeded,
    multiline_window_exceeded,
    pattern_has_newline,
    pattern_limit_exceeded,
    pattern_count_exceeded,
    pattern_bytes_exceeded,
};

pub const CompileDiagnostic = struct {
    err: ?Error = null,
    code: DiagnosticCode = .none,
    offset: usize = 0,
    byte_offset: usize = 0,
    line: usize = 1,
    column: usize = 1,
    message: []const u8 = "",
    pattern_index: ?usize = null,
};

pub fn populateDiagnostic(
    diag: ?*CompileDiagnostic,
    pattern: []const u8,
    err: Error,
    code: DiagnosticCode,
    pos: usize,
    message: []const u8,
    pattern_index: ?usize,
) void {
    const d = diag orelse return;
    const clamped = @min(pos, pattern.len);
    var line: usize = 1;
    var col: usize = 1;
    for (pattern[0..clamped]) |b| {
        if (b == '\n') {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    d.* = .{
        .err = err,
        .code = code,
        .offset = clamped,
        .byte_offset = clamped,
        .line = line,
        .column = col,
        .message = message,
        .pattern_index = pattern_index,
    };
}

pub inline fn decodeUtf8(bytes: []const u8) !u21 {
    return switch (bytes.len) {
        1 => bytes[0],
        2 => std.unicode.utf8Decode2(bytes[0..2].*),
        3 => std.unicode.utf8Decode3(bytes[0..3].*),
        4 => std.unicode.utf8Decode4(bytes[0..4].*),
        else => unreachable,
    };
}

/// Returns the byte offset of the first invalid UTF-8 byte sequence in `slice`, or `null` if valid UTF-8.
pub fn findInvalidUtf8Offset(slice: []const u8) ?usize {
    var i: usize = 0;
    while (i < slice.len) {
        const b = slice[i];
        if (b < 0x80) {
            i += 1;
            continue;
        }
        const seq_len = std.unicode.utf8ByteSequenceLength(b) catch return i;
        if (i + seq_len > slice.len) return i;
        _ = decodeUtf8(slice[i .. i + seq_len]) catch return i;
        i += seq_len;
    }
    return null;
}

pub const RegexOptions = struct {
    case: CaseMode = .sensitive,
    /// Enable Unicode simple case folding for multi-byte UTF-8 codepoints when case-insensitive or smart-case is active.
    unicode_case: bool = true,
    /// When true, `\d`/`\D`, `\w`/`\W`, and `\s`/`\S` match full Unicode classes (`\p{Nd}`, UAX #29 word, `White_Space`) instead of ASCII-only. Can also be toggled inline via `(?u)` / `(?-u)`.
    unicode_classes: bool = false,
    /// When true (default), `\b`/`\B` use Unicode UTS #18 word boundaries; when false, ASCII `[0-9A-Za-z_]` word boundaries. Can also be toggled inline via `(?u)` / `(?-u)`.
    unicode_word_boundary: bool = true,
    /// Allow matches to span multiple lines (including `\n`), with `^` and `$` matching line boundaries.
    multiline: bool = false,
    /// Allow `.` to match `\n` (requires `multiline = true` to cross lines).
    dot_all: bool = false,
    /// Maximum compiled instruction count. Null uses default_max_inst (8192).
    max_inst: ?usize = null,
    /// Alias for `max_inst`.
    max_insts: ?usize = null,
    /// Maximum repeat quantifier count. Defaults to default_max_repeat (1000).
    max_repeat: usize = default_max_repeat,
    /// Maximum group nesting recursion depth. Defaults to default_max_recursion_depth (64).
    max_recursion_depth: usize = default_max_recursion_depth,
    /// Maximum pattern count (for RegexSet). Null uses matcher default.
    max_pattern_count: ?usize = null,
    /// Maximum pattern bytes (for RegexSet / prefilters). Null uses matcher default.
    max_pattern_bytes: ?usize = null,
    /// Maximum Unicode variants per pattern expanded during case-insensitive folding. Defaults to 64.
    max_unicode_variants: usize = 64,
    /// Maximum compiled instruction count for AOT DFA construction. Defaults to 256.
    aot_dfa_max_insts: usize = 256,
    /// Maximum byte span window for multiline matching.
    max_multiline_window: usize = default_multiline_window,
    /// Maximum lazy DFA states cached during search.
    max_dfa_states: u16 = 256,
    /// Treat leading `!` inside a character class (`[!a-z]`) as negation (glob-style alias for `[^a-z]`).
    /// `[!]` immediately closed by `]` is always treated as literal `'!'`.
    /// Set to `false` for strict POSIX/PCRE/RE2 semantics where `[!@#]` matches literal `'!'`, `'@'`, `'#'`.
    bang_class_negation: bool = true,

    pub inline fn effectiveMaxInst(self: RegexOptions) ?usize {
        return self.max_inst orelse self.max_insts;
    }
};

pub const ByteSet = struct {
    bits: [4]u64 = .{ 0, 0, 0, 0 },

    pub fn set(self: *ByteSet, b: u8) void {
        self.bits[b >> 6] |= (@as(u64, 1) << @as(u6, @intCast(b & 63)));
    }

    pub fn setWithCase(self: *ByteSet, b: u8, ignore_case: bool) void {
        self.set(b);
        if (ignore_case) {
            if (b >= 'A' and b <= 'Z') self.set(b + 32);
            if (b >= 'a' and b <= 'z') self.set(b - 32);
        }
    }

    pub fn setRange(self: *ByteSet, lo: u8, hi: u8, ignore_case: bool) void {
        if (lo > hi) return;
        var c: u16 = lo;
        while (c <= hi) : (c += 1) {
            self.setWithCase(@intCast(c), ignore_case);
        }
    }

    pub fn invert(self: *ByteSet) void {
        for (&self.bits) |*w| w.* = ~w.*;
    }

    pub fn clear(self: *ByteSet, b: u8) void {
        self.bits[b >> 6] &= ~(@as(u64, 1) << @as(u6, @intCast(b & 63)));
    }

    pub inline fn contains(self: *const ByteSet, b: u8) bool {
        return (self.bits[b >> 6] & (@as(u64, 1) << @as(u6, @intCast(b & 63)))) != 0;
    }
};

/// Returns whether ASCII byte `b < 0x80` is in the positive membership set of a
/// `.unicode_class` instruction (before applying `uc.negated`). When `ignore_case`
/// is true, also checks ASCII case toggle and cross-ASCII Unicode fold equivalents
/// (`U+017F` <-> `'s'`/`'S'`, `U+212A` <-> `'k'`/`'K'`).
pub inline fn unicodeClassInAscii(
    has_ascii_set: bool,
    ascii_set: *const ByteSet,
    ignore_case: bool,
    ranges: []const CodepointRange,
    b: u8,
) bool {
    if ((has_ascii_set and ascii_set.contains(b)) or inRanges(b, ranges)) return true;
    if (ignore_case) {
        if (b >= 'A' and b <= 'Z') {
            const lo = b + 32;
            if ((has_ascii_set and ascii_set.contains(lo)) or inRanges(lo, ranges)) return true;
        } else if (b >= 'a' and b <= 'z') {
            const hi = b - 32;
            if ((has_ascii_set and ascii_set.contains(hi)) or inRanges(hi, ranges)) return true;
        }
        if (b == 's' or b == 'S') {
            if (inRanges(0x017F, ranges)) return true;
        } else if (b == 'k' or b == 'K') {
            if (inRanges(0x212A, ranges)) return true;
        }
    }
    return false;
}

pub const Inst = union(enum) {
    /// Match a single byte (ignoring ASCII case when `ignore_case` is true).
    byte: struct { b: u8, ignore_case: bool, out: u32 },
    /// Match any UTF-8 codepoint or single byte (excluding `\n` when `allow_nl` is false).
    any: struct { allow_nl: bool, out: u32, cont1: u32 = 0, cont2: u32 = 0, cont3: u32 = 0 },
    /// Match a UTF-8 continuation byte (`0x80..0xBF`).
    any_cont: struct { out: u32 },
    /// Match a 256-bit byte class (with optional multi-byte UTF-8 continuation states for negated classes).
    class: struct { set: ByteSet, out: u32, utf8_negated: bool = false, cont1: u32 = 0, cont2: u32 = 0, cont3: u32 = 0 },
    /// Match a Unicode codepoint class (`\p{...}`, `\P{...}`, or bracket class containing Unicode properties/ranges).
    /// Consumes a 1..4 byte valid UTF-8 codepoint by routing multi-byte sequences through `cont1`..`cont3` to `out`.
    unicode_class: struct {
        range_idx: u32,
        negated: bool = false,
        ascii_set: ByteSet = .{},
        has_ascii_set: bool = false,
        ignore_case: bool = false,
        allow_nl: bool = false,
        out: u32,
        cont1: u32 = 0,
        cont2: u32 = 0,
        cont3: u32 = 0,
    },
    /// Zero-width branch: prefers `out1`, then `out2`.
    split: struct { out1: u32, out2: u32 },
    /// Unconditional jump.
    jmp: u32,
    /// Zero-width assertion anchor.
    assert: struct { kind: AssertKind, out: u32 },
    /// Zero-width submatch boundary slot (`0..63` for groups `1..32`).
    save: struct { slot: u8, out: u32 },
    /// Accepting match state for single `Regex`.
    match,
    /// Accepting match state for `RegexSet` carrying the matched pattern index (`0..N-1`).
    match_id: u32,
};

pub const AssertKind = enum {
    start_line,
    end_line,
    start_input,
    end_input,
    end_input_before_nl,
    word_boundary,
    not_word_boundary,
    ascii_word_boundary,
    not_ascii_word_boundary,
};

pub const Thread = struct {
    pc: u32,
    start: usize,
};

pub fn popLastUtf8Codepoint(list: *std.ArrayList(u8)) void {
    if (list.items.len == 0) return;
    var count: usize = 0;
    while (list.items.len > 0 and count < 4) {
        const b = list.pop().?;
        count += 1;
        if ((b & 0xC0) != 0x80) break;
    }
}

pub fn utf8SeqLenAt(haystack: []const u8, pos: usize, limit: usize) usize {
    if (pos >= limit) return 0;
    const b0 = haystack[pos];
    if (b0 < 0x80) return 1;
    const seq_len = std.unicode.utf8ByteSequenceLength(b0) catch return 1;
    if (pos + seq_len > limit) return 1;
    _ = decodeUtf8(haystack[pos .. pos + seq_len]) catch return 1;
    return seq_len;
}

/// Decodes a valid UTF-8 codepoint at `haystack[pos..limit]`. Returns `null` if invalid/truncated UTF-8.
pub inline fn decodeValidUtf8At(haystack: []const u8, pos: usize, limit: usize) ?struct { cp: u21, len: usize } {
    if (pos >= limit) return null;
    const b0 = haystack[pos];
    if (b0 < 0x80) return .{ .cp = b0, .len = 1 };
    const seq_len = std.unicode.utf8ByteSequenceLength(b0) catch return null;
    if (pos + seq_len > limit) return null;
    const cp = decodeUtf8(haystack[pos .. pos + seq_len]) catch return null;
    return .{ .cp = cp, .len = seq_len };
}

pub fn allowExactLen(haystack: []const u8, start: usize, end: usize) bool {
    return start == 0 and end == haystack.len;
}

pub inline fn invokeAllow(allow_arg: anytype, haystack: []const u8, start: usize, end: usize) bool {
    return switch (@typeInfo(@TypeOf(allow_arg))) {
        .@"fn" => allow_arg(haystack, start, end),
        .pointer => |p| if (@typeInfo(p.child) == .@"fn")
            allow_arg(haystack, start, end)
        else
            allow_arg.allow(haystack, start, end),
        else => allow_arg.allow(haystack, start, end),
    };
}

/// Returns true when `pattern[pos]` (immediately after `[`) starts a character-class negation.
/// `^` always negates; `!` negates only when `bang_neg` is true and is not immediately closed by `]`.
pub inline fn isClassNegationAt(pattern: []const u8, pos: usize, bang_neg: bool) bool {
    if (pos >= pattern.len) return false;
    if (pattern[pos] == '^') return true;
    if (bang_neg and pattern[pos] == '!') {
        return !(pos + 1 < pattern.len and pattern[pos + 1] == ']');
    }
    return false;
}

pub fn hasTopLevelAlt(pattern: []const u8) bool {
    var depth: usize = 0;
    var in_class = false;
    var extended = false;
    var i: usize = 0;
    while (i < pattern.len) : (i += 1) {
        const c = pattern[i];
        if (!in_class and extended) {
            if (std.ascii.isWhitespace(c)) continue;
            if (c == '#') {
                while (i + 1 < pattern.len and pattern[i + 1] != '\n') : (i += 1) {}
                continue;
            }
        }
        if (c == '\\') {
            if (i + 1 < pattern.len and pattern[i + 1] == 'Q') {
                i += 2;
                while (i + 1 < pattern.len and !(pattern[i] == '\\' and pattern[i + 1] == 'E')) : (i += 1) {}
                if (i + 1 < pattern.len) i += 1;
                continue;
            }
            i += 1;
            continue;
        }
        if (in_class) {
            if (c == '[' and i + 1 < pattern.len and pattern[i + 1] == ':') {
                if (std.mem.findPos(u8, pattern, i + 2, ":]")) |end_posix| {
                    i = end_posix + 1;
                    continue;
                }
            }
            if (c == ']') in_class = false;
            continue;
        }
        switch (c) {
            '[' => {
                in_class = true;
                if (isClassNegationAt(pattern, i + 1, true)) i += 1;
                if (i + 1 < pattern.len and pattern[i + 1] == ']') i += 1;
            },
            '(' => {
                if (depth == 0 and i + 2 < pattern.len and pattern[i + 1] == '?') {
                    var j = i + 2;
                    var neg = false;
                    var next_ext = extended;
                    var only_flags = false;
                    while (j < pattern.len and (pattern[j] == 'i' or pattern[j] == 'm' or pattern[j] == 's' or pattern[j] == 'x' or pattern[j] == 'U' or pattern[j] == 'u' or pattern[j] == '-')) : (j += 1) {
                        only_flags = true;
                        if (pattern[j] == '-') neg = true else if (pattern[j] == 'x') next_ext = !neg;
                    }
                    if (only_flags and j < pattern.len and pattern[j] == ')') {
                        extended = next_ext;
                    }
                }
                depth += 1;
            },
            ')' => if (depth > 0) {
                depth -= 1;
            },
            '|' => if (depth == 0) return true,
            else => {},
        }
    }
    return false;
}

/// Returns true iff every epsilon path from `start_pc` to any byte/char-consuming
/// instruction or accepting state (`.match` / `.match_id`) passes through
/// `.assert` with `.kind == .start_input` (`\A`).
pub fn isNfaStartAnchored(insts: []const Inst, start_pc: u32) bool {
    if (insts.len == 0 or start_pc >= insts.len) return false;
    var stack: [512]u32 = undefined;
    var sp: usize = 0;
    var visited: [1024]u32 = @splat(std.math.maxInt(u32));
    var visited_count: usize = 0;
    var saw_start_input = false;

    stack[sp] = start_pc;
    sp += 1;

    while (sp > 0) {
        sp -= 1;
        const pc = stack[sp];
        if (pc >= insts.len) return false;

        // Open-addressed visited check (load factor <= 0.5).
        var slot: usize = (@as(usize, pc) *% 2654435761) & 1023;
        var already_visited = false;
        while (true) {
            const cur = visited[slot];
            if (cur == pc) {
                already_visited = true;
                break;
            }
            if (cur == std.math.maxInt(u32)) {
                if (visited_count >= 512) return false;
                visited[slot] = pc;
                visited_count += 1;
                break;
            }
            slot = (slot + 1) & 1023;
        }
        if (already_visited) continue;

        switch (insts[pc]) {
            .split => |s| {
                if (sp + 2 > stack.len) return false;
                stack[sp] = s.out2;
                sp += 1;
                stack[sp] = s.out1;
                sp += 1;
            },
            .jmp => |target| {
                if (sp + 1 > stack.len) return false;
                stack[sp] = target;
                sp += 1;
            },
            .save => |sv| {
                if (sp + 1 > stack.len) return false;
                stack[sp] = sv.out;
                sp += 1;
            },
            .assert => |as| {
                if (as.kind == .start_input) {
                    saw_start_input = true;
                } else {
                    if (sp + 1 > stack.len) return false;
                    stack[sp] = as.out;
                    sp += 1;
                }
            },
            .byte, .any, .any_cont, .class, .unicode_class, .match, .match_id => return false,
        }
    }
    return saw_start_input;
}

pub fn lineStartAt(haystack: []const u8, pos: usize) usize {
    if (pos == 0) return 0;
    if (memchr.findLast(memchr.native_width, haystack, 0, pos, '\n')) |nl| return nl + 1;
    return 0;
}

pub inline fn isWordChar(b: u8) bool {
    return unicode_fold.isAsciiWordByte(b);
}

pub inline fn checkAssert(kind: AssertKind, haystack: []const u8, pos: usize) bool {
    return switch (kind) {
        .start_line => pos == 0 or (pos <= haystack.len and haystack[pos - 1] == '\n'),
        .end_line => pos == haystack.len or haystack[pos] == '\n' or (pos + 1 < haystack.len and haystack[pos] == '\r' and haystack[pos + 1] == '\n'),
        .start_input => pos == 0,
        .end_input => pos == haystack.len,
        .end_input_before_nl => pos == haystack.len or (pos + 1 == haystack.len and haystack[pos] == '\n'),
        .word_boundary => blk: {
            const left = unicode_fold.isWordBefore(haystack, pos);
            const right = unicode_fold.isWordAt(haystack, pos);
            break :blk left != right;
        },
        .not_word_boundary => blk: {
            const left = unicode_fold.isWordBefore(haystack, pos);
            const right = unicode_fold.isWordAt(haystack, pos);
            break :blk left == right;
        },
        .ascii_word_boundary => blk: {
            const left = pos > 0 and pos <= haystack.len and isWordChar(haystack[pos - 1]);
            const right = pos < haystack.len and isWordChar(haystack[pos]);
            break :blk left != right;
        },
        .not_ascii_word_boundary => blk: {
            const left = pos > 0 and pos <= haystack.len and isWordChar(haystack[pos - 1]);
            const right = pos < haystack.len and isWordChar(haystack[pos]);
            break :blk left == right;
        },
    };
}

pub fn hasLiteralUpper(pattern: []const u8, unicode_case: bool) bool {
    var i: usize = 0;
    var in_class = false;
    var extended = false;
    var ext_stack: [64]bool = undefined;
    var ext_depth: usize = 0;
    while (i < pattern.len) {
        if (!in_class and extended) {
            const w = pattern[i];
            if (std.ascii.isWhitespace(w)) {
                i += 1;
                continue;
            }
            if (w == '#') {
                while (i < pattern.len and pattern[i] != '\n') : (i += 1) {}
                continue;
            }
        }
        if (pattern[i] == '\\') {
            if (i + 1 < pattern.len and pattern[i + 1] == 'Q') {
                i += 2;
                while (i < pattern.len) {
                    if (pattern[i] == '\\' and i + 1 < pattern.len and pattern[i + 1] == 'E') {
                        i += 2;
                        break;
                    }
                    if (std.ascii.isUpper(pattern[i])) return true;
                    if (unicode_case and pattern[i] >= 0x80) {
                        const qlen = utf8SeqLenAt(pattern, i, pattern.len);
                        if (qlen > 1) {
                            const cp = decodeUtf8(pattern[i .. i + qlen]) catch {
                                i += 1;
                                continue;
                            };
                            if (unicode_fold.isUpperCodepoint(cp)) return true;
                            i += qlen;
                            continue;
                        }
                    }
                    i += 1;
                }
                continue;
            }
            if (i + 1 < pattern.len and (pattern[i + 1] == 'p' or pattern[i + 1] == 'P')) {
                i += 2;
                if (i < pattern.len and pattern[i] == '{') {
                    while (i < pattern.len and pattern[i] != '}') : (i += 1) {}
                    if (i < pattern.len) i += 1;
                } else if (i < pattern.len) {
                    i += 1;
                }
                continue;
            }
            if (i + 1 < pattern.len and (pattern[i + 1] == 'x' or pattern[i + 1] == 'u')) {
                i += 2;
                if (i < pattern.len and pattern[i] == '{') {
                    while (i < pattern.len and pattern[i] != '}') : (i += 1) {}
                    if (i < pattern.len) i += 1;
                } else {
                    const count: usize = if (pattern[i - 1] == 'x') 2 else 4;
                    var k: usize = 0;
                    while (k < count and i < pattern.len and std.ascii.isHex(pattern[i])) : (k += 1) i += 1;
                }
                continue;
            }
            if (i + 1 < pattern.len and pattern[i + 1] >= 0x80) {
                const seq_len = utf8SeqLenAt(pattern, i + 1, pattern.len);
                if (unicode_case and seq_len > 1) {
                    if (decodeUtf8(pattern[i + 1 .. i + 1 + seq_len])) |cp| {
                        if (unicode_fold.isUpperCodepoint(cp)) return true;
                    } else |_| {}
                }
                i += 1 + seq_len;
                continue;
            }
            i += 2;
            continue;
        }
        if (in_class) {
            if (pattern[i] == '[' and i + 1 < pattern.len and pattern[i + 1] == ':') {
                if (std.mem.findPos(u8, pattern, i + 2, ":]")) |end_posix| {
                    i = end_posix + 2;
                    continue;
                }
            }
            if (pattern[i] == ']') {
                in_class = false;
                i += 1;
                continue;
            }
        } else if (pattern[i] == '[') {
            in_class = true;
            i += 1;
            if (isClassNegationAt(pattern, i, true)) i += 1;
            if (i < pattern.len and pattern[i] == ']') i += 1;
            continue;
        } else if (pattern[i] == '(') {
            if (i + 1 < pattern.len and pattern[i + 1] == '?') {
                if (i + 2 < pattern.len and pattern[i + 2] == 'P' and i + 3 < pattern.len and pattern[i + 3] == '<') {
                    if (std.mem.findScalarPos(u8, pattern, i + 4, '>')) |gt| {
                        if (ext_depth < ext_stack.len) ext_stack[ext_depth] = extended;
                        ext_depth += 1;
                        i = gt + 1;
                        continue;
                    }
                } else if (i + 2 < pattern.len and pattern[i + 2] == '<') {
                    if (std.mem.findScalarPos(u8, pattern, i + 3, '>')) |gt| {
                        if (ext_depth < ext_stack.len) ext_stack[ext_depth] = extended;
                        ext_depth += 1;
                        i = gt + 1;
                        continue;
                    }
                }
                i += 2;
                var neg = false;
                var next_ext = extended;
                while (i < pattern.len and (pattern[i] == 'i' or pattern[i] == 'm' or pattern[i] == 's' or pattern[i] == 'x' or pattern[i] == 'U' or pattern[i] == 'u' or pattern[i] == '-')) : (i += 1) {
                    if (pattern[i] == '-') neg = true else if (pattern[i] == 'x') next_ext = !neg;
                }
                if (i < pattern.len and pattern[i] == ')') {
                    extended = next_ext;
                    i += 1;
                } else if (i < pattern.len and pattern[i] == ':') {
                    if (ext_depth < ext_stack.len) ext_stack[ext_depth] = extended;
                    ext_depth += 1;
                    extended = next_ext;
                    i += 1;
                } else {
                    if (ext_depth < ext_stack.len) ext_stack[ext_depth] = extended;
                    ext_depth += 1;
                }
                continue;
            }
            if (ext_depth < ext_stack.len) ext_stack[ext_depth] = extended;
            ext_depth += 1;
            i += 1;
            continue;
        } else if (pattern[i] == ')') {
            if (ext_depth > 0) {
                ext_depth -= 1;
                if (ext_depth < ext_stack.len) extended = ext_stack[ext_depth];
            }
            i += 1;
            continue;
        }
        if (std.ascii.isUpper(pattern[i])) return true;
        if (unicode_case and pattern[i] >= 0x80) {
            const seq_len = utf8SeqLenAt(pattern, i, pattern.len);
            if (seq_len > 1) {
                const cp = decodeUtf8(pattern[i .. i + seq_len]) catch {
                    i += 1;
                    continue;
                };
                if (unicode_fold.isUpperCodepoint(cp)) return true;
                i += seq_len;
                continue;
            }
        }
        i += 1;
    }
    return false;
}

pub fn addShorthand(set: *ByteSet, kind: u8) void {
    var tmp = ByteSet{};
    switch (kind) {
        'd', 'D' => tmp.setRange('0', '9', false),
        'w', 'W' => {
            tmp.setRange('0', '9', false);
            tmp.setRange('A', 'Z', false);
            tmp.setRange('a', 'z', false);
            tmp.set('_');
        },
        's', 'S' => {
            tmp.set(' ');
            tmp.set('\t');
            tmp.set('\n');
            tmp.set('\r');
            tmp.set(0x0B);
            tmp.set(0x0C);
        },
        else => unreachable,
    }
    if (kind == 'D' or kind == 'W' or kind == 'S') tmp.invert();
    for (0..4) |i| set.bits[i] |= tmp.bits[i];
}
