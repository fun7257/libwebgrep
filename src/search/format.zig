//! [Module] search/format.zig
//! [Layer] Layer 4 — Match Span Collection, UTF-16 Columns, Lossy Sanitization, & Template Replacement
//! [Role] Constructs `Line` payloads for matched/context lines, computes UTF-16 code-unit columns/spans,
//!        sanitizes invalid UTF-8 to U+FFFD on demand, and expands `$0`/`$1`..`$32`/`${name}` replacement templates.
//! [Invariants]
//!   1. Only executed on matched or emitted context lines (never on non-matching lines).
//!   2. Uses stack scratch buffers first (`stack_spans`, `text_scratch`, `replace_scratch`), falling back to `text_alloc` only for huge lines.
//! [HotPath] `sinkMatched` -> `buildLine` -> `gatherSpans`.

const std = @import("std");
const encoding = @import("../codec/encoding.zig");
const matcher_mod = @import("../matcher.zig");
const sink_mod = @import("../sink.zig");
const cfg_mod = @import("config.zig");
const state_mod = @import("state.zig");
const ring_mod = @import("context_ring.zig");
const line_matcher_mod = @import("line_matcher.zig");

const SearchConfig = cfg_mod.SearchConfig;
const SliceError = cfg_mod.SliceError;
const Span = cfg_mod.Span;
const Line = cfg_mod.Line;
const beforeCount = cfg_mod.beforeCount;
const afterCount = cfg_mod.afterCount;
const binaryStatus = cfg_mod.binaryStatus;
const Range = state_mod.Range;
const BufMatch = state_mod.BufMatch;
const State = state_mod.State;
const isMultilineMatcher = state_mod.isMultilineMatcher;
const guardLine = state_mod.guardLine;
const releaseQueue = state_mod.releaseQueue;
const noteRejected = state_mod.noteRejected;
const noteHitLimit = state_mod.noteHitLimit;
const nextLineNumber = state_mod.nextLineNumber;
const contentEnd = state_mod.contentEnd;
const countLines = state_mod.countLines;
const advanceLineCount = state_mod.advanceLineCount;
const stopInMatch = state_mod.stopInMatch;
const maybeProgress = state_mod.maybeProgress;
const callOpt = state_mod.callOpt;
const callSinkAction = state_mod.callSinkAction;
const regex_mod = @import("../regex.zig");
const Preview = ring_mod.Preview;
const previewLine = ring_mod.previewLine;
const isPause = state_mod.isPause;
const nextMatch = line_matcher_mod.nextMatch;
const matchInLine = line_matcher_mod.matchInLine;

pub const ContextKind = enum { before, after };

pub fn spanBefore(_: void, a: Span, b: Span) bool {
    if (a.start == b.start) return a.end < b.end;
    return a.start < b.start;
}

pub fn growSpans(alloc: ?std.mem.Allocator, store: []Span, heap: *[]Span, n: usize) SliceError![]Span {
    const a = alloc orelse return error.OutOfMemory;
    const bigger_n = @max(store.len * 2, @max(heap.len * 2, n + 1));
    if (heap.len == 0) {
        const bigger = try a.alloc(Span, bigger_n);
        @memcpy(bigger[0..n], store[0..n]);
        heap.* = bigger;
        return bigger;
    }
    const from_inline = (store.ptr != heap.*.ptr);
    if (heap.len < bigger_n) {
        heap.* = try a.realloc(heap.*, bigger_n);
    }
    if (from_inline and n > 0) {
        @memcpy(heap.*[0..n], store[0..n]);
    }
    return heap.*;
}

fn instsHaveNonEmptyConstraint(insts: []const regex_mod.Inst) bool {
    for (insts) |inst| {
        switch (inst) {
            .byte, .class, .unicode_class, .any, .assert => return true,
            else => {},
        }
    }
    return false;
}

pub fn isPureEmptyPattern(matcher: anytype) bool {
    const T = state_mod.MatcherType(@TypeOf(matcher));
    if (@hasField(T, "pattern")) return matcher.pattern.len == 0;
    if (@hasField(T, "empty_only")) return matcher.empty_only;
    if (T == regex_mod.Regex) return !instsHaveNonEmptyConstraint(matcher.insts);
    if (T == regex_mod.RegexSet) return matcher.pattern_count > 0 and !instsHaveNonEmptyConstraint(matcher.insts);
    return false;
}

fn isAnyMatcherRegex(any_m: matcher_mod.AnyMatcher) bool {
    if (any_m.vtable.is_capture_regex) return true;
    var dummy: regex_mod.Regex = undefined;
    const ptr_mut: *regex_mod.Regex = &dummy;
    const ptr_const: *const regex_mod.Regex = &dummy;
    return any_m.vtable == matcher_mod.AnyMatcher.init(regex_mod.Regex, ptr_mut).vtable or
        any_m.vtable == matcher_mod.AnyMatcher.init(regex_mod.Regex, ptr_const).vtable or
        any_m.vtable == matcher_mod.AnyMatcher.init(*regex_mod.Regex, ptr_mut).vtable or
        any_m.vtable == matcher_mod.AnyMatcher.init(*const regex_mod.Regex, ptr_const).vtable;
}

fn extractCaptureRegex(matcher: anytype) ?*const regex_mod.Regex {
    const T = @TypeOf(matcher);
    if (T == ?*const regex_mod.Regex or T == ?*regex_mod.Regex) {
        return matcher;
    }
    const MChild = state_mod.MatcherType(T);
    if (MChild == regex_mod.Regex) {
        return if (@typeInfo(T) == .pointer) matcher else &matcher;
    }
    if (MChild == matcher_mod.AnyMatcher) {
        const any_m: matcher_mod.AnyMatcher = if (@typeInfo(T) == .pointer) matcher.* else matcher;
        if (isAnyMatcherRegex(any_m)) {
            return @ptrCast(@alignCast(any_m.ctx));
        }
    }
    return null;
}

const max_capture_groups_cap: usize = @typeInfo(@FieldType(regex_mod.Captures, "groups")).array.len;

/// Compiles a replacement template once per search, resolving `$0`/`$&`/`$$`/`$1`..`$32`/`${name}`
/// into an inline sequence of `ReplOp` instructions and classifying whether capture extraction is needed.
pub fn compileReplacement(template: ?[]const u8, matcher: anytype) state_mod.CompiledReplacement {
    const repl = template orelse return .{};
    var out = state_mod.CompiledReplacement{ .mode = .literal_only };
    if (std.mem.findScalar(u8, repl, '$') == null) {
        if (repl.len > 0) {
            out.ops[0] = .{ .literal = repl };
            out.len = 1;
            out.lit_len = repl.len;
        }
        return out;
    }

    const re = extractCaptureRegex(matcher);
    var saw_whole = false;
    var saw_group = false;

    const pushOp = struct {
        fn push(dst: *state_mod.CompiledReplacement, op: state_mod.ReplOp) void {
            if (dst.overflow) return;
            if (dst.len >= dst.ops.len) {
                dst.overflow = true;
                return;
            }
            dst.ops[dst.len] = op;
            dst.len += 1;
            switch (op) {
                .literal => |lit| dst.lit_len += lit.len,
                .whole_match, .group => dst.var_count +|= 1,
            }
        }
    }.push;

    var lit_start: usize = 0;
    var i: usize = 0;
    while (i < repl.len) {
        if (repl[i] != '$' or i + 1 >= repl.len) {
            i += 1;
            continue;
        }
        const next = repl[i + 1];
        if (next == '$') {
            if (i > lit_start) pushOp(&out, .{ .literal = repl[lit_start..i] });
            pushOp(&out, .{ .literal = repl[i .. i + 1] });
            i += 2;
            lit_start = i;
        } else if (next == '&' or next == '0') {
            if (i > lit_start) pushOp(&out, .{ .literal = repl[lit_start..i] });
            pushOp(&out, .whole_match);
            saw_whole = true;
            i += 2;
            lit_start = i;
        } else if (next >= '1' and next <= '9') {
            if (i > lit_start) pushOp(&out, .{ .literal = repl[lit_start..i] });
            const g: u8 = next - '0';
            pushOp(&out, .{ .group = g });
            saw_group = true;
            i += 2;
            lit_start = i;
        } else if (next == '{') {
            if (std.mem.findScalarPos(u8, repl, i + 2, '}')) |close_brace| {
                const inner = repl[i + 2 .. close_brace];
                if (inner.len > 0) {
                    var all_digits = true;
                    for (inner) |b| {
                        if (!std.ascii.isDigit(b)) {
                            all_digits = false;
                            break;
                        }
                    }
                    if (all_digits) {
                        if (std.fmt.parseInt(usize, inner, 10)) |g| {
                            if (i > lit_start) pushOp(&out, .{ .literal = repl[lit_start..i] });
                            if (g == 0) {
                                pushOp(&out, .whole_match);
                                saw_whole = true;
                            } else if (g <= max_capture_groups_cap) {
                                pushOp(&out, .{ .group = @intCast(g) });
                                saw_group = true;
                            }
                            i = close_brace + 1;
                            lit_start = i;
                            continue;
                        } else |_| {}
                    } else if (isReplacementIdent(inner)) {
                        if (i > lit_start) pushOp(&out, .{ .literal = repl[lit_start..i] });
                        if (re) |r| {
                            if (r.groupIndexByName(inner)) |g| {
                                if (g >= 1 and g <= max_capture_groups_cap) {
                                    pushOp(&out, .{ .group = @intCast(g) });
                                    saw_group = true;
                                }
                            }
                        }
                        i = close_brace + 1;
                        lit_start = i;
                        continue;
                    }
                }
            }
            i += 1;
        } else if (std.ascii.isAlphabetic(next) or next == '_') {
            var end = i + 2;
            while (end < repl.len and (std.ascii.isAlphanumeric(repl[end]) or repl[end] == '_')) : (end += 1) {}
            const name = repl[i + 1 .. end];
            if (i > lit_start) pushOp(&out, .{ .literal = repl[lit_start..i] });
            if (re) |r| {
                if (r.groupIndexByName(name)) |g| {
                    if (g >= 1 and g <= max_capture_groups_cap) {
                        pushOp(&out, .{ .group = @intCast(g) });
                        saw_group = true;
                    }
                }
            }
            i = end;
            lit_start = i;
        } else {
            i += 1;
        }
    }
    if (i > lit_start) pushOp(&out, .{ .literal = repl[lit_start..i] });

    if (saw_group) {
        out.mode = .needs_captures;
    } else if (saw_whole) {
        out.mode = .whole_match_only;
    } else {
        out.mode = .literal_only;
    }
    return out;
}

/// Non-overlapping matches on this line, relative to the preview window and sorted by start offset.
/// An empty pattern records only a single zero-width span to avoid spinning at every byte.
pub fn gatherSpans(
    alloc: ?std.mem.Allocator,
    inline_buf: []Span,
    heap: *[]Span,
    matcher: anytype,
    buf: []const u8,
    line: Range,
    preview: Preview,
    known: ?BufMatch,
    state: *State,
    config: SearchConfig,
) SliceError![]Span {
    if (known == null) return inline_buf[0..0];
    var store = if (heap.len > inline_buf.len) heap.* else inline_buf;
    var n: usize = 0;
    if (config.whole_line) {
        if (preview.span) |span| {
            store[0] = span;
            n = 1;
        }
        return store[0..n];
    }
    const is_ml = state_mod.effectiveMultiline(matcher, config);
    const content_end = contentEnd(buf, line, config);
    const use_full_cached = is_ml or (
        !config.null_data and
        config.max_count == null and !config.exists and config.max_results == null and
        !config.files_without_match and !config.stop_on_nonmatch and
        (content_end == buf.len or buf[content_end] == '\n')
    );
    const line_buf = if (use_full_cached) buf else buf[0..@min(content_end, buf.len)];
    const scan_end = if (is_ml) @min(line.end, line_buf.len) else @min(content_end, line_buf.len);
    const win_lo = preview.start;
    const win_hi = preview.end;
    var pos = line.start;
    if (known) |k| {
        const kmstart = @min(@max(k.start, line.start), content_end);
        const kmend = @max(kmstart, @min(k.end, content_end));
        const kempty = k.start == k.end;
        const kin_win = kmstart >= win_lo and (kmstart < win_hi or (!kempty and kmstart == win_hi and !preview.truncated));
        const kempty_at_pt = kempty and kmstart == win_lo and win_lo == win_hi;
        if (kin_win or kempty_at_pt) {
            if (kempty_at_pt) {
                store[0] = .{ .start = 0, .end = 0, .pattern_id = k.pattern_id };
            } else {
                store[0] = .{
                    .start = kmstart - win_lo,
                    .end = @min(kmend, win_hi) - win_lo,
                    .pattern_id = k.pattern_id,
                };
            }
            n = 1;
        }
        pos = if (k.end > k.start) k.end else k.start + 1;
    }
    const skip_rest = (if (known) |k| k.single_match else false) or state.is_pure_empty;
    var sorted = true;
    while (!skip_rest and pos <= scan_end) {
        if (stopInMatch(state, config)) break;
        const found = (if (use_full_cached) line_matcher_mod.nextMatchCached(matcher, line_buf, pos, state, config) else nextMatch(matcher, line_buf, pos, config)) orelse break;
        if (found.start < pos or found.start > scan_end) break;
        if (found.start >= content_end) break;
        if (is_ml and found.end > line.end) break;
        const fstart = @min(@max(found.start, line.start), content_end);
        const fend = @max(fstart, @min(found.end, content_end));
        const raw_empty = found.start == found.end;
        const in_window = fstart >= win_lo and (fstart < win_hi or (!raw_empty and fstart == win_hi and !preview.truncated));
        const empty_at_point = raw_empty and fstart == win_lo and win_lo == win_hi;
        if (in_window or empty_at_point) {
            if (n == store.len) store = try growSpans(alloc, store, heap, n);
            const new_span: Span = if (empty_at_point)
                .{ .start = 0, .end = 0, .pattern_id = found.pattern_id }
            else
                .{
                    .start = fstart - win_lo,
                    .end = @min(fend, win_hi) - win_lo,
                    .pattern_id = found.pattern_id,
                };
            if (n > 0 and sorted and spanBefore({}, new_span, store[n - 1])) {
                sorted = false;
            }
            store[n] = new_span;
            n += 1;
        }
        if (raw_empty) {
            if (found.start >= scan_end) break;
            pos = found.start + 1;
            continue;
        }
        if (found.end <= pos) break;
        pos = found.end;
    }
    if (n == 0) {
        if (preview.span) |span| {
            if (store.len == 0) store = try growSpans(alloc, store, heap, 0);
            store[0] = span;
            n = 1;
        }
    }
    if (n > 1 and !sorted) std.mem.sort(Span, store[0..n], {}, spanBefore);
    return store[0..n];
}

pub fn sinkLineAction(
    comptime S: type,
    comptime name: []const u8,
    sink: *S,
    state: *State,
    bytes: []const u8,
    raw_buf: []const u8,
    buf_offset: usize,
    line_end: usize,
    match_mode: matcher_mod.MatchMode,
    span: ?Span,
    matches: []Span,
    offset: u64,
    number: ?u64,
    truncated: bool,
    line_len: u64,
    window_start: u64,
    replacement: ?[]const u8,
) sink_mod.FlowAction {
    if (comptime !@hasDecl(S, name)) return .cont;
    var one: [1]Span = undefined;
    var multi = matches;
    if (multi.len == 0) {
        if (span) |found| {
            one[0] = .{ .start = found.start, .end = found.end, .pattern_id = found.pattern_id };
            multi = &one;
        }
    }
    var scratch: [1024]u8 = undefined;
    var replace_scratch: [4096]u8 = undefined;
    const line = buildLine(state, &scratch, &replace_scratch, bytes, raw_buf, buf_offset, line_end, match_mode, span, multi, offset, number, truncated, line_len, window_start, replacement);
    if (state.replace_budget_hit != .none) return .stop;
    return callSinkAction(S, name, sink, .{line});
}

pub fn buildLine(
    state: *State,
    scratch: []u8,
    replace_scratch: []u8,
    bytes: []const u8,
    raw_buf: []const u8,
    buf_offset: usize,
    line_end: usize,
    match_mode: matcher_mod.MatchMode,
    span: ?Span,
    matches: []Span,
    offset: u64,
    number: ?u64,
    truncated: bool,
    line_len: u64,
    window_start: u64,
    replacement: ?[]const u8,
) Line {
    const is_ascii = encoding.isAsciiSlice(bytes);
    const text = if (is_ascii) bytes else lossyText(state, scratch, bytes);
    if (is_ascii) {
        for (matches) |*item| {
            item.u16_start = item.start;
            item.u16_end = item.end;
            item.replacement = replacement;
        }
    } else {
        var cursor_byte: usize = 0;
        var cursor_units: usize = 0;
        for (matches) |*item| {
            const from = @min(item.start, bytes.len);
            const to = @min(@max(item.end, from), bytes.len);
            const units = advanceUtf16Span(bytes, &cursor_byte, &cursor_units, from, to);
            item.u16_start = units.start;
            item.u16_end = units.end;
            item.replacement = replacement;
        }
    }
    var match = span;
    var u16_column: ?u64 = null;
    if (span) |found| {
        const from = @min(found.start, bytes.len);
        const to = @min(@max(found.end, from), bytes.len);
        const units: encoding.Utf16Span = if (is_ascii)
            .{ .start = from, .end = to }
        else if (matches.len > 0 and matches[0].start == found.start and matches[0].end == found.end)
            .{ .start = matches[0].u16_start, .end = matches[0].u16_end }
        else
            encoding.utf16Span(bytes, from, to);
        match = .{
            .start = found.start,
            .end = found.end,
            .u16_start = units.start,
            .u16_end = units.end,
            .replacement = replacement,
            .pattern_id = found.pattern_id,
        };
        u16_column = units.start + 1;
    }
    const eff_line_end = if (truncated) buf_offset +| bytes.len else line_end;
    const replaced: ?[]const u8 = if (replacement) |repl|
        if (matches.len > 0) buildReplaced(state, replace_scratch, bytes, raw_buf, buf_offset, eff_line_end, match_mode, matches, &match, repl) else null
    else
        null;
    if (replaced) |r| state.last_replaced_len = r.len;
    const column: ?u64 = if (matches.len > 0) @as(u64, matches[0].start) + 1 else null;
    const mid_offset: u64 = if (state.offset_map) |m| m.map(offset -| state.offset_map_base) else offset;
    const raw_offset: u64 = if (state.decompress_map) |dm| dm.map(mid_offset) else mid_offset;
    return .{
        .bytes = bytes,
        .text = text,
        .raw = bytes,
        .replaced = replaced,
        .offset = offset,
        .raw_offset = raw_offset,
        .number = number,
        .match = match,
        .matches = matches,
        .column = column,
        .u16_column = u16_column,
        .binary_status = state.binary_status,
        .truncated = truncated,
        .line_len = line_len,
        .window_start = window_start,
    };
}

inline fn isUtf8Boundary(bytes: []const u8, pos: usize) bool {
    if (pos == 0 or pos >= bytes.len) return true;
    return (bytes[pos] & 0xC0) != 0x80;
}

pub fn advanceUtf16Span(
    bytes: []const u8,
    cursor_byte: *usize,
    cursor_units: *usize,
    from: usize,
    to: usize,
) encoding.Utf16Span {
    const f = @min(from, bytes.len);
    const t = @min(@max(to, f), bytes.len);
    if (f < cursor_byte.* or !isUtf8Boundary(bytes, cursor_byte.*)) {
        cursor_byte.* = 0;
        cursor_units.* = 0;
    }
    const base_b = cursor_byte.*;
    const base_u = cursor_units.*;
    const rel = encoding.utf16Span(bytes[base_b..], f - base_b, t - base_b);
    const u16_start = base_u + rel.start;
    const u16_end = @max(u16_start, base_u + rel.end);
    if (isUtf8Boundary(bytes, t)) {
        cursor_byte.* = t;
        cursor_units.* = u16_end;
    } else if (isUtf8Boundary(bytes, f)) {
        cursor_byte.* = f;
        cursor_units.* = u16_start;
    }
    return .{ .start = u16_start, .end = u16_end };
}

fn isReplacementIdent(s: []const u8) bool {
    if (s.len == 0) return false;
    if (!(std.ascii.isAlphabetic(s[0]) or s[0] == '_')) return false;
    for (s[1..]) |ch| {
        if (!(std.ascii.isAlphanumeric(ch) or ch == '_')) return false;
    }
    return true;
}

pub fn expandReplacementTemplate(
    repl: []const u8,
    bytes: []const u8,
    cap_source: []const u8,
    from: usize,
    to: usize,
    re: ?*const regex_mod.Regex,
    caps: ?regex_mod.Captures,
    dest: ?[]u8,
) usize {
    var written: usize = 0;
    var i: usize = 0;
    while (i < repl.len) {
        if (repl[i] != '$' or i + 1 >= repl.len) {
            if (dest) |d| d[written] = repl[i];
            written += 1;
            i += 1;
            continue;
        }
        const next = repl[i + 1];
        if (next == '$') {
            if (dest) |d| d[written] = '$';
            written += 1;
            i += 2;
        } else if (next == '&' or next == '0') {
            const seg = bytes[from..to];
            if (dest) |d| if (seg.len > 0) @memcpy(d[written .. written + seg.len], seg);
            written += seg.len;
            i += 2;
        } else if (next >= '1' and next <= '9') {
            const g: usize = next - '0';
            if (caps) |c| {
                if (c.group(g)) |sp| {
                    const gfrom = @min(sp.start, cap_source.len);
                    const gto = @min(@max(sp.end, gfrom), cap_source.len);
                    const seg = cap_source[gfrom..gto];
                    if (dest) |d| if (seg.len > 0) @memcpy(d[written .. written + seg.len], seg);
                    written += seg.len;
                }
            }
            i += 2;
        } else if (next == '{') {
            if (std.mem.findScalarPos(u8, repl, i + 2, '}')) |close_brace| {
                const inner = repl[i + 2 .. close_brace];
                if (inner.len > 0) {
                    var all_digits = true;
                    for (inner) |b| {
                        if (!std.ascii.isDigit(b)) {
                            all_digits = false;
                            break;
                        }
                    }
                    if (all_digits) {
                        if (std.fmt.parseInt(usize, inner, 10)) |g| {
                            if (g == 0) {
                                const seg = bytes[from..to];
                                if (dest) |d| if (seg.len > 0) @memcpy(d[written .. written + seg.len], seg);
                                written += seg.len;
                            } else if (caps) |c| {
                                if (c.group(g)) |sp| {
                                    const gfrom = @min(sp.start, cap_source.len);
                                    const gto = @min(@max(sp.end, gfrom), cap_source.len);
                                    const seg = cap_source[gfrom..gto];
                                    if (dest) |d| if (seg.len > 0) @memcpy(d[written .. written + seg.len], seg);
                                    written += seg.len;
                                }
                            }
                            i = close_brace + 1;
                            continue;
                        } else |_| {}
                    } else if (isReplacementIdent(inner)) {
                        if (re) |r| {
                            if (r.groupIndexByName(inner)) |g| {
                                if (caps) |c| {
                                    if (c.group(g)) |sp| {
                                        const gfrom = @min(sp.start, cap_source.len);
                                        const gto = @min(@max(sp.end, gfrom), cap_source.len);
                                        const seg = cap_source[gfrom..gto];
                                        if (dest) |d| if (seg.len > 0) @memcpy(d[written .. written + seg.len], seg);
                                        written += seg.len;
                                    }
                                }
                            }
                        }
                        i = close_brace + 1;
                        continue;
                    }
                }
            }
            if (dest) |d| d[written] = '$';
            written += 1;
            i += 1;
        } else if (std.ascii.isAlphabetic(next) or next == '_') {
            var end = i + 2;
            while (end < repl.len and (std.ascii.isAlphanumeric(repl[end]) or repl[end] == '_')) : (end += 1) {}
            const name = repl[i + 1 .. end];
            if (re) |r| {
                if (r.groupIndexByName(name)) |g| {
                    if (caps) |c| {
                        if (c.group(g)) |sp| {
                            const gfrom = @min(sp.start, cap_source.len);
                            const gto = @min(@max(sp.end, gfrom), cap_source.len);
                            const seg = cap_source[gfrom..gto];
                            if (dest) |d| if (seg.len > 0) @memcpy(d[written .. written + seg.len], seg);
                            written += seg.len;
                        }
                    }
                }
            }
            i = end;
        } else {
            if (dest) |d| d[written] = '$';
            written += 1;
            i += 1;
        }
    }
    return written;
}

fn isLineEndingSuffix(tail: []const u8) bool {
    if (tail.len > 2) return false;
    for (tail) |b| {
        if (b != '\r' and b != '\n' and b != 0) return false;
    }
    return true;
}

fn extractMatchCaptures(
    re: *const regex_mod.Regex,
    bytes: []const u8,
    raw_slice: []const u8,
    buf_offset: usize,
    from: usize,
    to: usize,
    match_mode: matcher_mod.MatchMode,
    used_bytes_fallback: *bool,
) regex_mod.Captures {
    used_bytes_fallback.* = false;
    if (buf_offset + to <= raw_slice.len) {
        const abs_from = buf_offset + from;
        var abs_to = buf_offset + to;
        const bytes_end_in_raw = @min(buf_offset +| bytes.len, raw_slice.len);
        var max_allowed_end = bytes_end_in_raw;
        if (re.multiline and to == bytes.len and abs_to < raw_slice.len) {
            if (isLineEndingSuffix(raw_slice[bytes_end_in_raw..])) {
                max_allowed_end = raw_slice.len;
            }
            if (abs_to < max_allowed_end) {
                const bounded_raw = raw_slice[0..max_allowed_end];
                if (re.findReadOnly(bounded_raw, abs_from, match_mode)) |full_m| {
                    if (full_m.start == abs_from and full_m.end >= abs_to) {
                        abs_to = @min(full_m.end, max_allowed_end);
                    } else if (match_mode != .leftmost_first) {
                        if (re.findReadOnly(bounded_raw, abs_from, .leftmost_first)) |lm| {
                            if (lm.start == abs_from and lm.end >= abs_to) {
                                abs_to = @min(lm.end, max_allowed_end);
                            }
                        }
                    }
                }
            }
        }
        const caps = re.extractCaptures(raw_slice[0..max_allowed_end], .{ .start = abs_from, .end = abs_to });
        const check_n = @min(re.num_captures, caps.groups.len);
        var any_group = false;
        for (caps.groups[0..check_n]) |g| {
            if (g != null) {
                any_group = true;
                break;
            }
        }
        if (any_group or re.num_captures == 0 or (buf_offset == 0 and raw_slice.len == bytes.len)) {
            return caps;
        }
    }
    used_bytes_fallback.* = true;
    return re.extractCaptures(bytes, .{ .start = from, .end = to });
}

inline fn expandCompiledOps(
    ops: []const state_mod.ReplOp,
    bytes: []const u8,
    cap_source: []const u8,
    from: usize,
    to: usize,
    caps: ?regex_mod.Captures,
    dest: ?[]u8,
) usize {
    var written: usize = 0;
    for (ops) |op| {
        switch (op) {
            .literal => |lit| {
                if (dest) |d| if (lit.len > 0) @memcpy(d[written .. written + lit.len], lit);
                written += lit.len;
            },
            .whole_match => {
                const seg = bytes[from..to];
                if (dest) |d| if (seg.len > 0) @memcpy(d[written .. written + seg.len], seg);
                written += seg.len;
            },
            .group => |g| {
                if (caps) |c| {
                    if (c.group(g)) |sp| {
                        const m_lo = @min(c.match.start, cap_source.len);
                        const m_hi = @min(@max(c.match.end, m_lo), cap_source.len);
                        const gfrom = @min(@max(sp.start, m_lo), m_hi);
                        const gto = @min(@max(sp.end, gfrom), m_hi);
                        const seg = cap_source[gfrom..gto];
                        if (dest) |d| if (seg.len > 0) @memcpy(d[written .. written + seg.len], seg);
                        written += seg.len;
                    }
                }
            },
        }
    }
    return written;
}

fn buildReplacedWithFallback(
    state: *State,
    scratch: []u8,
    bytes: []const u8,
    raw_buf: []const u8,
    buf_offset: usize,
    line_end: usize,
    match_mode: matcher_mod.MatchMode,
    matches: []Span,
    match_out: *?Span,
    repl: []const u8,
) ?[]const u8 {
    @branchHint(.cold);
    const compiled = compileReplacement(repl, state.capture_regex);
    return buildReplacedCompiled(state, scratch, bytes, raw_buf, buf_offset, line_end, match_mode, matches, match_out, repl, &compiled);
}

pub fn buildReplaced(
    state: *State,
    scratch: []u8,
    bytes: []const u8,
    raw_buf: []const u8,
    buf_offset: usize,
    line_end: usize,
    match_mode: matcher_mod.MatchMode,
    matches: []Span,
    match_out: *?Span,
    repl: []const u8,
) ?[]const u8 {
    if (state.compiled_repl.mode != .none) {
        return buildReplacedCompiled(state, scratch, bytes, raw_buf, buf_offset, line_end, match_mode, matches, match_out, repl, &state.compiled_repl);
    }
    return buildReplacedWithFallback(state, scratch, bytes, raw_buf, buf_offset, line_end, match_mode, matches, match_out, repl);
}

fn buildReplacedCompiled(
    state: *State,
    scratch: []u8,
    bytes: []const u8,
    raw_buf: []const u8,
    buf_offset: usize,
    line_end: usize,
    match_mode: matcher_mod.MatchMode,
    matches: []Span,
    match_out: *?Span,
    repl: []const u8,
    compiled: *const state_mod.CompiledReplacement,
) ?[]const u8 {
    if (!compiled.overflow and compiled.mode == .literal_only) {
        const ops = compiled.ops[0..compiled.len];
        if (ops.len == 1 and matches.len == 1) {
            const lit = ops[0].literal;
            const from = @min(matches[0].start, bytes.len);
            const to = @min(@max(matches[0].end, from), bytes.len);
            const tail_len = bytes.len - to;
            const need = from + lit.len + tail_len;
            const dest = replaceDest(state, scratch, need) orelse return null;
            if (from > 0) @memcpy(dest[0..from], bytes[0..from]);
            if (lit.len > 0) @memcpy(dest[from .. from + lit.len], lit);
            if (tail_len > 0) @memcpy(dest[from + lit.len .. need], bytes[to..]);
            const rep_slice = dest[from .. from + lit.len];
            matches[0].replacement = rep_slice;
            if (match_out.*) |*m| {
                if (m.start == matches[0].start and m.end == matches[0].end) {
                    m.replacement = rep_slice;
                }
            }
            return dest[0..need];
        }
        if (ops.len == 0 and matches.len == 1) {
            const from = @min(matches[0].start, bytes.len);
            const to = @min(@max(matches[0].end, from), bytes.len);
            const tail_len = bytes.len - to;
            const need = from + tail_len;
            const dest = replaceDest(state, scratch, need) orelse return null;
            if (from > 0) @memcpy(dest[0..from], bytes[0..from]);
            if (tail_len > 0) @memcpy(dest[from..need], bytes[to..]);
            const rep_slice = dest[from..from];
            matches[0].replacement = rep_slice;
            if (match_out.*) |*m| {
                if (m.start == matches[0].start and m.end == matches[0].end) {
                    m.replacement = rep_slice;
                }
            }
            return dest[0..need];
        }
        var lit_len: usize = 0;
        for (ops) |op| {
            lit_len += op.literal.len;
        }
        var need: usize = 0;
        var cursor: usize = 0;
        for (matches) |item| {
            const from = @min(item.start, bytes.len);
            const to = @min(@max(item.end, from), bytes.len);
            if (from > cursor) need += from - cursor;
            need += lit_len;
            cursor = @max(cursor, to);
        }
        if (cursor < bytes.len) need += bytes.len - cursor;
        const dest = replaceDest(state, scratch, need) orelse return null;
        cursor = 0;
        var out: usize = 0;
        for (matches) |*item| {
            const from = @min(item.start, bytes.len);
            const to = @min(@max(item.end, from), bytes.len);
            if (from > cursor) {
                const seg = bytes[cursor..from];
                @memcpy(dest[out .. out + seg.len], seg);
                out += seg.len;
            }
            const exp_start = out;
            for (ops) |op| {
                const lit = op.literal;
                if (lit.len > 0) {
                    @memcpy(dest[out .. out + lit.len], lit);
                    out += lit.len;
                }
            }
            item.replacement = dest[exp_start..out];
            cursor = @max(cursor, to);
        }
        if (match_out.*) |*m| {
            if (matches.len > 0 and m.start == matches[0].start and m.end == matches[0].end) {
                m.replacement = matches[0].replacement;
            }
        }
        if (cursor < bytes.len) {
            const tail = bytes[cursor..];
            @memcpy(dest[out .. out + tail.len], tail);
            out += tail.len;
        }
        return dest[0..out];
    }

    if (!compiled.overflow and compiled.mode == .whole_match_only) {
        const ops = compiled.ops[0..compiled.len];
        var lit_len: usize = 0;
        var whole_count: usize = 0;
        for (ops) |op| {
            switch (op) {
                .literal => |lit| lit_len += lit.len,
                .whole_match => whole_count += 1,
                .group => {},
            }
        }
        var need: usize = 0;
        var cursor: usize = 0;
        for (matches) |item| {
            const from = @min(item.start, bytes.len);
            const to = @min(@max(item.end, from), bytes.len);
            if (from > cursor) need = std.math.add(usize, need, from - cursor) catch return null;
            const span_rep = std.math.mul(usize, whole_count, to - from) catch return null;
            const add_len = std.math.add(usize, lit_len, span_rep) catch return null;
            need = std.math.add(usize, need, add_len) catch return null;
            cursor = @max(cursor, to);
        }
        if (cursor < bytes.len) need = std.math.add(usize, need, bytes.len - cursor) catch return null;
        const dest = replaceDest(state, scratch, need) orelse return null;
        cursor = 0;
        var out: usize = 0;
        for (matches) |*item| {
            const from = @min(item.start, bytes.len);
            const to = @min(@max(item.end, from), bytes.len);
            if (from > cursor) {
                const seg = bytes[cursor..from];
                @memcpy(dest[out .. out + seg.len], seg);
                out += seg.len;
            }
            const exp_start = out;
            out += expandCompiledOps(ops, bytes, bytes, from, to, null, dest[exp_start..]);
            item.replacement = dest[exp_start..out];
            cursor = @max(cursor, to);
        }
        if (match_out.*) |*m| {
            if (matches.len > 0 and m.start == matches[0].start and m.end == matches[0].end) {
                m.replacement = matches[0].replacement;
            }
        }
        if (cursor < bytes.len) {
            const tail = bytes[cursor..];
            @memcpy(dest[out .. out + tail.len], tail);
            out += tail.len;
        }
        return dest[0..out];
    }

    const need_caps = compiled.mode == .needs_captures;
    const raw_end = @min(@max(line_end, buf_offset +| bytes.len), raw_buf.len);
    const raw_slice = raw_buf[0..raw_end];

    if (matches.len == 1 and !compiled.overflow and need_caps) {
        const ops = compiled.ops[0..compiled.len];
        const from = @min(matches[0].start, bytes.len);
        const to = @min(@max(matches[0].end, from), bytes.len);
        var used_fb = false;
        const caps: ?regex_mod.Captures = if (state.capture_regex) |re|
            extractMatchCaptures(re, bytes, raw_slice, buf_offset, from, to, match_mode, &used_fb)
        else
            null;
        const cap_src = if (used_fb) bytes else raw_slice;
        const tail_len = bytes.len - to;
        const max_cap_len = if (caps) |c| @max(to - from, c.match.end -| c.match.start) else (to - from);
        const max_exp = compiled.lit_len +| (@as(usize, compiled.var_count) *| max_cap_len);
        const max_need = from +| max_exp +| tail_len;
        if (max_need <= scratch.len) {
            if (from > 0) @memcpy(scratch[0..from], bytes[0..from]);
            const written = expandCompiledOps(ops, bytes, cap_src, from, to, caps, scratch[from..]);
            const exp_end = from + written;
            const need = exp_end + tail_len;
            if (state.replace_queued_cap) |qcap| {
                if (need > qcap) {
                    state.replace_budget_hit = .buffer_limit;
                    return null;
                }
            }
            if (state.replace_output_cap) |ocap| {
                if (need > ocap) {
                    state.replace_budget_hit = .output_bytes;
                    return null;
                }
            }
            matches[0].replacement = scratch[from..exp_end];
            if (match_out.*) |*m| {
                if (m.start == matches[0].start and m.end == matches[0].end) {
                    m.replacement = matches[0].replacement;
                }
            }
            if (tail_len > 0) {
                @memcpy(scratch[exp_end..need], bytes[to..]);
            }
            return scratch[0..need];
        }
        const exp_len = expandCompiledOps(ops, bytes, cap_src, from, to, caps, null);
        const need = std.math.add(usize, std.math.add(usize, from, exp_len) catch return null, tail_len) catch return null;
        const dest = replaceDest(state, scratch, need) orelse return null;
        if (from > 0) @memcpy(dest[0..from], bytes[0..from]);
        const written = expandCompiledOps(ops, bytes, cap_src, from, to, caps, dest[from..]);
        const exp_end = from + written;
        matches[0].replacement = dest[from..exp_end];
        if (match_out.*) |*m| {
            if (m.start == matches[0].start and m.end == matches[0].end) {
                m.replacement = matches[0].replacement;
            }
        }
        if (tail_len > 0) {
            @memcpy(dest[exp_end .. exp_end + tail_len], bytes[to..]);
        }
        return dest[0 .. exp_end + tail_len];
    }

    var caps_cache: [32]?regex_mod.Captures = undefined;
    var fallback_cache: [32]bool = undefined;
    var need: usize = 0;
    var cursor: usize = 0;
    for (matches, 0..) |item, idx| {
        const from = @min(item.start, bytes.len);
        const to = @min(@max(item.end, from), bytes.len);
        if (from > cursor) need += from - cursor;
        var used_fb = false;
        const caps: ?regex_mod.Captures = if (need_caps) blk: {
            break :blk if (state.capture_regex) |re|
                extractMatchCaptures(re, bytes, raw_slice, buf_offset, from, to, match_mode, &used_fb)
            else
                null;
        } else null;
        if (idx < caps_cache.len) {
            caps_cache[idx] = caps;
            fallback_cache[idx] = used_fb;
        }
        const cap_src = if (used_fb) bytes else raw_slice;
        if (!compiled.overflow) {
            need += expandCompiledOps(compiled.ops[0..compiled.len], bytes, cap_src, from, to, caps, null);
        } else {
            need += expandReplacementTemplate(repl, bytes, cap_src, from, to, state.capture_regex, caps, null);
        }
        cursor = @max(cursor, to);
    }
    if (cursor < bytes.len) need += bytes.len - cursor;
    const dest = replaceDest(state, scratch, need) orelse return null;
    cursor = 0;
    var out: usize = 0;
    for (matches, 0..) |*item, idx| {
        const from = @min(item.start, bytes.len);
        const to = @min(@max(item.end, from), bytes.len);
        if (from > cursor) {
            const seg = bytes[cursor..from];
            @memcpy(dest[out .. out + seg.len], seg);
            out += seg.len;
        }
        var used_fb = false;
        const caps: ?regex_mod.Captures = if (!need_caps)
            null
        else if (idx < caps_cache.len) blk: {
            used_fb = fallback_cache[idx];
            break :blk caps_cache[idx];
        } else if (state.capture_regex) |re|
            extractMatchCaptures(re, bytes, raw_slice, buf_offset, from, to, match_mode, &used_fb)
        else
            null;
        const cap_src = if (used_fb) bytes else raw_slice;
        const exp_start = out;
        if (!compiled.overflow) {
            out += expandCompiledOps(compiled.ops[0..compiled.len], bytes, cap_src, from, to, caps, dest[exp_start..]);
        } else {
            out += expandReplacementTemplate(repl, bytes, cap_src, from, to, state.capture_regex, caps, dest[exp_start..]);
        }
        item.replacement = dest[exp_start..out];
        cursor = @max(cursor, to);
    }
    if (match_out.*) |*m| {
        if (matches.len > 0 and m.start == matches[0].start and m.end == matches[0].end) {
            m.replacement = matches[0].replacement;
        }
    }
    if (cursor < bytes.len) {
        const tail = bytes[cursor..];
        @memcpy(dest[out .. out + tail.len], tail);
        out += tail.len;
    }
    return dest[0..out];
}

fn buildOnlyMatchingReplacementsWithFallback(
    state: *State,
    scratch: []u8,
    bytes: []const u8,
    raw_buf: []const u8,
    buf_offset: usize,
    line_end: usize,
    match_mode: matcher_mod.MatchMode,
    matches: []Span,
    match_out: *?Span,
    repl: []const u8,
) void {
    @branchHint(.cold);
    const compiled = compileReplacement(repl, state.capture_regex);
    buildOnlyMatchingReplacementsCompiled(state, scratch, bytes, raw_buf, buf_offset, line_end, match_mode, matches, match_out, repl, &compiled);
}

fn buildOnlyMatchingReplacements(
    state: *State,
    scratch: []u8,
    bytes: []const u8,
    raw_buf: []const u8,
    buf_offset: usize,
    line_end: usize,
    match_mode: matcher_mod.MatchMode,
    matches: []Span,
    match_out: *?Span,
    repl: []const u8,
) void {
    if (matches.len == 0) return;
    if (state.compiled_repl.mode != .none) {
        buildOnlyMatchingReplacementsCompiled(state, scratch, bytes, raw_buf, buf_offset, line_end, match_mode, matches, match_out, repl, &state.compiled_repl);
        return;
    }
    buildOnlyMatchingReplacementsWithFallback(state, scratch, bytes, raw_buf, buf_offset, line_end, match_mode, matches, match_out, repl);
}

fn buildOnlyMatchingReplacementsCompiled(
    state: *State,
    scratch: []u8,
    bytes: []const u8,
    raw_buf: []const u8,
    buf_offset: usize,
    line_end: usize,
    match_mode: matcher_mod.MatchMode,
    matches: []Span,
    match_out: *?Span,
    repl: []const u8,
    compiled: *const state_mod.CompiledReplacement,
) void {
    if (!compiled.overflow and compiled.mode == .literal_only) {
        const ops = compiled.ops[0..compiled.len];
        if (ops.len == 0) {
            for (matches) |*item| item.replacement = "";
            if (match_out.*) |*m| m.replacement = "";
            return;
        }
        if (ops.len == 1) {
            const lit = ops[0].literal;
            for (matches) |*item| item.replacement = lit;
            if (match_out.*) |*m| m.replacement = lit;
            return;
        }
        var lit_len: usize = 0;
        for (ops) |op| lit_len += op.literal.len;
        const dest = replaceDest(state, scratch, lit_len) orelse return;
        var out: usize = 0;
        for (ops) |op| {
            const lit = op.literal;
            if (lit.len > 0) {
                @memcpy(dest[out .. out + lit.len], lit);
                out += lit.len;
            }
        }
        const slice = dest[0..out];
        for (matches) |*item| item.replacement = slice;
        if (match_out.*) |*m| m.replacement = slice;
        return;
    }

    if (!compiled.overflow and compiled.mode == .whole_match_only) {
        const ops = compiled.ops[0..compiled.len];
        var lit_len: usize = 0;
        var whole_count: usize = 0;
        for (ops) |op| {
            switch (op) {
                .literal => |lit| lit_len += lit.len,
                .whole_match => whole_count += 1,
                .group => {},
            }
        }
        var need: usize = 0;
        for (matches) |item| {
            const from = @min(item.start, bytes.len);
            const to = @min(@max(item.end, from), bytes.len);
            need += lit_len + whole_count * (to - from);
        }
        const dest = replaceDest(state, scratch, need) orelse return;
        var out: usize = 0;
        for (matches) |*item| {
            const from = @min(item.start, bytes.len);
            const to = @min(@max(item.end, from), bytes.len);
            const exp_start = out;
            out += expandCompiledOps(ops, bytes, bytes, from, to, null, dest[exp_start..]);
            item.replacement = dest[exp_start..out];
        }
        if (match_out.*) |*m| {
            if (m.start == matches[0].start and m.end == matches[0].end) {
                m.replacement = matches[0].replacement;
            }
        }
        return;
    }

    const need_caps = compiled.mode == .needs_captures;
    const raw_end = @min(@max(line_end, buf_offset +| bytes.len), raw_buf.len);
    const raw_slice = raw_buf[0..raw_end];

    if (matches.len == 1 and !compiled.overflow and need_caps) {
        const ops = compiled.ops[0..compiled.len];
        const from = @min(matches[0].start, bytes.len);
        const to = @min(@max(matches[0].end, from), bytes.len);
        var used_fb = false;
        const caps: ?regex_mod.Captures = if (state.capture_regex) |re|
            extractMatchCaptures(re, bytes, raw_slice, buf_offset, from, to, match_mode, &used_fb)
        else
            null;
        const cap_src = if (used_fb) bytes else raw_slice;
        const exp_len = expandCompiledOps(ops, bytes, cap_src, from, to, caps, null);
        const dest = replaceDest(state, scratch, exp_len) orelse return;
        const written = expandCompiledOps(ops, bytes, cap_src, from, to, caps, dest);
        matches[0].replacement = dest[0..written];
        if (match_out.*) |*m| {
            if (m.start == matches[0].start and m.end == matches[0].end) {
                m.replacement = matches[0].replacement;
            }
        }
        return;
    }

    var caps_cache: [32]?regex_mod.Captures = undefined;
    var fallback_cache: [32]bool = undefined;
    var need: usize = 0;
    for (matches, 0..) |item, idx| {
        const from = @min(item.start, bytes.len);
        const to = @min(@max(item.end, from), bytes.len);
        var used_fb = false;
        const caps: ?regex_mod.Captures = if (need_caps) blk: {
            break :blk if (state.capture_regex) |re|
                extractMatchCaptures(re, bytes, raw_slice, buf_offset, from, to, match_mode, &used_fb)
            else
                null;
        } else null;
        if (idx < caps_cache.len) {
            caps_cache[idx] = caps;
            fallback_cache[idx] = used_fb;
        }
        const cap_src = if (used_fb) bytes else raw_slice;
        if (!compiled.overflow) {
            need += expandCompiledOps(compiled.ops[0..compiled.len], bytes, cap_src, from, to, caps, null);
        } else {
            need += expandReplacementTemplate(repl, bytes, cap_src, from, to, state.capture_regex, caps, null);
        }
    }
    const dest = replaceDest(state, scratch, need) orelse return;
    var out: usize = 0;
    for (matches, 0..) |*item, idx| {
        const from = @min(item.start, bytes.len);
        const to = @min(@max(item.end, from), bytes.len);
        var used_fb = false;
        const caps: ?regex_mod.Captures = if (!need_caps)
            null
        else if (idx < caps_cache.len) blk: {
            used_fb = fallback_cache[idx];
            break :blk caps_cache[idx];
        } else if (state.capture_regex) |re|
            extractMatchCaptures(re, bytes, raw_slice, buf_offset, from, to, match_mode, &used_fb)
        else
            null;
        const cap_src = if (used_fb) bytes else raw_slice;
        const exp_start = out;
        if (!compiled.overflow) {
            out += expandCompiledOps(compiled.ops[0..compiled.len], bytes, cap_src, from, to, caps, dest[exp_start..]);
        } else {
            out += expandReplacementTemplate(repl, bytes, cap_src, from, to, state.capture_regex, caps, dest[exp_start..]);
        }
        item.replacement = dest[exp_start..out];
    }
    if (match_out.*) |*m| {
        if (m.start == matches[0].start and m.end == matches[0].end) {
            m.replacement = matches[0].replacement;
        }
    }
}

pub fn replaceDest(state: *State, scratch: []u8, need: usize) ?[]u8 {
    if (state.replace_queued_cap) |qcap| {
        if (need > qcap) {
            state.replace_budget_hit = .buffer_limit;
            return null;
        }
    }
    if (state.replace_output_cap) |ocap| {
        if (need > ocap) {
            state.replace_budget_hit = .output_bytes;
            return null;
        }
    }
    if (need <= scratch.len) return scratch[0..need];
    const alloc = state.text_alloc orelse return null;
    if (state.replace_buf.len < need) {
        const new_cap = @max(need, state.replace_buf.len *| 2);
        state.replace_buf = alloc.realloc(state.replace_buf, new_cap) catch return null;
    }
    if (state.replace_buf.len < need) return null;
    return state.replace_buf[0..need];
}

pub fn lossyText(state: *State, scratch: []u8, bytes: []const u8) []const u8 {
    if (encoding.validUtf8(bytes)) return bytes;
    const need = encoding.lossyLen(bytes);
    const dest = lossyDest(state, scratch, need) orelse return bytes;
    return dest[0..encoding.writeLossy(bytes, dest)];
}

pub fn lossyDest(state: *State, scratch: []u8, need: usize) ?[]u8 {
    if (need <= scratch.len) return scratch[0..need];
    const alloc = state.text_alloc orelse return null;
    if (state.text_buf.len < need) {
        state.text_buf = alloc.realloc(state.text_buf, need) catch return null;
    }
    if (state.text_buf.len < need) return null;
    return state.text_buf[0..need];
}


pub fn sinkMatched(
    comptime S: type,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    line: Range,
    known: ?BufMatch,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    if (comptime !@hasDecl(S, "matched")) {
        const line_abs = state.abs_base + line.start;
        if (!try sinkBreakAt(S, sink, line_abs, state, config)) return false;
        countLines(buf, line.start, state, config);
        const withheld = config.binary == .report and state.nul_offset != null;
        if (!withheld and (config.max_queued_event_bytes != null or config.max_output_bytes != null)) {
            const content_end = contentEnd(buf, line, config);
            const raw_len = content_end - line.start;
            const capped_len = if (config.max_line_len == 0 or raw_len <= config.max_line_len) raw_len else config.max_line_len;
            if (!try guardLine(state, config, capped_len)) return false;
        }
        releaseQueue(state);
        state.last_line_visited = line.end;
        state.last_abs_end = state.abs_base + line.end;
        state.remembered_until = @max(state.remembered_until, line.end);
        state.after_left = afterCount(config);
        state.has_sunk = true;
        state.matched_lines += 1;
        state.matches += if (known) |k| k.match_count else 1;
        state.results_out += 1;
        advanceLineCount(buf, line, state_mod.effectiveMultiline(matcher, config), state, config);
        if (!maybeProgress(S, sink, state, config)) return false;
        if (!noteHitLimit(state, config, state.abs_base + line.end)) return false;
        return !state.paused;
    }
    if (comptime @hasDecl(S, "matched_fast_line") and S.matched_fast_line) {
        if (config.replacement == null and config.binary != .report) {
            const preview = previewLine(buf, line, known, config);
            const line_abs = state.abs_base + line.start;
            if (!try sinkBreakAt(S, sink, line_abs, state, config)) return false;
            countLines(buf, line.start, state, config);
            const bytes = buf[preview.start..preview.end];
            if (!try guardLine(state, config, bytes.len)) return false;
            const fast_line = Line{
                .bytes = bytes,
                .text = bytes,
                .raw = bytes,
                .replaced = null,
                .offset = line_abs,
                .raw_offset = line_abs,
                .number = state.line_number,
                .match = preview.span,
                .matches = &.{},
                .column = null,
                .u16_column = null,
                .binary_status = state.binary_status,
                .truncated = preview.truncated,
                .line_len = preview.line_len,
                .window_start = preview.window_start,
            };
            const action = callSinkAction(S, "matched", sink, .{fast_line});
            releaseQueue(state);
            const line_end_abs = state.abs_base + @as(u64, line.end);
            state.last_line_visited = line.end;
            state.last_abs_end = line_end_abs;
            state.remembered_until = @max(state.remembered_until, line.end);
            state.after_left = afterCount(config);
            state.has_sunk = true;
            state.matched_lines += 1;
            state.matches += if (known) |k| k.match_count else 1;
            state.results_out += 1;
            var keep = true;
            switch (action) {
                .cont => {},
                .skip_to => |target| {
                    if (target > line_end_abs) {
                        state.after_left = 0;
                        state.ring.clear();
                        state.pending_skip_to = target;
                    }
                },
                .pause => {
                    state.paused = true;
                    state.resume_at = line_end_abs;
                    state.resume_line = if (state.line_number != null) nextLineNumber(state, buf, line, config) else 0;
                    state.stopped = true;
                    keep = false;
                },
                .stop => {
                    state.stopped = true;
                    keep = false;
                },
            }
            advanceLineCount(buf, line, state_mod.effectiveMultiline(matcher, config), state, config);
            if (state.paused) return false;
            if (keep and !maybeProgress(S, sink, state, config)) return false;
            if (!noteHitLimit(state, config, line_end_abs)) return false;
            return keep and !state.paused;
        }
    }
    if (comptime @hasDecl(S, "matched_raw_spans") and S.matched_raw_spans) {
        if (config.binary != .report) {
            const preview = previewLine(buf, line, known, config);
            const line_abs = state.abs_base + line.start;
            if (!try sinkBreakAt(S, sink, line_abs, state, config)) return false;
            countLines(buf, line.start, state, config);
            const bytes = buf[preview.start..preview.end];
            var inline_spans: [32]Span = undefined;
            const matches = try gatherSpans(
                state.text_alloc,
                &inline_spans,
                &state.span_buf,
                matcher,
                buf,
                line,
                preview,
                known,
                state,
                config,
            );
            const raw_charged = @max(bytes.len, 1);
            if (!try guardLine(state, config, bytes.len)) return false;
            var one: [1]Span = undefined;
            var multi = matches;
            if (multi.len == 0) {
                if (preview.span) |found| {
                    one[0] = .{ .start = found.start, .end = found.end, .pattern_id = found.pattern_id };
                    multi = &one;
                }
            }
            var match_span = preview.span;
            var replaced: ?[]const u8 = null;
            if (config.replacement) |repl| {
                const has_rep_budgets = config.max_output_bytes != null or config.max_queued_event_bytes != null;
                if (has_rep_budgets) state_mod.prepareReplaceBudgets(state, config, raw_charged);
                var replace_scratch: [4096]u8 = undefined;
                const eff_le = if (preview.truncated) preview.start +| bytes.len else line.end;
                if (comptime @hasDecl(S, "only_matching_replace") and S.only_matching_replace) {
                    buildOnlyMatchingReplacements(state, &replace_scratch, bytes, buf, preview.start, eff_le, config.match_mode, multi, &match_span, repl);
                } else if (multi.len > 0) {
                    replaced = buildReplaced(state, &replace_scratch, bytes, buf, preview.start, eff_le, config.match_mode, multi, &match_span, repl);
                    if (has_rep_budgets) {
                        if (replaced) |r| state.last_replaced_len = r.len;
                    }
                }
                if (has_rep_budgets) {
                    if (!try state_mod.finishReplaceBudgets(state, config, raw_charged)) return false;
                }
            }
            const raw_line = Line{
                .bytes = bytes,
                .text = bytes,
                .raw = bytes,
                .replaced = replaced,
                .offset = line_abs,
                .raw_offset = line_abs,
                .number = state.line_number,
                .match = match_span,
                .matches = multi,
                .column = if (multi.len > 0) @as(u64, multi[0].start) + 1 else null,
                .u16_column = null,
                .binary_status = state.binary_status,
                .truncated = preview.truncated,
                .line_len = preview.line_len,
                .window_start = preview.window_start,
            };
            const action = callSinkAction(S, "matched", sink, .{raw_line});
            releaseQueue(state);
            const line_end_abs = state.abs_base + @as(u64, line.end);
            state.last_line_visited = line.end;
            state.last_abs_end = line_end_abs;
            state.remembered_until = @max(state.remembered_until, line.end);
            state.after_left = afterCount(config);
            state.has_sunk = true;
            state.matched_lines += 1;
            state.matches += if (matches.len > 0) @as(u64, @intCast(matches.len)) else 1;
            state.results_out += 1;
            var keep = true;
            switch (action) {
                .cont => {},
                .skip_to => |target| {
                    if (target > line_end_abs) {
                        state.after_left = 0;
                        state.ring.clear();
                        state.pending_skip_to = target;
                    }
                },
                .pause => {
                    state.paused = true;
                    state.resume_at = line_end_abs;
                    state.resume_line = if (state.line_number != null) nextLineNumber(state, buf, line, config) else 0;
                    state.stopped = true;
                    keep = false;
                },
                .stop => {
                    state.stopped = true;
                    keep = false;
                },
            }
            advanceLineCount(buf, line, state_mod.effectiveMultiline(matcher, config), state, config);
            if (state.paused) return false;
            if (keep and !maybeProgress(S, sink, state, config)) return false;
            if (!noteHitLimit(state, config, line_end_abs)) return false;
            return keep and !state.paused;
        }
    }
    const preview = previewLine(buf, line, known, config);
    const line_abs = state.abs_base + line.start;
    if (!try sinkBreakAt(S, sink, line_abs, state, config)) return false;
    countLines(buf, line.start, state, config);
    const withheld = config.binary == .report and state.nul_offset != null;
    const bytes = if (withheld) buf[line.start..line.start] else buf[preview.start..preview.end];
    var inline_spans: [32]Span = undefined;
    const matches = if (withheld) inline_spans[0..0] else try gatherSpans(
        state.text_alloc,
        &inline_spans,
        &state.span_buf,
        matcher,
        buf,
        line,
        preview,
        known,
        state,
        config,
    );
    const charged = @max(bytes.len, 1);
    if (!try guardLine(state, config, bytes.len)) return false;
    state_mod.prepareReplaceBudgets(state, config, charged);
    const action = sinkLineAction(
        S,
        "matched",
        sink,
        state,
        bytes,
        if (withheld) bytes else buf,
        if (withheld) 0 else preview.start,
        if (withheld) 0 else line.end,
        config.match_mode,
        if (withheld) null else preview.span,
        matches,
        line_abs,
        state.line_number,
        preview.truncated and !withheld,
        preview.line_len,
        if (withheld) 0 else preview.window_start,
        if (withheld) null else config.replacement,
    );
    if (!try state_mod.finishReplaceBudgets(state, config, charged)) return false;
    releaseQueue(state);
    const line_end_abs = state.abs_base + @as(u64, line.end);
    state.last_line_visited = line.end;
    state.last_abs_end = line_end_abs;
    state.remembered_until = @max(state.remembered_until, line.end);
    state.after_left = afterCount(config);
    state.has_sunk = true;
    state.matched_lines += 1;
    state.matches += if (matches.len > 0) @as(u64, @intCast(matches.len)) else 1;
    state.results_out += 1;
    var keep = true;
    switch (action) {
        .cont => {},
        .skip_to => |target| {
            if (target > line_end_abs) {
                state.after_left = 0;
                state.ring.clear();
                state.pending_skip_to = target;
            }
        },
        .pause => {
            state.paused = true;
            state.resume_at = line_end_abs;
            state.resume_line = if (state.line_number != null) nextLineNumber(state, buf, line, config) else 0;
            state.stopped = true;
            keep = false;
        },
        .stop => {
            state.stopped = true;
            keep = false;
        },
    }
    advanceLineCount(buf, line, state_mod.effectiveMultiline(matcher, config), state, config);
    if (state.paused) return false;
    if (keep and !maybeProgress(S, sink, state, config)) return false;
    if (!noteHitLimit(state, config, line_end_abs)) return false;
    return keep and !state.paused;
}

pub fn sinkContext(
    comptime S: type,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    line: Range,
    kind: ContextKind,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    const known = if (config.invert) matchInLine(matcher, buf, line, config) else null;
    const preview = previewLine(buf, line, known, config);
    const line_abs = state.abs_base + line.start;
    if (!try sinkBreakAt(S, sink, line_abs, state, config)) return false;
    countLines(buf, line.start, state, config);
    const withheld = config.binary == .report and state.nul_offset != null;
    const bytes = if (withheld) buf[line.start..line.start] else buf[preview.start..preview.end];
    var inline_spans: [32]Span = undefined;
    const matches = if (withheld) inline_spans[0..0] else try gatherSpans(
        state.text_alloc,
        &inline_spans,
        &state.span_buf,
        matcher,
        buf,
        line,
        preview,
        known,
        state,
        config,
    );
    const charged = @max(bytes.len, 1);
    if (!try guardLine(state, config, bytes.len)) return false;
    state_mod.prepareReplaceBudgets(state, config, charged);
    const action = sinkLineAction(
        S,
        "context",
        sink,
        state,
        bytes,
        if (withheld) bytes else buf,
        if (withheld) 0 else preview.start,
        if (withheld) 0 else line.end,
        config.match_mode,
        if (withheld) null else preview.span,
        matches,
        line_abs,
        state.line_number,
        preview.truncated and !withheld,
        preview.line_len,
        if (withheld) 0 else preview.window_start,
        if (withheld) null else config.replacement,
    );
    if (!try state_mod.finishReplaceBudgets(state, config, charged)) return false;
    releaseQueue(state);
    const line_end_abs = state.abs_base + @as(u64, line.end);
    state.last_line_visited = line.end;
    state.last_abs_end = line_end_abs;
    state.remembered_until = @max(state.remembered_until, line.end);
    if (kind == .after and state.after_left > 0) state.after_left -= 1;
    state.has_sunk = true;
    switch (action) {
        .cont => return true,
        .skip_to => |target| {
            if (target > line_end_abs) {
                state.after_left = 0;
                state.ring.clear();
                state.pending_skip_to = target;
            }
            return true;
        },
        .pause => {
            state.paused = true;
            state.resume_at = line_end_abs;
            state.resume_line = if (state.line_number != null) nextLineNumber(state, buf, line, config) else 0;
            state.stopped = true;
            return false;
        },
        .stop => {
            state.stopped = true;
            return false;
        },
    }
}

pub fn sinkBreakAt(
    comptime S: type,
    sink: *S,
    line_abs: u64,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    if (config.passthru) return true;
    const any_context = beforeCount(config) > 0 or afterCount(config) > 0;
    if (!any_context or !state.has_sunk or line_abs <= state.last_abs_end) return true;
    const action = callSinkAction(S, "contextBreak", sink, .{});
    switch (action) {
        .cont => return true,
        .skip_to => |target| {
            if (target > line_abs) {
                state.after_left = 0;
                state.ring.clear();
                state.pending_skip_to = target;
                return false;
            }
            return true;
        },
        .pause => {
            state.paused = true;
            state.resume_at = line_abs;
            state.resume_line = state.line_number orelse 0;
            state.stopped = true;
            return false;
        },
        .stop => {
            state.stopped = true;
            return false;
        },
    }
}


pub fn spanFrom(buf: []const u8, line: Range, content_end: usize, known: ?BufMatch) ?Span {
    const m = known orelse return null;
    _ = buf;
    if (m.start < line.start or m.start > line.end) return null;
    const ms = @min(m.start, content_end);
    const me = @max(ms, @min(m.end, content_end));
    return .{
        .start = ms - line.start,
        .end = me - line.start,
        .pattern_id = m.pattern_id,
    };
}

