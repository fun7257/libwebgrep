//! [Module] search/line_matcher.zig
//! [Layer] Layer 4 — Core Line Matching, Whole-Word/Line Verification, & Secondary Filtering
//! [Role] Scans complete lines in a buffer (`matchBuffer`, `findLineLimitOpts`), fuses NUL binary detection when eligible,
//!        verifies whole-word/whole-line boundaries, applies `contains`/`excludes` filters, and drives context emission.
//! [Invariants]
//!   1. `buf` passed to `matchBuffer` contains only complete lines (or the final line at EOF).
//!   2. Word-boundary and whole-line checks are evaluated before `invert_match` and secondary `contains`/`excludes` filters.
//! [HotPath] `matchBuffer` -> `findLineLimitOpts` -> `nextMatch` -> `linePassesFilters`.

const std = @import("std");
const finder_mod = @import("../finder/finder.zig");
const matcher_mod = @import("../matcher.zig");
const memchr = @import("../finder/memchr.zig");
const regex_mod = @import("../regex.zig");
const unicode_fold = @import("../finder/unicode_fold.zig");
const cfg_mod = @import("config.zig");
const state_mod = @import("state.zig");
const ring_mod = @import("context_ring.zig");
const format_mod = @import("format.zig");

const SearchConfig = cfg_mod.SearchConfig;
const SliceError = cfg_mod.SliceError;
const beforeCount = cfg_mod.beforeCount;
const afterCount = cfg_mod.afterCount;
const Range = state_mod.Range;
const BufMatch = state_mod.BufMatch;
const State = state_mod.State;
const stopInMatch = state_mod.stopInMatch;
const canFuse = state_mod.canFuse;
const noteBinary = state_mod.noteBinary;
const callOpt = state_mod.callOpt;
const maybeProgress = state_mod.maybeProgress;
const lineStart = state_mod.lineStart;
const nextLine = state_mod.nextLine;
const contentEnd = state_mod.contentEnd;
const isMultilineMatcher = state_mod.isMultilineMatcher;
const effectiveMultiline = state_mod.effectiveMultiline;
const effectiveMultilineWindow = state_mod.effectiveMultilineWindow;
const isStartAnchoredMatcher = state_mod.isStartAnchoredMatcher;
const multilineWindow = state_mod.multilineWindow;
const rememberBefore = ring_mod.rememberBefore;
const emitRing = ring_mod.emitRing;
const emitRingFrom = ring_mod.emitRingFrom;
const sinkMatched = format_mod.sinkMatched;
const sinkContext = format_mod.sinkContext;

pub inline fn fastLineEnd(buf: []const u8, from: usize, config: SearchConfig) usize {
    if (from >= buf.len) return buf.len;
    if (memchr.find(memchr.native_width, buf, from, cfg_mod.recordSep(config))) |i| return i + 1;
    return buf.len;
}

const lineEnd = fastLineEnd;

pub fn needLineStart(comptime S: type, state: *const State, config: SearchConfig) bool {
    if (comptime @hasDecl(S, "matched") or @hasDecl(S, "context") or @hasDecl(S, "context_break")) return true;
    return state.line_number != null or
        config.max_output_bytes != null or
        config.max_queued_event_bytes != null or
        config.resume_from > 0 or
        config.stop_on_nonmatch or
        config.whole_line or
        config.passthru or
        beforeCount(config) > 0 or
        afterCount(config) > 0 or
        config.contains.len > 0 or
        config.excludes.len > 0 or
        config.contains_regexes.len > 0 or
        config.excludes_regexes.len > 0 or
        config.line_filter != null;
}

pub fn applyInBufferSkip(buf: []const u8, limit: usize, state: *State, config: SearchConfig) bool {
    const target = state.pending_skip_to orelse return true;
    const cur_abs = state.abs_base + @as(u64, state.pos);
    if (target <= cur_abs) {
        state.pending_skip_to = null;
        return true;
    }
    state.after_left = 0;
    state.ring.clear();
    if (!state.from_reader) {
        const buf_end_abs = state.abs_base + @as(u64, buf.len);
        if (target <= buf_end_abs) {
            const new_pos: usize = @intCast(target - state.abs_base);
            const line_s = state_mod.lineStart(buf, new_pos, config);
            const visit_pos = if (line_s >= state.last_line_visited) line_s else state_mod.lineEnd(buf, new_pos, config);
            state_mod.countLines(buf, visit_pos, state, config);
            state.pos = if (config.invert) visit_pos else new_pos;
            state.last_line_visited = visit_pos;
            state.remembered_until = visit_pos;
            state.pending_skip_to = null;
            return state.pos < limit;
        }
        state_mod.countLines(buf, buf.len, state, config);
        state.pos = buf.len;
        state.last_line_visited = buf.len;
        state.remembered_until = buf.len;
        return false;
    }
    const lim_abs = state.abs_base + @as(u64, limit);
    if (target <= lim_abs) {
        const new_pos: usize = @intCast(target - state.abs_base);
        const line_s = state_mod.lineStart(buf, new_pos, config);
        const visit_pos = if (line_s >= state.last_line_visited) line_s else state_mod.lineEnd(buf, new_pos, config);
        state_mod.countLines(buf, visit_pos, state, config);
        state.pos = if (config.invert) visit_pos else new_pos;
        state.last_line_visited = visit_pos;
        state.remembered_until = visit_pos;
        state.pending_skip_to = null;
        return state.pos < limit;
    }
    state_mod.countLines(buf, limit, state, config);
    state.pos = limit;
    state.last_line_visited = limit;
    state.remembered_until = limit;
    return false;
}

pub fn matchBuffer(
    comptime S: type,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    return matchBufferWithLimit(S, sink, matcher, buf, buf.len, false, state, config);
}

fn canBulkInvertCount(
    comptime S: type,
    matcher: anytype,
    state: *const State,
    config: SearchConfig,
    limit: usize,
    buf_len: usize,
) bool {
    if (comptime @hasDecl(S, "matched") or @hasDecl(S, "context") or @hasDecl(S, "contextBreak") or @hasDecl(S, "context_break")) {
        return false;
    }
    return config.invert and
        limit >= buf_len and
        !config.null_data and
        !effectiveMultiline(matcher, config) and
        config.max_count == null and
        config.max_results == null and
        !config.exists and
        !config.files_without_match and
        !config.passthru and
        !config.stop_on_nonmatch and
        !config.whole_line and
        beforeCount(config) == 0 and
        afterCount(config) == 0 and
        state.after_left == 0 and
        config.contains.len == 0 and
        config.excludes.len == 0 and
        config.contains_regexes.len == 0 and
        config.excludes_regexes.len == 0 and
        config.line_filter == null and
        config.resume_from == 0 and
        config.max_output_bytes == null and
        config.max_queued_event_bytes == null and
        (config.progress_interval == null or config.progress_interval.? == 0);
}

fn bulkInvertCount(
    matcher: anytype,
    buf: []const u8,
    effective_limit: usize,
    state: *State,
    config: SearchConfig,
) bool {
    const start_pos = state.pos;
    if (start_pos >= effective_limit) return !state.stopped;

    const has_abort = config.stop != null or config.cancel != null or state.deadline_armed;
    var pos = start_pos;
    var matched: u64 = 0;
    var aborted = false;

    if (config.whole_word) {
        while (pos < effective_limit) {
            if (has_abort) {
                if (state_mod.flagIsSet(config)) {
                    state.stopped = true;
                    aborted = true;
                    break;
                }
                if (stopInMatch(state, config)) {
                    aborted = true;
                    break;
                }
            }
            const hit = nextMatch(matcher, buf, pos, config) orelse break;
            if (hit.start >= effective_limit or hit.start < pos) break;
            matched += 1;
            const probe = if (hit.end > hit.start and hit.end <= effective_limit and buf[hit.end - 1] == '\n')
                hit.end - 1
            else
                @max(hit.end, pos);
            pos = if (probe < effective_limit)
                (if (memchr.find(memchr.native_width, buf[0..effective_limit], probe, '\n')) |nl| nl + 1 else effective_limit)
            else
                effective_limit;
        }
    } else if (comptime @hasDecl(state_mod.MatcherType(@TypeOf(matcher)), "findEnd")) {
        while (pos < effective_limit) {
            if (has_abort) {
                if (state_mod.flagIsSet(config)) {
                    state.stopped = true;
                    aborted = true;
                    break;
                }
                if (stopInMatch(state, config)) {
                    aborted = true;
                    break;
                }
            }
            const end_pos = matcher.findEnd(buf, pos, .earliest) orelse break;
            if (end_pos < pos or end_pos > buf.len) break;
            const probe = if (end_pos > pos and buf[end_pos - 1] != '\n') end_pos - 1 else end_pos;
            if (probe >= effective_limit) break;
            matched += 1;
            pos = if (probe < effective_limit)
                (if (memchr.find(memchr.native_width, buf[0..effective_limit], probe, '\n')) |nl| nl + 1 else effective_limit)
            else
                effective_limit;
        }
    } else {
        while (pos < effective_limit) {
            if (has_abort) {
                if (state_mod.flagIsSet(config)) {
                    state.stopped = true;
                    aborted = true;
                    break;
                }
                if (stopInMatch(state, config)) {
                    aborted = true;
                    break;
                }
            }
            const hit = matcher.find(buf, pos, config.match_mode) orelse break;
            if (hit.start >= effective_limit or hit.start < pos) break;
            matched += 1;
            const probe = if (hit.end > hit.start and hit.end <= effective_limit and buf[hit.end - 1] == '\n')
                hit.end - 1
            else
                @max(hit.end, pos);
            pos = if (probe < effective_limit)
                (if (memchr.find(memchr.native_width, buf[0..effective_limit], probe, '\n')) |nl| nl + 1 else effective_limit)
            else
                effective_limit;
        }
    }

    const scan_end = if (aborted) pos else effective_limit;
    const total_seps: u64 = memchr.count(cfg_mod.width, buf, start_pos, scan_end, '\n');
    const trailing_line: u64 = @intFromBool(scan_end > start_pos and buf[scan_end - 1] != '\n');
    const total_lines = total_seps + trailing_line;
    const non_matching = total_lines -| matched;

    if (state.line_number != null) {
        state_mod.countLines(buf, start_pos, state, config);
        state.line_number = state.line_number.? + total_seps;
        state.last_line_counted = scan_end;
    }
    if (non_matching > 0) {
        state.matched_lines += non_matching;
        state.matches += non_matching;
        state.limit_count += non_matching;
        state.results_out += non_matching;
        state.has_sunk = true;
        state.last_abs_end = state.abs_base + @as(u64, scan_end);
    }
    state.pos = scan_end;
    state.last_line_visited = scan_end;
    state.remembered_until = @max(state.remembered_until, scan_end);
    return !state.stopped;
}

fn canUseFindEnd(comptime S: type, matcher: anytype, config: SearchConfig, need_ls: bool) bool {
    const T = state_mod.MatcherType(@TypeOf(matcher));
    if (comptime !@hasDecl(T, "findEnd")) return false;
    if (comptime @hasDecl(S, "matched")) {
        if (comptime !(@hasDecl(S, "matched_fast_line") and S.matched_fast_line)) return false;
        if (config.replacement != null or config.binary == .report) return false;
    } else if (need_ls) {
        // CountSink with need_ls still doesn't inspect match start/end spans
    }
    return !effectiveMultiline(matcher, config) and
        !config.whole_word and
        !config.whole_line and
        !config.null_data and
        config.line_filter == null and
        config.contains.len == 0 and
        config.excludes.len == 0 and
        config.contains_regexes.len == 0 and
        config.excludes_regexes.len == 0;
}

fn canUseStreamSpans(
    comptime S: type,
    sink: *S,
    matcher: anytype,
    state: *const State,
    config: SearchConfig,
    limit: usize,
    buf_len: usize,
) bool {
    if (comptime !(@hasDecl(S, "matchedSpan") and @hasDecl(S, "canStreamSpans"))) return false;
    if (!sink.canStreamSpans()) return false;
    return limit >= buf_len and
        !state.is_pure_empty and
        !effectiveMultiline(matcher, config) and
        !config.invert and
        !config.whole_line and
        !config.null_data and
        beforeCount(config) == 0 and
        afterCount(config) == 0 and
        state.after_left == 0 and
        config.max_count == null and
        config.max_results == null and
        !config.exists and
        !config.files_without_match and
        !config.passthru and
        !config.stop_on_nonmatch and
        config.contains.len == 0 and
        config.excludes.len == 0 and
        config.contains_regexes.len == 0 and
        config.excludes_regexes.len == 0 and
        config.line_filter == null and
        (config.max_line_len == 0 or
            state.from_reader or
            (buf_len -| state.pos) <= config.max_line_len or
            config.max_line_len >= SearchConfig.default_max_line_len) and
        config.max_output_bytes == null and
        config.max_queued_event_bytes == null and
        config.resume_from == 0 and
        config.replacement == null and
        config.binary != .report and
        state.line_number == null and
        (config.progress_interval == null or config.progress_interval.? == 0);
}

fn streamSpans(
    comptime S: type,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    effective_limit: usize,
    state: *State,
    config: SearchConfig,
) bool {
    const start_pos = state.pos;
    if (start_pos >= effective_limit) return !state.stopped;

    const skip_line_count = comptime (@hasDecl(S, "matched_span_skip_line_count") and S.matched_span_skip_line_count);
    const has_abort = config.stop != null or config.cancel != null or state.deadline_armed;
    const whole_word = config.whole_word;
    const mode = config.match_mode;

    var pos = start_pos;
    var matches_delta: u64 = 0;
    var matched_lines_delta: u64 = 0;
    var have_prev_line = false;
    var last_span_end: usize = start_pos;
    var aborted = false;

    var use_cached = true;
    while (pos < effective_limit) {
        if (has_abort) {
            if (state_mod.flagIsSet(config)) {
                state.stopped = true;
                aborted = true;
                break;
            }
            if (stopInMatch(state, config)) {
                aborted = true;
                break;
            }
        }
        const hit_opt: ?matcher_mod.Match = blk: {
            if (use_cached) {
                use_cached = false;
                if (state.getCachedMatch(buf, pos)) |cached| {
                    break :blk cached;
                }
            }
            if (whole_word) {
                break :blk nextMatch(matcher, buf, pos, config);
            }
            break :blk matcher.find(buf, pos, mode);
        };
        const hit = hit_opt orelse break;
        if (hit.start >= effective_limit or hit.start < pos) break;

        var span_end = @min(hit.end, effective_limit);
        var next_pos: usize = undefined;
        if (span_end == hit.start) {
            // Zero-width match: match `gatherSpans` semantics on line boundaries and CRLF.
            const at_crlf = config.strip_cr and hit.start + 1 < effective_limit and buf[hit.start] == '\r' and buf[hit.start + 1] == '\n';
            const at_eol = hit.start == effective_limit or
                buf[hit.start] == '\n' or
                at_crlf;
            const prev_is_content = hit.start > 0 and buf[hit.start - 1] != '\n';
            if (at_eol and prev_is_content) {
                if (at_crlf) {
                    pos = hit.start + 2;
                } else if (hit.start < effective_limit and buf[hit.start] == '\n') {
                    pos = hit.start + 1;
                } else {
                    break;
                }
                continue;
            }
            if (at_crlf) {
                next_pos = hit.start + 2;
            } else {
                next_pos = hit.start + 1;
            }
        } else {
            if (config.strip_cr and buf[span_end - 1] == '\r' and span_end < effective_limit and buf[span_end] == '\n') {
                span_end -= 1;
                if (span_end == hit.start) {
                    pos = hit.end;
                    continue;
                }
            }
            next_pos = hit.end;
        }

        if (!skip_line_count) {
            if (!have_prev_line or std.mem.findScalar(u8, buf[last_span_end..hit.start], '\n') != null) {
                matched_lines_delta += 1;
                have_prev_line = true;
            }
            last_span_end = span_end;
        }
        matches_delta += 1;
        if (!sink.matchedSpan(buf[hit.start..span_end])) {
            state.stopped = true;
            aborted = true;
            pos = next_pos;
            break;
        }
        pos = next_pos;
    }

    if (matches_delta > 0) {
        state.matches += matches_delta;
        if (skip_line_count) {
            if (state.matched_lines == 0) state.matched_lines = 1;
            state.limit_count += 1;
            state.results_out += 1;
        } else {
            state.matched_lines += matched_lines_delta;
            state.limit_count += matched_lines_delta;
            state.results_out += matched_lines_delta;
        }
        state.has_sunk = true;
        state.last_abs_end = state.abs_base + @as(u64, if (aborted) pos else effective_limit);
    }
    const scan_end = if (aborted) pos else effective_limit;
    state.pos = scan_end;
    state.last_line_visited = scan_end;
    state.remembered_until = @max(state.remembered_until, scan_end);
    return !state.stopped;
}

pub inline fn isCountSinkType(comptime S: type) bool {
    return !@hasDecl(S, "matched") and !@hasDecl(S, "context") and !@hasDecl(S, "contextBreak") and !@hasDecl(S, "context_break");
}

pub inline fn isFastLineSinkType(comptime S: type) bool {
    return @hasDecl(S, "matched") and @hasDecl(S, "matched_fast_line") and S.matched_fast_line;
}

pub inline fn isFinderFastEligibleType(comptime S: type, comptime M: type) bool {
    return state_mod.MatcherType(M) == finder_mod.Finder and (isCountSinkType(S) or isFastLineSinkType(S));
}

pub inline fn isRegexEndAnchoredEligibleType(comptime S: type, comptime M: type) bool {
    return state_mod.MatcherType(M) == regex_mod.Regex and (isCountSinkType(S) or isFastLineSinkType(S));
}

pub const RegexEndAnchoredPlan = struct {
    start_line_anchored: bool = false,
    min_any: u32 = 0,
    suffix_buf: [32]u8 = undefined,
    suffix_len: u8 = 0,
    suffix_ignore_case: bool = false,
};

fn skipRegexJmpSave(insts: []const regex_mod.Inst, start_pc: u32) ?u32 {
    var cur = start_pc;
    var steps: usize = 0;
    while (steps < insts.len + 1) : (steps += 1) {
        if (cur >= insts.len) return null;
        switch (insts[cur]) {
            .jmp => |t| cur = t,
            .save => |sv| cur = sv.out,
            else => return cur,
        }
    }
    return null;
}

fn isStdAnyContChain(insts: []const regex_mod.Inst, an: anytype) bool {
    if (an.cont1 != 0) {
        if (an.cont1 >= insts.len) return false;
        switch (insts[an.cont1]) {
            .any_cont => |ac| if (ac.out != an.out) return false,
            else => return false,
        }
    }
    if (an.cont2 != 0) {
        if (an.cont2 >= insts.len) return false;
        switch (insts[an.cont2]) {
            .any_cont => |ac| if (ac.out != an.cont1) return false,
            else => return false,
        }
    }
    if (an.cont3 != 0) {
        if (an.cont3 >= insts.len) return false;
        switch (insts[an.cont3]) {
            .any_cont => |ac| if (ac.out != an.cont2) return false,
            else => return false,
        }
    }
    return true;
}

fn countCodepointsAny(slice: []const u8) usize {
    var count: usize = 0;
    var i: usize = 0;
    while (i < slice.len) {
        const b = slice[i];
        if (b < 0x80) {
            i += 1;
        } else {
            const slen = std.unicode.utf8ByteSequenceLength(b) catch 1;
            if (slen > 1 and i + slen <= slice.len and (std.unicode.utf8Decode(slice[i .. i + slen]) catch null) != null) {
                i += slen;
            } else {
                i += 1;
            }
        }
        count += 1;
    }
    return count;
}

pub fn detectRegexEndAnchoredPlan(
    comptime S: type,
    matcher: anytype,
    state: *const State,
    config: SearchConfig,
) ?RegexEndAnchoredPlan {
    if (comptime !isRegexEndAnchoredEligibleType(S, @TypeOf(matcher))) return null;
    if (state.is_pure_empty or
        state.long_active or
        effectiveMultiline(matcher, config) or
        config.invert or
        config.whole_word or
        config.whole_line or
        config.null_data or
        beforeCount(config) != 0 or
        afterCount(config) != 0 or
        state.after_left != 0 or
        config.contains.len != 0 or
        config.excludes.len != 0 or
        config.contains_regexes.len != 0 or
        config.excludes_regexes.len != 0 or
        config.line_filter != null or
        config.replacement != null or
        config.max_count != null or
        config.max_results != null or
        config.exists or
        config.files_without_match or
        config.passthru or
        config.stop_on_nonmatch or
        config.max_output_bytes != null or
        config.max_queued_event_bytes != null or
        config.resume_from != 0 or
        config.binary == .report or
        (config.progress_interval != null and config.progress_interval.? != 0))
    {
        return null;
    }

    if (matcher.multiline or matcher.anchored_start or matcher.has_alt) return null;
    if (!matcher.req_is_prefix or matcher.prefilter == null) return null;
    if (matcher.req_literal_bytes.len == 0) return null;
    if (matcher.ignore_case and matcher.unicode_case) return null;
    for (matcher.req_literal_bytes) |b| {
        if (b == 0 or b == '\n' or b == '\r') return null;
    }

    const insts = matcher.insts;
    if (insts.len == 0) return null;

    var plan = RegexEndAnchoredPlan{};
    var cur = skipRegexJmpSave(insts, matcher.start_pc) orelse return null;

    // Optional leading `^` (`.start_line`)
    if (insts[cur] == .assert) {
        const as = insts[cur].assert;
        if (as.kind != .start_line) return null;
        plan.start_line_anchored = true;
        cur = skipRegexJmpSave(insts, as.out) orelse return null;
    }

    // Match required prefix literal bytes
    for (matcher.req_literal_bytes) |expected| {
        cur = skipRegexJmpSave(insts, cur) orelse return null;
        switch (insts[cur]) {
            .byte => |by| {
                if (matcher.ignore_case) {
                    if (std.ascii.toLower(by.b) != std.ascii.toLower(expected)) return null;
                    if (!by.ignore_case and std.ascii.isAlphabetic(expected)) return null;
                } else {
                    if (by.ignore_case or by.b != expected) return null;
                }
                cur = by.out;
            },
            else => return null,
        }
    }

    // Optional required `.` copies before `.*` (e.g. `.+`)
    while (true) {
        cur = skipRegexJmpSave(insts, cur) orelse return null;
        switch (insts[cur]) {
            .any => |an| {
                if (an.allow_nl or !isStdAnyContChain(insts, an)) return null;
                plan.min_any +|= 1;
                cur = an.out;
            },
            else => break,
        }
    }

    // Required unbounded `.*` or `.*?` loop (`allow_nl == false`)
    cur = skipRegexJmpSave(insts, cur) orelse return null;
    if (insts[cur] != .split) return null;
    const sp = insts[cur].split;
    const o1 = skipRegexJmpSave(insts, sp.out1) orelse return null;
    const o2 = skipRegexJmpSave(insts, sp.out2) orelse return null;
    var any_pc: u32 = 0;
    var exit_pc: u32 = 0;
    if (insts[o1] == .any) {
        any_pc = o1;
        exit_pc = o2;
    } else if (insts[o2] == .any) {
        any_pc = o2;
        exit_pc = o1;
    } else {
        return null;
    }
    const an = insts[any_pc].any;
    if (an.allow_nl or !isStdAnyContChain(insts, an)) return null;
    const any_next = skipRegexJmpSave(insts, an.out) orelse return null;
    if (any_next != cur) return null;
    cur = exit_pc;

    // Trailing literal suffix bytes (0..32 bytes, no '\r'/'\n'/'\0')
    var suffix_ci_set = false;
    while (true) {
        cur = skipRegexJmpSave(insts, cur) orelse return null;
        switch (insts[cur]) {
            .byte => |by| {
                if (by.b == 0 or by.b == '\n' or by.b == '\r') return null;
                if (plan.suffix_len >= plan.suffix_buf.len) return null;
                if (std.ascii.isAlphabetic(by.b)) {
                    if (suffix_ci_set) {
                        if (plan.suffix_ignore_case != by.ignore_case) return null;
                    } else {
                        plan.suffix_ignore_case = by.ignore_case;
                        suffix_ci_set = true;
                    }
                }
                plan.suffix_buf[plan.suffix_len] = by.b;
                plan.suffix_len += 1;
                cur = by.out;
            },
            else => break,
        }
    }

    // Trailing `$` (`.end_line`) followed directly by `.match`
    cur = skipRegexJmpSave(insts, cur) orelse return null;
    if (insts[cur] != .assert or insts[cur].assert.kind != .end_line) return null;
    cur = skipRegexJmpSave(insts, insts[cur].assert.out) orelse return null;
    if (insts[cur] != .match) return null;

    return plan;
}

pub fn scanRegexEndAnchoredFast(
    comptime S: type,
    comptime watch_nul: bool,
    sink: *S,
    matcher: anytype,
    plan: RegexEndAnchoredPlan,
    buf: []const u8,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    if (comptime !isRegexEndAnchoredEligibleType(S, @TypeOf(matcher))) unreachable;
    const is_count = comptime isCountSinkType(S);
    if (comptime is_count) {
        return scanRegexEndAnchoredLoop(S, watch_nul, true, false, sink, matcher, plan, buf, state, config);
    }
    if (state.line_number != null) {
        return scanRegexEndAnchoredLoop(S, watch_nul, false, true, sink, matcher, plan, buf, state, config);
    }
    return scanRegexEndAnchoredLoop(S, watch_nul, false, false, sink, matcher, plan, buf, state, config);
}

fn scanRegexEndAnchoredLoop(
    comptime S: type,
    comptime watch_nul: bool,
    comptime is_count: bool,
    comptime track_ln: bool,
    sink: *S,
    matcher: anytype,
    plan: RegexEndAnchoredPlan,
    buf: []const u8,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    const start_pos = state.pos;
    if (start_pos >= buf.len) {
        if (config.stop != null or config.cancel != null or state.deadline_armed) {
            if (state_mod.flagIsSet(config)) {
                state.stopped = true;
                return false;
            }
            if (stopInMatch(state, config)) return false;
        }
        return !state.stopped;
    }

    const pf = &matcher.prefilter.?;
    const suffix = plan.suffix_buf[0..plan.suffix_len];
    const has_abort = config.stop != null or config.cancel != null or state.deadline_armed;
    var pos = start_pos;
    var matched_delta: u64 = 0;
    var last_matched_end: usize = start_pos;
    var aborted = false;
    var ln: u64 = if (comptime track_ln) state.line_number.? else 0;
    var counted_pos: usize = if (comptime track_ln) state.last_line_counted else 0;

    while (pos < buf.len) {
        if (has_abort) {
            if (state_mod.flagIsSet(config)) {
                state.stopped = true;
                aborted = true;
                break;
            }
            if (stopInMatch(state, config)) {
                aborted = true;
                break;
            }
        }

        const hit: matcher_mod.Match = if (comptime watch_nul) blk: {
            var nul_pos: ?usize = null;
            if (pf.findWatched(buf, pos, &nul_pos)) |m| {
                break :blk m;
            }
            if (nul_pos) |z| {
                @branchHint(.cold);
                return handleFinderFastNul(S, is_count, track_ln, sink, buf, pos, z, z, matched_delta, last_matched_end, ln, counted_pos, state, config);
            }
            break;
        } else blk: {
            break :blk pf.findReadOnly(buf, pos, .earliest) orelse break;
        };

        if (hit.start < pos or hit.start >= buf.len) break;

        const nl: usize = if (comptime watch_nul) blk: {
            const tail = memchr.findSepOrNul(memchr.native_width, buf, hit.end, '\n');
            if (tail.is_nul) {
                @branchHint(.cold);
                const z = tail.pos orelse hit.end;
                return handleFinderFastNul(S, is_count, track_ln, sink, buf, pos, hit.start, z, matched_delta, last_matched_end, ln, counted_pos, state, config);
            }
            break :blk tail.pos orelse buf.len;
        } else blk: {
            break :blk memchr.find(memchr.native_width, buf, hit.end, '\n') orelse buf.len;
        };
        const line_end: usize = if (nl < buf.len) nl + 1 else buf.len;

        if (plan.start_line_anchored and hit.start > 0 and buf[hit.start - 1] != '\n') {
            pos = line_end;
            continue;
        }

        // Exact `.end_line` semantics: matches before `\r\n`, `\n`, or EOF.
        var end_pos: usize = if (nl < buf.len and nl > hit.end and buf[nl - 1] == '\r') nl - 1 else nl;
        var matched_ok = false;
        if (end_pos >= hit.end + suffix.len) {
            const suf_start = end_pos - suffix.len;
            const suf_ok = if (suffix.len == 0)
                true
            else if (plan.suffix_ignore_case)
                std.ascii.eqlIgnoreCase(buf[suf_start..end_pos], suffix)
            else
                std.mem.eql(u8, buf[suf_start..end_pos], suffix);
            if (suf_ok) {
                if (plan.min_any == 0) {
                    matched_ok = true;
                } else if (suf_start - hit.end >= plan.min_any) {
                    matched_ok = countCodepointsAny(buf[hit.end..suf_start]) >= plan.min_any;
                }
            }
        }
        if (!matched_ok and suffix.len == 0 and nl < buf.len and nl > hit.end and buf[nl - 1] == '\r' and end_pos == nl - 1) {
            end_pos = nl;
            if (plan.min_any == 0) {
                matched_ok = true;
            } else if (end_pos - hit.end >= plan.min_any) {
                matched_ok = countCodepointsAny(buf[hit.end..end_pos]) >= plan.min_any;
            }
        }

        if (!matched_ok) {
            pos = line_end;
            continue;
        }

        if (comptime is_count) {
            matched_delta += 1;
            last_matched_end = line_end;
            pos = line_end;
        } else {
            const ls = boundedLineStart(buf, pos, hit.start, config);
            var ce = line_end;
            if (ce > ls and buf[ce - 1] == '\n') ce -= 1;
            if (config.strip_cr and ce > ls and buf[ce - 1] == '\r') ce -= 1;

            if (config.max_line_len > 0 and ce - ls > config.max_line_len) {
                @branchHint(.unlikely);
                if (matched_delta > 0) {
                    state.matched_lines += matched_delta;
                    state.matches += matched_delta;
                    state.limit_count += matched_delta;
                    state.results_out += matched_delta;
                    state.has_sunk = true;
                    state.last_line_visited = last_matched_end;
                    state.last_abs_end = state.abs_base + @as(u64, last_matched_end);
                    state.remembered_until = @max(state.remembered_until, last_matched_end);
                    matched_delta = 0;
                }
                if (comptime track_ln) {
                    state.line_number = ln;
                    state.last_line_counted = counted_pos;
                }
                state.limit_count += 1;
                state.pos = line_end;
                const known = BufMatch{ .start = hit.start, .end = end_pos, .pattern_id = null };
                const keep = try sinkMatched(S, sink, matcher, buf, .{ .start = ls, .end = line_end }, known, state, config);
                if (comptime track_ln) {
                    ln = state.line_number orelse 0;
                    counted_pos = state.last_line_counted;
                }
                if (!keep) return false;
                if (state.pending_skip_to != null) {
                    if (!applyInBufferSkip(buf, buf.len, state, config)) return false;
                    pos = state.pos;
                    if (comptime track_ln) {
                        ln = state.line_number orelse 0;
                        counted_pos = state.last_line_counted;
                    }
                    continue;
                }
                pos = line_end;
                continue;
            }

            if (comptime track_ln) {
                if (ls > counted_pos) {
                    ln += memchr.count(memchr.native_width, buf, counted_pos, ls, '\n');
                }
                counted_pos = ls;
            }

            const bytes = buf[ls..ce];
            const line_abs = state.abs_base + @as(u64, ls);
            const ms = @min(hit.start, ce);
            const me = @max(ms, @min(end_pos, ce));
            const fast_line = cfg_mod.Line{
                .bytes = bytes,
                .text = bytes,
                .raw = bytes,
                .replaced = null,
                .offset = line_abs,
                .raw_offset = line_abs,
                .number = if (comptime track_ln) ln else null,
                .match = .{
                    .start = ms - ls,
                    .end = me - ls,
                    .pattern_id = null,
                },
                .matches = &.{},
                .column = null,
                .u16_column = null,
                .binary_status = state.binary_status,
                .truncated = false,
                .line_len = ce - ls,
                .window_start = 0,
            };
            const action = state_mod.callSinkAction(S, "matched", sink, .{fast_line});
            matched_delta += 1;
            last_matched_end = line_end;
            if (comptime track_ln) {
                if (line_end > ls and buf[line_end - 1] == '\n') ln += 1;
                counted_pos = line_end;
            }
            if (action != .cont) {
                @branchHint(.unlikely);
                const line_end_abs = state.abs_base + @as(u64, line_end);
                state.matched_lines += matched_delta;
                state.matches += matched_delta;
                state.limit_count += matched_delta;
                state.results_out += matched_delta;
                state.has_sunk = true;
                state.last_line_visited = line_end;
                state.last_abs_end = line_end_abs;
                state.remembered_until = @max(state.remembered_until, line_end);
                state.pos = line_end;
                matched_delta = 0;
                if (comptime track_ln) {
                    state.line_number = ln;
                    state.last_line_counted = counted_pos;
                }
                switch (action) {
                    .cont => unreachable,
                    .skip_to => |target| {
                        if (target > line_end_abs) {
                            state.after_left = 0;
                            state.ring.clear();
                            state.pending_skip_to = target;
                            if (!applyInBufferSkip(buf, buf.len, state, config)) return false;
                            pos = state.pos;
                            if (comptime track_ln) {
                                ln = state.line_number orelse 0;
                                counted_pos = state.last_line_counted;
                            }
                            continue;
                        }
                    },
                    .pause => {
                        state.paused = true;
                        state.resume_at = line_end_abs;
                        state.resume_line = if (comptime track_ln) ln else 0;
                        state.stopped = true;
                        return false;
                    },
                    .stop => {
                        state.stopped = true;
                        return false;
                    },
                }
            }
            pos = line_end;
        }
    }

    if (matched_delta > 0) {
        state.matched_lines += matched_delta;
        state.matches += matched_delta;
        state.limit_count += matched_delta;
        state.results_out += matched_delta;
        state.has_sunk = true;
        state.last_line_visited = last_matched_end;
        state.last_abs_end = state.abs_base + @as(u64, last_matched_end);
        state.remembered_until = @max(state.remembered_until, last_matched_end);
        if (comptime is_count) {
            if (state.line_number != null) state_mod.countLines(buf, last_matched_end, state, config);
        }
    }
    if (comptime track_ln) {
        state.line_number = ln;
        state.last_line_counted = counted_pos;
    }
    const scan_end = if (aborted) pos else buf.len;
    state.pos = scan_end;
    if (!aborted and has_abort) {
        if (state_mod.flagIsSet(config) or stopInMatch(state, config)) {
            state.stopped = true;
        }
    }
    return !state.stopped;
}

pub fn canUseWholeLineFinderFast(
    comptime S: type,
    matcher: anytype,
    state: *const State,
    config: SearchConfig,
) bool {
    if (comptime !isFinderFastEligibleType(S, @TypeOf(matcher))) return false;
    return config.whole_line and
        matcher.pattern.len > 0 and
        !matcher.unicode_folded and
        !state.is_pure_empty and
        !state.long_active and
        !effectiveMultiline(matcher, config) and
        !config.invert and
        !config.null_data and
        beforeCount(config) == 0 and
        afterCount(config) == 0 and
        state.after_left == 0 and
        config.contains.len == 0 and
        config.excludes.len == 0 and
        config.contains_regexes.len == 0 and
        config.excludes_regexes.len == 0 and
        config.line_filter == null and
        config.replacement == null and
        config.max_count == null and
        config.max_results == null and
        !config.exists and
        !config.files_without_match and
        !config.passthru and
        !config.stop_on_nonmatch and
        config.max_output_bytes == null and
        config.max_queued_event_bytes == null and
        config.resume_from == 0 and
        config.binary != .report and
        (config.progress_interval == null or config.progress_interval.? == 0) and
        std.mem.findScalar(u8, matcher.pattern, 0) == null and
        std.mem.findScalar(u8, matcher.pattern, '\n') == null and
        (!config.strip_cr or std.mem.findScalar(u8, matcher.pattern, '\r') == null);
}

inline fn eqlPatSlice(a: []const u8, b: []const u8, comptime ci: bool) bool {
    if (comptime ci) return std.ascii.eqlIgnoreCase(a, b);
    return std.mem.eql(u8, a, b);
}

inline fn vecEqPatByte(comptime W: comptime_int, v: @Vector(W, u8), b: u8, comptime ci: bool) @Vector(W, bool) {
    if (comptime ci) {
        if (std.ascii.isAlphabetic(b)) {
            const lower: @Vector(W, u8) = @splat(std.ascii.toLower(b));
            const mask20: @Vector(W, u8) = @splat(0x20);
            return (v | mask20) == lower;
        }
    }
    const target: @Vector(W, u8) = @splat(b);
    return v == target;
}

fn countWholeLineShortSimd(
    comptime pat_len: usize,
    comptime ci: bool,
    comptime strip_cr: bool,
    comptime watch_nul: bool,
    slice: []const u8,
    pat: []const u8,
    saw_nul: *bool,
) u64 {
    const W = memchr.native_width;
    const Vec = @Vector(W, u8);
    const nl_vec: Vec = @splat('\n');
    const cr_vec: Vec = @splat('\r');
    const zero_vec: Vec = @splat(0);

    var total: u64 = 0;
    const n = slice.len;
    if (n < pat_len) {
        if (comptime watch_nul) {
            if (memchr.find(W, slice, 0, 0) != null) saw_nul.* = true;
        }
        return 0;
    }

    // Check line 0 starting at offset 0.
    if (eqlPatSlice(slice[0..pat_len], pat, ci)) {
        if (pat_len == n or slice[pat_len] == '\n') {
            total += 1;
        } else if (comptime strip_cr) {
            if (slice[pat_len] == '\r' and (pat_len + 1 == n or slice[pat_len + 1] == '\n')) {
                total += 1;
            }
        }
    }

    // Interior lines: preceded by slice[i] == '\n', followed by '\n' (or '\r\n' when strip_cr).
    const need_extra: usize = if (comptime strip_cr) pat_len + 3 else pat_len + 2;
    var i: usize = 0;
    var nul_acc: Vec = @splat(0);

    if (n >= W + need_extra - 1) {
        const simd_limit = n - (W + need_extra - 1);
        while (i <= simd_limit) {
            var acc: Vec = @splat(0);
            var iters: usize = 0;
            while (iters < 255 and i <= simd_limit) : ({
                iters += 1;
                i += W;
            }) {
                const v0: Vec = slice[i..][0..W].*;
                if (comptime watch_nul) {
                    nul_acc |= @as(Vec, @intFromBool(v0 == zero_vec));
                }
                var m = (v0 == nl_vec);
                inline for (0..pat_len) |k| {
                    const vk: Vec = slice[i + 1 + k ..][0..W].*;
                    m = m & vecEqPatByte(W, vk, pat[k], ci);
                }
                const vend: Vec = slice[i + 1 + pat_len ..][0..W].*;
                if (comptime strip_cr) {
                    const vend1: Vec = slice[i + 2 + pat_len ..][0..W].*;
                    const end_ok = (vend == nl_vec) | ((vend == cr_vec) & (vend1 == nl_vec));
                    m = m & end_ok;
                } else {
                    m = m & (vend == nl_vec);
                }
                acc += @as(Vec, @intFromBool(m));
            }
            if (comptime watch_nul) {
                if (@reduce(.Or, nul_acc) != 0) {
                    saw_nul.* = true;
                    return 0;
                }
            }
            total += @reduce(.Add, @as(@Vector(W, u32), acc));
        }
    }

    if (comptime watch_nul) {
        if (memchr.find(W, slice, i, 0) != null) {
            saw_nul.* = true;
            return 0;
        }
    }

    // Scalar tail for remaining interior complete lines.
    while (i + pat_len + 1 < n) : (i += 1) {
        if (slice[i] == '\n' and eqlPatSlice(slice[i + 1 .. i + 1 + pat_len], pat, ci)) {
            const after = i + 1 + pat_len;
            if (slice[after] == '\n') {
                total += 1;
            } else if (comptime strip_cr) {
                if (slice[after] == '\r' and after + 1 < n and slice[after + 1] == '\n') {
                    total += 1;
                }
            }
        }
    }

    // Check final line without trailing '\n' (strictly after at least one '\n').
    if (n > pat_len and slice[n - 1] != '\n') {
        if (slice[n - 1 - pat_len] == '\n' and eqlPatSlice(slice[n - pat_len .. n], pat, ci)) {
            total += 1;
        } else if (comptime strip_cr) {
            if (n > pat_len + 1 and slice[n - 1] == '\r' and slice[n - 2 - pat_len] == '\n' and eqlPatSlice(slice[n - 1 - pat_len .. n - 1], pat, ci)) {
                total += 1;
            }
        }
    }

    return total;
}

fn dispatchWholeLineShortSimd(
    comptime watch_nul: bool,
    slice: []const u8,
    pat: []const u8,
    ci: bool,
    strip_cr: bool,
    saw_nul: *bool,
) u64 {
    switch (pat.len) {
        1 => {
            if (ci) {
                return if (strip_cr)
                    countWholeLineShortSimd(1, true, true, watch_nul, slice, pat, saw_nul)
                else
                    countWholeLineShortSimd(1, true, false, watch_nul, slice, pat, saw_nul);
            } else {
                return if (strip_cr)
                    countWholeLineShortSimd(1, false, true, watch_nul, slice, pat, saw_nul)
                else
                    countWholeLineShortSimd(1, false, false, watch_nul, slice, pat, saw_nul);
            }
        },
        2 => {
            if (ci) {
                return if (strip_cr)
                    countWholeLineShortSimd(2, true, true, watch_nul, slice, pat, saw_nul)
                else
                    countWholeLineShortSimd(2, true, false, watch_nul, slice, pat, saw_nul);
            } else {
                return if (strip_cr)
                    countWholeLineShortSimd(2, false, true, watch_nul, slice, pat, saw_nul)
                else
                    countWholeLineShortSimd(2, false, false, watch_nul, slice, pat, saw_nul);
            }
        },
        3 => {
            if (ci) {
                return if (strip_cr)
                    countWholeLineShortSimd(3, true, true, watch_nul, slice, pat, saw_nul)
                else
                    countWholeLineShortSimd(3, true, false, watch_nul, slice, pat, saw_nul);
            } else {
                return if (strip_cr)
                    countWholeLineShortSimd(3, false, true, watch_nul, slice, pat, saw_nul)
                else
                    countWholeLineShortSimd(3, false, false, watch_nul, slice, pat, saw_nul);
            }
        },
        4 => {
            if (ci) {
                return if (strip_cr)
                    countWholeLineShortSimd(4, true, true, watch_nul, slice, pat, saw_nul)
                else
                    countWholeLineShortSimd(4, true, false, watch_nul, slice, pat, saw_nul);
            } else {
                return if (strip_cr)
                    countWholeLineShortSimd(4, false, true, watch_nul, slice, pat, saw_nul)
                else
                    countWholeLineShortSimd(4, false, false, watch_nul, slice, pat, saw_nul);
            }
        },
        else => unreachable,
    }
}

pub fn scanWholeLineFinderFast(
    comptime S: type,
    comptime watch_nul: bool,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    if (comptime !isFinderFastEligibleType(S, @TypeOf(matcher))) unreachable;
    const is_count = comptime isCountSinkType(S);
    if (comptime is_count) {
        return scanWholeLineFinderFastLoop(S, watch_nul, true, false, sink, matcher, buf, state, config);
    }
    if (state.line_number != null) {
        return scanWholeLineFinderFastLoop(S, watch_nul, false, true, sink, matcher, buf, state, config);
    }
    return scanWholeLineFinderFastLoop(S, watch_nul, false, false, sink, matcher, buf, state, config);
}

fn scanWholeLineFinderFastLoop(
    comptime S: type,
    comptime watch_nul: bool,
    comptime is_count: bool,
    comptime track_ln: bool,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    const start_pos = state.pos;
    if (start_pos >= buf.len) {
        if (config.stop != null or config.cancel != null or state.deadline_armed) {
            if (state_mod.flagIsSet(config)) {
                state.stopped = true;
                return false;
            }
            if (stopInMatch(state, config)) return false;
        }
        return !state.stopped;
    }

    const has_abort = config.stop != null or config.cancel != null or state.deadline_armed;
    const pat = matcher.pattern;

    // Tier 1: Branchless SIMD whole-line counter for short patterns (1..4 bytes) in count-only mode.
    if (comptime is_count) {
        if (pat.len >= 1 and pat.len <= 4 and state.line_number == null and (start_pos == 0 or buf[start_pos - 1] == '\n')) {
            if (!has_abort) {
                var saw_nul = false;
                const hits = dispatchWholeLineShortSimd(watch_nul, buf[start_pos..], pat, matcher.ignore_case, config.strip_cr, &saw_nul);
                if (comptime watch_nul) {
                    if (saw_nul) {
                        @branchHint(.cold);
                        const nul_idx = memchr.find(memchr.native_width, buf, start_pos, 0).?;
                        const safe_end = boundedLineStart(buf, start_pos, nul_idx, config);
                        var unused_nul = false;
                        const safe_hits = if (safe_end > start_pos)
                            dispatchWholeLineShortSimd(false, buf[start_pos..safe_end], pat, matcher.ignore_case, config.strip_cr, &unused_nul)
                        else
                            0;
                        return handleFinderFastNul(S, true, false, sink, buf, start_pos, nul_idx, nul_idx, safe_hits, safe_end, 0, 0, state, config);
                    }
                }
                if (hits > 0) {
                    state.matched_lines += hits;
                    state.matches += hits;
                    state.limit_count += hits;
                    state.results_out += hits;
                    state.has_sunk = true;
                    state.last_line_visited = buf.len;
                    state.last_abs_end = state.abs_base + @as(u64, buf.len);
                    state.remembered_until = @max(state.remembered_until, buf.len);
                }
                state.pos = buf.len;
                return !state.stopped;
            }
        }
    }

    // Tier 2: Direct Finder whole-line scan with O(1) boundary checks (zero lineStart / matchWholeLine overhead).
    var pos = start_pos;
    var matched_delta: u64 = 0;
    var last_matched_end: usize = start_pos;
    var aborted = false;
    var ln: u64 = if (comptime track_ln) state.line_number.? else 0;
    var counted_pos: usize = if (comptime track_ln) state.last_line_counted else 0;

    while (pos < buf.len) {
        if (has_abort) {
            if (state_mod.flagIsSet(config)) {
                state.stopped = true;
                aborted = true;
                break;
            }
            if (stopInMatch(state, config)) {
                aborted = true;
                break;
            }
        }

        const hit: matcher_mod.Match = if (comptime watch_nul) blk: {
            var nul_pos: ?usize = null;
            if (matcher.findWatched(buf, pos, &nul_pos)) |m| {
                break :blk m;
            }
            if (nul_pos) |z| {
                @branchHint(.cold);
                return handleFinderFastNul(S, is_count, track_ln, sink, buf, pos, z, z, matched_delta, last_matched_end, ln, counted_pos, state, config);
            }
            break;
        } else blk: {
            break :blk matcher.find(buf, pos, .earliest) orelse break;
        };

        if (hit.start < pos or hit.start >= buf.len) break;

        const left_ok = (hit.start == 0 or buf[hit.start - 1] == '\n');
        var right_ok = false;
        var next_pos: usize = hit.end;
        if (hit.end == buf.len) {
            right_ok = true;
            next_pos = buf.len;
        } else if (buf[hit.end] == '\n') {
            right_ok = true;
            next_pos = hit.end + 1;
        } else if (config.strip_cr and buf[hit.end] == '\r') {
            if (hit.end + 1 == buf.len) {
                right_ok = true;
                next_pos = buf.len;
            } else if (buf[hit.end + 1] == '\n') {
                right_ok = true;
                next_pos = hit.end + 2;
            }
        }

        if (!(left_ok and right_ok)) {
            const line_end: usize = if (comptime watch_nul) blk: {
                const tail = memchr.findSepOrNul(memchr.native_width, buf, hit.end, '\n');
                if (tail.is_nul) {
                    @branchHint(.cold);
                    const z = tail.pos orelse hit.end;
                    return handleFinderFastNul(S, is_count, track_ln, sink, buf, pos, hit.start, z, matched_delta, last_matched_end, ln, counted_pos, state, config);
                }
                break :blk if (tail.pos) |p| p + 1 else buf.len;
            } else blk: {
                break :blk if (memchr.find(memchr.native_width, buf, hit.end, '\n')) |p| p + 1 else buf.len;
            };
            pos = line_end;
            continue;
        }

        if (comptime is_count) {
            matched_delta += 1;
            last_matched_end = next_pos;
            pos = next_pos;
        } else {
            const ls = hit.start;
            const ce = hit.end;
            if (config.max_line_len > 0 and ce - ls > config.max_line_len) {
                @branchHint(.unlikely);
                if (matched_delta > 0) {
                    state.matched_lines += matched_delta;
                    state.matches += matched_delta;
                    state.limit_count += matched_delta;
                    state.results_out += matched_delta;
                    state.has_sunk = true;
                    state.last_line_visited = last_matched_end;
                    state.last_abs_end = state.abs_base + @as(u64, last_matched_end);
                    state.remembered_until = @max(state.remembered_until, last_matched_end);
                    matched_delta = 0;
                }
                if (comptime track_ln) {
                    state.line_number = ln;
                    state.last_line_counted = counted_pos;
                }
                state.limit_count += 1;
                state.pos = next_pos;
                const known = BufMatch{ .start = ls, .end = ce, .pattern_id = hit.pattern_id };
                const keep = try sinkMatched(S, sink, matcher, buf, .{ .start = ls, .end = next_pos }, known, state, config);
                if (comptime track_ln) {
                    ln = state.line_number orelse 0;
                    counted_pos = state.last_line_counted;
                }
                if (!keep) return false;
                if (state.pending_skip_to != null) {
                    if (!applyInBufferSkip(buf, buf.len, state, config)) return false;
                    pos = state.pos;
                    if (comptime track_ln) {
                        ln = state.line_number orelse 0;
                        counted_pos = state.last_line_counted;
                    }
                    continue;
                }
                pos = next_pos;
                continue;
            }

            if (comptime track_ln) {
                if (ls > counted_pos) {
                    ln += memchr.count(memchr.native_width, buf, counted_pos, ls, '\n');
                }
                counted_pos = ls;
            }

            const bytes = buf[ls..ce];
            const line_abs = state.abs_base + @as(u64, ls);
            const fast_line = cfg_mod.Line{
                .bytes = bytes,
                .text = bytes,
                .raw = bytes,
                .replaced = null,
                .offset = line_abs,
                .raw_offset = line_abs,
                .number = if (comptime track_ln) ln else null,
                .match = .{
                    .start = 0,
                    .end = ce - ls,
                    .pattern_id = hit.pattern_id,
                },
                .matches = &.{},
                .column = null,
                .u16_column = null,
                .binary_status = state.binary_status,
                .truncated = false,
                .line_len = ce - ls,
                .window_start = 0,
            };
            const action = state_mod.callSinkAction(S, "matched", sink, .{fast_line});
            matched_delta += 1;
            last_matched_end = next_pos;
            if (comptime track_ln) {
                if (next_pos > ls and buf[next_pos - 1] == '\n') ln += 1;
                counted_pos = next_pos;
            }
            if (action != .cont) {
                @branchHint(.unlikely);
                const line_end_abs = state.abs_base + @as(u64, next_pos);
                state.matched_lines += matched_delta;
                state.matches += matched_delta;
                state.limit_count += matched_delta;
                state.results_out += matched_delta;
                state.has_sunk = true;
                state.last_line_visited = next_pos;
                state.last_abs_end = line_end_abs;
                state.remembered_until = @max(state.remembered_until, next_pos);
                state.pos = next_pos;
                matched_delta = 0;
                if (comptime track_ln) {
                    state.line_number = ln;
                    state.last_line_counted = counted_pos;
                }
                switch (action) {
                    .cont => unreachable,
                    .skip_to => |target| {
                        if (target > line_end_abs) {
                            state.after_left = 0;
                            state.ring.clear();
                            state.pending_skip_to = target;
                            if (!applyInBufferSkip(buf, buf.len, state, config)) return false;
                            pos = state.pos;
                            if (comptime track_ln) {
                                ln = state.line_number orelse 0;
                                counted_pos = state.last_line_counted;
                            }
                            continue;
                        }
                    },
                    .pause => {
                        state.paused = true;
                        state.resume_at = line_end_abs;
                        state.resume_line = if (comptime track_ln) ln else 0;
                        state.stopped = true;
                        return false;
                    },
                    .stop => {
                        state.stopped = true;
                        return false;
                    },
                }
            }
            pos = next_pos;
        }
    }

    if (matched_delta > 0) {
        state.matched_lines += matched_delta;
        state.matches += matched_delta;
        state.limit_count += matched_delta;
        state.results_out += matched_delta;
        state.has_sunk = true;
        state.last_line_visited = last_matched_end;
        state.last_abs_end = state.abs_base + @as(u64, last_matched_end);
        state.remembered_until = @max(state.remembered_until, last_matched_end);
        if (comptime is_count) {
            if (state.line_number != null) state_mod.countLines(buf, last_matched_end, state, config);
        }
    }
    if (comptime track_ln) {
        state.line_number = ln;
        state.last_line_counted = counted_pos;
    }
    const scan_end = if (aborted) pos else buf.len;
    state.pos = scan_end;
    if (!aborted and has_abort) {
        if (state_mod.flagIsSet(config) or stopInMatch(state, config)) {
            state.stopped = true;
        }
    }
    return !state.stopped;
}

pub fn canUseFinderFast(
    comptime S: type,
    matcher: anytype,
    state: *const State,
    config: SearchConfig,
) bool {
    if (comptime !isFinderFastEligibleType(S, @TypeOf(matcher))) return false;
    return matcher.pattern.len > 0 and
        !state.is_pure_empty and
        !state.long_active and
        !effectiveMultiline(matcher, config) and
        !config.invert and
        !config.whole_word and
        !config.whole_line and
        !config.null_data and
        beforeCount(config) == 0 and
        afterCount(config) == 0 and
        state.after_left == 0 and
        config.contains.len == 0 and
        config.excludes.len == 0 and
        config.contains_regexes.len == 0 and
        config.excludes_regexes.len == 0 and
        config.line_filter == null and
        config.replacement == null and
        config.max_count == null and
        config.max_results == null and
        !config.exists and
        !config.files_without_match and
        !config.passthru and
        !config.stop_on_nonmatch and
        config.max_output_bytes == null and
        config.max_queued_event_bytes == null and
        config.resume_from == 0 and
        config.binary != .report and
        (config.progress_interval == null or config.progress_interval.? == 0) and
        std.mem.findScalar(u8, matcher.pattern, 0) == null;
}

inline fn boundedLineStart(buf: []const u8, pos: usize, at: usize, config: SearchConfig) usize {
    if (at > pos) {
        if (memchr.findLast(memchr.native_width, buf, pos, at, '\n')) |nl| return nl + 1;
    }
    if (pos == 0 or buf[pos - 1] == '\n') return pos;
    return lineStart(buf, pos, config);
}

noinline fn handleFinderFastNul(
    comptime S: type,
    comptime is_count: bool,
    comptime track_ln: bool,
    sink: *S,
    buf: []const u8,
    pos: usize,
    scan_at: usize,
    nul_idx: usize,
    matched_delta: u64,
    last_matched_end: usize,
    ln: u64,
    counted_pos: usize,
    state: *State,
    config: SearchConfig,
) bool {
    @branchHint(.cold);
    const safe_end = boundedLineStart(buf, pos, scan_at, config);
    if (matched_delta > 0) {
        state.matched_lines += matched_delta;
        state.matches += matched_delta;
        state.limit_count += matched_delta;
        state.results_out += matched_delta;
        state.has_sunk = true;
        state.last_abs_end = state.abs_base + @as(u64, last_matched_end);
        state.remembered_until = @max(state.remembered_until, last_matched_end);
        if (comptime is_count) {
            if (state.line_number != null) state_mod.countLines(buf, last_matched_end, state, config);
        }
    }
    if (comptime track_ln) {
        state.line_number = ln;
        state.last_line_counted = counted_pos;
    }
    state.pos = safe_end;
    state.last_line_visited = @max(state.last_line_visited, safe_end);
    noteBinary(state, config, state.abs_base + @as(u64, nul_idx));
    _ = callOpt(S, "binary", sink, .{state.nul_offset.?});
    state.stopped = true;
    return false;
}

pub fn scanFinderFast(
    comptime S: type,
    comptime watch_nul: bool,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    if (comptime !isFinderFastEligibleType(S, @TypeOf(matcher))) unreachable;
    const is_count = comptime isCountSinkType(S);
    if (comptime is_count) {
        return scanFinderFastLoop(S, watch_nul, true, false, sink, matcher, buf, state, config);
    }
    if (state.line_number != null) {
        return scanFinderFastLoop(S, watch_nul, false, true, sink, matcher, buf, state, config);
    }
    return scanFinderFastLoop(S, watch_nul, false, false, sink, matcher, buf, state, config);
}

fn scanFinderFastLoop(
    comptime S: type,
    comptime watch_nul: bool,
    comptime is_count: bool,
    comptime track_ln: bool,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    const start_pos = state.pos;
    if (start_pos >= buf.len) {
        if (config.stop != null or config.cancel != null or state.deadline_armed) {
            if (state_mod.flagIsSet(config)) {
                state.stopped = true;
                return false;
            }
            if (stopInMatch(state, config)) return false;
        }
        return !state.stopped;
    }

    const has_abort = config.stop != null or config.cancel != null or state.deadline_armed;
    var pos = start_pos;
    var matched_delta: u64 = 0;
    var last_matched_end: usize = start_pos;
    var aborted = false;
    var ln: u64 = if (comptime track_ln) state.line_number.? else 0;
    var counted_pos: usize = if (comptime track_ln) state.last_line_counted else 0;
    var use_cached = !watch_nul;

    while (pos < buf.len) {
        if (has_abort) {
            if (state_mod.flagIsSet(config)) {
                state.stopped = true;
                aborted = true;
                break;
            }
            if (stopInMatch(state, config)) {
                aborted = true;
                break;
            }
        }

        const hit: matcher_mod.Match = if (comptime watch_nul) blk: {
            var nul_pos: ?usize = null;
            if (matcher.findWatched(buf, pos, &nul_pos)) |m| {
                break :blk m;
            }
            if (nul_pos) |z| {
                @branchHint(.cold);
                return handleFinderFastNul(S, is_count, track_ln, sink, buf, pos, z, z, matched_delta, last_matched_end, ln, counted_pos, state, config);
            }
            break;
        } else blk: {
            if (use_cached) {
                use_cached = false;
                if (state.getCachedMatch(buf, pos)) |cached| {
                    break :blk cached orelse break;
                }
            }
            break :blk matcher.find(buf, pos, .earliest) orelse break;
        };

        if (hit.start < pos or hit.start >= buf.len) break;

        const line_end: usize = if (comptime watch_nul) blk: {
            const tail = memchr.findSepOrNul(memchr.native_width, buf, hit.end, '\n');
            if (tail.is_nul) {
                @branchHint(.cold);
                const z = tail.pos orelse hit.end;
                return handleFinderFastNul(S, is_count, track_ln, sink, buf, pos, hit.start, z, matched_delta, last_matched_end, ln, counted_pos, state, config);
            }
            break :blk if (tail.pos) |p| p + 1 else buf.len;
        } else blk: {
            break :blk if (memchr.find(memchr.native_width, buf, hit.end, '\n')) |p| p + 1 else buf.len;
        };

        if (comptime is_count) {
            matched_delta += 1;
            last_matched_end = line_end;
            pos = line_end;
        } else {
            const ls = boundedLineStart(buf, pos, hit.start, config);
            var ce = line_end;
            if (ce > ls and buf[ce - 1] == '\n') ce -= 1;
            if (config.strip_cr and ce > ls and buf[ce - 1] == '\r') ce -= 1;

            if (config.max_line_len > 0 and ce - ls > config.max_line_len) {
                @branchHint(.unlikely);
                if (matched_delta > 0) {
                    state.matched_lines += matched_delta;
                    state.matches += matched_delta;
                    state.limit_count += matched_delta;
                    state.results_out += matched_delta;
                    state.has_sunk = true;
                    state.last_line_visited = last_matched_end;
                    state.last_abs_end = state.abs_base + @as(u64, last_matched_end);
                    state.remembered_until = @max(state.remembered_until, last_matched_end);
                    matched_delta = 0;
                }
                if (comptime track_ln) {
                    state.line_number = ln;
                    state.last_line_counted = counted_pos;
                }
                state.limit_count += 1;
                state.pos = line_end;
                const known = BufMatch{ .start = hit.start, .end = hit.end, .pattern_id = hit.pattern_id };
                const keep = try sinkMatched(S, sink, matcher, buf, .{ .start = ls, .end = line_end }, known, state, config);
                if (comptime track_ln) {
                    ln = state.line_number orelse 0;
                    counted_pos = state.last_line_counted;
                }
                if (!keep) return false;
                if (state.pending_skip_to != null) {
                    if (!applyInBufferSkip(buf, buf.len, state, config)) return false;
                    pos = state.pos;
                    if (comptime track_ln) {
                        ln = state.line_number orelse 0;
                        counted_pos = state.last_line_counted;
                    }
                    continue;
                }
                pos = line_end;
                continue;
            }

            if (comptime track_ln) {
                if (ls > counted_pos) {
                    ln += memchr.count(memchr.native_width, buf, counted_pos, ls, '\n');
                }
                counted_pos = ls;
            }

            const bytes = buf[ls..ce];
            const line_abs = state.abs_base + @as(u64, ls);
            const ms = @min(hit.start, ce);
            const me = @max(ms, @min(hit.end, ce));
            const fast_line = cfg_mod.Line{
                .bytes = bytes,
                .text = bytes,
                .raw = bytes,
                .replaced = null,
                .offset = line_abs,
                .raw_offset = line_abs,
                .number = if (comptime track_ln) ln else null,
                .match = .{
                    .start = ms - ls,
                    .end = me - ls,
                    .pattern_id = hit.pattern_id,
                },
                .matches = &.{},
                .column = null,
                .u16_column = null,
                .binary_status = state.binary_status,
                .truncated = false,
                .line_len = ce - ls,
                .window_start = 0,
            };
            const action = state_mod.callSinkAction(S, "matched", sink, .{fast_line});
            matched_delta += 1;
            last_matched_end = line_end;
            if (comptime track_ln) {
                if (line_end > ls and buf[line_end - 1] == '\n') ln += 1;
                counted_pos = line_end;
            }
            if (action != .cont) {
                @branchHint(.unlikely);
                const line_end_abs = state.abs_base + @as(u64, line_end);
                state.matched_lines += matched_delta;
                state.matches += matched_delta;
                state.limit_count += matched_delta;
                state.results_out += matched_delta;
                state.has_sunk = true;
                state.last_line_visited = line_end;
                state.last_abs_end = line_end_abs;
                state.remembered_until = @max(state.remembered_until, line_end);
                state.pos = line_end;
                matched_delta = 0;
                if (comptime track_ln) {
                    state.line_number = ln;
                    state.last_line_counted = counted_pos;
                }
                switch (action) {
                    .cont => unreachable,
                    .skip_to => |target| {
                        if (target > line_end_abs) {
                            state.after_left = 0;
                            state.ring.clear();
                            state.pending_skip_to = target;
                            if (!applyInBufferSkip(buf, buf.len, state, config)) return false;
                            pos = state.pos;
                            if (comptime track_ln) {
                                ln = state.line_number orelse 0;
                                counted_pos = state.last_line_counted;
                            }
                            continue;
                        }
                    },
                    .pause => {
                        state.paused = true;
                        state.resume_at = line_end_abs;
                        state.resume_line = if (comptime track_ln) ln else 0;
                        state.stopped = true;
                        return false;
                    },
                    .stop => {
                        state.stopped = true;
                        return false;
                    },
                }
            }
            pos = line_end;
        }
    }

    if (matched_delta > 0) {
        state.matched_lines += matched_delta;
        state.matches += matched_delta;
        state.limit_count += matched_delta;
        state.results_out += matched_delta;
        state.has_sunk = true;
        state.last_line_visited = last_matched_end;
        state.last_abs_end = state.abs_base + @as(u64, last_matched_end);
        state.remembered_until = @max(state.remembered_until, last_matched_end);
        if (comptime is_count) {
            if (state.line_number != null) state_mod.countLines(buf, last_matched_end, state, config);
        }
    }
    if (comptime track_ln) {
        state.line_number = ln;
        state.last_line_counted = counted_pos;
    }
    const scan_end = if (aborted) pos else buf.len;
    state.pos = scan_end;
    if (!aborted and has_abort) {
        if (state_mod.flagIsSet(config) or stopInMatch(state, config)) {
            state.stopped = true;
        }
    }
    return !state.stopped;
}

pub fn matchBufferWithLimit(
    comptime S: type,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    limit: usize,
    can_hold_zero: bool,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    const need_ls = needLineStart(S, state, config);
    const allow_find_end = canUseFindEnd(S, matcher, config, need_ls);
    var effective_limit = @min(limit, buf.len);
    if (comptime @hasDecl(S, "matchedSpan") and @hasDecl(S, "canStreamSpans")) {
        if (canUseStreamSpans(S, sink, matcher, state, config, limit, buf.len)) {
            if (state.stopped) return false;
            if (state_mod.flagIsSet(config)) {
                state.stopped = true;
                return false;
            }
            if (stopInMatch(state, config)) return false;
            if (state.pending_skip_to != null) {
                if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
            }
            return streamSpans(S, sink, matcher, buf, effective_limit, state, config);
        }
    }
    if (comptime isFinderFastEligibleType(S, @TypeOf(matcher))) {
        if (limit >= buf.len and canUseFinderFast(S, matcher, state, config)) {
            if (state.stopped) return false;
            if (state_mod.flagIsSet(config)) {
                state.stopped = true;
                return false;
            }
            if (stopInMatch(state, config)) return false;
            if (state.pending_skip_to != null) {
                if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
            }
            return scanFinderFast(S, false, sink, matcher, buf, state, config);
        }
        if (limit >= buf.len and canUseWholeLineFinderFast(S, matcher, state, config)) {
            if (state.stopped) return false;
            if (state_mod.flagIsSet(config)) {
                state.stopped = true;
                return false;
            }
            if (stopInMatch(state, config)) return false;
            if (state.pending_skip_to != null) {
                if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
            }
            return scanWholeLineFinderFast(S, false, sink, matcher, buf, state, config);
        }
    }
    if (comptime isRegexEndAnchoredEligibleType(S, @TypeOf(matcher))) {
        if (limit >= buf.len) {
            if (detectRegexEndAnchoredPlan(S, matcher, state, config)) |plan| {
                if (state.stopped) return false;
                if (state_mod.flagIsSet(config)) {
                    state.stopped = true;
                    return false;
                }
                if (stopInMatch(state, config)) return false;
                if (state.pending_skip_to != null) {
                    if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
                }
                return scanRegexEndAnchoredFast(S, false, sink, matcher, plan, buf, state, config);
            }
        }
    }
    if (config.invert and canBulkInvertCount(S, matcher, state, config, limit, buf.len)) {
        if (state.stopped) return false;
        if (state_mod.flagIsSet(config)) {
            state.stopped = true;
            return false;
        }
        if (stopInMatch(state, config)) return false;
        if (state.pending_skip_to != null) {
            if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
        }
        return bulkInvertCount(matcher, buf, effective_limit, state, config);
    }
    while (state.pos < effective_limit) {
        if (state.stopped) return false;
        if (state_mod.flagIsSet(config)) {
            state.stopped = true;
            return false;
        }
        if (stopInMatch(state, config)) return false;
        if (!maybeProgress(S, sink, state, config)) return false;
        if (state.pending_skip_to != null) {
            if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
            continue;
        }
        if (config.invert) {
            if (!try matchInvert(S, sink, matcher, buf, &effective_limit, can_hold_zero, state, config)) {
                if (state.pending_skip_to != null) return false;
                break;
            }
            if (state.pending_skip_to != null) {
                if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
                continue;
            }
        } else if (try findLineLimitInternal(matcher, buf, state, effective_limit, config, need_ls, allow_find_end)) |line| {
            if (effective_limit < buf.len and line.end > effective_limit and (line.start > 0 or can_hold_zero)) {
                effective_limit = line.start;
                break;
            }
            if (state.abs_base + @as(u64, line.start) < config.resume_from) {
                state.pos = line.end;
                continue;
            }
            if (config.stop_on_nonmatch and state.matched_lines > 0 and line.start > state.pos) {
                state.pos = lineEnd(buf, state.pos, config);
                state.stopped = true;
                state.need_close = true;
                return false;
            }
            if (config.files_without_match) {
                state.limit_count += 1;
                state.matched_lines += 1;
                state.matches += 1;
                state.results_out += 1;
                state.pos = line.end;
                state.stopped = true;
                state.need_close = true;
                return false;
            }
            if (config.passthru) {
                if (!try passthruTo(S, sink, matcher, buf, line.start, state, config)) {
                    if (state.pending_skip_to != null) {
                        state.pos = state.last_line_visited;
                        if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
                        continue;
                    }
                    return false;
                }
            } else if (beforeCount(config) > 0 or afterCount(config) > 0) {
                if (!try afterContext(S, sink, matcher, buf, line.start, state, config)) {
                    if (state.pending_skip_to != null) {
                        state.pos = state.last_line_visited;
                        if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
                        continue;
                    }
                    return false;
                }
                if (!try beforeContext(S, sink, matcher, buf, line.start, state, config)) {
                    if (state.pending_skip_to != null) {
                        state.pos = @intCast(@min(@as(u64, buf.len), state.last_abs_end -| state.abs_base));
                        if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
                        continue;
                    }
                    return false;
                }
            }
            state.limit_count += 1;
            state.pos = line.end;
            const known = BufMatch{
                .start = line.mstart,
                .end = line.mend,
                .pattern_id = line.mpid,
                .single_match = line.single_match,
                .match_count = line.match_count,
            };
            if (!try sinkMatched(S, sink, matcher, buf, line.range(), known, state, config)) return false;
            if (state.pending_skip_to != null) {
                if (!applyInBufferSkip(buf, effective_limit, state, config)) return false;
                continue;
            }
        } else {
            if (config.stop_on_nonmatch and state.matched_lines > 0) {
                state.pos = lineEnd(buf, state.pos, config);
                state.stopped = true;
                state.need_close = true;
                return false;
            }
            break;
        }
    }
    if (state.stopped) return false;
    if (!maybeProgress(S, sink, state, config)) return false;
    if (state.pending_skip_to != null) {
        _ = applyInBufferSkip(buf, effective_limit, state, config);
        if (state.pending_skip_to != null) return false;
    }
    const end_pos = if (state.exceeded(config)) buf.len else @max(effective_limit, state.pos);
    if (config.passthru and !state.exceeded(config)) {
        if (!try passthruTo(S, sink, matcher, buf, end_pos, state, config)) {
            if (state.pending_skip_to != null) {
                state.pos = state.last_line_visited;
                _ = applyInBufferSkip(buf, end_pos, state, config);
            }
            return false;
        }
    } else {
        if (!try afterContext(S, sink, matcher, buf, end_pos, state, config)) {
            if (state.pending_skip_to != null) {
                state.pos = state.last_line_visited;
                _ = applyInBufferSkip(buf, end_pos, state, config);
            }
            return false;
        }
    }
    // Once the limit is reached, buffered after-context lines have just been emitted; do not read further chunks for subsequent lines.
    if (state.exceeded(config)) return false;
    state.pos = end_pos;
    return !state.stopped;
}

pub const FoundLine = struct {
    start: usize,
    end: usize,
    mstart: usize,
    mend: usize,
    mpid: ?u32 = null,
    single_match: bool = false,
    match_count: u64 = 1,

    pub fn range(self: FoundLine) Range {
        return .{ .start = self.start, .end = self.end };
    }
};

inline fn matcherCannotStartOnLineBreak(matcher: anytype, config: SearchConfig) bool {
    if (config.null_data) return false;
    const T = state_mod.MatcherType(@TypeOf(matcher));
    if (@hasField(T, "req_is_prefix") and @hasField(T, "req_literal_bytes")) {
        if (matcher.req_is_prefix and matcher.req_literal_bytes.len > 0) {
            const b0 = matcher.req_literal_bytes[0];
            return b0 != '\n' and b0 != '\r';
        }
    }
    if (@hasField(T, "pattern")) {
        if (matcher.pattern.len > 0) {
            const b0 = matcher.pattern[0];
            return b0 != '\n' and b0 != '\r';
        }
    }
    return false;
}

pub inline fn bridgingProbeLimit(matcher: anytype, buf: []const u8, end: usize, config: SearchConfig) usize {
    if (end >= buf.len) return buf.len;
    if (!config.null_data) {
        if (state_mod.effectiveMaxNewlines(matcher, config)) |max_nl| {
            if (max_nl <= 8) {
                var pe = end;
                var rem: u32 = max_nl;
                while (rem > 0 and pe < buf.len) : (rem -= 1) {
                    pe = lineEnd(buf, pe, config);
                }
                return pe;
            }
        }
    }
    const ml_win = effectiveMultilineWindow(matcher, config);
    if (ml_win > 0) {
        const T = state_mod.MatcherType(@TypeOf(matcher));
        const m_win: usize = if (@hasDecl(T, "multilineWindow")) matcher.multilineWindow() else ml_win;
        return @min(buf.len, end +| @max(ml_win, m_win) +| 1);
    }
    return buf.len;
}

pub fn matchLineEnd(buf: []const u8, start: usize, hit: matcher_mod.Match, config: SearchConfig) usize {
    const sep = cfg_mod.recordSep(config);
    const probe = if (hit.end > hit.start and hit.end <= buf.len and buf[hit.end - 1] == sep)
        hit.end - 1
    else
        @max(hit.end, start);
    return lineEnd(buf, probe, config);
}

pub fn findLineLimitOpts(matcher: anytype, buf: []const u8, state: *State, limit: usize, config: SearchConfig, need_ls: bool) SliceError!?FoundLine {
    const allow_find_end = !need_ls and
        !effectiveMultiline(matcher, config) and
        !config.whole_word and
        !config.whole_line and
        !config.null_data and
        config.line_filter == null and
        config.contains.len == 0 and
        config.excludes.len == 0 and
        config.contains_regexes.len == 0 and
        config.excludes_regexes.len == 0;
    return findLineLimitInternal(matcher, buf, state, limit, config, need_ls, allow_find_end);
}

fn findLineLimitInternal(matcher: anytype, buf: []const u8, state: *State, limit: usize, config: SearchConfig, need_ls: bool, allow_find_end: bool) SliceError!?FoundLine {
    if (state.exceeded(config)) return null;
    const is_ml = effectiveMultiline(matcher, config);
    const max_start = @min(limit, buf.len);
    var pos = state.pos;
    while (pos < max_start) {
        if (allow_find_end) {
            const T = state_mod.MatcherType(@TypeOf(matcher));
            if (comptime @hasDecl(T, "findEnd")) {
                if (state.getCachedMatch(buf, pos) == null) {
                    const end_pos = matcher.findEnd(buf, pos, .earliest) orelse return null;
                    if (end_pos > buf.len or end_pos < pos) return null;
                    const probe = if (end_pos > pos and buf[end_pos - 1] != '\n') end_pos - 1 else end_pos;
                    if (!need_ls and limit >= buf.len) {
                        if (probe >= max_start) return null;
                        const end = lineEnd(buf, probe, config);
                        return .{
                            .start = pos,
                            .end = end,
                            .mstart = probe,
                            .mend = end_pos,
                            .mpid = null,
                            .single_match = false,
                        };
                    }
                    const start = lineStart(buf, probe, config);
                    if (start >= max_start or start == buf.len) return null;
                    const end = lineEnd(buf, probe, config);
                    if (end == start) {
                        pos = @min(buf.len, start + 1);
                        continue;
                    }
                    var mstart = probe;
                    var mend = end_pos;
                    var mpid: ?u32 = null;
                    if (config.max_line_len > 0) {
                        const ce = contentEnd(buf, .{ .start = start, .end = end }, config);
                        if (ce - start > config.max_line_len) {
                            if (matcher.find(buf[0..ce], start, config.match_mode)) |exact_m| {
                                mstart = exact_m.start;
                                mend = exact_m.end;
                                mpid = exact_m.pattern_id;
                            }
                        }
                    }
                    return .{
                        .start = start,
                        .end = end,
                        .mstart = mstart,
                        .mend = mend,
                        .mpid = mpid,
                        .single_match = false,
                    };
                }
            }
        }
        const found = if (config.whole_line)
            matcher.find(buf, pos, config.match_mode)
        else
            nextMatchCached(matcher, buf, pos, state, config);
        const hit = found orelse return null;
        if (hit.start > buf.len or hit.start < pos) return null;
        if (!need_ls and (!is_ml or limit >= buf.len) and hit.start < max_start) {
            var end = matchLineEnd(buf, pos, hit, config);
            var single_match = false;
            var match_count: u64 = 1;
            if (is_ml and !config.whole_line) {
                single_match = true;
                const unconstrained = config.max_count == null and !config.exists and config.max_results == null and !config.files_without_match and !config.stop_on_nonmatch and (limit >= buf.len or state.from_reader);
                const no_lb_start = matcherCannotStartOnLineBreak(matcher, config);
                var cur = hit;
                while (true) {
                    const next_from = if (cur.end == cur.start) cur.end + 1 else cur.end;
                    if (next_from >= end or next_from > buf.len) break;
                    if (no_lb_start and next_from >= contentEnd(buf, .{ .start = cur.start, .end = end }, config)) break;
                    const m2 = if (unconstrained)
                        (nextMatchCached(matcher, buf, next_from, state, config) orelse break)
                    else blk: {
                        const probe_lim = bridgingProbeLimit(matcher, buf, end, config);
                        break :blk nextMatch(matcher, buf[0..probe_lim], next_from, config) orelse break;
                    };
                    if (m2.start >= end) break;
                    single_match = false;
                    match_count += 1;
                    const end2 = matchLineEnd(buf, pos, m2, config);
                    if (end2 > end) end = end2;
                    cur = m2;
                }
            }
            return .{
                .start = pos,
                .end = end,
                .mstart = hit.start,
                .mend = hit.end,
                .mpid = hit.pattern_id,
                .single_match = single_match,
                .match_count = match_count,
            };
        }
        const start = lineStart(buf, hit.start, config);
        if (start >= max_start or start == buf.len) {
            return null;
        }
        var end = matchLineEnd(buf, start, hit, config);
        if (end == start) {
            pos = @min(buf.len, start + 1);
            continue;
        }
        if (config.whole_line and is_ml) {
            const ml_win = effectiveMultilineWindow(matcher, config);
            const win_cap = if (ml_win > 0) @min(buf.len, start +| ml_win +| 2) else buf.len;
            const max_lines: usize = if (!config.null_data)
                (if (state_mod.effectiveMaxNewlines(matcher, config)) |mn| @as(usize, mn) + 1 else std.math.maxInt(usize))
            else
                std.math.maxInt(usize);
            var cand_pos = start;
            var lines_checked: usize = 0;
            var matched_wl: ?FoundLine = null;
            while (cand_pos < win_cap and lines_checked < max_lines) {
                const cand_le = lineEnd(buf, cand_pos, config);
                if (cand_le <= cand_pos) break;
                lines_checked += 1;
                const cand_ce = contentEnd(buf, .{ .start = start, .end = cand_le }, config);
                if (ml_win > 0 and cand_ce - start > ml_win) break;
                if (matchWholeLine(matcher, buf, start, cand_ce, config)) |wl| {
                    if (config.invert or linePassesFilters(buf, start, cand_ce, config)) {
                        const first_sp = cfg_mod.Span{
                            .start = 0,
                            .end = cand_ce - start,
                            .pattern_id = wl.pattern_id,
                        };
                        if (config.invert or linePassesUserFilter(buf, start, cand_ce, cand_le, first_sp, false, state, config)) {
                            matched_wl = .{
                                .start = start,
                                .end = cand_le,
                                .mstart = start,
                                .mend = cand_ce,
                                .mpid = wl.pattern_id,
                            };
                            if (config.match_mode == .earliest) break;
                        }
                    }
                }
                cand_pos = cand_le;
            }
            if (matched_wl) |found_wl| return found_wl;
            pos = lineEnd(buf, start, config);
            continue;
        }
        var single_match = false;
        var match_count: u64 = 1;
        if (is_ml and !config.whole_line) {
            single_match = true;
            const unconstrained = config.max_count == null and !config.exists and config.max_results == null and !config.files_without_match and !config.stop_on_nonmatch and (limit >= buf.len or state.from_reader);
            const no_lb_start = matcherCannotStartOnLineBreak(matcher, config);
            var cur = hit;
            while (true) {
                const next_from = if (cur.end == cur.start) cur.end + 1 else cur.end;
                if (next_from >= end or next_from > buf.len) break;
                if (no_lb_start and next_from >= contentEnd(buf, .{ .start = start, .end = end }, config)) break;
                const m2 = if (unconstrained)
                    (nextMatchCached(matcher, buf, next_from, state, config) orelse break)
                else blk: {
                    const probe_lim = bridgingProbeLimit(matcher, buf, end, config);
                    break :blk nextMatch(matcher, buf[0..probe_lim], next_from, config) orelse break;
                };
                if (m2.start >= end) break;
                single_match = false;
                match_count += 1;
                const end2 = matchLineEnd(buf, start, m2, config);
                if (end2 > end) end = end2;
                cur = m2;
            }
        }
        const content_end = contentEnd(buf, .{ .start = start, .end = end }, config);
        var wl_pid: ?u32 = hit.pattern_id;
        if (config.whole_line) {
            const wl = matchWholeLine(matcher, buf, start, content_end, config) orelse {
                pos = end;
                continue;
            };
            wl_pid = wl.pattern_id;
        }
        if (!config.invert and !linePassesFilters(buf, start, content_end, config)) {
            pos = end;
            continue;
        }
        if (!config.invert and config.line_filter != null) {
            const raw_ms = if (config.whole_line) start else hit.start;
            const raw_me = if (config.whole_line) content_end else hit.end;
            const rel_s = @min(@max(raw_ms, start), content_end) - start;
            const rel_e = @max(rel_s, @min(@max(raw_me, start), content_end) - start);
            const first_sp = cfg_mod.Span{
                .start = rel_s,
                .end = rel_e,
                .pattern_id = if (config.whole_line) wl_pid else hit.pattern_id,
            };
            if (!linePassesUserFilter(buf, start, content_end, end, first_sp, false, state, config)) {
                pos = end;
                continue;
            }
        }
        return .{
            .start = start,
            .end = end,
            .mstart = if (config.whole_line) start else hit.start,
            .mend = if (config.whole_line) content_end else hit.end,
            .mpid = if (config.whole_line) wl_pid else hit.pattern_id,
            .single_match = single_match,
            .match_count = if (config.whole_line) 1 else match_count,
        };
    }
    return null;
}

const WordBoundedCtx = struct {
    pub inline fn allow(_: WordBoundedCtx, haystack: []const u8, start: usize, end: usize) bool {
        return wordBounded(haystack, start, end);
    }
};

const WordBoundedAsciiCtx = struct {
    pub inline fn allow(_: WordBoundedAsciiCtx, haystack: []const u8, start: usize, end: usize) bool {
        return wordBoundedAscii(haystack, start, end);
    }
};

pub inline fn nextMatchCached(matcher: anytype, buf: []const u8, pos: usize, state: *State, config: SearchConfig) ?matcher_mod.Match {
    if (state.getCachedMatch(buf, pos)) |cached| {
        return cached;
    }
    const m = nextMatch(matcher, buf, pos, config);
    state.setCachedMatch(buf, pos, m);
    return m;
}

pub fn nextMatch(matcher: anytype, buf: []const u8, pos: usize, config: SearchConfig) ?matcher_mod.Match {
    const T = state_mod.MatcherType(@TypeOf(matcher));
    if (config.whole_word and @hasDecl(T, "findAllowed")) {
        if (config.whole_word_unicode) {
            if (T == matcher_mod.AnyMatcher) {
                return matcher.findAllowed(buf, pos, config.match_mode, WordBoundedCtx{});
            }
            return matcher.findAllowed(buf, pos, config.match_mode, wordBounded);
        } else {
            if (T == matcher_mod.AnyMatcher) {
                return matcher.findAllowed(buf, pos, config.match_mode, WordBoundedAsciiCtx{});
            }
            return matcher.findAllowed(buf, pos, config.match_mode, wordBoundedAscii);
        }
    }
    if (config.whole_word) {
        var cur = pos;
        while (cur <= buf.len) {
            const m = matcher.find(buf, cur, config.match_mode) orelse return null;
            const ok = if (config.whole_word_unicode)
                wordBounded(buf, m.start, m.end)
            else
                wordBoundedAscii(buf, m.start, m.end);
            if (ok) return m;
            if (m.start >= buf.len) return null;
            cur = m.start + 1;
        }
        return null;
    }
    return matcher.find(buf, pos, config.match_mode);
}

pub fn matchWholeLine(matcher: anytype, buf: []const u8, start: usize, end: usize, config: SearchConfig) ?matcher_mod.Match {
    if (end < start or end > buf.len) return null;
    const T = state_mod.MatcherType(@TypeOf(matcher));
    if (@hasDecl(T, "matchSpan")) {
        const hit = matcher.matchSpan(buf[start..end], config.match_mode) orelse return null;
        return .{ .start = start, .end = end, .pattern_id = hit.pattern_id };
    }
    if (@hasDecl(T, "acceptsSpan")) {
        const FnInfo = @typeInfo(@TypeOf(@field(T, "acceptsSpan"))).@"fn";
        const ok = if (FnInfo.param_types.len == 3)
            matcher.acceptsSpan(buf[start..end], config.match_mode)
        else
            matcher.acceptsSpan(buf, start, end);
        if (!ok) return null;
        if (matcher.find(buf[start..end], 0, config.match_mode)) |m| {
            if (m.start == 0 and m.end == end - start) {
                return .{ .start = start, .end = end, .pattern_id = m.pattern_id };
            }
        }
        return .{ .start = start, .end = end, .pattern_id = null };
    }
    const found = matcher.find(buf[start..end], 0, .leftmost_first) orelse return null;
    if (found.start == 0 and found.end == end - start) {
        return .{ .start = start, .end = end, .pattern_id = found.pattern_id };
    }
    return null;
}

pub inline fn hasFilterUpper(s: []const u8) bool {
    for (s) |c| {
        if (std.ascii.isUpper(c)) return true;
    }
    return unicode_fold.patternHasUnicodeUpper(s);
}

pub inline fn sliceContainsFilter(haystack: []const u8, needle: []const u8, case_insensitive: bool, smart_case: bool) bool {
    if (needle.len == 0) return true;
    const effective_ci = if (smart_case) !hasFilterUpper(needle) else case_insensitive;
    if (effective_ci and unicode_fold.needsUnicodeExpansion(needle)) {
        return unicode_fold.findFolded(haystack, needle, 0) != null;
    }
    if (haystack.len < needle.len) return false;
    const limit = haystack.len - needle.len;
    const head_haystack = haystack[0 .. limit + 1];
    if (effective_ci) {
        const b0_lo = std.ascii.toLower(needle[0]);
        const b0_hi = std.ascii.toUpper(needle[0]);
        if (needle.len == 1) {
            return if (b0_lo == b0_hi)
                std.mem.findScalar(u8, haystack, b0_lo) != null
            else
                memchr.findEither(memchr.native_width, haystack, 0, b0_lo, b0_hi) != null;
        }
        const blast_lo = std.ascii.toLower(needle[needle.len - 1]);
        const mid_needle = needle[1 .. needle.len - 1];
        var pos: usize = 0;
        while (pos <= limit) {
            const at = (if (b0_lo == b0_hi)
                std.mem.findScalarPos(u8, head_haystack, pos, b0_lo)
            else
                memchr.findEither(memchr.native_width, head_haystack, pos, b0_lo, b0_hi)) orelse return false;
            if (std.ascii.toLower(haystack[at + needle.len - 1]) == blast_lo and
                std.ascii.eqlIgnoreCase(haystack[at + 1 .. at + needle.len - 1], mid_needle))
            {
                return true;
            }
            pos = at + 1;
        }
        return false;
    }
    const b0 = needle[0];
    if (needle.len == 1) {
        return std.mem.findScalar(u8, haystack, b0) != null;
    }
    const blast = needle[needle.len - 1];
    const mid_needle = needle[1 .. needle.len - 1];
    var pos: usize = 0;
    while (pos <= limit) {
        const at = std.mem.findScalarPos(u8, head_haystack, pos, b0) orelse return false;
        if (haystack[at + needle.len - 1] == blast and
            std.mem.eql(u8, haystack[at + 1 .. at + needle.len - 1], mid_needle))
        {
            return true;
        }
        pos = at + 1;
    }
    return false;
}

pub fn linePassesFilters(buf: []const u8, start: usize, end: usize, config: SearchConfig) bool {
    if (config.contains.len == 0 and config.excludes.len == 0 and config.contains_regexes.len == 0 and config.excludes_regexes.len == 0) return true;
    if (end < start or end > buf.len) return false;
    const text = buf[start..end];
    for (config.contains) |pat| {
        if (!sliceContainsFilter(text, pat, config.filter_case_insensitive, config.filter_smart_case)) return false;
    }
    for (config.excludes) |pat| {
        if (sliceContainsFilter(text, pat, config.filter_case_insensitive, config.filter_smart_case)) return false;
    }
    for (config.contains_regexes) |*re| {
        if (re.findReadOnly(text, 0, .earliest) == null) return false;
    }
    for (config.excludes_regexes) |*re| {
        if (re.findReadOnly(text, 0, .earliest) != null) return false;
    }
    return true;
}

pub fn linePassesUserFilter(
    buf: []const u8,
    start: usize,
    content_end: usize,
    raw_end: usize,
    first_match: cfg_mod.Span,
    is_inverted: bool,
    state: *const State,
    config: SearchConfig,
) bool {
    const cb = config.line_filter orelse return true;
    if (content_end < start or content_end > buf.len) return false;
    const clamped_raw = @min(@max(raw_end, content_end), buf.len);
    return cb(config.line_filter_ctx, .{
        .bytes = buf[start..content_end],
        .raw_bytes = buf[start..clamped_raw],
        .absolute_offset = state.abs_base + @as(u64, start),
        .first_match = first_sp: {
            break :first_sp first_match;
        },
        .is_inverted = is_inverted,
    });
}

/// Half-boundary check: inspects only the codepoints immediately outside the match, without requiring the match endpoints themselves to be word characters.
pub inline fn wordBounded(haystack: []const u8, start: usize, end: usize) bool {
    if (start > haystack.len or end > haystack.len or start > end) return false;
    if (unicode_fold.isWordBefore(haystack, start)) return false;
    if (unicode_fold.isWordAt(haystack, end)) return false;
    return true;
}

/// ASCII-only half-boundary check (`whole_word_unicode = false` / `--no-unicode`).
pub inline fn wordBoundedAscii(haystack: []const u8, start: usize, end: usize) bool {
    if (start > haystack.len or end > haystack.len or start > end) return false;
    if (start > 0 and unicode_fold.isAsciiWordByte(haystack[start - 1])) return false;
    if (end < haystack.len and unicode_fold.isAsciiWordByte(haystack[end])) return false;
    return true;
}

pub fn matchInvert(
    comptime S: type,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    effective_limit: *usize,
    can_hold_zero: bool,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    var found_nonmatch = false;
    var nonmatch_range: Range = .{ .start = 0, .end = 0 };
    const gap: Range = if (try findLineLimitOpts(matcher, buf, state, effective_limit.*, config, true)) |line| blk: {
        if (effective_limit.* < buf.len and line.end > effective_limit.* and (line.start > 0 or can_hold_zero)) {
            effective_limit.* = line.start;
            const g = Range{ .start = state.pos, .end = line.start };
            state.pos = line.start;
            break :blk g;
        }
        const g = Range{ .start = state.pos, .end = line.start };
        state.pos = line.end;
        found_nonmatch = true;
        nonmatch_range = line.range();
        break :blk g;
    } else blk: {
        const g = Range{ .start = state.pos, .end = effective_limit.* };
        state.pos = effective_limit.*;
        break :blk g;
    };
    if (gap.start < gap.end) {
        if (config.passthru) {
            if (!try passthruTo(S, sink, matcher, buf, gap.start, state, config)) {
                if (state.pending_skip_to != null) {
                    state.pos = state.last_line_visited;
                    return applyInBufferSkip(buf, effective_limit.*, state, config);
                }
                return false;
            }
        } else if (beforeCount(config) > 0 or afterCount(config) > 0) {
            if (!try afterContext(S, sink, matcher, buf, gap.start, state, config)) {
                if (state.pending_skip_to != null) {
                    state.pos = state.last_line_visited;
                    return applyInBufferSkip(buf, effective_limit.*, state, config);
                }
                return false;
            }
            if (!try beforeContext(S, sink, matcher, buf, gap.start, state, config)) {
                if (state.pending_skip_to != null) {
                    state.pos = @intCast(@min(@as(u64, buf.len), state.last_abs_end -| state.abs_base));
                    return applyInBufferSkip(buf, effective_limit.*, state, config);
                }
                return false;
            }
        }
        var cursor = gap.start;
        while (nextLine(buf, cursor, gap.end, config)) |line| {
            cursor = line.end;
            const content_end = contentEnd(buf, line, config);
            if (!linePassesFilters(buf, line.start, content_end, config) or
                !linePassesUserFilter(buf, line.start, content_end, line.end, .{ .start = 0, .end = 0 }, true, state, config))
            {
                if (config.stop_on_nonmatch and state.matched_lines > 0) {
                    state.pos = line.end;
                    state.stopped = true;
                    state.need_close = true;
                    return false;
                }
                if (config.passthru) {
                    if (!try sinkContext(S, sink, matcher, buf, line, .after, state, config)) return false;
                    if (state.pending_skip_to != null) {
                        state.pos = cursor;
                        return applyInBufferSkip(buf, effective_limit.*, state, config);
                    }
                }
                continue;
            }
            state.limit_count += 1;
            if (!try sinkMatched(S, sink, matcher, buf, line, null, state, config)) return false;
            if (state.pending_skip_to != null) {
                state.pos = cursor;
                return applyInBufferSkip(buf, effective_limit.*, state, config);
            }
            if (state.exceeded(config)) return false;
        }
    }
    if (found_nonmatch) {
        if (config.stop_on_nonmatch and state.matched_lines > 0) {
            state.stopped = true;
            state.need_close = true;
            return false;
        }
        if (config.passthru) {
            if (!try sinkContext(S, sink, matcher, buf, nonmatch_range, .after, state, config)) return false;
            if (state.pending_skip_to != null) {
                state.pos = nonmatch_range.end;
                return applyInBufferSkip(buf, effective_limit.*, state, config);
            }
        }
    }
    return true;
}

pub fn passthruTo(
    comptime S: type,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    upto: usize,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    var cursor = state.last_line_visited;
    if (cursor > upto) return true;
    while (nextLine(buf, cursor, upto, config)) |line| {
        cursor = line.end;
        if (!try sinkContext(S, sink, matcher, buf, line, .after, state, config)) return false;
        if (state.pending_skip_to != null) return false;
    }
    return true;
}

pub fn afterContext(
    comptime S: type,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    upto: usize,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    if (state.after_left == 0) return true;
    const exceeded = state.exceeded(config);
    const is_ml = effectiveMultiline(matcher, config);
    var cursor = state.last_line_visited;
    if (cursor > upto) return true;
    var excluded_until: usize = 0;
    while (nextLine(buf, cursor, upto, config)) |line| {
        cursor = line.end;
        if (exceeded and is_ml) {
            if (config.invert) {
                if (line.start >= excluded_until) {
                    var probe_state = state.*;
                    probe_state.pos = line.start;
                    probe_state.limit_count = 0;
                    var probe_cfg = config;
                    probe_cfg.max_count = null;
                    probe_cfg.line_filter = null;
                    if (try findLineLimitOpts(matcher, buf, &probe_state, line.end, probe_cfg, true)) |ml_line| {
                        if (ml_line.start == line.start) excluded_until = @max(excluded_until, ml_line.end);
                    }
                }
                const content_end = contentEnd(buf, line, config);
                if (line.start >= excluded_until and
                    linePassesFilters(buf, line.start, content_end, config) and
                    linePassesUserFilter(buf, line.start, content_end, line.end, .{ .start = 0, .end = 0 }, true, state, config))
                {
                    const saved = state.after_left;
                    state.pos = line.end;
                    if (!try sinkMatched(S, sink, matcher, buf, line, null, state, config)) return false;
                    if (state.pending_skip_to != null) return false;
                    state.after_left = saved - 1;
                } else {
                    if (!try sinkContext(S, sink, matcher, buf, line, .after, state, config)) return false;
                    if (state.pending_skip_to != null) return false;
                }
            } else {
                var probe_state = state.*;
                probe_state.pos = line.start;
                probe_state.limit_count = 0;
                var probe_cfg = config;
                probe_cfg.max_count = null;
                if (try findLineLimitOpts(matcher, buf, &probe_state, line.end, probe_cfg, true)) |ml_line| {
                    if (ml_line.start == line.start and ml_line.end <= upto) {
                        const saved = state.after_left;
                        const spanned_raw = memchr.count(cfg_mod.width, buf, ml_line.start, ml_line.end, cfg_mod.recordSep(config));
                        const dec: u32 = @intCast(@min(@as(u64, saved), @max(@as(u64, 1), spanned_raw)));
                        cursor = ml_line.end;
                        state.pos = ml_line.end;
                        const known = BufMatch{
                            .start = ml_line.mstart,
                            .end = ml_line.mend,
                            .pattern_id = ml_line.mpid,
                            .single_match = ml_line.single_match,
                            .match_count = ml_line.match_count,
                        };
                        if (!try sinkMatched(S, sink, matcher, buf, ml_line.range(), known, state, config)) return false;
                        if (state.pending_skip_to != null) return false;
                        state.after_left = saved - dec;
                        if (state.after_left == 0) break;
                        continue;
                    }
                }
                if (!try sinkContext(S, sink, matcher, buf, line, .after, state, config)) return false;
                if (state.pending_skip_to != null) return false;
            }
        } else if (exceeded and lineIsReportedHit(matcher, buf, line, state, config)) {
            const saved = state.after_left;
            state.pos = line.end;
            const known = if (config.invert) null else matchInLine(matcher, buf, line, config);
            if (!try sinkMatched(S, sink, matcher, buf, line, known, state, config)) return false;
            if (state.pending_skip_to != null) return false;
            state.after_left = saved - 1;
        } else {
            if (!try sinkContext(S, sink, matcher, buf, line, .after, state, config)) return false;
            if (state.pending_skip_to != null) return false;
        }
        if (state.after_left == 0) break;
    }
    return true;
}

pub fn beforeContext(
    comptime S: type,
    sink: *S,
    matcher: anytype,
    buf: []const u8,
    upto: usize,
    state: *State,
    config: SearchConfig,
) SliceError!bool {
    const before_n = beforeCount(config);
    if (before_n == 0) return true;
    if (!config.passthru and !config.invert and !config.stop_on_nonmatch) {
        const limit_end = @min(upto, buf.len);
        const floor = @max(state.remembered_until, state.last_line_visited);
        if (floor >= limit_end) {
            return emitRing(S, sink, buf, state, config);
        }
        const sep = cfg_mod.recordSep(config);
        var start_pos = limit_end;
        var found: u32 = 0;
        while (found < before_n and start_pos > floor) {
            const ls = if (memchr.findLast(cfg_mod.width, buf, floor, start_pos - 1, sep)) |at| at + 1 else floor;
            start_pos = ls;
            found += 1;
        }
        if (found == before_n) {
            state.ring.clear();
        } else if (state.ring.count > 0) {
            const keep = @min(state.ring.count, before_n - found);
            const skip = state.ring.count - keep;
            if (!try emitRingFrom(S, sink, buf, state, config, skip)) return false;
        }
        state_mod.countLines(buf, start_pos, state, config);
        var cursor = start_pos;
        while (nextLine(buf, cursor, limit_end, config)) |line| {
            cursor = line.end;
            if (!try sinkContext(S, sink, matcher, buf, line, .before, state, config)) return false;
            if (state.pending_skip_to != null) return false;
        }
        state.remembered_until = @max(state.remembered_until, limit_end);
        return true;
    }
    // The match may fall at the start of the current chunk with its before-context lines already pushed into the ring during the previous chunk.
    // In that case `last_line_visited == upto`, and the ring must still be emitted.
    if (state.last_line_visited < upto) {
        rememberBefore(matcher, buf, state, config, upto);
    }
    return emitRing(S, sink, buf, state, config);
}


pub fn lineIsReportedHit(matcher: anytype, buf: []const u8, line: Range, state: *const State, config: SearchConfig) bool {
    const content_end = contentEnd(buf, line, config);
    if (!linePassesFilters(buf, line.start, content_end, config)) return false;
    const m_opt = matchInLine(matcher, buf, line, config);
    const hit = m_opt != null;
    const is_hit = if (config.invert) !hit else hit;
    if (!is_hit) return false;
    if (config.line_filter != null) {
        const first_sp: cfg_mod.Span = if (!config.invert) blk: {
            const m = m_opt.?;
            const rel_s = @min(@max(m.start, line.start), content_end) - line.start;
            const rel_e = @max(rel_s, @min(@max(m.end, line.start), content_end) - line.start);
            break :blk .{ .start = rel_s, .end = rel_e, .pattern_id = m.pattern_id };
        } else .{ .start = 0, .end = 0 };
        if (!linePassesUserFilter(buf, line.start, content_end, line.end, first_sp, config.invert, state, config)) return false;
    }
    return true;
}

pub fn matchInLine(matcher: anytype, buf: []const u8, line: Range, config: SearchConfig) ?BufMatch {
    const end = contentEnd(buf, line, config);
    if (config.whole_line) {
        const wl = matchWholeLine(matcher, buf, line.start, end, config) orelse return null;
        return .{ .start = line.start, .end = end, .pattern_id = wl.pattern_id };
    }
    const line_buf = if (effectiveMultiline(matcher, config)) buf else buf[0..@min(end, buf.len)];
    const found = nextMatch(matcher, line_buf, line.start, config) orelse return null;
    // An empty line's content end equals its start; an empty pattern still counts as a match here.
    if (found.start < line.start or found.start > end or found.end > line.end) return null;
    if (found.start == end and found.end > end) return null;
    if (found.start >= line.end) return null;
    return .{ .start = found.start, .end = @min(found.end, end), .pattern_id = found.pattern_id };
}

