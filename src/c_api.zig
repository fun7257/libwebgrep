//! [Module] c_api.zig
//! [Layer] Layer 6 — C ABI & Cross-Language FFI Exports (`F4`)
//! [Role] Exports 52 C ABI functions (`callconv(.c)`) across `c_api.zig` and `c_api_ext.zig`
//!        matching `include/webgrep.h` for embedding `libwebgrep` in C, C++, Rust, Go, Python, and Node.js.
//! [Invariants]
//!   1. Zero mutable global state; compiled `webgrep_matcher_t` handles are immutable during search
//!      and safe to share concurrently across threads without locking.
//!   2. Reusable `webgrep_scratch_t` handles encapsulate per-worker `searcher.Scratch` pools.
//!   3. All borrowed pointers in `webgrep_line_event_t` are valid for the duration of `webgrep_line_cb`.

const std = @import("std");
const matcher_mod = @import("matcher.zig");
const finder_mod = @import("finder/finder.zig");
const multi_mod = @import("finder/multi.zig");
const regex_mod = @import("regex.zig");
const sink_mod = @import("sink.zig");
const searcher = @import("searcher.zig");
const config_mod = @import("search/config.zig");
const pull_mod = @import("search/pull.zig");
const pipeline_mod = @import("search/pipeline.zig");
const state_mod = @import("search/state.zig");
const archive_mod = @import("codec/archive.zig");
const probe_mod = @import("probe.zig");
const tree_mod = @import("search/tree.zig");

const builtin = @import("builtin");

pub const default_c_alloc: std.mem.Allocator = if (builtin.is_test)
    std.testing.allocator
else if (builtin.link_libc)
    std.heap.c_allocator
else if (builtin.cpu.arch.isWasm())
    std.heap.wasm_allocator
else if (builtin.single_threaded)
    std.heap.page_allocator
else
    std.heap.smp_allocator;

pub const webgrep_allocator_t = extern struct {
    alloc: ?*const fn (ctx: ?*anyopaque, size: usize, alignment: usize) callconv(.c) ?*anyopaque = null,
    free: ?*const fn (ctx: ?*anyopaque, ptr: ?*anyopaque, size: usize, alignment: usize) callconv(.c) void = null,
    ctx: ?*anyopaque = null,
};

const CustomAllocEntry = struct {
    alloc_fn: *const fn (ctx: ?*anyopaque, size: usize, alignment: usize) callconv(.c) ?*anyopaque,
    free_fn: *const fn (ctx: ?*anyopaque, ptr: ?*anyopaque, size: usize, alignment: usize) callconv(.c) void,
    ctx: ?*anyopaque,
};

var custom_alloc_lock: std.atomic.Value(u32) = .init(0);
var custom_alloc_slots: [64]CustomAllocEntry = undefined;
var custom_alloc_count: usize = 0;
var active_custom_alloc: std.atomic.Value(?*const CustomAllocEntry) = .init(null);

fn customEntryAlloc(raw_ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, _: usize) ?[*]u8 {
    const entry: *const CustomAllocEntry = @ptrCast(@alignCast(raw_ctx));
    const align_bytes = @as(usize, 1) << @intFromEnum(alignment);
    const raw = entry.alloc_fn(entry.ctx, len, align_bytes) orelse return null;
    if ((@intFromPtr(raw) & (align_bytes - 1)) != 0) {
        entry.free_fn(entry.ctx, raw, len, align_bytes);
        return null;
    }
    return @ptrCast(raw);
}

fn customEntryResize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
    return false;
}

fn customEntryRemap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
    return null;
}

fn customEntryFree(raw_ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, _: usize) void {
    const entry: *const CustomAllocEntry = @ptrCast(@alignCast(raw_ctx));
    const align_bytes = @as(usize, 1) << @intFromEnum(alignment);
    entry.free_fn(entry.ctx, @ptrCast(memory.ptr), memory.len, align_bytes);
}

const custom_entry_vtable: std.mem.Allocator.VTable = .{
    .alloc = customEntryAlloc,
    .resize = customEntryResize,
    .remap = customEntryRemap,
    .free = customEntryFree,
};

/// Returns an immutable, lock-free snapshot of the currently active C ABI allocator.
/// Handles snapshot this at creation time so subsequent `webgrep_set_allocator` calls
/// never free an existing handle with a mismatched allocator.
pub fn activeAllocator() std.mem.Allocator {
    if (active_custom_alloc.load(.acquire)) |entry| {
        return .{
            .ptr = @constCast(entry),
            .vtable = &custom_entry_vtable,
        };
    }
    return default_c_alloc;
}

fn cAllocAlloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
    if (active_custom_alloc.load(.acquire)) |entry| {
        return customEntryAlloc(@constCast(entry), len, alignment, ret_addr);
    }
    return default_c_alloc.rawAlloc(len, alignment, ret_addr);
}

fn cAllocResize(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
    if (active_custom_alloc.load(.acquire) != null) return false;
    return default_c_alloc.rawResize(memory, alignment, new_len, ret_addr);
}

fn cAllocRemap(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
    if (active_custom_alloc.load(.acquire) != null) return null;
    return default_c_alloc.rawRemap(memory, alignment, new_len, ret_addr);
}

fn cAllocFree(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
    if (active_custom_alloc.load(.acquire)) |entry| {
        customEntryFree(@constCast(entry), memory, alignment, ret_addr);
        return;
    }
    default_c_alloc.rawFree(memory, alignment, ret_addr);
}

const c_alloc_vtable: std.mem.Allocator.VTable = .{
    .alloc = cAllocAlloc,
    .resize = cAllocResize,
    .remap = cAllocRemap,
    .free = cAllocFree,
};

pub const c_alloc: std.mem.Allocator = .{
    .ptr = undefined,
    .vtable = &c_alloc_vtable,
};

pub export fn webgrep_set_allocator(alloc: ?*const webgrep_allocator_t) callconv(.c) void {
    while (custom_alloc_lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
    defer custom_alloc_lock.store(0, .release);
    if (alloc) |a| {
        if (a.alloc) |alloc_fn| {
            if (a.free) |free_fn| {
                const candidate = CustomAllocEntry{
                    .alloc_fn = alloc_fn,
                    .free_fn = free_fn,
                    .ctx = a.ctx,
                };
                for (custom_alloc_slots[0..custom_alloc_count]) |*slot| {
                    if (slot.alloc_fn == candidate.alloc_fn and slot.free_fn == candidate.free_fn and slot.ctx == candidate.ctx) {
                        active_custom_alloc.store(slot, .release);
                        return;
                    }
                }
                const idx = if (custom_alloc_count < custom_alloc_slots.len) blk: {
                    const i = custom_alloc_count;
                    custom_alloc_count += 1;
                    break :blk i;
                } else custom_alloc_slots.len - 1;
                custom_alloc_slots[idx] = candidate;
                active_custom_alloc.store(&custom_alloc_slots[idx], .release);
                return;
            }
        }
    }
    active_custom_alloc.store(null, .release);
}

// ============================================================================
// Status & Error Codes
// ============================================================================

pub const WEBGREP_OK: c_int = 0;
pub const WEBGREP_ERR_INVALID_ARG: c_int = -1;
pub const WEBGREP_ERR_OUT_OF_MEMORY: c_int = -2;
pub const WEBGREP_ERR_SYNTAX: c_int = -3;
pub const WEBGREP_ERR_TOO_LARGE: c_int = -4;
pub const WEBGREP_ERR_BUDGET_EXCEEDED: c_int = -5;
pub const WEBGREP_ERR_LIMIT_EXCEEDED: c_int = -5;
pub const WEBGREP_ERR_IO: c_int = -6;
pub const WEBGREP_ERR_CORRUPT_ARCHIVE: c_int = -7;
pub const WEBGREP_ERR_ARCHIVE_LIMIT: c_int = -8;
pub const WEBGREP_ERR_PATH_TRAVERSAL: c_int = -9;
pub const WEBGREP_ERR_UNSUPPORTED_FORMAT: c_int = -10;

pub const WEBGREP_LINE_NUM_AUTO: i32 = 0;
pub const WEBGREP_LINE_NUM_FROM_ONE: i32 = 1;
pub const WEBGREP_LINE_NUM_UNKNOWN: i32 = 2;

pub const WEBGREP_ENTRY_FILE: i32 = 0;
pub const WEBGREP_ENTRY_DIRECTORY: i32 = 1;
pub const WEBGREP_ENTRY_OTHER: i32 = 2;

pub const WEBGREP_WHOLE_WORD_OFF: u8 = 0;
pub const WEBGREP_WHOLE_WORD_UNICODE: u8 = 1;
pub const WEBGREP_WHOLE_WORD_ASCII: u8 = 2;

// ============================================================================
// Opaque Handles & Extern Structs
// ============================================================================

pub const webgrep_matcher_t = opaque {};
pub const webgrep_scratch_t = opaque {};
pub const webgrep_cancel_t = opaque {};

pub const webgrep_pattern_t = extern struct {
    ptr: ?[*]const u8 = null,
    len: usize = 0,
};

pub const webgrep_find_options_t = extern struct {
    case_mode: c_int = 0,
    unicode_case: u8 = 1,
    multiline: u8 = 0,
    max_multiline_window: usize = 0,
    max_patterns: usize = 0,
    max_pattern_bytes: usize = 0,
    max_unicode_variants: usize = 0,
};

pub const webgrep_regex_options_t = extern struct {
    case_mode: c_int = 0,
    unicode_case: u8 = 1,
    multiline: u8 = 0,
    dot_all: u8 = 0,
    max_inst: usize = 0,
    max_multiline_window: usize = 64 * 1024,
    max_dfa_states: u16 = 256,
    max_repeat: usize = 0,
    max_recursion_depth: usize = 0,
    max_patterns: usize = 0,
    max_pattern_bytes: usize = 0,
    unicode_classes: u8 = 0,
};

pub const webgrep_compile_diag_t = extern struct {
    code: c_int = 0,
    offset: usize = 0,
    line: usize = 1,
    column: usize = 1,
    pattern_index: usize = 0,
    has_pattern_index: u8 = 0,
    message: [128]u8 = @splat(0),
};

pub const webgrep_match_t = extern struct {
    start: usize = 0,
    end: usize = 0,
    pattern_id: u32 = 0,
    has_pattern_id: u8 = 0,
};

pub const webgrep_span_t = extern struct {
    start: usize = 0,
    end: usize = 0,
    pattern_id: i32 = -1,
    u16_start: usize = 0,
    u16_end: usize = 0,
};

pub const empty_spans = [1]webgrep_span_t{.{}};

pub const webgrep_line_event_t = extern struct {
    path_ptr: ?[*]const u8 = null,
    path_len: usize = 0,
    line_number: u64 = 0,
    byte_offset: u64 = 0,
    column: u64 = 0,
    u16_column: u64 = 0,
    text_ptr: ?[*]const u8 = null,
    text_len: usize = 0,
    bytes_ptr: ?[*]const u8 = null,
    bytes_len: usize = 0,
    replaced_ptr: ?[*]const u8 = null,
    replaced_len: usize = 0,
    matches_ptr: [*]const webgrep_span_t = (&empty_spans)[0..0].ptr,
    matches_len: usize = 0,
    is_context: u8 = 0,
    truncated: u8 = 0,
    line_number_known: u8 = 1,
};

pub const webgrep_line_filter_candidate_t = extern struct {
    bytes_ptr: ?[*]const u8 = null,
    bytes_len: usize = 0,
    raw_bytes_ptr: ?[*]const u8 = null,
    raw_bytes_len: usize = 0,
    absolute_offset: u64 = 0,
    first_match: webgrep_span_t = .{},
    is_inverted: u8 = 0,
};

pub const webgrep_line_filter_cb = ?*const fn (user_data: ?*anyopaque, cand: *const webgrep_line_filter_candidate_t) callconv(.c) bool;

pub const webgrep_archive_entry_meta_t = extern struct {
    path_ptr: ?[*]const u8 = null,
    path_len: usize = 0,
    kind: i32 = 0,
    size: u64 = 0,
    compressed_size: u64 = 0,
    mtime: i64 = 0,
    has_mtime: u8 = 0,
};

pub const webgrep_archive_entry_filter_cb = ?*const fn (user_data: ?*anyopaque, meta: *const webgrep_archive_entry_meta_t) callconv(.c) bool;

pub const webgrep_probe_options_t = extern struct {
    delimiter: u8 = '\n',
    strip_crlf: u8 = 1,
    max_line_bytes: usize = 2 * 1024 * 1024,
};

pub const webgrep_line_probe_t = extern struct {
    start_offset: u64 = 0,
    end_offset: u64 = 0,
    raw_end_offset: u64 = 0,
    bytes_ptr: ?[*]const u8 = null,
    bytes_len: usize = 0,
    truncated_left: u8 = 0,
    truncated_right: u8 = 0,
};

pub const webgrep_config_t = extern struct {
    scratch: ?*webgrep_scratch_t = null,
    replacement_ptr: ?[*]const u8 = null,
    replacement_len: usize = 0,
    before_context: u32 = 0,
    after_context: u32 = 0,
    max_count: u64 = 0,
    max_results: u64 = 0,
    max_bytes: u64 = 0,
    max_decode_bytes: usize = 0,
    buffer_size: usize = 0,
    max_line_len: usize = 0,
    encoding: c_int = 0,
    compression: c_int = 0,
    binary_mode: c_int = 0,
    match_mode: c_int = 0,
    invert_match: u8 = 0,
    passthru: u8 = 0,
    line_number: u8 = 1,
    column: u8 = 0,
    whole_word: u8 = 0,
    line_regexp: u8 = 0,
    multiline: u8 = 0,
    max_multiline_window: usize = 0,
    max_context_lines: u32 = 0,
    max_compression_ratio: u64 = 0,
    time_budget_ns: u64 = 0,
    max_output_bytes: u64 = 0,
    has_byte_range: u8 = 0,
    has_byte_range_end: u8 = 0,
    range_align_lines: u8 = 0,
    line_number_mode: i32 = 0,
    byte_range_start: u64 = 0,
    byte_range_end: u64 = 0,
    initial_line_number: u64 = 0,
    line_filter: webgrep_line_filter_cb = null,
    line_filter_ctx: ?*anyopaque = null,
    charset_ptr: ?[*]const u8 = null,
    charset_len: usize = 0,
    contains_ptr: ?[*]const webgrep_pattern_t = null,
    contains_len: usize = 0,
    excludes_ptr: ?[*]const webgrep_pattern_t = null,
    excludes_len: usize = 0,
    filter_case_insensitive: u8 = 0,
    filter_smart_case: u8 = 0,
    cancel: ?*const webgrep_cancel_t = null,
    resume_from: u64 = 0,
    progress_interval: u64 = 0,
    contains_regexes_ptr: ?[*]const ?*const webgrep_matcher_t = null,
    contains_regexes_len: usize = 0,
    excludes_regexes_ptr: ?[*]const ?*const webgrep_matcher_t = null,
    excludes_regexes_len: usize = 0,
};

pub const webgrep_summary_t = extern struct {
    matched_lines: u64 = 0,
    matches: u64 = 0,
    bytes_searched: u64 = 0,
    bytes_read: u64 = 0,
    elapsed_ns: u64 = 0,
    stopped: u8 = 0,
    partial: u8 = 0,
    binary_detected: u8 = 0,
    limit_hit: c_int = 0,
    resume_at: u64 = 0,
    has_resume_at: u8 = 0,
};

pub const webgrep_tree_config_t = extern struct {
    search: webgrep_config_t = .{},
    format: c_int = 0,
    max_entries: usize = 10_000,
    max_entry_bytes: u64 = 64 * 1024 * 1024,
    max_total_bytes: u64 = 256 * 1024 * 1024,
    max_compression_ratio: u64 = 100,
    max_depth: usize = 256,
    max_concurrency: usize = 1,
    hidden: u8 = 0,
    skip_git: u8 = 1,
    respect_gitignore: u8 = 1,
    respect_ignore: u8 = 1,
    max_ignore_file_bytes: usize = 0,
    max_glob_rules: usize = 0,
    max_glob_rule_len: usize = 0,
    max_glob_brace_depth: usize = 0,
    entry_filter: webgrep_archive_entry_filter_cb = null,
    entry_filter_ctx: ?*anyopaque = null,
    max_archive_depth: u32 = 0,
};

pub const webgrep_tree_summary_t = extern struct {
    files_searched: u64 = 0,
    matched_files: u64 = 0,
    matched_lines: u64 = 0,
    matches: u64 = 0,
    bytes_searched: u64 = 0,
    files_skipped_binary: u64 = 0,
    files_failed: u64 = 0,
    stopped: u8 = 0,
};

pub const webgrep_line_cb = ?*const fn (ev: *const webgrep_line_event_t, userdata: ?*anyopaque) callconv(.c) c_int;
pub const webgrep_read_cb = ?*const fn (buf: [*c]u8, cap: usize, out_n: [*c]usize, userdata: ?*anyopaque) callconv(.c) c_int;

// ============================================================================
// Internal Handle Wrappers & Conversion Helpers
// ============================================================================

pub const MatcherPayload = union(enum) {
    literal: struct {
        owned_pattern: []u8,
        finder: finder_mod.Finder,
    },
    multi: struct {
        owned_patterns: [][]u8,
        pattern_slices: [][]const u8,
        engine: multi_mod.Multi,
    },
    regex: regex_mod.Regex,
    regex_set: regex_mod.RegexSet,
};

pub inline fn safePatternId(pid: ?u32) i32 {
    const v = pid orelse return -1;
    const max_i32: u32 = @intCast(std.math.maxInt(i32));
    return if (v <= max_i32) @intCast(v) else std.math.maxInt(i32);
}

pub const MatcherBox = struct {
    allocator: std.mem.Allocator,
    payload: MatcherPayload,
    any_matcher: matcher_mod.AnyMatcher = undefined,

    pub fn bindAnyMatcher(self: *MatcherBox) void {
        self.any_matcher = switch (self.payload) {
            .literal => |*lit| matcher_mod.AnyMatcher.init(finder_mod.Finder, &lit.finder),
            .multi => |*m| matcher_mod.AnyMatcher.init(multi_mod.Multi, &m.engine),
            .regex => |*re| matcher_mod.AnyMatcher.init(regex_mod.Regex, re),
            .regex_set => |*rs| matcher_mod.AnyMatcher.init(regex_mod.RegexSet, rs),
        };
    }

    pub fn deinit(self: *MatcherBox) void {
        const alloc = self.allocator;
        switch (self.payload) {
            .literal => |*lit| {
                if (lit.owned_pattern.len > 0) alloc.free(lit.owned_pattern);
            },
            .multi => |*m| {
                m.engine.deinit();
                for (m.owned_patterns) |p| {
                    if (p.len > 0) alloc.free(p);
                }
                if (m.owned_patterns.len > 0) alloc.free(m.owned_patterns);
                if (m.pattern_slices.len > 0) alloc.free(m.pattern_slices);
            },
            .regex => |*re| re.deinit(),
            .regex_set => |*rs| rs.deinit(),
        }
    }
};

pub const ScratchBox = struct {
    allocator: std.mem.Allocator,
    scratch: searcher.Scratch,
    regex_scratch: regex_mod.RegexScratch,
};

pub const CancelBox = struct {
    allocator: std.mem.Allocator,
    flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
};

fn toCaseMode(v: c_int) ?matcher_mod.CaseMode {
    return switch (v) {
        0 => .sensitive,
        1 => .insensitive,
        2 => .smart,
        else => null,
    };
}

fn toFindOptions(opts: ?*const webgrep_find_options_t) ?matcher_mod.FindOptions {
    const o = if (opts) |p| p.* else webgrep_find_options_t{};
    const cm = toCaseMode(o.case_mode) orelse return null;
    return .{
        .case = cm,
        .unicode_case = o.unicode_case != 0,
        .multiline = o.multiline != 0,
        .max_multiline_window = if (o.max_multiline_window > 0) o.max_multiline_window else 64 * 1024,
        .max_pattern_count = if (o.max_patterns > 0) o.max_patterns else null,
        .max_pattern_bytes = if (o.max_pattern_bytes > 0) o.max_pattern_bytes else null,
        .max_unicode_variants = if (o.max_unicode_variants > 0) o.max_unicode_variants else 64,
    };
}

fn toRegexOptions(opts: ?*const webgrep_regex_options_t) ?regex_mod.RegexOptions {
    const o = if (opts) |p| p.* else webgrep_regex_options_t{};
    const cm = toCaseMode(o.case_mode) orelse return null;
    return .{
        .case = cm,
        .unicode_case = o.unicode_case != 0,
        .multiline = o.multiline != 0,
        .dot_all = o.dot_all != 0,
        .max_inst = if (o.max_inst > 0) o.max_inst else null,
        .max_multiline_window = if (o.max_multiline_window > 0) o.max_multiline_window else regex_mod.default_multiline_window,
        .max_dfa_states = if (o.max_dfa_states > 0) o.max_dfa_states else 256,
        .max_repeat = if (o.max_repeat > 0) o.max_repeat else regex_mod.default_max_repeat,
        .max_recursion_depth = if (o.max_recursion_depth > 0) o.max_recursion_depth else regex_mod.default_max_recursion_depth,
        .max_pattern_count = if (o.max_patterns > 0) o.max_patterns else null,
        .max_pattern_bytes = if (o.max_pattern_bytes > 0) o.max_pattern_bytes else null,
        .unicode_classes = o.unicode_classes != 0,
    };
}

fn fillCDiag(out_diag: ?*webgrep_compile_diag_t, z_diag: regex_mod.CompileDiagnostic) void {
    const d = out_diag orelse return;
    d.* = .{
        .code = @intFromEnum(z_diag.code),
        .offset = z_diag.offset,
        .line = z_diag.line,
        .column = z_diag.column,
        .pattern_index = z_diag.pattern_index orelse 0,
        .has_pattern_index = if (z_diag.pattern_index != null) 1 else 0,
    };
    const copy_len = @min(z_diag.message.len, d.message.len - 1);
    if (copy_len > 0) {
        @memcpy(d.message[0..copy_len], z_diag.message[0..copy_len]);
    }
    d.message[copy_len] = 0;
}

fn mapRegexError(err: regex_mod.Error) c_int {
    return switch (err) {
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
        error.RegexTooLarge,
        error.PatternCountExceeded,
        error.PatternBytesExceeded,
        error.InvalidMultilineWindow,
        => WEBGREP_ERR_TOO_LARGE,
        error.RegexSyntax,
        error.PatternHasNewline,
        => WEBGREP_ERR_SYNTAX,
    };
}

pub const CLineFilterBridge = struct {
    cb: *const fn (user_data: ?*anyopaque, cand: *const webgrep_line_filter_candidate_t) callconv(.c) bool,
    user_data: ?*anyopaque,

    pub fn invoke(raw_ctx: ?*anyopaque, z_cand: config_mod.LineFilterCandidate) bool {
        const self: *const @This() = @ptrCast(@alignCast(raw_ctx.?));
        const c_cand = webgrep_line_filter_candidate_t{
            .bytes_ptr = if (z_cand.bytes.len > 0) z_cand.bytes.ptr else null,
            .bytes_len = z_cand.bytes.len,
            .raw_bytes_ptr = if (z_cand.raw_bytes.len > 0) z_cand.raw_bytes.ptr else null,
            .raw_bytes_len = z_cand.raw_bytes.len,
            .absolute_offset = z_cand.absolute_offset,
            .first_match = .{
                .start = z_cand.first_match.start,
                .end = z_cand.first_match.end,
                .pattern_id = safePatternId(z_cand.first_match.pattern_id),
                .u16_start = z_cand.first_match.u16_start,
                .u16_end = z_cand.first_match.u16_end,
            },
            .is_inverted = if (z_cand.is_inverted) 1 else 0,
        };
        return self.cb(self.user_data, &c_cand);
    }
};

pub const CArchiveFilterBridge = struct {
    cb: *const fn (user_data: ?*anyopaque, meta: *const webgrep_archive_entry_meta_t) callconv(.c) bool,
    user_data: ?*anyopaque,

    pub fn invoke(raw_ctx: ?*anyopaque, z_meta: archive_mod.ArchiveEntryMeta) bool {
        const self: *const @This() = @ptrCast(@alignCast(raw_ctx.?));
        const kind_i32: i32 = switch (z_meta.kind) {
            .file => WEBGREP_ENTRY_FILE,
            .directory => WEBGREP_ENTRY_DIRECTORY,
            .other => WEBGREP_ENTRY_OTHER,
        };
        const c_meta = webgrep_archive_entry_meta_t{
            .path_ptr = if (z_meta.path.len > 0) z_meta.path.ptr else null,
            .path_len = z_meta.path.len,
            .kind = kind_i32,
            .size = z_meta.size,
            .compressed_size = z_meta.compressed_size,
            .mtime = z_meta.mtime orelse 0,
            .has_mtime = if (z_meta.mtime != null) 1 else 0,
        };
        return self.cb(self.user_data, &c_meta);
    }
};

pub const ConfigGuard = struct {
    allocator: std.mem.Allocator = default_c_alloc,
    owned_replacement: ?[]u8 = null,
    owned_charset: ?[]u8 = null,
    contains_owned: [][]u8 = &.{},
    contains_slices: [][]const u8 = &.{},
    excludes_owned: [][]u8 = &.{},
    excludes_slices: [][]const u8 = &.{},
    contains_regex_inline: [8]regex_mod.Regex = undefined,
    contains_regex_inline_len: usize = 0,
    contains_regex_heap: []regex_mod.Regex = &.{},
    excludes_regex_inline: [8]regex_mod.Regex = undefined,
    excludes_regex_inline_len: usize = 0,
    excludes_regex_heap: []regex_mod.Regex = &.{},

    fn containsRegexes(self: *const ConfigGuard) []const regex_mod.Regex {
        if (self.contains_regex_heap.len > 0) return self.contains_regex_heap;
        return self.contains_regex_inline[0..self.contains_regex_inline_len];
    }

    fn excludesRegexes(self: *const ConfigGuard) []const regex_mod.Regex {
        if (self.excludes_regex_heap.len > 0) return self.excludes_regex_heap;
        return self.excludes_regex_inline[0..self.excludes_regex_inline_len];
    }

    pub fn deinit(self: *ConfigGuard) void {
        const alloc = self.allocator;
        if (self.owned_replacement) |r| {
            if (r.len > 0) alloc.free(r);
        }
        if (self.owned_charset) |cs| {
            if (cs.len > 0) alloc.free(cs);
        }
        for (self.contains_owned) |p| {
            if (p.len > 0) alloc.free(p);
        }
        if (self.contains_owned.len > 0) alloc.free(self.contains_owned);
        if (self.contains_slices.len > 0) alloc.free(self.contains_slices);
        for (self.excludes_owned) |p| {
            if (p.len > 0) alloc.free(p);
        }
        if (self.excludes_owned.len > 0) alloc.free(self.excludes_owned);
        if (self.excludes_slices.len > 0) alloc.free(self.excludes_slices);
        if (self.contains_regex_heap.len > 0) alloc.free(self.contains_regex_heap);
        if (self.excludes_regex_heap.len > 0) alloc.free(self.excludes_regex_heap);
        self.* = .{};
    }
};

fn populateRegexFilters(
    alloc: std.mem.Allocator,
    ptr: ?[*]const ?*const webgrep_matcher_t,
    len: usize,
    inline_buf: *[8]regex_mod.Regex,
    inline_len: *usize,
    heap_out: *[]regex_mod.Regex,
) error{ InvalidArg, OutOfMemory }!void {
    if (len == 0) return;
    const items = ptr orelse return error.InvalidArg;
    const dst: []regex_mod.Regex = if (len <= inline_buf.len) blk: {
        break :blk inline_buf[0..len];
    } else blk: {
        const allocated = try alloc.alloc(regex_mod.Regex, len);
        errdefer alloc.free(allocated);
        break :blk allocated;
    };
    errdefer if (len > inline_buf.len) alloc.free(dst);
    for (0..len) |i| {
        const m_ptr = items[i] orelse return error.InvalidArg;
        const m_box: *const MatcherBox = @ptrCast(@alignCast(m_ptr));
        switch (m_box.payload) {
            .regex => |re| dst[i] = re,
            else => return error.InvalidArg,
        }
    }
    if (len <= inline_buf.len) {
        inline_len.* = len;
    } else {
        heap_out.* = dst;
    }
}

fn buildOwnedPatternSlices(
    alloc: std.mem.Allocator,
    ptr: ?[*]const webgrep_pattern_t,
    len: usize,
    owned_out: *[][]u8,
    slices_out: *[][]const u8,
) error{ InvalidArg, OutOfMemory }!void {
    if (len == 0) return;
    const items = ptr orelse return error.InvalidArg;
    for (0..len) |i| {
        if (items[i].ptr == null and items[i].len > 0) return error.InvalidArg;
    }
    const owned = try alloc.alloc([]u8, len);
    var filled: usize = 0;
    errdefer {
        for (owned[0..filled]) |p| {
            if (p.len > 0) alloc.free(p);
        }
        alloc.free(owned);
    }
    const slices = try alloc.alloc([]const u8, len);
    errdefer alloc.free(slices);
    for (0..len) |i| {
        const item = items[i];
        const raw: []const u8 = if (item.ptr) |p| p[0..item.len] else "";
        const copy: []u8 = if (raw.len > 0) try alloc.dupe(u8, raw) else &.{};
        owned[i] = copy;
        slices[i] = if (copy.len > 0) copy else "";
        filled += 1;
    }
    owned_out.* = owned;
    slices_out.* = slices;
}

pub fn buildSearchConfig(
    cfg: ?*const webgrep_config_t,
    filter_bridge: *CLineFilterBridge,
    guard: *ConfigGuard,
) error{ InvalidArg, OutOfMemory }!searcher.SearchConfig {
    return buildSearchConfigWithAlloc(activeAllocator(), cfg, filter_bridge, guard);
}

pub fn buildSearchConfigWithAlloc(
    alloc: std.mem.Allocator,
    cfg: ?*const webgrep_config_t,
    filter_bridge: *CLineFilterBridge,
    guard: *ConfigGuard,
) error{ InvalidArg, OutOfMemory }!searcher.SearchConfig {
    guard.* = .{ .allocator = alloc };
    errdefer guard.deinit();
    var z_cfg: searcher.SearchConfig = .{
        .allocator = alloc,
        .decode_allocator = alloc,
        .line_numbers = true,
    };
    const c = cfg orelse return z_cfg;

    if (c.scratch) |s_ptr| {
        const s_box: *ScratchBox = @ptrCast(@alignCast(s_ptr));
        z_cfg.scratch_pool = &s_box.scratch;
    }
    if (c.replacement_ptr) |rp| {
        if (c.replacement_len > 0) {
            const copy = try alloc.dupe(u8, rp[0..c.replacement_len]);
            guard.owned_replacement = copy;
            z_cfg.replacement = copy;
        } else {
            z_cfg.replacement = "";
        }
    } else if (c.replacement_len > 0) {
        return error.InvalidArg;
    }

    if (c.charset_ptr) |cp| {
        if (c.charset_len > 0) {
            const copy = try alloc.dupe(u8, cp[0..c.charset_len]);
            guard.owned_charset = copy;
            z_cfg.charset = copy;
        }
    } else if (c.charset_len > 0) {
        return error.InvalidArg;
    }

    if (c.before_context > 0) z_cfg.before = c.before_context;
    if (c.after_context > 0) z_cfg.after = c.after_context;
    if (c.max_count > 0) z_cfg.max_count = c.max_count;
    if (c.max_results > 0) z_cfg.max_results = c.max_results;
    if (c.max_bytes > 0) {
        z_cfg.max_source_bytes = c.max_bytes;
        z_cfg.max_request_bytes = c.max_bytes;
    }
    if (c.max_decode_bytes > 0) {
        z_cfg.max_decode_bytes = c.max_decode_bytes;
        z_cfg.max_decompressed_bytes = c.max_decode_bytes;
    }
    if (c.buffer_size > 0) z_cfg.buffer_size = c.buffer_size;
    if (c.max_line_len > 0) z_cfg.max_line_len = c.max_line_len;
    if (c.max_context_lines > 0) z_cfg.max_context_lines = c.max_context_lines;
    if (c.max_compression_ratio > 0) z_cfg.max_compression_ratio = c.max_compression_ratio;
    if (c.time_budget_ns > 0) z_cfg.time_budget_ns = c.time_budget_ns;
    if (c.max_output_bytes > 0) z_cfg.max_output_bytes = c.max_output_bytes;

    z_cfg.encoding = switch (c.encoding) {
        0 => .auto,
        1 => .utf8,
        2 => .utf16le,
        3 => .utf16be,
        4 => .gbk,
        5 => .latin1,
        6 => .none,
        7 => .windows1252,
        8 => .gb18030,
        9 => .shift_jis,
        10 => .euc_jp,
        11 => .big5,
        12 => .euc_kr,
        13 => .windows1251,
        14 => .utf32le,
        15 => .utf32be,
        16 => .detect,
        else => return error.InvalidArg,
    };
    z_cfg.compression = switch (c.compression) {
        0 => .none,
        1 => .auto,
        2 => .gzip,
        3 => .zstd,
        4 => .xz,
        5 => .zlib,
        6 => .deflate,
        7 => .lz4,
        8 => .bzip2,
        9 => .brotli,
        else => return error.InvalidArg,
    };
    z_cfg.binary = switch (c.binary_mode) {
        0 => .quit,
        1 => .report,
        2 => .none,
        else => return error.InvalidArg,
    };
    z_cfg.match_mode = switch (c.match_mode) {
        0 => .earliest,
        1 => .leftmost_first,
        else => return error.InvalidArg,
    };
    z_cfg.line_number_mode = switch (c.line_number_mode) {
        WEBGREP_LINE_NUM_AUTO => if (c.line_number == 0) .unknown else .auto,
        WEBGREP_LINE_NUM_FROM_ONE => if (c.line_number == 0) .unknown else .from_one,
        WEBGREP_LINE_NUM_UNKNOWN => .unknown,
        else => return error.InvalidArg,
    };

    z_cfg.invert = c.invert_match != 0;
    z_cfg.passthru = c.passthru != 0;
    z_cfg.line_numbers = z_cfg.line_number_mode != .unknown;
    z_cfg.whole_word = c.whole_word != 0;
    z_cfg.whole_word_unicode = (c.whole_word != WEBGREP_WHOLE_WORD_ASCII);
    z_cfg.whole_line = c.line_regexp != 0;
    z_cfg.multiline = c.multiline != 0;
    if (c.max_multiline_window > 0) z_cfg.max_multiline_window = c.max_multiline_window;

    if (c.has_byte_range != 0) {
        z_cfg.byte_range = .{
            .start = c.byte_range_start,
            .end = if (c.has_byte_range_end != 0 or c.byte_range_end > 0) c.byte_range_end else null,
        };
    }
    z_cfg.range_align_lines = c.range_align_lines != 0;
    if (c.initial_line_number > 0) {
        z_cfg.initial_line_number = c.initial_line_number;
    }
    if (c.line_filter) |lf| {
        filter_bridge.* = .{
            .cb = lf,
            .user_data = c.line_filter_ctx,
        };
        z_cfg.line_filter = CLineFilterBridge.invoke;
        z_cfg.line_filter_ctx = filter_bridge;
    }

    try buildOwnedPatternSlices(alloc, c.contains_ptr, c.contains_len, &guard.contains_owned, &guard.contains_slices);
    z_cfg.contains = guard.contains_slices;
    try buildOwnedPatternSlices(alloc, c.excludes_ptr, c.excludes_len, &guard.excludes_owned, &guard.excludes_slices);
    z_cfg.excludes = guard.excludes_slices;
    try populateRegexFilters(
        alloc,
        c.contains_regexes_ptr,
        c.contains_regexes_len,
        &guard.contains_regex_inline,
        &guard.contains_regex_inline_len,
        &guard.contains_regex_heap,
    );
    z_cfg.contains_regexes = guard.containsRegexes();
    try populateRegexFilters(
        alloc,
        c.excludes_regexes_ptr,
        c.excludes_regexes_len,
        &guard.excludes_regex_inline,
        &guard.excludes_regex_inline_len,
        &guard.excludes_regex_heap,
    );
    z_cfg.excludes_regexes = guard.excludesRegexes();
    z_cfg.filter_case_insensitive = c.filter_case_insensitive != 0;
    z_cfg.filter_smart_case = c.filter_smart_case != 0;
    if (c.cancel) |cap| {
        const cbox: *const CancelBox = @ptrCast(@alignCast(cap));
        z_cfg.cancel = &cbox.flag;
    }
    z_cfg.resume_from = c.resume_from;
    if (c.progress_interval > 0) {
        z_cfg.progress_interval = c.progress_interval;
    }

    return z_cfg;
}

pub fn buildTreeConfig(
    c_tcfg: webgrep_tree_config_t,
    z_search_cfg: searcher.SearchConfig,
    entry_bridge: *CArchiveFilterBridge,
) ?tree_mod.TreeConfig {
    const fmt: archive_mod.ArchiveFormat = switch (c_tcfg.format) {
        0 => .auto,
        1 => .tar,
        2 => .tar_gz,
        3 => .tar_zst,
        4 => .tar_xz,
        5 => .zip,
        6 => .tar_bz2,
        7 => .tar_lz4,
        else => return null,
    };

    var archive_opts = archive_mod.ArchiveOptions{
        .format = fmt,
        .max_entries = if (c_tcfg.max_entries > 0) c_tcfg.max_entries else 10_000,
        .max_entry_bytes = if (c_tcfg.max_entry_bytes > 0) c_tcfg.max_entry_bytes else 64 * 1024 * 1024,
        .max_total_bytes = if (c_tcfg.max_total_bytes > 0) c_tcfg.max_total_bytes else 256 * 1024 * 1024,
        .max_compression_ratio = if (c_tcfg.max_compression_ratio > 0) c_tcfg.max_compression_ratio else 100,
        .max_archive_depth = c_tcfg.max_archive_depth,
    };
    if (c_tcfg.entry_filter) |ef| {
        entry_bridge.* = .{
            .cb = ef,
            .user_data = c_tcfg.entry_filter_ctx,
        };
        archive_opts.entry_filter = CArchiveFilterBridge.invoke;
        archive_opts.entry_filter_ctx = entry_bridge;
    }

    return .{
        .search = z_search_cfg,
        .archive = archive_opts,
        .hidden = c_tcfg.hidden != 0,
        .skip_git = c_tcfg.skip_git != 0,
        .respect_gitignore = c_tcfg.respect_gitignore != 0,
        .respect_ignore = c_tcfg.respect_ignore != 0,
        .max_depth = if (c_tcfg.max_depth > 0) c_tcfg.max_depth else tree_mod.max_depth_hard_cap,
        .max_entries = if (c_tcfg.max_entries > 0) @intCast(c_tcfg.max_entries) else tree_mod.default_max_entries,
        .max_filesize = archive_opts.max_entry_bytes,
        .max_concurrency = 1,
        .max_ignore_file_bytes = if (c_tcfg.max_ignore_file_bytes > 0) c_tcfg.max_ignore_file_bytes else tree_mod.max_ignore_file_bytes,
        .max_glob_rules = if (c_tcfg.max_glob_rules > 0) c_tcfg.max_glob_rules else null,
        .max_glob_rule_len = if (c_tcfg.max_glob_rule_len > 0) c_tcfg.max_glob_rule_len else null,
        .max_glob_brace_depth = if (c_tcfg.max_glob_brace_depth > 0) c_tcfg.max_glob_brace_depth else null,
    };
}

pub const CLineEventSink = struct {
    allocator: std.mem.Allocator = default_c_alloc,
    on_line: webgrep_line_cb,
    userdata: ?*anyopaque,
    stopped: bool = false,
    oom: bool = false,
    binary_skipped: u64 = 0,

    pub fn event(self: *CLineEventSink, ev: sink_mod.Event) sink_mod.Flow {
        switch (ev) {
            .match => |le| return self.emitLine(le, false),
            .context => |le| return self.emitLine(le, true),
            .end => |e| {
                if (e.outcome == .binary_quit) self.binary_skipped += 1;
                return .cont;
            },
            else => return .cont,
        }
    }

    fn emitLine(self: *CLineEventSink, le: sink_mod.LineEvent, is_context: bool) sink_mod.Flow {
        const cb = self.on_line orelse return .cont;

        var stack_spans: [64]webgrep_span_t = undefined;
        var heap_spans: ?[]webgrep_span_t = null;
        defer if (heap_spans) |hs| self.allocator.free(hs);

        var c_spans: []webgrep_span_t = stack_spans[0..0];
        if (le.matches.len > 0) {
            if (le.matches.len <= stack_spans.len) {
                c_spans = stack_spans[0..le.matches.len];
            } else if (self.allocator.alloc(webgrep_span_t, le.matches.len)) |allocated| {
                heap_spans = allocated;
                c_spans = allocated;
            } else |_| {
                self.oom = true;
                self.stopped = true;
                return .stop;
            }
            for (c_spans, le.matches[0..c_spans.len]) |*dst, src| {
                dst.* = .{
                    .start = src.start,
                    .end = src.end,
                    .pattern_id = safePatternId(src.pattern_id),
                    .u16_start = src.u16_start,
                    .u16_end = src.u16_end,
                };
            }
        }

        const text_slice = if (le.text.len > 0) le.text else le.bytes;
        const c_ev = webgrep_line_event_t{
            .path_ptr = if (le.source_id.len > 0) le.source_id.ptr else null,
            .path_len = le.source_id.len,
            .line_number = le.line_number,
            .byte_offset = le.absolute_offset,
            .column = le.column orelse 0,
            .u16_column = le.u16_column orelse 0,
            .text_ptr = if (text_slice.len > 0) text_slice.ptr else null,
            .text_len = text_slice.len,
            .bytes_ptr = if (le.bytes.len > 0) le.bytes.ptr else null,
            .bytes_len = le.bytes.len,
            .replaced_ptr = if (le.replaced) |r| (if (r.len > 0) r.ptr else null) else null,
            .replaced_len = if (le.replaced) |r| r.len else 0,
            .matches_ptr = if (c_spans.len > 0) c_spans.ptr else (&empty_spans)[0..0].ptr,
            .matches_len = c_spans.len,
            .is_context = if (is_context) 1 else 0,
            .truncated = if (le.truncated) 1 else 0,
            .line_number_known = if (le.line_number_known) 1 else 0,
        };

        const rc = cb(&c_ev, self.userdata);
        if (rc != 0) {
            self.stopped = true;
            return .stop;
        }
        return .cont;
    }
};

pub fn populateCSummary(out_summary: ?*webgrep_summary_t, res: sink_mod.Result, stopped_by_cb: bool) void {
    const s = out_summary orelse return;
    s.* = .{
        .matched_lines = res.matched_lines,
        .matches = res.matches,
        .bytes_searched = res.bytes_searched,
        .bytes_read = res.bytes_read,
        .elapsed_ns = res.elapsed_ns,
        .stopped = if (stopped_by_cb or res.outcome == .stopped) 1 else 0,
        .partial = if (res.partial) 1 else 0,
        .binary_detected = if (res.binary_offset != null or res.outcome == .binary_quit or res.outcome == .binary_matched) 1 else 0,
        .limit_hit = @intFromEnum(res.limit_hit),
        .resume_at = res.resume_at orelse 0,
        .has_resume_at = if (res.resume_at != null) 1 else 0,
    };
}

// ============================================================================
// Exported C ABI Functions (20 Functions)
// ============================================================================

pub export fn webgrep_version() callconv(.c) [*:0]const u8 {
    return "0.10.3";
}

pub export fn webgrep_find_options_default() callconv(.c) webgrep_find_options_t {
    return .{};
}

pub export fn webgrep_regex_options_default() callconv(.c) webgrep_regex_options_t {
    return .{};
}

pub export fn webgrep_config_default() callconv(.c) webgrep_config_t {
    return .{};
}

pub export fn webgrep_tree_config_default() callconv(.c) webgrep_tree_config_t {
    return .{};
}

pub export fn webgrep_matcher_compile_literal(
    pattern_ptr: ?[*]const u8,
    pattern_len: usize,
    opts: ?*const webgrep_find_options_t,
    out_matcher: ?*?*webgrep_matcher_t,
) callconv(.c) c_int {
    const out = out_matcher orelse return WEBGREP_ERR_INVALID_ARG;
    out.* = null;
    if (pattern_ptr == null and pattern_len > 0) return WEBGREP_ERR_INVALID_ARG;

    const find_opts = toFindOptions(opts) orelse return WEBGREP_ERR_INVALID_ARG;
    const pat: []const u8 = if (pattern_ptr) |p| p[0..pattern_len] else "";
    const alloc = activeAllocator();

    var ok = false;
    const owned = if (pat.len > 0)
        alloc.dupe(u8, pat) catch return WEBGREP_ERR_OUT_OF_MEMORY
    else
        @as([]u8, &.{});
    defer if (!ok and owned.len > 0) alloc.free(owned);

    const f = finder_mod.Finder.init(owned, find_opts) catch |err| return switch (err) {
        error.PatternHasNewline => WEBGREP_ERR_SYNTAX,
        error.PatternCountExceeded, error.PatternBytesExceeded => WEBGREP_ERR_TOO_LARGE,
    };

    const box = alloc.create(MatcherBox) catch return WEBGREP_ERR_OUT_OF_MEMORY;
    box.* = .{
        .allocator = alloc,
        .payload = .{
            .literal = .{
                .owned_pattern = owned,
                .finder = f,
            },
        },
    };
    box.bindAnyMatcher();
    ok = true;
    out.* = @ptrCast(box);
    return WEBGREP_OK;
}

pub export fn webgrep_matcher_compile_multi(
    patterns_ptr: ?[*]const webgrep_pattern_t,
    patterns_len: usize,
    opts: ?*const webgrep_find_options_t,
    out_matcher: ?*?*webgrep_matcher_t,
) callconv(.c) c_int {
    const out = out_matcher orelse return WEBGREP_ERR_INVALID_ARG;
    out.* = null;
    if (patterns_ptr == null and patterns_len > 0) return WEBGREP_ERR_INVALID_ARG;

    const find_opts = toFindOptions(opts) orelse return WEBGREP_ERR_INVALID_ARG;
    const alloc = activeAllocator();

    if (patterns_len > 0) {
        const c_pats = patterns_ptr.?[0..patterns_len];
        for (c_pats) |cp| {
            if (cp.ptr == null and cp.len > 0) return WEBGREP_ERR_INVALID_ARG;
        }
    }

    var ok = false;
    const owned_patterns = if (patterns_len > 0)
        alloc.alloc([]u8, patterns_len) catch return WEBGREP_ERR_OUT_OF_MEMORY
    else
        @as([][]u8, &.{});
    var initialized_count: usize = 0;
    defer if (!ok) {
        for (owned_patterns[0..initialized_count]) |p| {
            if (p.len > 0) alloc.free(p);
        }
        if (owned_patterns.len > 0) alloc.free(owned_patterns);
    };

    const pattern_slices = if (patterns_len > 0)
        alloc.alloc([]const u8, patterns_len) catch return WEBGREP_ERR_OUT_OF_MEMORY
    else
        @as([][]const u8, &.{});
    defer if (!ok and pattern_slices.len > 0) alloc.free(pattern_slices);

    if (patterns_len > 0) {
        const c_pats = patterns_ptr.?[0..patterns_len];
        for (c_pats, 0..) |cp, i| {
            const raw: []const u8 = if (cp.ptr) |p| p[0..cp.len] else "";
            const duped = if (raw.len > 0)
                alloc.dupe(u8, raw) catch return WEBGREP_ERR_OUT_OF_MEMORY
            else
                @as([]u8, &.{});
            owned_patterns[i] = duped;
            pattern_slices[i] = duped;
            initialized_count += 1;
        }
    }

    var m = multi_mod.Multi.init(alloc, pattern_slices, find_opts) catch |err| return switch (err) {
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
        error.PatternHasNewline => WEBGREP_ERR_SYNTAX,
        error.PatternCountExceeded, error.PatternBytesExceeded => WEBGREP_ERR_TOO_LARGE,
    };
    defer if (!ok) m.deinit();

    const box = alloc.create(MatcherBox) catch return WEBGREP_ERR_OUT_OF_MEMORY;
    box.* = .{
        .allocator = alloc,
        .payload = .{
            .multi = .{
                .owned_patterns = owned_patterns,
                .pattern_slices = pattern_slices,
                .engine = m,
            },
        },
    };
    box.bindAnyMatcher();
    ok = true;
    out.* = @ptrCast(box);
    return WEBGREP_OK;
}

pub export fn webgrep_matcher_compile_regex(
    pattern_ptr: ?[*]const u8,
    pattern_len: usize,
    opts: ?*const webgrep_regex_options_t,
    out_diag: ?*webgrep_compile_diag_t,
    out_matcher: ?*?*webgrep_matcher_t,
) callconv(.c) c_int {
    if (out_diag) |d| d.* = .{};
    const out = out_matcher orelse return WEBGREP_ERR_INVALID_ARG;
    out.* = null;
    if (pattern_ptr == null and pattern_len > 0) return WEBGREP_ERR_INVALID_ARG;

    const re_opts = toRegexOptions(opts) orelse return WEBGREP_ERR_INVALID_ARG;
    const pat: []const u8 = if (pattern_ptr) |p| p[0..pattern_len] else "";
    const alloc = activeAllocator();

    var ok = false;
    var z_diag: regex_mod.CompileDiagnostic = .{};
    var re = regex_mod.Regex.initDiagnostic(alloc, pat, re_opts, &z_diag) catch |err| {
        fillCDiag(out_diag, z_diag);
        return mapRegexError(err);
    };
    defer if (!ok) re.deinit();

    const box = alloc.create(MatcherBox) catch return WEBGREP_ERR_OUT_OF_MEMORY;
    box.* = .{
        .allocator = alloc,
        .payload = .{ .regex = re },
    };
    box.bindAnyMatcher();
    ok = true;
    out.* = @ptrCast(box);
    return WEBGREP_OK;
}

pub export fn webgrep_matcher_compile_regex_set(
    patterns_ptr: ?[*]const webgrep_pattern_t,
    patterns_len: usize,
    opts: ?*const webgrep_regex_options_t,
    out_diag: ?*webgrep_compile_diag_t,
    out_matcher: ?*?*webgrep_matcher_t,
) callconv(.c) c_int {
    if (out_diag) |d| d.* = .{};
    const out = out_matcher orelse return WEBGREP_ERR_INVALID_ARG;
    out.* = null;
    if (patterns_ptr == null and patterns_len > 0) return WEBGREP_ERR_INVALID_ARG;

    const re_opts = toRegexOptions(opts) orelse return WEBGREP_ERR_INVALID_ARG;
    const alloc = activeAllocator();

    const slices = alloc.alloc([]const u8, patterns_len) catch return WEBGREP_ERR_OUT_OF_MEMORY;
    defer alloc.free(slices);

    if (patterns_len > 0) {
        const c_pats = patterns_ptr.?[0..patterns_len];
        for (c_pats, 0..) |cp, i| {
            if (cp.ptr == null and cp.len > 0) return WEBGREP_ERR_INVALID_ARG;
            slices[i] = if (cp.ptr) |p| p[0..cp.len] else "";
        }
    }

    var ok = false;
    var z_diag: regex_mod.CompileDiagnostic = .{};
    var rs = regex_mod.RegexSet.initDiagnostic(alloc, slices, re_opts, &z_diag) catch |err| {
        fillCDiag(out_diag, z_diag);
        return mapRegexError(err);
    };
    defer if (!ok) rs.deinit();

    const box = alloc.create(MatcherBox) catch return WEBGREP_ERR_OUT_OF_MEMORY;
    box.* = .{
        .allocator = alloc,
        .payload = .{ .regex_set = rs },
    };
    box.bindAnyMatcher();
    ok = true;
    out.* = @ptrCast(box);
    return WEBGREP_OK;
}

pub export fn webgrep_matcher_free(matcher: ?*webgrep_matcher_t) callconv(.c) void {
    const ptr = matcher orelse return;
    const box: *MatcherBox = @ptrCast(@alignCast(ptr));
    const alloc = box.allocator;
    box.deinit();
    alloc.destroy(box);
}

pub export fn webgrep_scratch_new() callconv(.c) ?*webgrep_scratch_t {
    const alloc = activeAllocator();
    const box = alloc.create(ScratchBox) catch return null;
    box.* = .{
        .allocator = alloc,
        .scratch = searcher.Scratch.init(alloc),
        .regex_scratch = regex_mod.RegexScratch.init(alloc),
    };
    return @ptrCast(box);
}

pub export fn webgrep_scratch_free(scratch: ?*webgrep_scratch_t) callconv(.c) void {
    const ptr = scratch orelse return;
    const box: *ScratchBox = @ptrCast(@alignCast(ptr));
    const alloc = box.allocator;
    box.scratch.deinit();
    box.regex_scratch.deinit();
    alloc.destroy(box);
}

pub export fn webgrep_find(
    matcher: ?*const webgrep_matcher_t,
    haystack_ptr: ?[*]const u8,
    haystack_len: usize,
    start_offset: usize,
    out_match: ?*webgrep_match_t,
) callconv(.c) c_int {
    const m_ptr = matcher orelse return WEBGREP_ERR_INVALID_ARG;
    const out = out_match orelse return WEBGREP_ERR_INVALID_ARG;
    out.* = .{};

    if (haystack_ptr == null and haystack_len > 0) return WEBGREP_ERR_INVALID_ARG;
    if (start_offset > haystack_len) return WEBGREP_ERR_INVALID_ARG;

    const hay: []const u8 = if (haystack_ptr) |p| p[0..haystack_len] else "";
    const box: *const MatcherBox = @ptrCast(@alignCast(m_ptr));

    if (box.any_matcher.find(hay, start_offset, .earliest)) |hit| {
        out.* = .{
            .start = hit.start,
            .end = hit.end,
            .pattern_id = hit.pattern_id orelse 0,
            .has_pattern_id = if (hit.pattern_id != null) 1 else 0,
        };
        return 1;
    }
    return 0;
}

pub export fn webgrep_regex_set_matches(
    matcher: ?*const webgrep_matcher_t,
    haystack_ptr: ?[*]const u8,
    haystack_len: usize,
    out_ids_ptr: ?[*]u32,
    out_ids_cap: usize,
    out_count: ?*usize,
) callconv(.c) c_int {
    const m_ptr = matcher orelse return WEBGREP_ERR_INVALID_ARG;
    const count_ptr = out_count orelse return WEBGREP_ERR_INVALID_ARG;
    count_ptr.* = 0;

    if (haystack_ptr == null and haystack_len > 0) return WEBGREP_ERR_INVALID_ARG;
    if (out_ids_ptr == null and out_ids_cap > 0) return WEBGREP_ERR_INVALID_ARG;

    const box: *const MatcherBox = @ptrCast(@alignCast(m_ptr));
    const rs: *const regex_mod.RegexSet = switch (box.payload) {
        .regex_set => |*set| set,
        else => return WEBGREP_ERR_INVALID_ARG,
    };

    const hay: []const u8 = if (haystack_ptr) |p| p[0..haystack_len] else "";
    var empty_ids: [0]u32 = .{};
    const out_slice: []u32 = if (out_ids_ptr) |p| p[0..out_ids_cap] else empty_ids[0..];
    count_ptr.* = rs.matches(hay, out_slice);
    return WEBGREP_OK;
}

pub export fn webgrep_search_slice(
    matcher: ?*const webgrep_matcher_t,
    data_ptr: ?[*]const u8,
    data_len: usize,
    cfg: ?*const webgrep_config_t,
    on_line: webgrep_line_cb,
    userdata: ?*anyopaque,
    out_summary: ?*webgrep_summary_t,
) callconv(.c) c_int {
    if (out_summary) |s| s.* = .{};
    const m_ptr = matcher orelse return WEBGREP_ERR_INVALID_ARG;
    if (data_ptr == null and data_len > 0) return WEBGREP_ERR_INVALID_ARG;

    const alloc = activeAllocator();
    var filter_bridge: CLineFilterBridge = undefined;
    var cfg_guard: ConfigGuard = .{};
    defer cfg_guard.deinit();
    const z_cfg = buildSearchConfigWithAlloc(alloc, cfg, &filter_bridge, &cfg_guard) catch |err| return switch (err) {
        error.InvalidArg => WEBGREP_ERR_INVALID_ARG,
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
    };
    const hay: []const u8 = if (data_ptr) |p| p[0..data_len] else "";
    const box: *const MatcherBox = @ptrCast(@alignCast(m_ptr));

    var sink = CLineEventSink{
        .allocator = alloc,
        .on_line = on_line,
        .userdata = userdata,
    };

    const res = searcher.searchSourceSlice(
        CLineEventSink,
        &sink,
        "",
        hay,
        &box.any_matcher,
        z_cfg,
    ) catch |err| return switch (err) {
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
        error.ContextLinesExceeded,
        error.DecodeLimit,
        error.BufferLimit,
        error.BudgetExceeded,
        => WEBGREP_ERR_BUDGET_EXCEEDED,
    };

    populateCSummary(out_summary, res, sink.stopped);
    if (sink.oom) return WEBGREP_ERR_OUT_OF_MEMORY;
    if (res.soft_error != null) return WEBGREP_ERR_IO;
    if (res.limit_hit == .decompressed_bytes) return WEBGREP_ERR_BUDGET_EXCEEDED;
    return WEBGREP_OK;
}

pub export fn webgrep_search_reader(
    matcher: ?*const webgrep_matcher_t,
    read_cb: webgrep_read_cb,
    read_userdata: ?*anyopaque,
    cfg: ?*const webgrep_config_t,
    on_line: webgrep_line_cb,
    line_userdata: ?*anyopaque,
    out_summary: ?*webgrep_summary_t,
) callconv(.c) c_int {
    if (out_summary) |s| s.* = .{};
    const m_ptr = matcher orelse return WEBGREP_ERR_INVALID_ARG;
    const r_cb = read_cb orelse return WEBGREP_ERR_INVALID_ARG;

    const alloc = activeAllocator();
    var filter_bridge: CLineFilterBridge = undefined;
    var cfg_guard: ConfigGuard = .{};
    defer cfg_guard.deinit();
    const raw_cfg = buildSearchConfigWithAlloc(alloc, cfg, &filter_bridge, &cfg_guard) catch |err| return switch (err) {
        error.InvalidArg => WEBGREP_ERR_INVALID_ARG,
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
    };
    const z_cfg = config_mod.serviceConfig(raw_cfg);
    const box: *const MatcherBox = @ptrCast(@alignCast(m_ptr));

    var sink = CLineEventSink{
        .allocator = alloc,
        .on_line = on_line,
        .userdata = line_userdata,
    };
    var bridge = pull_mod.EventBridge(CLineEventSink){
        .inner = &sink,
        .source_id = "",
        .config = z_cfg,
    };

    const CReadCtx = struct {
        cb: *const fn (buf: [*c]u8, cap: usize, out_n: [*c]usize, userdata: ?*anyopaque) callconv(.c) c_int,
        userdata: ?*anyopaque,
        failed: bool = false,

        fn read(raw: *anyopaque, dest: []u8) config_mod.ReadError!usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (dest.len == 0) return 0;
            var n: usize = 0;
            const rc = self.cb(dest.ptr, dest.len, &n, self.userdata);
            if (rc != 0 or n > dest.len) {
                self.failed = true;
                return error.ReadFailed;
            }
            return n;
        }
    };

    var rctx = CReadCtx{
        .cb = r_cb,
        .userdata = read_userdata,
    };

    state_mod.resetStats(&box.any_matcher);
    const res = pipeline_mod.drive(
        pull_mod.EventBridge(CLineEventSink),
        alloc,
        &bridge,
        &box.any_matcher,
        z_cfg,
        "",
        CReadCtx.read,
        &rctx,
    ) catch |err| return switch (err) {
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
        error.ContextLinesExceeded,
        error.DecodeLimit,
        error.BufferLimit,
        error.BudgetExceeded,
        => WEBGREP_ERR_BUDGET_EXCEEDED,
        else => WEBGREP_ERR_IO,
    };

    pull_mod.emitSummary(CLineEventSink, &sink, "", z_cfg, res);
    populateCSummary(out_summary, res, sink.stopped);
    if (sink.oom) return WEBGREP_ERR_OUT_OF_MEMORY;
    if (rctx.failed or res.soft_error != null) return WEBGREP_ERR_IO;
    if (res.limit_hit == .decompressed_bytes) return WEBGREP_ERR_BUDGET_EXCEEDED;
    return WEBGREP_OK;
}

pub export fn webgrep_search_archive_slice(
    matcher: ?*const webgrep_matcher_t,
    archive_ptr: ?[*]const u8,
    archive_len: usize,
    tree_cfg: ?*const webgrep_tree_config_t,
    on_line: webgrep_line_cb,
    userdata: ?*anyopaque,
    out_summary: ?*webgrep_tree_summary_t,
) callconv(.c) c_int {
    if (out_summary) |s| s.* = .{};
    const m_ptr = matcher orelse return WEBGREP_ERR_INVALID_ARG;
    if (archive_ptr == null and archive_len > 0) return WEBGREP_ERR_INVALID_ARG;

    const alloc = activeAllocator();
    const c_tcfg = if (tree_cfg) |tc| tc.* else webgrep_tree_config_default();
    var filter_bridge: CLineFilterBridge = undefined;
    var cfg_guard: ConfigGuard = .{};
    defer cfg_guard.deinit();
    const z_search_cfg = buildSearchConfigWithAlloc(alloc, &c_tcfg.search, &filter_bridge, &cfg_guard) catch |err| return switch (err) {
        error.InvalidArg => WEBGREP_ERR_INVALID_ARG,
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
    };

    var entry_bridge: CArchiveFilterBridge = undefined;
    const z_tcfg = buildTreeConfig(c_tcfg, z_search_cfg, &entry_bridge) orelse return WEBGREP_ERR_INVALID_ARG;

    const archive_bytes: []const u8 = if (archive_ptr) |p| p[0..archive_len] else "";
    const box: *const MatcherBox = @ptrCast(@alignCast(m_ptr));

    var tree = archive_mod.ArchiveTree.initFromSlice(alloc, archive_bytes, z_tcfg.archive) catch |err| return switch (err) {
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
        error.ArchiveLimit => WEBGREP_ERR_ARCHIVE_LIMIT,
        error.PathTraversal => WEBGREP_ERR_PATH_TRAVERSAL,
        error.UnsupportedFormat => WEBGREP_ERR_UNSUPPORTED_FORMAT,
        error.CorruptArchive => WEBGREP_ERR_CORRUPT_ARCHIVE,
    };
    defer tree.deinit();

    var sink = CLineEventSink{
        .allocator = alloc,
        .on_line = on_line,
        .userdata = userdata,
    };

    const sum = tree_mod.searchTree(
        CLineEventSink,
        alloc,
        std.Io.failing,
        &sink,
        tree.source(),
        "",
        &box.any_matcher,
        z_tcfg,
    ) catch |err| return switch (err) {
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
        error.ContextLinesExceeded,
        error.BudgetExceeded,
        error.BufferLimit,
        error.DecodeLimit,
        error.GlobCountExceeded,
        error.GlobTooLong,
        error.GlobBraceDepthExceeded,
        => WEBGREP_ERR_BUDGET_EXCEEDED,
        else => WEBGREP_ERR_CORRUPT_ARCHIVE,
    };

    if (out_summary) |s| {
        s.* = .{
            .files_searched = sum.searches,
            .matched_files = sum.searches_with_match,
            .matched_lines = sum.matched_lines,
            .matches = sum.matches,
            .bytes_searched = sum.bytes_searched,
            .files_skipped_binary = sink.binary_skipped,
            .files_failed = sum.sources_failed,
            .stopped = if (sink.stopped) 1 else 0,
        };
    }
    if (sink.oom) return WEBGREP_ERR_OUT_OF_MEMORY;
    return WEBGREP_OK;
}

pub export fn webgrep_probe_options_default() callconv(.c) webgrep_probe_options_t {
    return .{};
}

pub export fn webgrep_probe_line_slice(
    data_ptr: ?[*]const u8,
    data_len: usize,
    offset: u64,
    opts: ?*const webgrep_probe_options_t,
    out_probe: ?*webgrep_line_probe_t,
) callconv(.c) c_int {
    const out = out_probe orelse return WEBGREP_ERR_INVALID_ARG;
    out.* = .{};
    if (data_ptr == null and data_len > 0) return WEBGREP_ERR_INVALID_ARG;

    const hay: []const u8 = if (data_ptr) |p| p[0..data_len] else "";
    const z_opts: probe_mod.ProbeOptions = if (opts) |o| .{
        .delimiter = o.delimiter,
        .strip_crlf = o.strip_crlf != 0,
        .max_line_bytes = if (o.max_line_bytes > 0) o.max_line_bytes else 2 * 1024 * 1024,
    } else .{};

    const lp = probe_mod.probeLineSlice(hay, offset, z_opts) orelse return 0;
    out.* = .{
        .start_offset = lp.start_offset,
        .end_offset = lp.end_offset,
        .raw_end_offset = lp.raw_end_offset,
        .bytes_ptr = if (lp.bytes.len > 0) lp.bytes.ptr else data_ptr,
        .bytes_len = lp.bytes.len,
        .truncated_left = if (lp.truncated_left) 1 else 0,
        .truncated_right = if (lp.truncated_right) 1 else 0,
    };
    return 1;
}

pub export fn webgrep_search_reverse_slice(
    matcher: ?*const webgrep_matcher_t,
    data_ptr: ?[*]const u8,
    data_len: usize,
    cfg: ?*const webgrep_config_t,
    on_line: webgrep_line_cb,
    userdata: ?*anyopaque,
    out_summary: ?*webgrep_summary_t,
) callconv(.c) c_int {
    if (out_summary) |s| s.* = .{};
    const m_ptr = matcher orelse return WEBGREP_ERR_INVALID_ARG;
    if (data_ptr == null and data_len > 0) return WEBGREP_ERR_INVALID_ARG;

    const alloc = activeAllocator();
    var filter_bridge: CLineFilterBridge = undefined;
    var cfg_guard: ConfigGuard = .{};
    defer cfg_guard.deinit();
    const z_cfg = buildSearchConfigWithAlloc(alloc, cfg, &filter_bridge, &cfg_guard) catch |err| return switch (err) {
        error.InvalidArg => WEBGREP_ERR_INVALID_ARG,
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
    };
    const hay: []const u8 = if (data_ptr) |p| p[0..data_len] else "";
    const box: *const MatcherBox = @ptrCast(@alignCast(m_ptr));

    var sink = CLineEventSink{
        .allocator = alloc,
        .on_line = on_line,
        .userdata = userdata,
    };

    const res = searcher.searchSourceReverseSlice(
        CLineEventSink,
        &sink,
        "",
        hay,
        &box.any_matcher,
        z_cfg,
    ) catch |err| return switch (err) {
        error.OutOfMemory => WEBGREP_ERR_OUT_OF_MEMORY,
        error.ContextLinesExceeded,
        error.DecodeLimit,
        error.BufferLimit,
        error.BudgetExceeded,
        => WEBGREP_ERR_BUDGET_EXCEEDED,
    };

    populateCSummary(out_summary, res, sink.stopped);
    if (sink.oom) return WEBGREP_ERR_OUT_OF_MEMORY;
    if (res.soft_error != null) return WEBGREP_ERR_IO;
    if (res.limit_hit == .decompressed_bytes) return WEBGREP_ERR_BUDGET_EXCEEDED;
    return WEBGREP_OK;
}

comptime {
    _ = @import("c_api_ext.zig");
}

// ============================================================================
// Unit Tests
// ============================================================================

test "c_api: version and options default" {
    const ver = std.mem.span(webgrep_version());
    try std.testing.expectEqualStrings("0.10.3", ver);

    const fopts = webgrep_find_options_default();
    try std.testing.expectEqual(@as(c_int, 0), fopts.case_mode);
    try std.testing.expectEqual(@as(u8, 1), fopts.unicode_case);
    try std.testing.expectEqual(@as(usize, 0), fopts.max_patterns);
    try std.testing.expectEqual(@as(usize, 0), fopts.max_pattern_bytes);
    try std.testing.expectEqual(@as(usize, 0), fopts.max_unicode_variants);

    const ropts = webgrep_regex_options_default();
    try std.testing.expectEqual(@as(c_int, 0), ropts.case_mode);
    try std.testing.expectEqual(@as(u8, 1), ropts.unicode_case);
    try std.testing.expectEqual(@as(u8, 0), ropts.multiline);
    try std.testing.expectEqual(@as(usize, 0), ropts.max_repeat);
    try std.testing.expectEqual(@as(usize, 0), ropts.max_recursion_depth);
    try std.testing.expectEqual(@as(usize, 0), ropts.max_patterns);
    try std.testing.expectEqual(@as(usize, 0), ropts.max_pattern_bytes);

    const cfg = webgrep_config_default();
    try std.testing.expect(cfg.scratch == null);
    try std.testing.expectEqual(@as(u8, 1), cfg.line_number);
    try std.testing.expectEqual(@as(u32, 0), cfg.max_context_lines);
    try std.testing.expectEqual(@as(u64, 0), cfg.max_compression_ratio);
    try std.testing.expectEqual(@as(u64, 0), cfg.time_budget_ns);
    try std.testing.expectEqual(@as(u64, 0), cfg.max_output_bytes);

    const tcfg = webgrep_tree_config_default();
    try std.testing.expectEqual(@as(c_int, 0), tcfg.format);
    try std.testing.expectEqual(@as(u8, 1), tcfg.skip_git);
    try std.testing.expectEqual(@as(usize, 0), tcfg.max_ignore_file_bytes);
    try std.testing.expectEqual(@as(usize, 0), tcfg.max_glob_rules);
    try std.testing.expectEqual(@as(usize, 0), tcfg.max_glob_rule_len);
    try std.testing.expectEqual(@as(usize, 0), tcfg.max_glob_brace_depth);
}

test "c_api: custom limits exceeding former hard caps" {
    var ropts = webgrep_regex_options_default();
    ropts.max_repeat = 2000;
    ropts.max_inst = 15000;
    var diag: webgrep_compile_diag_t = .{};
    var re_m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_regex("a{1200}", 7, &ropts, &diag, &re_m));
    defer webgrep_matcher_free(re_m);

    var high_ctx_cfg = webgrep_config_default();
    high_ctx_cfg.max_context_lines = 25;
    high_ctx_cfg.before_context = 20;
    var sum: webgrep_summary_t = .{};
    const slice_text = "ctx before\nhello user_42 world\nctx after\n";
    try std.testing.expectEqual(WEBGREP_OK, webgrep_search_slice(
        re_m,
        slice_text.ptr,
        slice_text.len,
        &high_ctx_cfg,
        null,
        null,
        &sum,
    ));
}

test "c_api: compile literal, multi, regex, regex_set and find" {
    const fopts = webgrep_find_options_default();
    var lit_m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_literal("needle", 6, &fopts, &lit_m));
    defer webgrep_matcher_free(lit_m);

    var cm: webgrep_match_t = .{};
    const hay = "xx needle yy";
    try std.testing.expectEqual(@as(c_int, 1), webgrep_find(lit_m, hay.ptr, hay.len, 0, &cm));
    try std.testing.expectEqual(@as(usize, 3), cm.start);
    try std.testing.expectEqual(@as(usize, 9), cm.end);

    const pats = [_]webgrep_pattern_t{
        .{ .ptr = "alpha", .len = 5 },
        .{ .ptr = "beta", .len = 4 },
    };
    var multi_m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_multi(&pats, pats.len, &fopts, &multi_m));
    defer webgrep_matcher_free(multi_m);

    const hay2 = "zz beta alpha";
    try std.testing.expectEqual(@as(c_int, 1), webgrep_find(multi_m, hay2.ptr, hay2.len, 0, &cm));
    try std.testing.expectEqual(@as(u32, 1), cm.pattern_id);
    try std.testing.expectEqual(@as(u8, 1), cm.has_pattern_id);

    const ropts = webgrep_regex_options_default();
    var diag: webgrep_compile_diag_t = .{};
    var re_m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_regex("id_[0-9]+", 9, &ropts, &diag, &re_m));
    defer webgrep_matcher_free(re_m);

    const hay3 = "user id_42 ok";
    try std.testing.expectEqual(@as(c_int, 1), webgrep_find(re_m, hay3.ptr, hay3.len, 0, &cm));
    try std.testing.expectEqual(@as(usize, 5), cm.start);
    try std.testing.expectEqual(@as(usize, 10), cm.end);

    var set_m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_regex_set(&pats, pats.len, &ropts, &diag, &set_m));
    defer webgrep_matcher_free(set_m);

    var ids: [4]u32 = undefined;
    var count: usize = 0;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_regex_set_matches(set_m, hay2.ptr, hay2.len, &ids, ids.len, &count));
    try std.testing.expectEqual(@as(usize, 2), count);
    try std.testing.expectEqual(@as(u32, 0), ids[0]);
    try std.testing.expectEqual(@as(u32, 1), ids[1]);
}

test "c_api: scratch pool allocation" {
    const scratch = webgrep_scratch_new();
    try std.testing.expect(scratch != null);
    webgrep_scratch_free(scratch);
    webgrep_scratch_free(null);
}

test "c_api: search_slice with callback and scratch" {
    const ropts = webgrep_regex_options_default();
    var diag: webgrep_compile_diag_t = .{};
    var re_m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_regex("val=([0-9]+)", 12, &ropts, &diag, &re_m));
    defer webgrep_matcher_free(re_m);

    const scratch = webgrep_scratch_new();
    defer webgrep_scratch_free(scratch);

    var cfg = webgrep_config_default();
    cfg.scratch = scratch;
    const rep = "num:$1";
    cfg.replacement_ptr = rep.ptr;
    cfg.replacement_len = rep.len;

    const Ctx = struct {
        lines: usize = 0,
        saw_rep: bool = false,
        fn onLine(ev: *const webgrep_line_event_t, userdata: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(userdata.?));
            if (ev.is_context == 0) {
                self.lines += 1;
                if (ev.replaced_ptr) |rp| {
                    if (std.mem.find(u8, rp[0..ev.replaced_len], "num:99") != null) {
                        self.saw_rep = true;
                    }
                }
            }
            return 0;
        }
    };

    var ctx = Ctx{};
    var sum: webgrep_summary_t = .{};
    const data = "first line\nrow val=99 done\n";
    try std.testing.expectEqual(WEBGREP_OK, webgrep_search_slice(re_m, data.ptr, data.len, &cfg, Ctx.onLine, &ctx, &sum));
    try std.testing.expectEqual(@as(usize, 1), ctx.lines);
    try std.testing.expect(ctx.saw_rep);
    try std.testing.expectEqual(@as(u64, 1), sum.matched_lines);
}

test "c_api: search_reader streaming" {
    var m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_literal("HIT", 3, null, &m));
    defer webgrep_matcher_free(m);

    const Stream = struct {
        payload: []const u8 = "a\nb HIT 1\nc HIT 2\n",
        pos: usize = 0,
        hits: usize = 0,
        fn onRead(buf: [*c]u8, cap: usize, out_n: [*c]usize, userdata: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(userdata.?));
            if (self.pos >= self.payload.len) {
                out_n.* = 0;
                return 0;
            }
            const n = @min(@min(cap, 5), self.payload.len - self.pos);
            @memcpy(buf[0..n], self.payload[self.pos .. self.pos + n]);
            self.pos += n;
            out_n.* = n;
            return 0;
        }
        fn onLine(ev: *const webgrep_line_event_t, userdata: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(userdata.?));
            if (ev.is_context == 0) self.hits += 1;
            return 0;
        }
    };

    var st = Stream{};
    var sum: webgrep_summary_t = .{};
    const cfg = webgrep_config_default();
    try std.testing.expectEqual(WEBGREP_OK, webgrep_search_reader(m, Stream.onRead, &st, &cfg, Stream.onLine, &st, &sum));
    try std.testing.expectEqual(@as(usize, 2), st.hits);
    try std.testing.expectEqual(@as(u64, 2), sum.matched_lines);
}

test "c_api: search_archive_slice on in-memory tar" {
    var m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_literal("TAR_MATCH", 9, null, &m));
    defer webgrep_matcher_free(m);

    const content = "hello TAR_MATCH world\n";
    var tar_buf: [2048]u8 = undefined;
    var fixed_w: std.Io.Writer = .fixed(&tar_buf);
    var tw: std.tar.Writer = .{ .underlying_writer = &fixed_w };
    try tw.writeFileBytes("dir/test.txt", content, .{ .mode = 0o644 });
    try tw.finishPedantically();

    const tcfg = webgrep_tree_config_default();
    var tsum: webgrep_tree_summary_t = .{};
    const written = fixed_w.buffered();
    try std.testing.expectEqual(WEBGREP_OK, webgrep_search_archive_slice(m, written.ptr, written.len, &tcfg, null, null, &tsum));
    try std.testing.expectEqual(@as(u64, 1), tsum.matched_files);
    try std.testing.expectEqual(@as(u64, 1), tsum.matched_lines);
}

test "c_api: adversarial streaming reader callbacks and corrupt archives" {
    var m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_literal("HIT", 3, null, &m));
    defer webgrep_matcher_free(m);

    const BadReader = struct {
        fn overflowRead(_: [*c]u8, cap: usize, out_n: [*c]usize, _: ?*anyopaque) callconv(.c) c_int {
            out_n.* = cap + 1;
            return 0;
        }
        fn failRead(_: [*c]u8, _: usize, _: [*c]usize, _: ?*anyopaque) callconv(.c) c_int {
            return -1;
        }
    };

    var sum: webgrep_summary_t = .{};
    try std.testing.expectEqual(WEBGREP_ERR_IO, webgrep_search_reader(m, BadReader.overflowRead, null, null, null, null, &sum));
    try std.testing.expectEqual(WEBGREP_ERR_IO, webgrep_search_reader(m, BadReader.failRead, null, null, null, null, &sum));

    const corrupt = "PK\x03\x04corrupt_zip_payload";
    var tsum: webgrep_tree_summary_t = .{};
    try std.testing.expectEqual(WEBGREP_ERR_CORRUPT_ARCHIVE, webgrep_search_archive_slice(m, corrupt.ptr, corrupt.len, null, null, null, &tsum));
}

test "c_api: null options parity, byte_range, line_number_mode, line_filter, reverse tail, probe, and archive entry_filter" {
    // 1. #56 Finding 13: NULL options must match webgrep_find_options_default() / webgrep_regex_options_default()
    const fdef = webgrep_find_options_default();
    try std.testing.expectEqual(toFindOptions(&fdef).?, toFindOptions(null).?);
    try std.testing.expect(toFindOptions(null).?.unicode_case);

    const rdef = webgrep_regex_options_default();
    try std.testing.expectEqual(toRegexOptions(&rdef).?, toRegexOptions(null).?);
    try std.testing.expect(toRegexOptions(null).?.unicode_case);

    // 2. webgrep_probe_line_slice
    const probe_doc = "alpha\r\nbeta line\r\ngamma";
    var lp: webgrep_line_probe_t = .{};
    try std.testing.expectEqual(@as(c_int, 1), webgrep_probe_line_slice(probe_doc.ptr, probe_doc.len, 9, null, &lp));
    try std.testing.expectEqual(@as(u64, 7), lp.start_offset);
    try std.testing.expectEqual(@as(u64, 16), lp.end_offset);
    try std.testing.expectEqual(@as(u64, 18), lp.raw_end_offset);
    try std.testing.expectEqualStrings("beta line", lp.bytes_ptr.?[0..lp.bytes_len]);
    try std.testing.expectEqual(@as(c_int, 0), webgrep_probe_line_slice(probe_doc.ptr, probe_doc.len, probe_doc.len, null, &lp));

    // 3. byte_range ([0..0) empty, mid-file auto unknown vs initial_line_number, range_align_lines) + pre-quota line_filter
    var m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_literal("HIT", 3, null, &m));
    defer webgrep_matcher_free(m);

    const doc = "000 HIT skip\n111 HIT keep\n222 HIT skip\n333 HIT keep\n";
    const Capture = struct {
        count: usize = 0,
        first_ln: u64 = 0,
        last_ln: u64 = 0,
        known: u8 = 255,
        fn onLine(ev: *const webgrep_line_event_t, userdata: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(userdata.?));
            if (ev.is_context == 0) {
                if (self.count == 0) self.first_ln = ev.line_number;
                self.last_ln = ev.line_number;
                self.known = ev.line_number_known;
                self.count += 1;
            }
            return 0;
        }
        fn filterKeep(_: ?*anyopaque, cand: *const webgrep_line_filter_candidate_t) callconv(.c) bool {
            const line = cand.bytes_ptr.?[0..cand.bytes_len];
            return std.mem.find(u8, line, "keep") != null;
        }
    };

    // Empty [0..0) byte range via has_byte_range_end = 1
    {
        var cfg = webgrep_config_default();
        cfg.has_byte_range = 1;
        cfg.has_byte_range_end = 1;
        cfg.byte_range_start = 0;
        cfg.byte_range_end = 0;
        var cap = Capture{};
        var sum: webgrep_summary_t = .{};
        try std.testing.expectEqual(WEBGREP_OK, webgrep_search_slice(m, doc.ptr, doc.len, &cfg, Capture.onLine, &cap, &sum));
        try std.testing.expectEqual(@as(usize, 0), cap.count);
        try std.testing.expectEqual(@as(u64, 0), sum.matched_lines);
    }

    // Mid-file byte_range [13..EOF) with default AUTO -> line_number_known == 0
    {
        var cfg = webgrep_config_default();
        cfg.has_byte_range = 1;
        cfg.byte_range_start = 13;
        var cap = Capture{};
        var sum: webgrep_summary_t = .{};
        try std.testing.expectEqual(WEBGREP_OK, webgrep_search_slice(m, doc.ptr, doc.len, &cfg, Capture.onLine, &cap, &sum));
        try std.testing.expectEqual(@as(usize, 3), cap.count);
        try std.testing.expectEqual(@as(u8, 0), cap.known);
        try std.testing.expectEqual(@as(u64, 0), cap.first_ln);

        // Now supply initial_line_number = 20 -> line_number_known == 1, lines 20, 21, 22
        cfg.initial_line_number = 20;
        cap = .{};
        try std.testing.expectEqual(WEBGREP_OK, webgrep_search_slice(m, doc.ptr, doc.len, &cfg, Capture.onLine, &cap, &sum));
        try std.testing.expectEqual(@as(u8, 1), cap.known);
        try std.testing.expectEqual(@as(u64, 20), cap.first_ln);
        try std.testing.expectEqual(@as(u64, 22), cap.last_ln);

        // #80 Item 8: setting cfg.line_number = 0 disables line numbering (line_number_known == 0, line_number == 0)
        var no_ln_cfg = webgrep_config_default();
        no_ln_cfg.line_number = 0;
        cap = .{};
        try std.testing.expectEqual(WEBGREP_OK, webgrep_search_slice(m, doc.ptr, doc.len, &no_ln_cfg, Capture.onLine, &cap, &sum));
        try std.testing.expectEqual(@as(usize, 4), cap.count);
        try std.testing.expectEqual(@as(u8, 0), cap.known);
        try std.testing.expectEqual(@as(u64, 0), cap.first_ln);
    }

    // Pre-quota line_filter with max_count = 1: skips "000 HIT skip" WITHOUT consuming max_count, emits "111 HIT keep"!
    {
        var cfg = webgrep_config_default();
        cfg.max_count = 1;
        cfg.line_filter = Capture.filterKeep;
        var cap = Capture{};
        var sum: webgrep_summary_t = .{};
        try std.testing.expectEqual(WEBGREP_OK, webgrep_search_slice(m, doc.ptr, doc.len, &cfg, Capture.onLine, &cap, &sum));
        try std.testing.expectEqual(@as(usize, 1), cap.count);
        try std.testing.expectEqual(@as(u64, 2), cap.first_ln);
        try std.testing.expectEqual(@as(u64, 1), sum.matched_lines);
    }

    // 4. webgrep_search_reverse_slice (newest-first + max_results backward resume_at)
    {
        var cfg = webgrep_config_default();
        cfg.initial_line_number = 4;
        cfg.max_results = 1;
        cfg.line_filter = Capture.filterKeep;
        var cap = Capture{};
        var sum: webgrep_summary_t = .{};
        try std.testing.expectEqual(WEBGREP_OK, webgrep_search_reverse_slice(m, doc.ptr, doc.len, &cfg, Capture.onLine, &cap, &sum));
        try std.testing.expectEqual(@as(usize, 1), cap.count);
        try std.testing.expectEqual(@as(u64, 4), cap.first_ln);
        try std.testing.expectEqual(@as(u8, 1), sum.has_resume_at);
        try std.testing.expectEqual(@as(u64, 39), sum.resume_at);
    }

    // 5. webgrep_tree_config_t.entry_filter skips rejected tar entries before max_entry_bytes check
    {
        const keep_body = "HIT inside allowed\n";
        const skip_body = "HIT inside oversized skipped entry that exceeds 32 bytes!\n";
        const tar_bytes = try archive_mod.buildTestTarAlloc(std.testing.allocator, &.{
            .{ .path = "skip.bin", .data = skip_body, .mtime = 1_700_000_000 },
            .{ .path = "keep.txt", .data = keep_body, .mtime = 1_700_000_500 },
        });
        defer std.testing.allocator.free(tar_bytes);

        const EntryFilter = struct {
            saw_mtime: bool = false,
            fn allow(user_data: ?*anyopaque, meta: *const webgrep_archive_entry_meta_t) callconv(.c) bool {
                const self: *@This() = @ptrCast(@alignCast(user_data.?));
                if (meta.has_mtime != 0 and meta.mtime == 1_700_000_500) self.saw_mtime = true;
                const p = meta.path_ptr.?[0..meta.path_len];
                return std.mem.endsWith(u8, p, ".txt");
            }
        };
        var ef = EntryFilter{};
        var tcfg = webgrep_tree_config_default();
        tcfg.max_entry_bytes = 32; // skip.bin > 32B would fail with WEBGREP_ERR_ARCHIVE_LIMIT if not pre-filtered!
        tcfg.entry_filter = EntryFilter.allow;
        tcfg.entry_filter_ctx = &ef;
        var tsum: webgrep_tree_summary_t = .{};
        try std.testing.expectEqual(WEBGREP_OK, webgrep_search_archive_slice(m, tar_bytes.ptr, tar_bytes.len, &tcfg, null, null, &tsum));
        try std.testing.expect(ef.saw_mtime);
        try std.testing.expectEqual(@as(u64, 1), tsum.files_searched);
        try std.testing.expectEqual(@as(u64, 1), tsum.matched_files);
    }
}

test "c_api: custom allocator hook, OOM injection, distinct archive errors, and isolated ratio check" {
    // 1. Custom allocator hook tracks all allocations/frees and can inject OOM
    const AllocTracker = struct {
        alloc_calls: usize = 0,
        free_calls: usize = 0,
        live_bytes: usize = 0,
        fail_after: ?usize = null,

        fn cAlloc(raw_ctx: ?*anyopaque, size: usize, alignment: usize) callconv(.c) ?*anyopaque {
            const self: *@This() = @ptrCast(@alignCast(raw_ctx.?));
            if (self.fail_after) |limit| {
                if (self.alloc_calls >= limit) return null;
            }
            const log2: u6 = @intCast(@ctz(@max(alignment, 1)));
            const ptr = std.testing.allocator.rawAlloc(size, @enumFromInt(log2), @returnAddress()) orelse return null;
            self.alloc_calls += 1;
            self.live_bytes += size;
            return @ptrCast(ptr);
        }

        fn cFree(raw_ctx: ?*anyopaque, raw_ptr: ?*anyopaque, size: usize, alignment: usize) callconv(.c) void {
            const self: *@This() = @ptrCast(@alignCast(raw_ctx.?));
            const ptr: [*]u8 = @ptrCast(raw_ptr orelse return);
            const log2: u6 = @intCast(@ctz(@max(alignment, 1)));
            std.testing.allocator.rawFree(ptr[0..size], @enumFromInt(log2), @returnAddress());
            self.free_calls += 1;
            self.live_bytes -= size;
        }
    };

    var tracker = AllocTracker{};
    const custom = webgrep_allocator_t{
        .alloc = AllocTracker.cAlloc,
        .free = AllocTracker.cFree,
        .ctx = &tracker,
    };
    webgrep_set_allocator(&custom);
    defer webgrep_set_allocator(null);

    {
        var m: ?*webgrep_matcher_t = null;
        try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_regex("user_[0-9]+", 11, null, null, &m));
        defer webgrep_matcher_free(m);
        const s = webgrep_scratch_new() orelse return error.OutOfMemory;
        defer webgrep_scratch_free(s);
        var cfg = webgrep_config_default();
        cfg.scratch = s;
        var sum: webgrep_summary_t = .{};
        const data = "a user_42 b\n";
        try std.testing.expectEqual(WEBGREP_OK, webgrep_search_slice(m, data.ptr, data.len, &cfg, null, null, &sum));
        try std.testing.expectEqual(@as(u64, 1), sum.matched_lines);
    }
    try std.testing.expect(tracker.alloc_calls > 0);
    try std.testing.expectEqual(tracker.alloc_calls, tracker.free_calls);
    try std.testing.expectEqual(@as(usize, 0), tracker.live_bytes);

    // Deterministic OOM injection returns WEBGREP_ERR_OUT_OF_MEMORY with zero leaks
    tracker.fail_after = tracker.alloc_calls;
    var oom_m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_ERR_OUT_OF_MEMORY, webgrep_matcher_compile_literal("needle", 6, null, &oom_m));
    try std.testing.expect(oom_m == null);
    try std.testing.expectEqual(@as(usize, 0), tracker.live_bytes);

    // Restore default allocator
    webgrep_set_allocator(null);

    // 2. Distinct WEBGREP_ERR_PATH_TRAVERSAL and WEBGREP_ERR_UNSUPPORTED_FORMAT
    var m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_literal("HIT", 3, null, &m));
    defer webgrep_matcher_free(m);

    const traversal_tar = try archive_mod.buildTestTarAlloc(std.testing.allocator, &.{
        .{ .path = "../etc/passwd", .data = "HIT\n" },
    });
    defer std.testing.allocator.free(traversal_tar);
    var tsum: webgrep_tree_summary_t = .{};
    try std.testing.expectEqual(WEBGREP_ERR_PATH_TRAVERSAL, webgrep_search_archive_slice(m, traversal_tar.ptr, traversal_tar.len, null, null, null, &tsum));

    // Encrypted ZIP (bit 0 set in flags) -> WEBGREP_ERR_UNSUPPORTED_FORMAT
    const enc_zip = try archive_mod.buildTestZipAlloc(std.testing.allocator, &.{
        .{ .path = "secret.txt", .data = "HIT\n" },
    });
    defer std.testing.allocator.free(enc_zip);
    enc_zip[6] |= 1; // LFH general purpose bit flag bit 0 (encrypted)
    // Find central directory header signature PK\x01\x02 and set bit 0 on its flags (offset +8)
    if (std.mem.indexOf(u8, enc_zip, "PK\x01\x02")) |cd_off| {
        enc_zip[cd_off + 8] |= 1;
    }
    try std.testing.expectEqual(WEBGREP_ERR_UNSUPPORTED_FORMAT, webgrep_search_archive_slice(m, enc_zip.ptr, enc_zip.len, null, null, null, &tsum));

    // 3. Isolated max_compression_ratio check (large max_decode_bytes = 64 MiB, ratio = 5)
    // Valid 29-byte RFC 1952 Gzip bomb inflating to 1032 'A' bytes (ratio 35.6x > 5)
    const bomb_gz = [_]u8{
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff,
        0x73, 0x74, 0x1c, 0x05, 0xa3, 0x60, 0x14, 0x8c, 0x74, 0x00,
        0x00, 0xdb, 0xbc, 0x2d, 0x49, 0x08, 0x04, 0x00, 0x00,
    };
    var ratio_cfg = webgrep_config_default();
    ratio_cfg.compression = 2; // WEBGREP_COMPRESSION_GZIP
    ratio_cfg.max_decode_bytes = 64 * 1024 * 1024;
    ratio_cfg.max_compression_ratio = 5;
    var rsum: webgrep_summary_t = .{};
    try std.testing.expectEqual(WEBGREP_ERR_BUDGET_EXCEEDED, webgrep_search_slice(m, &bomb_gz, bomb_gz.len, &ratio_cfg, null, null, &rsum));
    try std.testing.expectEqual(@as(c_int, 4), rsum.limit_hit); // WEBGREP_LIMIT_DECOMPRESSED_BYTES

    // Same payload succeeds when ratio cap is raised above 35.6x (confirming ratio was the sole trigger)
    ratio_cfg.max_compression_ratio = 100;
    rsum = .{};
    try std.testing.expectEqual(WEBGREP_OK, webgrep_search_slice(m, &bomb_gz, bomb_gz.len, &ratio_cfg, null, null, &rsum));
    try std.testing.expectEqual(@as(c_int, 0), rsum.limit_hit);

    // Isolated max_decode_bytes check (max_compression_ratio = UINT64_MAX disables ratio check)
    var byte_cfg = webgrep_config_default();
    byte_cfg.compression = 2;
    byte_cfg.max_decode_bytes = 128;
    byte_cfg.max_compression_ratio = std.math.maxInt(u64);
    var bsum: webgrep_summary_t = .{};
    try std.testing.expectEqual(WEBGREP_ERR_BUDGET_EXCEEDED, webgrep_search_slice(m, &bomb_gz, bomb_gz.len, &byte_cfg, null, null, &bsum));
    try std.testing.expectEqual(@as(c_int, 4), bsum.limit_hit);
}

test "c_api: snapshotted allocator survives webgrep_set_allocator switch, misaligned allocator rejected, empty-line null ptrs, and >64 spans OOM" {
    const TrackAlloc = struct {
        allocs: usize = 0,
        frees: usize = 0,
        live_bytes: usize = 0,
        fail_after: ?usize = null,
        misalign: bool = false,

        fn cAlloc(raw_ctx: ?*anyopaque, size: usize, alignment: usize) callconv(.c) ?*anyopaque {
            const self: *@This() = @ptrCast(@alignCast(raw_ctx.?));
            if (self.fail_after) |lim| {
                if (self.allocs >= lim) return null;
            }
            if (self.misalign and alignment >= 2) {
                const backing = std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(64), size + 64) catch return null;
                const unaligned_ptr = backing.ptr + 1;
                self.allocs += 1;
                self.live_bytes += size;
                return @ptrCast(unaligned_ptr);
            }
            const log2: u6 = @intCast(@ctz(@max(alignment, 1)));
            const ptr = std.testing.allocator.rawAlloc(size, @enumFromInt(log2), @returnAddress()) orelse return null;
            self.allocs += 1;
            self.live_bytes += size;
            return @ptrCast(ptr);
        }

        fn cFree(raw_ctx: ?*anyopaque, raw_ptr: ?*anyopaque, size: usize, alignment: usize) callconv(.c) void {
            const self: *@This() = @ptrCast(@alignCast(raw_ctx.?));
            const ptr: [*]u8 = @ptrCast(raw_ptr orelse return);
            if (self.misalign and alignment >= 2) {
                const orig: [*]align(64) u8 = @alignCast(ptr - 1);
                std.testing.allocator.free(orig[0 .. size + 64]);
                self.frees += 1;
                self.live_bytes -= size;
                return;
            }
            const log2: u6 = @intCast(@ctz(@max(alignment, 1)));
            std.testing.allocator.rawFree(ptr[0..size], @enumFromInt(log2), @returnAddress());
            self.frees += 1;
            self.live_bytes -= size;
        }
    };

    // 1. Handle created under custom allocator frees with custom allocator even after webgrep_set_allocator(null)
    var tr = TrackAlloc{};
    const custom = webgrep_allocator_t{ .alloc = TrackAlloc.cAlloc, .free = TrackAlloc.cFree, .ctx = &tr };
    webgrep_set_allocator(&custom);
    var m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_regex("a+", 2, null, null, &m));
    const s = webgrep_scratch_new() orelse return error.OutOfMemory;
    webgrep_set_allocator(null); // switch back to default while handles are still live!
    webgrep_scratch_free(s);
    webgrep_matcher_free(m);
    try std.testing.expect(tr.allocs > 0);
    try std.testing.expectEqual(tr.allocs, tr.frees);
    try std.testing.expectEqual(@as(usize, 0), tr.live_bytes);

    // 2. Misaligned pointer returned by custom allocator is rejected safely without UB or leaks
    var bad_tr = TrackAlloc{ .misalign = true };
    const bad_custom = webgrep_allocator_t{ .alloc = TrackAlloc.cAlloc, .free = TrackAlloc.cFree, .ctx = &bad_tr };
    webgrep_set_allocator(&bad_custom);
    defer webgrep_set_allocator(null);
    var bad_m: ?*webgrep_matcher_t = null;
    try std.testing.expectEqual(WEBGREP_ERR_OUT_OF_MEMORY, webgrep_matcher_compile_literal("x", 1, null, &bad_m));
    try std.testing.expect(bad_m == null);
    try std.testing.expectEqual(@as(usize, 0), bad_tr.live_bytes);
    webgrep_set_allocator(null);

    // 3. Empty matched line passes null bytes_ptr and text_ptr
    {
        var em: ?*webgrep_matcher_t = null;
        try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_regex("^$", 2, null, null, &em));
        defer webgrep_matcher_free(em);
        const NullCheck = struct {
            saw: usize = 0,
            bytes_null: bool = false,
            text_null: bool = false,
            fn onLine(ev: *const webgrep_line_event_t, userdata: ?*anyopaque) callconv(.c) c_int {
                const self: *@This() = @ptrCast(@alignCast(userdata.?));
                self.saw += 1;
                self.bytes_null = (ev.bytes_ptr == null and ev.bytes_len == 0);
                self.text_null = (ev.text_ptr == null and ev.text_len == 0);
                return 0;
            }
        };
        var nc = NullCheck{};
        const doc = "\n";
        try std.testing.expectEqual(WEBGREP_OK, webgrep_search_slice(em, doc.ptr, doc.len, null, NullCheck.onLine, &nc, null));
        try std.testing.expectEqual(@as(usize, 1), nc.saw);
        try std.testing.expect(nc.bytes_null);
        try std.testing.expect(nc.text_null);
    }

    // 4. OOM when allocating >64 spans returns WEBGREP_ERR_OUT_OF_MEMORY instead of silently truncating
    {
        var am: ?*webgrep_matcher_t = null;
        try std.testing.expectEqual(WEBGREP_OK, webgrep_matcher_compile_literal("a", 1, null, &am));
        defer webgrep_matcher_free(am);
        var many_a: [81]u8 = @splat('a');
        many_a[80] = '\n';
        const NoopCb = struct {
            fn onLine(_: *const webgrep_line_event_t, _: ?*anyopaque) callconv(.c) c_int {
                return 0;
            }
        };
        var oom_tr = TrackAlloc{ .fail_after = 0 };
        const oom_custom = webgrep_allocator_t{ .alloc = TrackAlloc.cAlloc, .free = TrackAlloc.cFree, .ctx = &oom_tr };
        webgrep_set_allocator(&oom_custom);
        defer webgrep_set_allocator(null);
        const rc = webgrep_search_slice(am, &many_a, many_a.len, null, NoopCb.onLine, null, null);
        try std.testing.expectEqual(WEBGREP_ERR_OUT_OF_MEMORY, rc);
        try std.testing.expectEqual(@as(usize, 0), oom_tr.live_bytes);
    }
}
