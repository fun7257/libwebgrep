//! [Module] search/config.zig
//! [Layer] Layer 4 — Search Engine Configuration & Budget Validation
//! [Role] Defines `SearchConfig`, `BinaryPolicy`, `SliceError`, `ReadError`, and multi-tenant
//!        budget/context limit validation helpers.
//! [Invariants]
//!   1. `validateBudgets` validates structural constraints (`context <= contextLineLimit`, `max_line_len < maxInt`,
//!      `max_compression_ratio > 0`, and `before * max_line_len <= max_before_bytes`). Callers may explicitly override
//!      budget fields above the `*_hard_cap` recommended ceilings (e.g. `std.math.maxInt(u64)` for full-file scans).
//!   2. Service entry points (`serviceConfig`) populate default multi-tenant budgets when left null.

const builtin = @import("builtin");
const std = @import("std");
const decompress = @import("../codec/decompress.zig");
const encoding = @import("../codec/encoding.zig");
const matcher_mod = @import("../matcher.zig");
const memchr = @import("../finder/memchr.zig");
const regex_mod = @import("../regex.zig");
const sink_mod = @import("../sink.zig");

pub const Encoding = encoding.Encoding;
pub const Compression = decompress.Compression;

pub const BinaryPolicy = enum {
    /// Skip: stop reading as soon as a NUL byte is encountered. This is the default.
    quit,
    /// Continue searching until it is known whether a match exists, but withhold line contents.
    report,
    /// Treat as text; do not treat NUL bytes as binary.
    none,
};

/// Half-open byte range `[start, end)` within a source. `end == null` searches through EOF.
pub const ByteRange = struct {
    start: u64 = 0,
    end: ?u64 = null,
};

/// Controls whether 1-based line numbers are computed, forced from 1, or omitted as unknown.
pub const LineNumberMode = enum {
    /// Compute 1-based line numbers when starting at offset 0 or when `initial_line_number` / `continuation` is supplied;
    /// mark line numbers unknown (`Line.number = null`, `LineEvent.line_number_known = false`) when starting mid-file without scanning from 0.
    auto,
    /// Count lines starting at 1 from the start of the searched range (unless `initial_line_number` overrides it).
    from_one,
    /// Never compute line numbers (`Line.number = null`, `LineEvent.line_number = 0`, `LineEvent.line_number_known = false`).
    unknown,
};

/// Candidate line passed to `SearchConfig.line_filter` before consuming `max_count`, `max_results`, or match counters.
pub const LineFilterCandidate = struct {
    /// Line content excluding record delimiter (and trailing `\r` in LF mode).
    bytes: []const u8,
    /// Raw line slice including any trailing delimiter present in the buffer.
    raw_bytes: []const u8,
    /// Absolute byte offset of the start of this line in the searchable stream.
    absolute_offset: u64,
    /// First match span relative to `bytes` (`0..0` when `is_inverted` is true).
    first_match: sink_mod.Span,
    /// True when the candidate was produced by `invert = true`.
    is_inverted: bool = false,
};

pub const SearchConfig = struct {
    /// Initial chunk size. 1 MiB is the fastest of the four tiers on a 128 MiB file (see `BENCHMARKS.md`). Defaults to 1 MiB.
    pub const default_buffer_size: usize = 1024 * 1024;

    /// Platform-aware per-thread stream buffer size.
    /// Single-threaded searches use `default_buffer_size` (1 MiB) to maximize sequential read batching in L3 cache.
    /// Multi-threaded searches (`threads > 1`) on modern x86_64 and aarch64 CPUs size each worker's buffer to 256 KiB
    /// so every concurrent thread's working buffer fits within its core-private L2 cache (typically 512 KiB–1 MiB)
    /// and reduces concurrent anonymous page minor faults (`mm->mmap_lock` contention) by 4x.
    pub fn optimalBufferSize(threads: u32) usize {
        if (threads <= 1) return default_buffer_size;
        return switch (comptime builtin.cpu.arch) {
            .x86_64, .aarch64 => 256 * 1024,
            else => default_buffer_size,
        };
    }
    /// Single-line byte limit. The read buffer does not exceed this value plus one newline byte; longer lines use a sliding window.
    /// Setting `max_line_len = 0` normalizes to `default_max_line_len` across both slice and streaming paths.
    pub const default_max_line_len: usize = 2 * 1024 * 1024;
    /// Default context line cap when `max_context_lines` is null. Explicit `max_context_lines` overrides this default.
    pub const context_lines_hard_cap: u32 = 10;
    /// Recommended upper ceiling for multi-tenant `max_line_len` budgets (not enforced against explicit caller overrides).
    pub const max_line_len_hard_cap: usize = 8 * 1024 * 1024;
    /// Default scan limit for service entry points when unspecified. Legacy entry points remain unlimited unless specified by the caller.
    pub const default_max_source_bytes: u64 = 16 * 1024 * 1024;
    /// Recommended multi-tenant ceiling for `max_source_bytes` (explicit caller overrides, including `maxInt(u64)`, are permitted).
    pub const max_source_bytes_hard_cap: u64 = 64 * 1024 * 1024;
    pub const default_max_request_bytes: u64 = 16 * 1024 * 1024;
    /// Recommended multi-tenant ceiling for `max_request_bytes` (explicit caller overrides, including `maxInt(u64)`, are permitted).
    pub const max_request_bytes_hard_cap: u64 = 64 * 1024 * 1024;
    pub const default_time_budget_ns: u64 = 30 * std.time.ns_per_s;
    /// Recommended multi-tenant ceiling for `time_budget_ns` (explicit caller overrides are permitted).
    pub const max_time_budget_ns: u64 = 120 * std.time.ns_per_s;
    pub const default_max_output_bytes: u64 = 1024 * 1024;
    /// Recommended multi-tenant ceiling for `max_output_bytes` (explicit caller overrides are permitted).
    pub const max_output_bytes_hard_cap: u64 = 8 * 1024 * 1024;
    pub const default_max_decode_bytes: usize = 4 * 1024 * 1024;
    /// Default decode cap when `max_decode_bytes` is null on non-service entry points (explicit caller overrides are permitted).
    pub const max_decode_bytes_hard_cap: usize = 8 * 1024 * 1024;
    pub const default_max_queued_event_bytes: usize = default_max_line_len;
    pub const max_queued_event_bytes_hard_cap: usize = max_line_len_hard_cap;
    pub const default_max_before_bytes: usize = context_lines_hard_cap * default_max_line_len;
    pub const max_before_bytes_hard_cap: usize = context_lines_hard_cap * max_line_len_hard_cap;

    line_numbers: bool = false,
    invert: bool = false,
    /// Symmetric context line count. When `before` or `after` is non-null, that side uses its explicit value instead.
    context: u32 = 0,
    /// Null means fall back to `context`.
    before: ?u32 = null,
    /// Null means fall back to `context`.
    after: ?u32 = null,
    /// Explicit context line limit. When null, defaults to `context_lines_hard_cap` (10).
    max_context_lines: ?u32 = null,
    /// Maximum number of matching lines to report for this input. Null means unlimited.
    /// Only hits found by the main loop count toward this limit. Additional matching lines promoted inside an `-A` after-context window do not consume quota,
    /// though they still invoke `matched` (so counting printers include them, matching ripgrep 15).
    /// Once the limit is reached, no further chunks are read; after-context lines already in the buffer are still emitted.
    max_count: ?u64 = null,
    /// Whole-word matching. Checks whether the character immediately outside the match is a word character
    /// (Unicode UTS #18 word characters when `whole_word_unicode` is true, or ASCII `[0-9A-Za-z_]` when false).
    /// This is a half-boundary check: `-2` matches `(-2)`, but not `x-2` or `-2y`.
    /// Ignored when `whole_line` is also enabled.
    whole_word: bool = false,
    /// When true (default), `whole_word` uses Unicode UTS #18 word character classification (`Alphabetic | M | Nd | Pc | Join_Control`);
    /// when false, uses ASCII-only `[0-9A-Za-z_]` matching `rg -w --no-unicode`.
    whole_word_unicode: bool = true,
    /// Whole-line matching. After stripping LF and a single preceding CR, the entire line content must match one of the patterns.
    whole_line: bool = false,
    /// Enables cross-line matching semantics and sliding-window buffering even if the matcher did not set `isMultiline()`.
    multiline: bool = false,
    /// Optional override for maximum cross-line match window in bytes (`null` uses `matcher.multilineWindow()`, or `64 KiB` when `config.multiline` is set).
    max_multiline_window: ?usize = null,
    /// Every byte slice listed here must appear in the line content for the line to be emitted (exact byte comparison unless `filter_case_insensitive` is set). Empty means no extra requirement.
    contains: []const []const u8 = &.{},
    /// None of the byte slices listed here may appear in the line content (exact byte comparison unless `filter_case_insensitive` is set). Independent of `invert`.
    excludes: []const []const u8 = &.{},
    /// When true, `contains` and `excludes` match using ASCII case-insensitive comparison.
    filter_case_insensitive: bool = false,
    /// When true, each filter in `contains` and `excludes` uses smart-case (case-insensitive unless the filter itself contains an ASCII uppercase byte).
    filter_smart_case: bool = false,
    /// Compiled regular expressions that must all match within the line content for the line to be emitted.
    contains_regexes: []const regex_mod.Regex = &.{},
    /// Compiled regular expressions that must not match within the line content.
    excludes_regexes: []const regex_mod.Regex = &.{},
    /// Invoked when `max_count` matching lines are reached to close the upstream source. Omitted if null.
    close_input: ?*const fn (?*anyopaque) void = null,
    close_ctx: ?*anyopaque = null,
    binary: BinaryPolicy = .quit,
    /// Delimit records by NUL. LF inside a record does not break lines, and NUL is not treated as a binary signal.
    null_data: bool = false,
    /// When true (default), strip a single trailing `\r` before `\n` in LF mode.
    /// Set to false to treat only `\n` as line delimiter (preserving trailing `\r` in line bytes, matching `rg` without `--crlf`).
    strip_cr: bool = true,
    /// Sniff for a BOM at the start of the stream by default. `.none` disables sniffing and transcoding.
    encoding: Encoding = .auto,
    /// Optional HTTP Content-Type or WHATWG charset hint (e.g., `"gbk"`, `"text/plain; charset=gbk"`).
    /// Used to transcode when `encoding == .auto` and no BOM is present at the start of the stream.
    charset: ?[]const u8 = null,
    /// In-process streaming decompression mode (`.none`, `.auto`, `.gzip`, `.zstd`, `.xz`).
    compression: Compression = .none,
    /// Maximum allowed decompression expansion ratio (`decompressed_bytes / raw_bytes`); null uses the default of 100. Exceeding this records `LimitHit.decompressed_bytes`.
    max_compression_ratio: ?u64 = null,
    /// Used when a slice requires transcoding or lossy text does not fit in the stack buffer. Streaming search uses the allocator passed to the function.
    decode_allocator: ?std.mem.Allocator = null,
    /// General-purpose per-search allocator for slice decompression, transcoding, replacement expansion, and >32 match span overflow.
    /// Takes precedence over `decode_allocator` and `scratch_pool.allocator`.
    allocator: ?std.mem.Allocator = null,
    buffer_size: usize = default_buffer_size,
    max_line_len: usize = default_max_line_len,
    match_mode: matcher_mod.MatchMode = .earliest,
    /// When non-null, reuses this buffer across calls and writes back any reallocated slice. When null, allocates and frees internally per call.
    scratch: ?*[]u8 = null,
    /// Reusable per-thread scratch pool across slice and streaming searches. Eliminates steady-state heap allocations after warm-up.
    scratch_pool: ?*Scratch = null,
    /// When non-null and set to true, stops before the next chunk begins. Used by directory traversal for early termination.
    /// Not a cancellation token: does not close upstream or set `limit_hit = cancelled`.
    stop: ?*const std.atomic.Value(bool) = null,
    /// Maximum bytes to scan from this source. Stops reading once reached. Null means legacy entry points impose no per-source cap.
    max_source_bytes: ?u64 = null,
    /// Maximum bytes to scan across this request. Enforced alongside `max_source_bytes`; whichever is reached first stops the scan.
    max_request_bytes: ?u64 = null,
    /// Request-level cap on emitted matching lines. When reached, the `end` event carries `resume_at`.
    /// Unlike `max_count`, which caps lines for a single source without a resume offset.
    max_results: ?u64 = null,
    /// Resume scanning from this byte offset in the searchable stream. Bytes before this offset produce no matches.
    resume_from: u64 = 0,
    /// Cumulative byte cap across emitted line events (both matches and context), including windowed bytes.
    max_output_bytes: ?u64 = null,
    /// Maximum allowed duration in nanoseconds from the start of the search. Null means unlimited on legacy entry points.
    time_budget_ns: ?u64 = null,
    /// When non-null, replaces the monotonic clock. Used by tests to deterministically assert deadline expiration.
    clock: ?*const fn (?*anyopaque) i128 = null,
    clock_ctx: ?*anyopaque = null,
    /// Cancellation token. When set, stops the search and closes the upstream source.
    cancel: ?*const std.atomic.Value(bool) = null,
    /// Decompressed bytes already accounted for prior to this search.
    decompressed_bytes: u64 = 0,
    /// Decompressed byte cap. Reaching this sets `limit_hit = decompressed_bytes`.
    max_decompressed_bytes: ?u64 = null,
    /// Byte cap for the before-context ring buffer. Null uses the hard cap.
    max_before_bytes: ?usize = null,
    /// Byte cap for the decode input buffer. Null uses the hard cap.
    max_decode_bytes: ?usize = null,
    /// Byte cap for a single pending line event awaiting callback delivery. Synchronous callbacks do not queue multiple events.
    max_queued_event_bytes: ?usize = null,
    /// Caller-injected concurrency cap. Single-input search neither spawns threads nor modifies this value.
    max_concurrency: ?u32 = null,
    /// Existence query: returns and closes upstream upon finding the first match. Distinct from listing matching sources.
    exists: bool = false,
    /// Sources-without-match query: stops scanning this source upon the first match without emitting any lines.
    /// Distinct from `invert`, which emits every line that does not match the pattern.
    files_without_match: bool = false,
    /// Emit a `progress` event every time this many searchable bytes are scanned. Null or 0 disables progress events.
    progress_interval: ?u64 = null,
    /// Marks the input as a live stream: a 0-byte read indicates idle rather than error or EOF.
    live: bool = false,
    /// Emit a `heartbeat` event when a live stream remains idle for at least this duration.
    idle_timeout_ns: ?u64 = null,
    /// Once set, the next 0-byte read on a live stream is treated as EOF.
    live_closed: ?*const std.atomic.Value(bool) = null,
    /// Continuation state for resuming after a pause, populated by `resumeSourceSlice`.
    continuation: ?*const sink_mod.ResumeState = null,
    /// For ordered inputs, immediately stop and close upstream upon encountering a non-matching line after the first match.
    stop_on_nonmatch: bool = false,
    /// Full-text highlighting mode: emit all lines, delivering non-matching lines as context events and matching lines as match events.
    passthru: bool = false,
    /// Read-only replacement preview template. When non-null, populates `Span.replacement` and `Line.replaced` / `LineEvent.replaced` without modifying the input.
    replacement: ?[]const u8 = null,
    /// Optional byte range `[start, end)` to search within the input without scanning outside the range.
    byte_range: ?ByteRange = null,
    /// When true with `byte_range`: if `start > 0` and not preceded by a record delimiter, advances `start` to the next line boundary;
    /// if `end` is non-null and cuts inside a line starting `< end`, extends through the end of that line.
    range_align_lines: bool = false,
    /// Optional callback to seek the upstream input to an exact byte offset (`0`-based) for `byte_range`, `resume_from`, or `Flow.skipTo`.
    seek_input: ?*const fn (?*anyopaque, u64) anyerror!void = null,
    seek_ctx: ?*anyopaque = null,
    /// Optional positional read callback `(ctx, offset, out) -> bytes_read` enabling zero-seek range and jump I/O.
    read_at: ?*const fn (?*anyopaque, u64, []u8) anyerror!usize = null,
    read_at_ctx: ?*anyopaque = null,
    /// Indicates that the caller has already positioned the `std.Io.Reader` at this absolute byte offset.
    stream_offset: ?u64 = null,
    /// Explicit starting 1-based line number for the first line at the effective start offset (or last line in reverse tail search).
    initial_line_number: ?u64 = null,
    /// Line numbering policy (`.auto`, `.from_one`, `.unknown`).
    line_number_mode: LineNumberMode = .auto,
    /// Synchronous pre-count / pre-quota predicate evaluated after pattern + `whole_word`/`whole_line`/`contains`/`excludes` filters
    /// and strictly before incrementing `max_count`, `max_results`, `matched_lines`, `matches`, or context emission.
    line_filter: ?*const fn (?*anyopaque, LineFilterCandidate) bool = null,
    line_filter_ctx: ?*anyopaque = null,
    /// Diagnostic logging callback. Messages may include file paths, whereas returned errors never do. The library never writes these messages to a terminal.
    log: ?*const fn (?*anyopaque, []const u8) void = null,
    log_ctx: ?*anyopaque = null,
};

pub const RingSlot = struct {
    len: u32 = 0,
    abs: u64 = 0,
    end_abs: u64 = 0,
    number: ?u64 = null,
    truncated: bool = false,
    line_len: u64 = 0,
    window_start: u64 = 0,
    mstart: u32 = 0,
    mend: u32 = 0,
    mpid: ?u32 = null,
    has_match: bool = false,
    src_start: usize = 0,
    src_end: usize = 0,
};

/// Reusable scratch buffer pool across multiple searches on the same worker thread.
/// Retains allocated buffers across searches and frees them all in `deinit()`.
pub const Scratch = struct {
    /// Soft high-water byte threshold per buffer: `reset()` frees any buffer that grew
    /// beyond this cap while keeping normal steady-state buffers warm for zero-alloc reuse.
    pub const reset_high_water_bytes: usize = 4 * 1024 * 1024;

    allocator: std.mem.Allocator,
    stream_buf: []u8 = &.{},
    ring_storage: []u8 = &.{},
    ring_slots: []RingSlot = &.{},
    long_hold: []u8 = &.{},
    long_seen: []bool = &.{},
    text_buf: []u8 = &.{},
    replace_buf: []u8 = &.{},
    span_buf: []Span = &.{},
    decode_buf: []u8 = &.{},

    pub fn init(allocator: std.mem.Allocator) Scratch {
        return .{ .allocator = allocator };
    }

    fn trimHighWater(self: *Scratch, comptime T: type, slice: *[]T) void {
        if (slice.*.len != 0 and slice.*.len * @sizeOf(T) > reset_high_water_bytes) {
            self.allocator.free(slice.*);
            slice.* = &.{};
        }
    }

    pub fn reset(self: *Scratch) void {
        self.trimHighWater(u8, &self.stream_buf);
        self.trimHighWater(u8, &self.ring_storage);
        self.trimHighWater(RingSlot, &self.ring_slots);
        self.trimHighWater(u8, &self.long_hold);
        self.trimHighWater(bool, &self.long_seen);
        self.trimHighWater(u8, &self.text_buf);
        self.trimHighWater(u8, &self.replace_buf);
        self.trimHighWater(Span, &self.span_buf);
        self.trimHighWater(u8, &self.decode_buf);
    }

    pub fn deinit(self: *Scratch) void {
        if (self.stream_buf.len != 0) self.allocator.free(self.stream_buf);
        if (self.ring_storage.len != 0) self.allocator.free(self.ring_storage);
        if (self.ring_slots.len != 0) self.allocator.free(self.ring_slots);
        if (self.long_hold.len != 0) self.allocator.free(self.long_hold);
        if (self.long_seen.len != 0) self.allocator.free(self.long_seen);
        if (self.text_buf.len != 0) self.allocator.free(self.text_buf);
        if (self.replace_buf.len != 0) self.allocator.free(self.replace_buf);
        if (self.span_buf.len != 0) self.allocator.free(self.span_buf);
        if (self.decode_buf.len != 0) self.allocator.free(self.decode_buf);
        self.* = .{ .allocator = self.allocator };
    }
};

pub fn effectiveAllocator(config: SearchConfig) ?std.mem.Allocator {
    return config.allocator orelse config.decode_allocator orelse if (config.scratch_pool) |sp| sp.allocator else null;
}

pub const Outcome = sink_mod.Outcome;
pub const Result = sink_mod.Result;
pub const Line = sink_mod.Line;
pub const Span = sink_mod.Span;
pub const BinaryStatus = sink_mod.BinaryStatus;
pub const Event = sink_mod.Event;
pub const LineEvent = sink_mod.LineEvent;
pub const EndEvent = sink_mod.EndEvent;
pub const Flow = sink_mod.Flow;
pub const FlowAction = sink_mod.FlowAction;
pub const Summary = sink_mod.Summary;
pub const Progress = sink_mod.Progress;
pub const Heartbeat = sink_mod.Heartbeat;
pub const ResumeState = sink_mod.ResumeState;

pub const SliceError = error{
    ContextLinesExceeded,
    OutOfMemory,
    DecodeLimit,
    BufferLimit,
    BudgetExceeded,
};
pub const ReadError = error{
    OutOfMemory,
    ReadFailed,
    ContextLinesExceeded,
    DecodeLimit,
    BufferLimit,
    BudgetExceeded,
} || std.Io.File.ReadPositionalError;

pub const width = memchr.native_width;


pub fn effectiveMaxLineLen(config: SearchConfig) usize {
    return if (config.max_line_len == 0) SearchConfig.default_max_line_len else config.max_line_len;
}

pub fn normalizeConfig(config: SearchConfig) SearchConfig {
    var cfg = config;
    if (cfg.max_line_len == 0) cfg.max_line_len = SearchConfig.default_max_line_len;
    return cfg;
}

pub fn serviceConfig(config: SearchConfig) SearchConfig {
    var cfg = normalizeConfig(config);
    cfg.line_numbers = (cfg.line_number_mode != .unknown);
    if (cfg.max_source_bytes == null) cfg.max_source_bytes = SearchConfig.default_max_source_bytes;
    if (cfg.max_request_bytes == null) cfg.max_request_bytes = SearchConfig.default_max_request_bytes;
    if (cfg.time_budget_ns == null) cfg.time_budget_ns = SearchConfig.default_time_budget_ns;
    if (cfg.max_output_bytes == null) cfg.max_output_bytes = SearchConfig.default_max_output_bytes;
    if (cfg.max_decode_bytes == null) cfg.max_decode_bytes = SearchConfig.default_max_decode_bytes;
    if (cfg.max_queued_event_bytes == null) {
        cfg.max_queued_event_bytes = @max(cfg.max_line_len, SearchConfig.default_max_queued_event_bytes);
    }
    if (cfg.max_before_bytes == null) {
        const need = beforeContextCapacity(cfg);
        cfg.max_before_bytes = @max(need, SearchConfig.default_max_before_bytes);
    }
    return cfg;
}


pub fn scanCap(config: SearchConfig) ?u64 {
    var cap: ?u64 = null;
    if (config.max_source_bytes) |n| cap = n;
    if (config.max_request_bytes) |n| cap = if (cap) |cur| @min(cur, n) else n;
    return cap;
}


pub fn decodeCap(config: SearchConfig) usize {
    return config.max_decode_bytes orelse SearchConfig.max_decode_bytes_hard_cap;
}


pub fn validateBudgets(config: SearchConfig) error{ ContextLinesExceeded, BudgetExceeded, BufferLimit }!void {
    try rejectWideContext(config);
    if (config.max_line_len == std.math.maxInt(usize)) return error.BudgetExceeded;
    if (config.max_compression_ratio) |r| if (r == 0) return error.BudgetExceeded;
    const line_len = effectiveMaxLineLen(config);
    const need_before = std.math.mul(usize, @as(usize, beforeCount(config)), line_len) catch return error.BufferLimit;
    if (config.max_before_bytes) |before_cap| {
        if (need_before > before_cap) return error.BufferLimit;
    }
}


pub fn bufferWindow(config: SearchConfig) usize {
    if (config.buffer_size == 0) return SearchConfig.default_buffer_size;
    return config.buffer_size;
}

pub fn recordSep(config: SearchConfig) u8 {
    return if (config.null_data) 0 else '\n';
}

/// NUL is treated as a binary signal only when splitting lines on LF and not in NUL-delimited record mode.
pub fn watchesBinary(config: SearchConfig) bool {
    return config.binary != .none and !config.null_data;
}


pub fn binaryStatus(config: SearchConfig, nul: ?u64) sink_mod.BinaryStatus {
    if (nul == null or !watchesBinary(config)) return .none;
    return if (config.binary == .quit) .suppressed else .detected;
}


pub fn contextLineLimit(config: SearchConfig) u32 {
    return config.max_context_lines orelse SearchConfig.context_lines_hard_cap;
}

pub fn rejectWideContext(config: SearchConfig) error{ContextLinesExceeded}!void {
    const limit = contextLineLimit(config);
    if (config.context > limit) return error.ContextLinesExceeded;
    if (config.before) |n| if (n > limit) return error.ContextLinesExceeded;
    if (config.after) |n| if (n > limit) return error.ContextLinesExceeded;
}

pub fn beforeCount(config: SearchConfig) u32 {
    return config.before orelse config.context;
}

pub fn afterCount(config: SearchConfig) u32 {
    return config.after orelse config.context;
}

pub fn beforeContextCapacity(config: SearchConfig) usize {
    return std.math.mul(usize, @as(usize, beforeCount(config)), effectiveMaxLineLen(config)) catch std.math.maxInt(usize);
}

pub fn lineHoldLimit(config: SearchConfig) usize {
    return effectiveMaxLineLen(config) + 1;
}

