//! [Module] search/parallel_source.zig
//! [Layer] Layer 4 — Intra-Source Parallel Search (`searchSourceSliceParallel`, `searchSourceParallelAt`,
//!         `countSliceParallel`, `countParallelAt`)
//! [Role] Splits ONE large source into record-aligned chunks, scans the chunks concurrently on
//!        `std.Io.Group.concurrent` workers (plus the calling thread) with the unmodified sequential engine,
//!        and replays the recorded results strictly in byte order on the calling thread, so sinks observe the
//!        same event stream as the sequential entry points.
//! [Invariants]
//!   1. Sink callbacks run only on the calling thread, in ascending byte order, never interleaved.
//!   2. Memory is bounded: at most `max_inflight` chunks are scanned ahead of the in-order emitter, recorded
//!      events never exceed `max_buffered_bytes`, and each RandomAccess worker holds one chunk buffer
//!      (`chunk_size + 1 MiB + 64B` slack). Slice inputs are borrowed and never copied.
//!   3. Global limits (`max_count`, `max_results`, `exists`, `max_output_bytes`, `max_queued_event_bytes`) and
//!      sink flow (`stop`, `pause`, `skip_to`) are applied during in-order replay with the same helpers the
//!      sequential engine uses. Chunk tails the replay cannot reproduce exactly (NUL bytes, recording overflow,
//!      oversized lines, mid-chunk `skip_to`) are re-run sequentially with counters seeded via `ResumeState`.
//!   4. Configurations the chunked model cannot reproduce exactly (context lines, passthru, invert, multiline matchers,
//!      input-anchored regexes, transcoding, decompression, `line_filter`, live streams, resumption, progress
//!      events, `BinaryPolicy.report`) fall back to the sequential engine before any sink callback runs.
//! [HotPath] `scanChunk` (workers) and `deliver` (emitter replay).

const std = @import("std");
const builtin = @import("builtin");
const decompress = @import("../codec/decompress.zig");
const encoding = @import("../codec/encoding.zig");
const matcher_mod = @import("../matcher.zig");
const memchr = @import("../finder/memchr.zig");
const platform = @import("../io/platform.zig");
const probe_mod = @import("../probe.zig");
const regex_mod = @import("../regex.zig");
const sink_mod = @import("../sink.zig");
const cfg_mod = @import("config.zig");
const state_mod = @import("state.zig");
const pipeline_mod = @import("pipeline.zig");
const pull_mod = @import("pull.zig");
const searcher = @import("../searcher.zig");

const RandomAccess = probe_mod.RandomAccess;
const SearchConfig = cfg_mod.SearchConfig;
const SliceError = cfg_mod.SliceError;
const ReadError = cfg_mod.ReadError;
const Result = cfg_mod.Result;
const Line = cfg_mod.Line;
const Span = cfg_mod.Span;
const State = state_mod.State;
const width = cfg_mod.width;

/// Default nominal bytes per chunk task. 256 KiB keeps each scanner's working set in its core-private L2
/// cache; on an 8-core Apple M2 it matches 1 MiB chunks in throughput at roughly half the peak RSS.
pub const default_chunk_size: usize = 256 * 1024;
/// Default cap on bytes held by recorded line events across all in-flight chunks.
pub const default_max_buffered_bytes: usize = 4 * 1024 * 1024;
/// Hard cap on concurrent scanners (including the calling thread).
pub const max_workers_hard_cap: u32 = 64;
/// Extra bytes a RandomAccess worker buffer may hold beyond `chunk_size` for lines that straddle a chunk end.
const ra_overhang: usize = 1024 * 1024;
/// Extra bytes speculatively read past `nom_e` in a single `pread` so chunk boundary alignment stays in-memory.
const ra_probe_overhang: usize = 4 * 1024;
/// Alignment slack ensuring `(dst_ptr - file_offset) % 64 == 0` on every `pread`, eliminating 4K-aliasing stalls.
const ra_align_slack: usize = 64;

inline fn alignPad(raw_ptr: usize, file_off: u64) usize {
    const off_usize: usize = @truncate(file_off);
    return (off_usize -% raw_ptr) & 63;
}

/// Tuning knobs for intra-source parallel search.
pub const ParallelOptions = struct {
    /// Total concurrent scanners including the calling thread. `null` uses `SearchConfig.max_concurrency`,
    /// then the logical CPU count. Clamped to `1..max_workers_hard_cap`.
    workers: ?u32 = null,
    /// Nominal bytes per chunk task. Chunks are re-aligned to record boundaries.
    chunk_size: usize = default_chunk_size,
    /// Maximum chunks scanned ahead of the in-order emitter. `null` uses `2 * workers`.
    max_inflight: ?u32 = null,
    /// Upper bound on bytes held by recorded line events across all in-flight chunks.
    max_buffered_bytes: usize = default_max_buffered_bytes,
    /// Searchable regions smaller than this run sequentially. `null` uses `2 * chunk_size`.
    min_parallel_bytes: ?usize = null,

    /// `default_chunk_size` expressed in KiB (for CLIs and benchmarks).
    pub const default_chunk_kib: usize = default_chunk_size / 1024;
};

/// Resolves the effective scanner count (including the calling thread) for `opts` and `config`.
pub fn resolveWorkers(opts: ParallelOptions, config: SearchConfig) u32 {
    if (builtin.single_threaded) return 1;
    const requested: u32 = opts.workers orelse config.max_concurrency orelse platform.optimalSearchWorkers();
    return @max(1, @min(requested, max_workers_hard_cap));
}

// ============================================================================
// Eligibility
// ============================================================================

fn instsHaveInputAnchor(insts: []const regex_mod.Inst) bool {
    for (insts) |inst| switch (inst) {
        .assert => |a| switch (a.kind) {
            .start_input, .end_input, .end_input_before_nl => return true,
            else => {},
        },
        else => {},
    };
    return false;
}

fn anyMatcherIs(comptime M: type, any_m: matcher_mod.AnyMatcher) bool {
    var dummy: M = undefined;
    const ptr_mut: *M = &dummy;
    const ptr_const: *const M = &dummy;
    return any_m.vtable == matcher_mod.AnyMatcher.init(M, ptr_mut).vtable or
        any_m.vtable == matcher_mod.AnyMatcher.init(M, ptr_const).vtable or
        any_m.vtable == matcher_mod.AnyMatcher.init(*M, ptr_mut).vtable or
        any_m.vtable == matcher_mod.AnyMatcher.init(*const M, ptr_const).vtable;
}

/// True when the matcher contains `\A`, `\z`, or `\Z`, whose meaning depends on the haystack boundaries.
fn hasInputAnchors(matcher: anytype) bool {
    const T = state_mod.MatcherType(@TypeOf(matcher));
    if (T == regex_mod.Regex or T == regex_mod.RegexSet) return instsHaveInputAnchor(matcher.insts);
    if (T == matcher_mod.AnyMatcher) {
        const any_m: matcher_mod.AnyMatcher = if (@typeInfo(@TypeOf(matcher)) == .pointer) matcher.* else matcher;
        if (any_m.vtable.is_capture_regex or anyMatcherIs(regex_mod.Regex, any_m)) {
            const re: *const regex_mod.Regex = @ptrCast(@alignCast(any_m.ctx));
            return instsHaveInputAnchor(re.insts);
        }
        if (anyMatcherIs(regex_mod.RegexSet, any_m)) {
            const rs: *const regex_mod.RegexSet = @ptrCast(@alignCast(any_m.ctx));
            return instsHaveInputAnchor(rs.insts);
        }
    }
    return false;
}

/// Configuration-level eligibility. Data-dependent checks (BOM, compression magic, size) happen later.
fn configEligible(matcher: anytype, config: SearchConfig) bool {
    if (builtin.single_threaded) return false;
    if (state_mod.effectiveMultiline(matcher, config)) return false;
    if (state_mod.isStartAnchoredMatcher(matcher)) return false;
    if (hasInputAnchors(matcher)) return false;
    if (cfg_mod.beforeCount(config) > 0 or cfg_mod.afterCount(config) > 0) return false;
    // Inverted search advances past the next matching line (possibly chunks later) before emitting a gap.
    if (config.invert) return false;
    if (config.passthru or config.files_without_match or config.stop_on_nonmatch) return false;
    if (config.live or config.continuation != null or config.resume_from != 0 or config.stream_offset != null) return false;
    if (config.progress_interval) |p| if (p != 0) return false;
    if (config.binary == .report) return false;
    if (config.compression != .none and config.compression != .auto) return false;
    const enc = encoding.resolveHint(config.encoding, config.charset);
    if (enc != .none and enc != .auto) return false;
    return true;
}

/// True when the source header would make the sequential engine decompress or transcode.
fn headerNeedsTransform(head: []const u8, config: SearchConfig) bool {
    if (config.compression == .auto) {
        const det = decompress.sniff(head, true);
        if (det != .raw and det != .need_more) return true;
    }
    if (encoding.resolveHint(config.encoding, config.charset) == .auto) {
        const bom = encoding.sniff(head, true);
        if (bom != .raw and bom != .need_more) return true;
    }
    return false;
}

// ============================================================================
// Recorded events
// ============================================================================

const Ref = struct {
    pub const Tag = enum(u8) { none, hay, slot, arena };
    tag: Tag = .none,
    off: usize = 0,
    len: usize = 0,
};

const SpanRec = struct {
    span: Span,
    repl: ?Ref,
};

const Rec = struct {
    offset: u64,
    raw_offset: u64,
    line_end: u64,
    number: ?u64,
    ends_sep: bool,
    bytes: Ref,
    text: Ref,
    raw: Ref,
    replaced: ?Ref,
    spans_off: usize,
    spans_len: usize,
    match: ?SpanRec,
    column: ?u64,
    u16_column: ?u64,
    binary_status: sink_mod.BinaryStatus,
    truncated: bool,
    line_len: u64,
    window_start: u64,
};

const SlotState = enum(u8) { free, busy, done };

const Slot = struct {
    state: SlotState = .free,
    chunk: usize = 0,
    start: u64 = 0,
    end: u64 = 0,
    newlines: u64 = 0,
    counted: bool = false,
    result: Result = .{},
    err: ?anyerror = null,
    read_failed: bool = false,
    oversized: bool = false,
    overflow: bool = false,
    overflow_offset: u64 = 0,
    overflow_number: ?u64 = null,
    /// Fixed-chunk count-mode flags for cross-chunk long-line deduplication and NUL rollback.
    head_hit_open: bool = false,
    tail_hit_open: bool = false,
    nul_before_sep: bool = false,
    recs: std.ArrayList(Rec) = .empty,
    arena: std.ArrayList(u8) = .empty,
    spans: std.ArrayList(Span) = .empty,
    /// Populated 1:1 with `spans` only when `config.replacement != null`.
    span_repls: std.ArrayList(?Ref) = .empty,

    fn reset(self: *Slot) void {
        self.start = 0;
        self.end = 0;
        self.newlines = 0;
        self.counted = false;
        self.result = .{};
        self.err = null;
        self.read_failed = false;
        self.oversized = false;
        self.overflow = false;
        self.overflow_offset = 0;
        self.overflow_number = null;
        self.head_hit_open = false;
        self.tail_hit_open = false;
        self.nul_before_sep = false;
        self.recs.clearRetainingCapacity();
        self.arena.clearRetainingCapacity();
        self.spans.clearRetainingCapacity();
        self.span_repls.clearRetainingCapacity();
    }

    fn deinit(self: *Slot, allocator: std.mem.Allocator) void {
        self.recs.deinit(allocator);
        self.arena.deinit(allocator);
        self.spans.deinit(allocator);
        self.span_repls.deinit(allocator);
    }
};

/// Records matched lines of one chunk. Slice and slot-buffered RA inputs are borrowed by offset;
/// only transformed/replaced bytes are copied into `slot.arena`.
fn RecorderType(comptime fast_line: bool) type {
    return struct {
        pub const matched_fast_line = fast_line;

        const Self = @This();
        allocator: std.mem.Allocator,
        slot: *Slot,
        base: u64,
        data: []const u8,
        borrow: ?[]const u8,
        borrow_tag: Ref.Tag,
        has_repl: bool,
        cap: usize,
        used: usize = 0,
        sep: u8,
        null_data: bool,
        strip_cr: bool = true,

        fn within(buf: []const u8, s: []const u8) bool {
            const lo = @intFromPtr(buf.ptr);
            const p = @intFromPtr(s.ptr);
            return p >= lo and p + s.len <= lo + buf.len;
        }

        fn costOf(self: *const Self, s: []const u8) usize {
            if (s.len == 0) return 0;
            if (self.borrow) |b| if (within(b, s)) return 0;
            return s.len;
        }

        fn ref(self: *Self, s: []const u8) error{OutOfMemory}!Ref {
            if (s.len == 0) return .{};
            if (self.borrow) |b| if (within(b, s)) return .{ .tag = self.borrow_tag, .off = @intFromPtr(s.ptr) - @intFromPtr(b.ptr), .len = s.len };
            const off = self.slot.arena.items.len;
            try self.slot.arena.appendSlice(self.allocator, s);
            return .{ .tag = .arena, .off = off, .len = s.len };
        }

        fn spanRec(self: *Self, sp: Span) error{OutOfMemory}!SpanRec {
            var plain = sp;
            plain.replacement = null;
            return .{ .span = plain, .repl = if (sp.replacement) |r| try self.ref(r) else null };
        }

        fn record(self: *Self, line: Line, rel: usize, line_end_rel: usize, ends_sep: bool) error{OutOfMemory}!void {
            const same_text = line.text.ptr == line.bytes.ptr and line.text.len == line.bytes.len;
            const same_raw = line.raw.ptr == line.bytes.ptr and line.raw.len == line.bytes.len;
            const bytes_ref = try self.ref(line.bytes);
            const text_ref = if (same_text) bytes_ref else try self.ref(line.text);
            const raw_ref = if (same_raw) bytes_ref else try self.ref(line.raw);
            const replaced_ref: ?Ref = if (line.replaced) |r| try self.ref(r) else null;
            const spans_off = self.slot.spans.items.len;
            if (self.has_repl) {
                for (line.matches) |sp| {
                    var plain = sp;
                    plain.replacement = null;
                    const r: ?Ref = if (sp.replacement) |rep| try self.ref(rep) else null;
                    try self.slot.spans.append(self.allocator, plain);
                    try self.slot.span_repls.append(self.allocator, r);
                }
            } else {
                try self.slot.spans.appendSlice(self.allocator, line.matches);
            }
            const match_rec: ?SpanRec = if (line.match) |m| try self.spanRec(m) else null;
            try self.slot.recs.append(self.allocator, .{
                .offset = self.base + @as(u64, rel),
                .raw_offset = self.base + line.raw_offset,
                .line_end = self.base + @as(u64, line_end_rel),
                .number = line.number,
                .ends_sep = ends_sep,
                .bytes = bytes_ref,
                .text = text_ref,
                .raw = raw_ref,
                .replaced = replaced_ref,
                .spans_off = spans_off,
                .spans_len = line.matches.len,
                .match = match_rec,
                .column = line.column,
                .u16_column = line.u16_column,
                .binary_status = line.binary_status,
                .truncated = line.truncated,
                .line_len = line.line_len,
                .window_start = line.window_start,
            });
        }

        pub fn matched(self: *Self, line: Line) bool {
            const rel: usize = @intCast(line.offset);
            var e: usize = rel + @as(usize, @intCast(line.line_len));
            if (!self.null_data and self.strip_cr and e < self.data.len and self.data[e] == '\r') e += 1;
            const ends_sep = e < self.data.len and self.data[e] == self.sep;
            if (ends_sep) e += 1;

            const span_cost: usize = if (self.has_repl) @sizeOf(Span) + @sizeOf(?Ref) else @sizeOf(Span);
            var need: usize = @sizeOf(Rec) + line.matches.len * span_cost;
            need += self.costOf(line.bytes);
            if (!(line.text.ptr == line.bytes.ptr and line.text.len == line.bytes.len)) need += self.costOf(line.text);
            if (!(line.raw.ptr == line.bytes.ptr and line.raw.len == line.bytes.len)) need += self.costOf(line.raw);
            if (line.replaced) |r| need += self.costOf(r);
            if (self.has_repl) {
                for (line.matches) |sp| if (sp.replacement) |r| {
                    need += self.costOf(r);
                };
                if (line.match) |m| if (m.replacement) |r| {
                    need += self.costOf(r);
                };
            }

            if (self.used + need > self.cap) return self.overflowAt(line, rel);
            self.record(line, rel, e, ends_sep) catch return self.overflowAt(line, rel);
            self.used += need;
            return true;
        }

        fn overflowAt(self: *Self, line: Line, rel: usize) bool {
            self.slot.overflow = true;
            self.slot.overflow_offset = self.base + @as(u64, rel);
            self.slot.overflow_number = line.number;
            return false;
        }
    };
}

/// Count-only sink: lacks `matched`, so the engine takes its allocation-free counting path.
const CountSink = struct {};

/// Forwards a sequential re-run of one chunk tail to the outer sink, shifting offsets to absolute positions.
/// `begin_skip` (absolute) reproduces an in-stream `skip_to` that lands inside the re-run view.
fn DirectSink(comptime B: type) type {
    if (@hasDecl(B, "matched")) {
        return struct {
            inner: *B,
            shift: u64,
            begin_skip: ?u64 = null,
            last_skip: ?u64 = null,

            pub fn begin(self: *@This(), _: []const u8) sink_mod.FlowAction {
                if (self.begin_skip) |t| return .{ .skip_to = t -| self.shift };
                return .cont;
            }

            pub fn matched(self: *@This(), line: Line) sink_mod.FlowAction {
                var l = line;
                l.offset += self.shift;
                l.raw_offset += self.shift;
                const act = state_mod.callSinkAction(B, "matched", self.inner, .{l});
                return switch (act) {
                    .skip_to => |t| blk: {
                        self.last_skip = t;
                        break :blk .{ .skip_to = t -| self.shift };
                    },
                    else => act,
                };
            }

            pub fn binary(self: *@This(), offset: u64) bool {
                return state_mod.callOpt(B, "binary", self.inner, .{offset + self.shift});
            }
        };
    }
    return struct {
        inner: *B,
        shift: u64,
        begin_skip: ?u64 = null,
        last_skip: ?u64 = null,

        pub fn begin(self: *@This(), _: []const u8) sink_mod.FlowAction {
            if (self.begin_skip) |t| return .{ .skip_to = t -| self.shift };
            return .cont;
        }

        pub fn binary(self: *@This(), offset: u64) bool {
            return state_mod.callOpt(B, "binary", self.inner, .{offset + self.shift});
        }
    };
}

fn sequentialSlice(comptime S: type, sink: *S, haystack: []const u8, name: []const u8, matcher: anytype, config: SearchConfig) SliceError!Result {
    var prepared = try pipeline_mod.materialize(haystack, config);
    defer prepared.deinit();
    var result = try pipeline_mod.searchPrepared(S, sink, &prepared, name, matcher, config);
    if (prepared.owned.len != 0 or prepared.transformed) result.bytes_read = haystack.len;
    return result;
}

// ============================================================================
// Workers
// ============================================================================

const Input = union(enum) {
    slice: []const u8,
    ra: RandomAccess,
};

const Worker = struct {
    scratch: cfg_mod.Scratch,
    buf: []u8 = &.{},

    fn init(allocator: std.mem.Allocator) Worker {
        return .{ .scratch = cfg_mod.Scratch.init(allocator) };
    }

    fn deinit(self: *Worker, allocator: std.mem.Allocator) void {
        self.scratch.deinit();
        if (self.buf.len != 0) allocator.free(self.buf);
        self.buf = &.{};
    }

    fn ensureBuf(self: *Worker, allocator: std.mem.Allocator, n: usize) error{OutOfMemory}![]u8 {
        if (self.buf.len >= n) return self.buf;
        if (self.buf.len != 0) allocator.free(self.buf);
        self.buf = &.{};
        self.buf = try allocator.alloc(u8, n);
        return self.buf;
    }
};

const Term = enum { stop, nul };

const NoSepSpan = struct {
    lo: u64 = 0,
    next: u64 = 0,
};

fn Run(comptime B: type, comptime MT: type) type {
    return struct {
        const Self = @This();
        const count_mode = !@hasDecl(B, "matched");
        const fast_line_mode = @hasDecl(B, "matched_fast_line") and B.matched_fast_line;
        const RecSink = RecorderType(fast_line_mode);
        const DS = DirectSink(B);

        allocator: std.mem.Allocator,
        io: std.Io,
        matcher: MT,
        config: SearchConfig,
        wcfg: SearchConfig,
        worker_cont: sink_mod.ResumeState = .{},
        input: Input,
        vs: u64,
        ve: u64,
        chunk: u64,
        n_chunks: usize,
        slots: []Slot,
        window: usize,
        rec_cap: usize,
        buf_cap: usize,
        numbering: bool,
        sep: u8,
        fixed_count_overlap: ?usize,
        mu: std.Io.Mutex = .init,
        work_cv: std.Io.Condition = .init,
        done_cv: std.Io.Condition = .init,
        waiting_chunk: usize = std.math.maxInt(usize),
        next_chunk: usize = 0,
        consumed: usize = 0,
        abort: std.atomic.Value(bool) = .init(false),
        total_read: platform.AtomicU64 = .init(0),
        span_tmp: std.ArrayList(Span) = .empty,
        no_sep_cache: [16]NoSepSpan = @splat(.{}),
        no_sep_len: u8 = 0,
        no_sep_ring: u8 = 0,

        inline fn isAborted(self: *const Self) bool {
            return self.abort.load(.acquire) or state_mod.flagIsSet(self.config) or state_mod.cancelIsSet(self.config);
        }

        fn lookupNoSep(self: *Self, pos: u64) ?u64 {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            const n: usize = self.no_sep_len;
            for (self.no_sep_cache[0..n]) |sp| {
                if (pos >= sp.lo and pos < sp.next) return sp.next;
            }
            return null;
        }

        fn recordNoSep(self: *Self, lo: u64, next: u64) void {
            if (next <= lo) return;
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            const n: usize = self.no_sep_len;
            for (self.no_sep_cache[0..n]) |*sp| {
                if (sp.next == next) {
                    if (lo < sp.lo) sp.lo = lo;
                    return;
                }
            }
            if (self.no_sep_len < self.no_sep_cache.len) {
                self.no_sep_cache[self.no_sep_len] = .{ .lo = lo, .next = next };
                self.no_sep_len += 1;
            } else {
                self.no_sep_cache[self.no_sep_ring] = .{ .lo = lo, .next = next };
                self.no_sep_ring = @intCast((@as(usize, self.no_sep_ring) + 1) % self.no_sep_cache.len);
            }
        }

        // ---------------- scheduling ----------------

        fn workerMain(self: *Self) std.Io.Cancelable!void {
            platform.setSearchThreadQos();
            var w = Worker.init(self.allocator);
            defer w.deinit(self.allocator);
            while (self.claim()) |k| {
                self.scanChunk(&w, k);
                self.publish(k);
            }
        }

        fn claim(self: *Self) ?usize {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            while (true) {
                if (self.isAborted()) return null;
                const j = self.next_chunk;
                if (j >= self.n_chunks) return null;
                if (j < self.consumed + self.window) {
                    self.next_chunk = j + 1;
                    const slot = &self.slots[j % self.window];
                    slot.state = .busy;
                    slot.chunk = j;
                    return j;
                }
                self.work_cv.waitUncancelable(self.io, &self.mu);
            }
        }

        fn publish(self: *Self, k: usize) void {
            self.mu.lockUncancelable(self.io);
            self.slots[k % self.window].state = .done;
            if (self.waiting_chunk == k) {
                self.done_cv.signal(self.io);
            }
            self.mu.unlock(self.io);
        }

        /// Waits for chunk `k`, scanning other claimable chunks on the calling thread meanwhile.
        fn waitChunk(self: *Self, k: usize, ew: *Worker) *Slot {
            const slot = &self.slots[k % self.window];
            self.mu.lockUncancelable(self.io);
            while (!(slot.state == .done and slot.chunk == k)) {
                const j = self.next_chunk;
                if (j < self.n_chunks and j < self.consumed + self.window and !self.isAborted()) {
                    self.next_chunk = j + 1;
                    const s = &self.slots[j % self.window];
                    s.state = .busy;
                    s.chunk = j;
                    self.mu.unlock(self.io);
                    self.scanChunk(ew, j);
                    self.mu.lockUncancelable(self.io);
                    s.state = .done;
                    continue;
                }
                if (self.isAborted() and !(slot.state == .busy and slot.chunk == k) and !(slot.state == .done and slot.chunk == k)) {
                    slot.reset();
                    slot.chunk = k;
                    slot.state = .done;
                    break;
                }
                self.waiting_chunk = k;
                self.done_cv.waitUncancelable(self.io, &self.mu);
                self.waiting_chunk = std.math.maxInt(usize);
            }
            self.mu.unlock(self.io);
            return slot;
        }

        fn release(self: *Self, k: usize) void {
            self.mu.lockUncancelable(self.io);
            self.slots[k % self.window].state = .free;
            self.consumed = k + 1;
            self.work_cv.signal(self.io);
            self.mu.unlock(self.io);
        }

        fn stopAll(self: *Self) void {
            self.mu.lockUncancelable(self.io);
            self.abort.store(true, .release);
            self.work_cv.broadcast(self.io);
            self.done_cv.broadcast(self.io);
            self.mu.unlock(self.io);
        }

        // ---------------- chunk geometry ----------------

        fn alignSlice(self: *Self, hay: []const u8, nom: u64) u64 {
            if (nom <= self.vs) return self.vs;
            if (nom >= self.ve) return self.ve;
            const n: usize = @intCast(nom);
            if (hay[n - 1] == self.sep) return nom;
            if (self.lookupNoSep(nom)) |cached_next| return cached_next;
            const end: usize = @intCast(self.ve);
            const res: u64 = if (std.mem.findScalarPos(u8, hay[0..end], n, self.sep)) |i|
                @as(u64, i) + 1
            else
                self.ve;
            if (res - nom >= 64 * 1024) self.recordNoSep(nom, res);
            return res;
        }

        fn alignRa(self: *Self, ra: RandomAccess, nom: u64) anyerror!u64 {
            if (nom <= self.vs) return self.vs;
            if (nom >= self.ve) return self.ve;
            if (self.lookupNoSep(nom)) |cached_next| return cached_next;
            var one: [1]u8 = undefined;
            const n1 = try ra.readAtFull(nom - 1, &one);
            _ = self.total_read.fetchAdd(n1, .monotonic);
            if (n1 == 0) return self.ve;
            if (one[0] == self.sep) return nom;
            return self.alignRaFrom(ra, nom);
        }

        fn bounds(self: *Self, k: usize) anyerror!struct { u64, u64 } {
            const nom_s = self.vs + @as(u64, k) * self.chunk;
            const nom_e = @min(self.ve, nom_s + self.chunk);
            const last = k + 1 == self.n_chunks;
            switch (self.input) {
                .slice => |hay| return self.sliceBounds(hay, k),
                .ra => |ra| {
                    const a = if (k == 0) self.vs else try self.alignRa(ra, nom_s);
                    const b = if (last) self.ve else try self.alignRa(ra, nom_e);
                    return .{ a, @max(a, b) };
                },
            }
        }

        fn alignRaFrom(self: *Self, ra: RandomAccess, from: u64) anyerror!u64 {
            if (self.lookupNoSep(from)) |cached_next| return cached_next;
            var probe_raw: [64 * 1024 + ra_align_slack]u8 = undefined;
            var cur = from;
            while (cur < self.ve) {
                if (self.isAborted()) return self.ve;
                if (self.lookupNoSep(cur)) |cached_next| {
                    if (cached_next - from >= 64 * 1024) self.recordNoSep(from, cached_next);
                    return cached_next;
                }
                const want: usize = @intCast(@min(@as(u64, 64 * 1024), self.ve - cur));
                const pad = alignPad(@intFromPtr(&probe_raw), cur);
                const probe = probe_raw[pad .. pad + want];
                const got = try ra.readAtFull(cur, probe);
                _ = self.total_read.fetchAdd(got, .monotonic);
                if (got == 0) {
                    if (self.ve - from >= 64 * 1024) self.recordNoSep(from, self.ve);
                    return self.ve;
                }
                if (std.mem.findScalar(u8, probe[0..got], self.sep)) |i| {
                    const res = cur + i + 1;
                    if (res - from >= 64 * 1024) self.recordNoSep(from, res);
                    return res;
                }
                cur += got;
            }
            if (self.ve - from >= 64 * 1024) self.recordNoSep(from, self.ve);
            return self.ve;
        }

        fn sliceBounds(self: *Self, hay: []const u8, k: usize) struct { u64, u64 } {
            const nom_s = self.vs + @as(u64, k) * self.chunk;
            const nom_e = @min(self.ve, nom_s + self.chunk);
            const last = k + 1 == self.n_chunks;
            const a = if (k == 0) self.vs else self.alignSlice(hay, nom_s);
            const b = if (last) self.ve else self.alignSlice(hay, nom_e);
            return .{ a, @max(a, b) };
        }

        fn hasSep(self: *Self, a: u64, b: u64) anyerror!bool {
            if (b <= a) return false;
            switch (self.input) {
                .slice => |hay| return std.mem.findScalar(u8, hay[@intCast(a)..@intCast(b)], self.sep) != null,
                .ra => |ra| {
                    var probe_raw: [64 * 1024 + ra_align_slack]u8 = undefined;
                    var cur = a;
                    while (cur < b) {
                        const want: usize = @intCast(@min(@as(u64, 64 * 1024), b - cur));
                        const pad = alignPad(@intFromPtr(&probe_raw), cur);
                        const probe = probe_raw[pad .. pad + want];
                        const got = try ra.readAtFull(cur, probe);
                        _ = self.total_read.fetchAdd(got, .monotonic);
                        if (got == 0) break;
                        if (std.mem.findScalar(u8, probe[0..got], self.sep) != null) return true;
                        cur += got;
                    }
                    return false;
                },
            }
        }

        fn countSeps(self: *Self, a: u64, b: u64) anyerror!u64 {
            if (b <= a) return 0;
            switch (self.input) {
                .slice => |hay| return memchr.count(width, hay, @intCast(a), @intCast(b), self.sep),
                .ra => |ra| {
                    var probe_raw: [64 * 1024 + ra_align_slack]u8 = undefined;
                    var cur = a;
                    var n: u64 = 0;
                    while (cur < b) {
                        const want: usize = @intCast(@min(@as(u64, 64 * 1024), b - cur));
                        const pad = alignPad(@intFromPtr(&probe_raw), cur);
                        const probe = probe_raw[pad .. pad + want];
                        const got = try ra.readAtFull(cur, probe);
                        _ = self.total_read.fetchAdd(got, .monotonic);
                        if (got == 0) break;
                        n += memchr.count(width, probe[0..got], 0, got, self.sep);
                        cur += got;
                    }
                    return n;
                },
            }
        }

        // ---------------- scanning ----------------

        fn scanFixedChunkCount(self: *Self, slot: *Slot, data: []const u8, owned_len: usize) void {
            if (self.isAborted()) return;
            const watch_nul = cfg_mod.watchesBinary(self.wcfg);
            var nul_in_owned: ?usize = null;
            var first_hit: ?matcher_mod.Match = null;
            const dummy_state = State{};
            const can_fuse = watch_nul and state_mod.canFuse(self.matcher, self.wcfg, &dummy_state);

            if (can_fuse) {
                var nul_rel: ?usize = null;
                const found = if (comptime @hasDecl(state_mod.MatcherType(MT), "findWatched"))
                    self.matcher.findWatched(data, 0, &nul_rel)
                else
                    unreachable;
                if (nul_rel) |nr| {
                    if (nr < owned_len) {
                        nul_in_owned = nr;
                    } else {
                        // NUL is in overlap tail (belongs to next chunk); scan owned without NUL watch.
                        first_hit = self.matcher.find(data, 0, .earliest);
                    }
                } else {
                    if (found) |h| {
                        if (h.start < owned_len) {
                            if (std.mem.findScalar(u8, data[h.start..owned_len], 0)) |rel| {
                                nul_in_owned = h.start + rel;
                            } else {
                                first_hit = h;
                            }
                        }
                    } else {
                        slot.result = .{ .scanned_all = true, .bytes_searched = @as(u64, owned_len) };
                        return;
                    }
                }
            } else {
                if (watch_nul) {
                    nul_in_owned = std.mem.findScalar(u8, data[0..owned_len], 0);
                }
                if (nul_in_owned == null) {
                    const found = self.matcher.find(data, 0, .earliest);
                    if (found == null or found.?.start >= owned_len) {
                        slot.result = .{ .scanned_all = true, .bytes_searched = @as(u64, owned_len) };
                        return;
                    }
                    first_hit = found;
                }
            }

            var scan_owned = owned_len;
            if (nul_in_owned) |nr| {
                if (memchr.findLast(width, data, 0, nr, self.sep)) |nl| {
                    scan_owned = nl + 1;
                    slot.nul_before_sep = false;
                } else {
                    scan_owned = 0;
                    slot.nul_before_sep = true;
                }
            }

            const match_buf = if (nul_in_owned) |nr| data[0..nr] else data;
            var pos: usize = 0;
            var matched_lines: u64 = 0;
            var first_hit_pos: ?usize = null;
            var last_hit_closed = false;
            var have_first_cached = (nul_in_owned == null and first_hit != null);
            while (pos < scan_owned) {
                const hit = if (have_first_cached) blk: {
                    have_first_cached = false;
                    break :blk first_hit.?;
                } else (self.matcher.find(match_buf, pos, .earliest) orelse break);
                if (hit.start >= scan_owned) break;
                if (first_hit_pos == null) first_hit_pos = hit.start;
                matched_lines += 1;
                const probe = @min(hit.end, scan_owned);
                if (probe < scan_owned) {
                    if (std.mem.findScalarPos(u8, data[0..scan_owned], probe, self.sep)) |nl| {
                        pos = nl + 1;
                        last_hit_closed = true;
                        continue;
                    }
                }
                last_hit_closed = false;
                break;
            }

            if (first_hit_pos) |fh| {
                slot.head_hit_open = (std.mem.findScalar(u8, data[0..fh], self.sep) == null);
                slot.tail_hit_open = (matched_lines > 0 and !last_hit_closed);
            }
            if (nul_in_owned) |nr| {
                slot.result = .{
                    .scanned_all = false,
                    .matched_lines = matched_lines,
                    .matches = matched_lines,
                    .nul_offset = @as(u64, nr),
                    .bytes_searched = @as(u64, scan_owned),
                };
            } else {
                slot.result = .{
                    .scanned_all = true,
                    .matched_lines = matched_lines,
                    .matches = matched_lines,
                    .bytes_searched = @as(u64, owned_len),
                };
            }
        }

        fn scanChunk(self: *Self, w: *Worker, k: usize) void {
            const slot = &self.slots[k % self.window];
            slot.reset();
            switch (self.input) {
                .slice => |hay| {
                    if (self.fixed_count_overlap) |overlap| {
                        const nom_s = self.vs + @as(u64, k) * self.chunk;
                        const nom_e = @min(self.ve, nom_s + self.chunk);
                        const last = k + 1 == self.n_chunks;
                        const read_hi: u64 = if (last) self.ve else @min(self.ve, nom_e + @as(u64, overlap));
                        slot.start = nom_s;
                        slot.end = nom_e;
                        if (nom_s >= nom_e) return;
                        self.scanFixedChunkCount(slot, hay[@intCast(nom_s)..@intCast(read_hi)], @intCast(nom_e - nom_s));
                        return;
                    }
                    const ab = self.sliceBounds(hay, k);
                    slot.start = ab[0];
                    slot.end = ab[1];
                    if (slot.start >= slot.end) return;
                    if (self.isAborted()) return;
                    self.scanData(w, slot, hay[@intCast(slot.start)..@intCast(slot.end)], hay, .hay);
                },
                .ra => |ra| self.scanChunkRa(w, slot, ra, k),
            }
        }

        /// Reads `[nom_s - 1, nom_e + ra_probe_overhang)` in a single 64B-aligned `pread` and aligns both
        /// record boundaries in memory; falls back to `alignRaFrom` only for lines > 4 KiB
        /// straddling a boundary. In match mode reads directly into `slot.buf` for zero-copy borrow.
        fn scanChunkRa(self: *Self, w: *Worker, slot: *Slot, ra: RandomAccess, k: usize) void {
            const nom_s = self.vs + @as(u64, k) * self.chunk;
            const nom_e = @min(self.ve, nom_s + self.chunk);
            const last = k + 1 == self.n_chunks;

            if (self.fixed_count_overlap) |overlap| {
                const read_hi: u64 = if (last) self.ve else @min(self.ve, nom_e + @as(u64, overlap));
                const want: usize = @intCast(read_hi - nom_s);
                slot.start = nom_s;
                slot.end = nom_e;
                if (nom_s >= nom_e) return;
                const raw_buf = w.ensureBuf(self.allocator, want + ra_align_slack) catch {
                    slot.err = error.OutOfMemory;
                    return;
                };
                const pad = alignPad(@intFromPtr(raw_buf.ptr), nom_s);
                const buf = raw_buf[pad .. pad + want];
                const got = ra.readAtFull(nom_s, buf) catch {
                    slot.read_failed = true;
                    return;
                };
                _ = self.total_read.fetchAdd(got, .monotonic);
                if (got != want) {
                    slot.read_failed = true;
                    return;
                }
                self.scanFixedChunkCount(slot, buf, @intCast(nom_e - nom_s));
                return;
            }

            const read_lo: u64 = if (k == 0) self.vs else nom_s - 1;
            const read_hi: u64 = if (last) self.ve else @min(self.ve, nom_e + ra_probe_overhang);
            const want: usize = @intCast(read_hi - read_lo);

            const raw_buf = w.ensureBuf(self.allocator, want + ra_align_slack) catch {
                slot.err = error.OutOfMemory;
                return;
            };
            const pad = alignPad(@intFromPtr(raw_buf.ptr), read_lo);
            const buf = raw_buf[pad .. pad + want];
            const got = ra.readAtFull(read_lo, buf) catch {
                slot.read_failed = true;
                return;
            };
            _ = self.total_read.fetchAdd(got, .monotonic);
            if (got != want) {
                slot.read_failed = true;
                return;
            }

            var a: u64 = undefined;
            if (k == 0) {
                a = self.vs;
            } else if (buf[0] == self.sep) {
                a = nom_s;
            } else if (std.mem.findScalarPos(u8, buf[0..got], 1, self.sep)) |i| {
                a = read_lo + @as(u64, i) + 1;
            } else if (read_hi >= self.ve) {
                a = self.ve;
            } else {
                a = self.alignRaFrom(ra, read_hi) catch {
                    slot.read_failed = true;
                    return;
                };
            }

            var b: u64 = undefined;
            if (last) {
                b = self.ve;
            } else if (a >= nom_e) {
                b = a;
            } else {
                const rel_e: usize = @intCast(nom_e - read_lo);
                if (buf[rel_e - 1] == self.sep) {
                    b = nom_e;
                } else if (std.mem.findScalarPos(u8, buf[0..got], rel_e, self.sep)) |i| {
                    b = read_lo + @as(u64, i) + 1;
                } else if (read_hi >= self.ve) {
                    b = self.ve;
                } else {
                    b = self.alignRaFrom(ra, read_hi) catch {
                        slot.read_failed = true;
                        return;
                    };
                }
            }
            if (b < a) b = a;
            slot.start = a;
            slot.end = b;
            if (a >= b) return;
            if (self.isAborted()) return;

            if (b <= read_hi) {
                const off_a: usize = @intCast(a - read_lo);
                const off_b: usize = @intCast(b - read_lo);
                self.scanData(w, slot, buf[off_a..off_b], null, .none);
                return;
            }

            // Slow path: line straddling `nom_e` exceeded `ra_probe_overhang`.
            const len: usize = @intCast(b - a);
            if (len > self.buf_cap) {
                slot.oversized = true;
                return;
            }
            const raw_full = w.ensureBuf(self.allocator, len + ra_align_slack) catch {
                slot.err = error.OutOfMemory;
                return;
            };
            const full_pad = alignPad(@intFromPtr(raw_full.ptr), a);
            const full_buf = raw_full[full_pad .. full_pad + len];
            const full_got = ra.readAtFull(a, full_buf) catch {
                slot.read_failed = true;
                return;
            };
            _ = self.total_read.fetchAdd(full_got, .monotonic);
            if (full_got != len) {
                slot.read_failed = true;
                return;
            }
            self.scanData(w, slot, full_buf, null, .none);
        }

        fn scanData(self: *Self, w: *Worker, slot: *Slot, data: []const u8, borrow: ?[]const u8, borrow_tag: Ref.Tag) void {
            var cfg = self.wcfg;
            cfg.scratch_pool = &w.scratch;
            if (count_mode) {
                if (self.numbering) slot.newlines = memchr.count(width, data, 0, data.len, self.sep);
                slot.counted = true;
                var cs = CountSink{};
                slot.result = sequentialSlice(CountSink, &cs, data, "", self.matcher, cfg) catch |err| {
                    slot.err = err;
                    return;
                };
            } else {
                var rec = RecSink{
                    .allocator = self.allocator,
                    .slot = slot,
                    .base = slot.start,
                    .data = data,
                    .borrow = borrow,
                    .borrow_tag = borrow_tag,
                    .has_repl = self.config.replacement != null,
                    .cap = self.rec_cap,
                    .sep = self.sep,
                    .null_data = self.config.null_data,
                    .strip_cr = self.config.strip_cr,
                };
                slot.result = sequentialSlice(RecSink, &rec, data, "", self.matcher, cfg) catch |err| {
                    slot.err = err;
                    return;
                };
                if (self.numbering) {
                    // Reuse line numbering already counted up to the last match instead of scanning
                    // the entire chunk for separators a second time.
                    if (slot.recs.items.len > 0) {
                        const last_rec = slot.recs.items[slot.recs.items.len - 1];
                        if (last_rec.number) |n| {
                            const tail_off: usize = @intCast(last_rec.line_end - slot.start);
                            slot.newlines = (n - 1) + @intFromBool(last_rec.ends_sep) +
                                memchr.count(width, data, tail_off, data.len, self.sep);
                        } else {
                            slot.newlines = memchr.count(width, data, 0, data.len, self.sep);
                        }
                    } else {
                        slot.newlines = memchr.count(width, data, 0, data.len, self.sep);
                    }
                }
                slot.counted = true;
            }
        }

        // ---------------- in-order replay ----------------

        fn resolve(self: *const Self, slot: *const Slot, r: Ref) []const u8 {
            return switch (r.tag) {
                .none, .slot => &.{},
                .hay => self.input.slice[r.off..][0..r.len],
                .arena => slot.arena.items[r.off..][0..r.len],
            };
        }

        fn resolveSpan(self: *const Self, slot: *const Slot, sr: SpanRec) Span {
            var sp = sr.span;
            sp.replacement = if (sr.repl) |r| self.resolve(slot, r) else null;
            return sp;
        }

        fn deliver(self: *Self, sink: *B, G: *State, slot: *const Slot, rec: Rec, line_base: ?u64) SliceError!?Term {
            const raw_spans = slot.spans.items[rec.spans_off..][0..rec.spans_len];
            const matches_slice: []const Span = if (self.config.replacement == null)
                raw_spans
            else blk: {
                self.span_tmp.clearRetainingCapacity();
                const repls = slot.span_repls.items[rec.spans_off..][0..rec.spans_len];
                for (raw_spans, repls) |sp, maybe_r| {
                    var resolved = sp;
                    resolved.replacement = if (maybe_r) |r| self.resolve(slot, r) else null;
                    try self.span_tmp.append(self.allocator, resolved);
                }
                break :blk self.span_tmp.items;
            };
            const num: ?u64 = if (rec.number) |n| (if (line_base) |b| b + n - 1 else null) else null;
            const line = Line{
                .bytes = self.resolve(slot, rec.bytes),
                .text = self.resolve(slot, rec.text),
                .raw = self.resolve(slot, rec.raw),
                .replaced = if (rec.replaced) |r| self.resolve(slot, r) else null,
                .offset = rec.offset,
                .raw_offset = rec.raw_offset,
                .number = num,
                .match = if (rec.match) |m| self.resolveSpan(slot, m) else null,
                .u16_column = rec.u16_column,
                .matches = matches_slice,
                .column = rec.column,
                .binary_status = rec.binary_status,
                .truncated = rec.truncated,
                .line_len = rec.line_len,
                .window_start = rec.window_start,
            };

            if (self.config.line_filter) |cb| {
                const first_sp: Span = line.match orelse .{ .start = 0, .end = 0 };
                const raw_for_filter: []const u8 = switch (self.input) {
                    .slice => |hay| hay[@intCast(rec.offset)..@intCast(rec.line_end)],
                    .ra => line.raw,
                };
                if (!cb(self.config.line_filter_ctx, .{
                    .bytes = line.bytes,
                    .raw_bytes = raw_for_filter,
                    .absolute_offset = rec.offset,
                    .first_match = first_sp,
                    .is_inverted = false,
                })) {
                    G.pos = @intCast(rec.line_end - self.vs);
                    G.line_number = if (num) |n| n + @intFromBool(rec.ends_sep) else null;
                    return null;
                }
            }

            // Mirrors `matchBuffer` + `sinkMatched` for sinks that implement `matched`.
            const guard_len = if (line.replaced) |rep| @max(line.bytes.len, rep.len) else line.bytes.len;
            G.limit_count += 1;
            G.pos = @intCast(rec.line_end - self.vs);
            G.line_number = num;
            if (!try state_mod.guardLine(G, self.config, guard_len)) return .stop;
            const action = state_mod.callSinkAction(B, "matched", sink, .{line});
            state_mod.releaseQueue(G);
            G.last_abs_end = rec.line_end;
            G.has_sunk = true;
            G.matched_lines += 1;
            G.matches += if (line.matches.len > 0) @as(u64, @intCast(line.matches.len)) else 1;
            G.results_out += 1;
            const next_num: ?u64 = if (num) |n| n + @intFromBool(rec.ends_sep) else null;
            var keep = true;
            switch (action) {
                .cont => {},
                .skip_to => |t| if (t > rec.line_end) {
                    G.pending_skip_to = t;
                },
                .pause => {
                    G.paused = true;
                    G.resume_at = rec.line_end;
                    G.resume_line = next_num orelse 0;
                    G.stopped = true;
                    keep = false;
                },
                .stop => {
                    G.stopped = true;
                    keep = false;
                },
            }
            G.line_number = next_num;
            if (G.paused) return .stop;
            if (!state_mod.noteHitLimit(G, self.config, rec.line_end)) return .stop;
            if (!keep) return .stop;
            if (G.exceeded(self.config)) {
                G.stopped = true;
                G.need_close = true;
                return .stop;
            }
            return null;
        }

        /// Re-runs `[start, end)` sequentially with counters seeded from `G`, delivering straight to `sink`.
        /// `ln` is the line number at `start`. `begin_skip` (absolute, inside the view) replays a pending
        /// `skip_to`; the engine counts lines up to it, so the resulting line number is always adopted.
        fn direct(self: *Self, sink: *B, G: *State, start: u64, end: u64, ln: ?u64, begin_skip: ?u64, ew: *Worker) ReadError!?Term {
            if (start >= end) {
                G.pos = @intCast(end - self.vs);
                return null;
            }
            var saved = sink_mod.ResumeState{
                .matched_lines = G.matched_lines,
                .matches = G.matches,
                .bytes_read = 0,
                .bytes_searched = 0,
                .output_bytes = G.output_bytes,
                .results_out = G.results_out,
                .limit_count = G.limit_count,
                .line_number = ln orelse 0,
                .started_ns = G.started_ns,
                .deadline_armed = G.deadline_armed,
                .skip_begin = true,
            };
            var cfg = self.config;
            cfg.byte_range = null;
            cfg.range_align_lines = false;
            cfg.stream_offset = null;
            cfg.resume_from = 0;
            cfg.encoding = .none;
            cfg.charset = null;
            cfg.compression = .none;
            cfg.max_source_bytes = null;
            cfg.max_request_bytes = null;
            cfg.continuation = &saved;
            cfg.line_numbers = self.numbering;
            cfg.line_number_mode = if (self.numbering) .from_one else .unknown;
            cfg.initial_line_number = null;
            cfg.close_input = null;
            cfg.close_ctx = null;
            cfg.scratch = null;
            cfg.scratch_pool = &ew.scratch;
            cfg.allocator = self.allocator;

            var ds = DS{ .inner = sink, .shift = start, .begin_skip = begin_skip };
            var rel_shift: u64 = start;
            const prev_matched = G.matched_lines;
            const r: Result = switch (self.input) {
                .slice => |hay| try sequentialSlice(DS, &ds, hay[@intCast(start)..@intCast(end)], "", self.matcher, cfg),
                .ra => |ra| blk: {
                    const len: usize = @intCast(end - start);
                    if (len <= self.buf_cap) {
                        const raw_buf = try ew.ensureBuf(self.allocator, len + ra_align_slack);
                        const pad = alignPad(@intFromPtr(raw_buf.ptr), start);
                        const buf = raw_buf[pad .. pad + len];
                        const got = ra.readAtFull(start, buf) catch |err| {
                            state_mod.logDetail(self.config, G.label, err);
                            G.soft_error = .read_failed;
                            G.stopped = true;
                            return .stop;
                        };
                        _ = self.total_read.fetchAdd(got, .monotonic);
                        if (got != len) {
                            G.soft_error = .read_failed;
                            G.stopped = true;
                            return .stop;
                        }
                        break :blk try sequentialSlice(DS, &ds, buf, "", self.matcher, cfg);
                    }
                    ds.shift = 0;
                    rel_shift = 0;
                    const rr = try searcher.searchRange(DS, self.allocator, &ds, ra, .{ .start = start, .end = end }, "", self.matcher, cfg);
                    _ = self.total_read.fetchAdd(rr.bytes_read, .monotonic);
                    break :blk rr;
                },
            };

            G.matched_lines = r.matched_lines;
            G.matches = r.matches;
            G.output_bytes = r.output_bytes;
            G.results_out = r.resume_state.results_out;
            G.limit_count = r.resume_state.limit_count;
            G.pos = @intCast(start + r.bytes_searched - self.vs);
            // The engine counts lines only at matches (or up to a `skip_to` target); otherwise keep `G` unchanged.
            if (self.numbering and (r.matched_lines != prev_matched or begin_skip != null)) {
                G.line_number = if (r.resume_state.line_number == 0) null else r.resume_state.line_number;
            }
            if (r.paused) {
                G.paused = true;
                G.stopped = true;
                G.resume_at = if (r.resume_at) |ra| ra + rel_shift else start + r.bytes_searched;
                G.resume_line = r.resume_state.line_number;
                return .stop;
            }
            if (r.nul_offset) |n| {
                state_mod.noteBinary(G, self.config, n + rel_shift);
                return .nul;
            }
            if (r.soft_error) |e| {
                G.soft_error = e;
                G.stopped = true;
                return .stop;
            }
            if (r.limit_hit != .none) {
                state_mod.noteLimit(G, r.limit_hit);
                if (r.limit_hit == .max_results) {
                    if (r.resume_at) |ra| G.resume_at = ra + rel_shift;
                }
                return .stop;
            }
            if (r.partial) {
                G.output_blocked = true;
                G.stopped = true;
                G.need_close = true;
                return .stop;
            }
            if (r.outcome == .stopped) {
                G.stopped = true;
                if (G.exceeded(self.config) or (self.config.exists and G.matched_lines > 0)) G.need_close = true;
                return .stop;
            }
            if (ds.last_skip) |t| {
                if (t > end) G.pending_skip_to = t;
            }
            return null;
        }

        fn processChunk(self: *Self, sink: *B, G: *State, slot: *Slot, line_base: ?u64, ew: *Worker, open_matched_line: *bool) ReadError!?Term {
            if (state_mod.flagIsSet(self.config)) {
                G.stopped = true;
                return .stop;
            }
            if (state_mod.stopForBudget(G, self.config)) return .stop;
            if (self.fixed_count_overlap != null) {
                if (slot.read_failed) {
                    G.soft_error = .read_failed;
                    G.stopped = true;
                    return .stop;
                }
                if (slot.err) |e| {
                    if (e == error.OutOfMemory) return error.OutOfMemory;
                    G.soft_error = .read_failed;
                    G.stopped = true;
                    return .stop;
                }
                if (state_mod.flagIsSet(self.config)) {
                    G.stopped = true;
                    return .stop;
                }
                if (state_mod.stopInMatch(G, self.config)) return .stop;
                if (slot.start >= slot.end) {
                    G.pos = @intCast(slot.end - self.vs);
                    return null;
                }
                const r = slot.result;
                if (!r.scanned_all and r.nul_offset == null) {
                    if (r.limit_hit == .deadline) {
                        state_mod.noteLimit(G, .deadline);
                    } else if (r.limit_hit == .cancelled) {
                        if (state_mod.cancelIsSet(self.config)) {
                            state_mod.noteLimit(G, .cancelled);
                        } else {
                            G.stopped = true;
                        }
                    } else {
                        G.stopped = true;
                    }
                    return .stop;
                }
                var add_lines = r.matched_lines;
                if (open_matched_line.*) {
                    if (add_lines > 0) {
                        if (slot.head_hit_open) add_lines -= 1;
                        open_matched_line.* = slot.tail_hit_open;
                    } else if (r.nul_offset != null) {
                        if (slot.nul_before_sep) {
                            G.matched_lines -= 1;
                            G.matches -= 1;
                            G.limit_count -= 1;
                            G.results_out -= 1;
                        }
                        open_matched_line.* = false;
                    } else {
                        const found_sep = self.hasSep(slot.start, slot.end) catch {
                            G.soft_error = .read_failed;
                            G.stopped = true;
                            return .stop;
                        };
                        if (found_sep) open_matched_line.* = false;
                    }
                } else if (add_lines > 0) {
                    open_matched_line.* = slot.tail_hit_open;
                }
                G.matched_lines += add_lines;
                G.matches += add_lines;
                G.limit_count += add_lines;
                G.results_out += add_lines;
                if (r.nul_offset) |n| {
                    const safe_abs = if (slot.nul_before_sep)
                        (self.recordStart(self.vs, slot.start) catch slot.start)
                    else
                        slot.start + r.bytes_searched;
                    G.pos = @intCast(safe_abs - self.vs);
                    state_mod.noteBinary(G, self.config, slot.start + n);
                    _ = state_mod.callOpt(B, "binary", sink, .{G.nul_offset.?});
                    return .nul;
                }
                G.pos = @intCast(slot.end - self.vs);
                return null;
            }
            if (slot.read_failed) {
                // Recompute the geometry on the calling thread; a persistent failure becomes a soft error.
                const ab = self.bounds(slot.chunk) catch |err| {
                    state_mod.logDetail(self.config, G.label, err);
                    G.soft_error = .read_failed;
                    G.stopped = true;
                    return .stop;
                };
                slot.start = ab[0];
                slot.end = ab[1];
                slot.counted = false;
                slot.recs.clearRetainingCapacity();
                slot.overflow = false;
                slot.oversized = true;
            }
            if (self.numbering and !slot.counted and slot.end > slot.start) {
                slot.newlines = self.countSeps(slot.start, slot.end) catch {
                    G.soft_error = .read_failed;
                    G.stopped = true;
                    return .stop;
                };
                slot.counted = true;
            }

            if (G.pending_skip_to) |t| {
                if (t <= slot.start) {
                    // The sequential engine lands exactly on this chunk start and counts lines up to it.
                    G.pending_skip_to = null;
                    if (self.numbering) G.line_number = line_base;
                } else if (t >= slot.end) {
                    G.pos = @intCast(slot.end - self.vs);
                    return null;
                } else {
                    G.pending_skip_to = null;
                    return self.directFrom(sink, G, slot, t, line_base, ew);
                }
            }

            if (slot.start >= slot.end) {
                G.pos = @intCast(slot.end - self.vs);
                return null;
            }

            if (slot.err != null or slot.oversized) {
                return self.direct(sink, G, slot.start, slot.end, line_base, null, ew);
            }

            const r = slot.result;
            if (count_mode) {
                if (state_mod.flagIsSet(self.config)) {
                    G.stopped = true;
                    return .stop;
                }
                if (state_mod.stopInMatch(G, self.config)) return .stop;
                const rs = r.resume_state;
                var clean = r.scanned_all or r.nul_offset != null;
                if (clean and r.matched_lines > 0) {
                    if (self.config.max_count) |cap| if (G.limit_count + rs.limit_count >= cap) {
                        clean = false;
                    };
                    if (self.config.max_results) |cap| if (G.results_out + rs.results_out >= cap) {
                        clean = false;
                    };
                    if (self.config.exists) clean = false;
                    if (self.config.max_output_bytes) |cap| if (G.output_bytes + r.output_bytes >= cap) {
                        clean = false;
                    };
                }
                if (!clean) return self.direct(sink, G, slot.start, slot.end, line_base, null, ew);
                G.matched_lines += r.matched_lines;
                G.matches += r.matches;
                G.limit_count += rs.limit_count;
                G.results_out += rs.results_out;
                G.output_bytes += r.output_bytes;
                // The engine counts lines only at matches, so adopt the worker's numbering only when it matched.
                if (r.matched_lines > 0) self.adoptLineNumber(G, r, line_base);
                if (r.nul_offset) |n| {
                    G.pos = @intCast(slot.start + r.bytes_searched - self.vs);
                    state_mod.noteBinary(G, self.config, slot.start + n);
                    _ = state_mod.callOpt(B, "binary", sink, .{G.nul_offset.?});
                    return .nul;
                }
                G.pos = @intCast(slot.end - self.vs);
                return null;
            }

            for (slot.recs.items) |rec| {
                if (G.pending_skip_to != null) break;
                if (G.stopped) return .stop;
                if (state_mod.flagIsSet(self.config)) {
                    G.stopped = true;
                    return .stop;
                }
                if (state_mod.stopInMatch(G, self.config)) return .stop;
                if (try self.deliver(sink, G, slot, rec, line_base)) |t| return t;
            }
            if (G.pending_skip_to) |t| {
                if (t >= slot.end) {
                    G.pos = @intCast(slot.end - self.vs);
                    return null;
                }
                G.pending_skip_to = null;
                return self.directFrom(sink, G, slot, t, line_base, ew);
            }
            if (slot.overflow) {
                const ln: ?u64 = if (slot.overflow_number) |n| (if (line_base) |b| b + n - 1 else null) else null;
                return self.direct(sink, G, slot.overflow_offset, slot.end, ln, null, ew);
            }
            if (r.nul_offset) |n| {
                // Line numbers were already advanced by the replayed matches; the NUL path counts nothing.
                G.pos = @intCast(slot.start + r.bytes_searched - self.vs);
                state_mod.noteBinary(G, self.config, slot.start + n);
                _ = state_mod.callOpt(B, "binary", sink, .{G.nul_offset.?});
                return .nul;
            }
            if (!r.scanned_all) {
                if (r.limit_hit == .deadline) {
                    state_mod.noteLimit(G, .deadline);
                    return .stop;
                }
                if (r.limit_hit == .cancelled) {
                    if (state_mod.cancelIsSet(self.config)) {
                        state_mod.noteLimit(G, .cancelled);
                    } else {
                        G.stopped = true;
                    }
                    return .stop;
                }
                // The worker stopped early (local limit or abort); continue sequentially after its last record.
                const resume_at = if (slot.recs.items.len > 0) slot.recs.items[slot.recs.items.len - 1].line_end else slot.start;
                const ln: ?u64 = if (line_base) |b| b + (self.countSeps(slot.start, resume_at) catch 0) else null;
                return self.direct(sink, G, resume_at, slot.end, ln, null, ew);
            }
            G.pos = @intCast(slot.end - self.vs);
            return null;
        }

        /// Converts a worker's chunk-relative final line number into the global numbering.
        fn adoptLineNumber(self: *const Self, G: *State, r: Result, line_base: ?u64) void {
            if (!self.numbering) return;
            const b = line_base orelse return;
            const rel = r.resume_state.line_number;
            if (rel == 0) return;
            G.line_number = b + rel - 1;
        }

        /// Start of the record containing `t`, searching back no further than `lo` (a record start).
        fn recordStart(self: *Self, lo: u64, t: u64) anyerror!u64 {
            if (t <= lo) return lo;
            switch (self.input) {
                .slice => |hay| {
                    const i = memchr.findLast(width, hay, @intCast(lo), @intCast(t), self.sep) orelse return lo;
                    return @as(u64, i) + 1;
                },
                .ra => |ra| {
                    var probe_raw: [64 * 1024 + ra_align_slack]u8 = undefined;
                    var cur = t;
                    while (cur > lo) {
                        const want: usize = @intCast(@min(@as(u64, 64 * 1024), cur - lo));
                        const from = cur - want;
                        const pad = alignPad(@intFromPtr(&probe_raw), from);
                        const probe = probe_raw[pad .. pad + want];
                        const got = try ra.readAtFull(from, probe);
                        _ = self.total_read.fetchAdd(got, .monotonic);
                        if (got != want) return error.ReadFailed;
                        if (memchr.findLast(width, probe[0..got], 0, got, self.sep)) |i| return from + i + 1;
                        cur = from;
                    }
                    return lo;
                },
            }
        }

        /// Replays a `skip_to` landing at `t` inside `slot`: the sequential engine resumes scanning at `t`
        /// but still reports whole records, so the re-run view starts at the record containing `t`.
        fn directFrom(self: *Self, sink: *B, G: *State, slot: *const Slot, t: u64, line_base: ?u64, ew: *Worker) ReadError!?Term {
            const ls = self.recordStart(slot.start, t) catch {
                G.soft_error = .read_failed;
                G.stopped = true;
                return .stop;
            };
            const ln: ?u64 = if (line_base) |b| blk: {
                const n = self.countSeps(slot.start, ls) catch {
                    G.soft_error = .read_failed;
                    G.stopped = true;
                    return .stop;
                };
                break :blk b + n;
            } else null;
            return self.direct(sink, G, ls, slot.end, ln, t, ew);
        }
    };
}

// ============================================================================
// Core driver
// ============================================================================

const View = struct {
    vs: u64,
    ve: u64,
};

/// Computes the searchable view of a RandomAccess source exactly like `state.budgetView` does for slices.
fn raView(ra: RandomAccess, size: u64, sep: u8, G: *State, config: SearchConfig) anyerror!View {
    const eff_start = state_mod.effectiveRangeStart(config);
    var start: u64 = @min(eff_start, size);
    if (config.range_align_lines and eff_start > 0 and start > 0 and start < size) {
        start = try raAlign(ra, start, size, sep);
    }
    var end: u64 = size;
    if (config.byte_range) |br| {
        G.is_range_search = true;
        if (br.end) |be| {
            const raw_end = @min(be, size);
            if (raw_end <= start) {
                end = start;
            } else if (config.range_align_lines and raw_end < size) {
                end = try raAlign(ra, raw_end, size, sep);
            } else {
                end = raw_end;
            }
        }
    }
    G.abs_base = start;
    if (G.is_range_search) G.range_base_offset = start;
    if (cfg_mod.scanCap(config)) |cap| {
        if (end - start > cap) {
            end = start + cap;
            G.hit_byte_cap = true;
        }
    }
    return .{ .vs = start, .ve = end };
}

fn raAlign(ra: RandomAccess, pos: u64, size: u64, sep: u8) anyerror!u64 {
    var one: [1]u8 = undefined;
    if (try ra.readAtFull(pos - 1, &one) == 0) return size;
    if (one[0] == sep) return pos;
    var probe_raw: [64 * 1024 + ra_align_slack]u8 = undefined;
    var cur = pos;
    while (cur < size) {
        const want: usize = @intCast(@min(@as(u64, 64 * 1024), size - cur));
        const pad = alignPad(@intFromPtr(&probe_raw), cur);
        const probe = probe_raw[pad .. pad + want];
        const got = try ra.readAtFull(cur, probe);
        if (got == 0) return size;
        if (std.mem.findScalar(u8, probe[0..got], sep)) |i| return cur + i + 1;
        cur += got;
    }
    return size;
}

/// Runs the parallel path, or returns `null` (before any sink callback) when the sequential engine must be used.
fn tryParallel(
    comptime B: type,
    allocator: std.mem.Allocator,
    io: std.Io,
    sink: *B,
    input: Input,
    name: []const u8,
    matcher: anytype,
    raw_config: SearchConfig,
    opts: ParallelOptions,
) ReadError!?Result {
    const config = cfg_mod.normalizeConfig(raw_config);
    if (!configEligible(matcher, config)) return null;
    const R = Run(B, @TypeOf(matcher));
    if (R.count_mode and config.line_filter != null) return null;
    const workers = resolveWorkers(opts, config);
    if (workers <= 1) return null;
    const sep = cfg_mod.recordSep(config);
    const chunk: u64 = @max(@as(u64, opts.chunk_size), 16);
    const min_bytes: u64 = opts.min_parallel_bytes orelse 2 * chunk;

    var G = State{};
    G.label = name;
    var view: View = undefined;
    switch (input) {
        .slice => |hay| {
            if (headerNeedsTransform(hay[0..@min(hay.len, 64)], config)) return null;
            const v = state_mod.budgetView(hay, 0, &G, config);
            view = .{ .vs = G.abs_base, .ve = G.abs_base + v.len };
        },
        .ra => |ra| {
            const size = ra.size orelse return null;
            var head: [64]u8 = undefined;
            const hn = ra.readAtFull(0, head[0..@intCast(@min(size, 64))]) catch return null;
            if (headerNeedsTransform(head[0..hn], config)) return null;
            G.from_reader = true;
            view = raView(ra, size, sep, &G, config) catch return null;
        },
    }
    const view_len = view.ve - view.vs;
    if (view_len < min_bytes or view_len <= chunk) return null;
    try cfg_mod.validateBudgets(config);

    const n_chunks: usize = @intCast(std.math.divCeil(u64, view_len, chunk) catch unreachable);
    const window: usize = @max(2, @min(n_chunks, @as(usize, opts.max_inflight orelse 2 * workers)));

    state_mod.armClock(&G, config);
    state_mod.initLineNumber(&G, config, state_mod.effectiveRangeStart(config));
    const numbering = G.line_number != null;

    var wcfg = config;
    wcfg.byte_range = null;
    wcfg.range_align_lines = false;
    wcfg.stream_offset = null;
    wcfg.encoding = .none;
    wcfg.charset = null;
    wcfg.compression = .none;
    wcfg.continuation = null;
    wcfg.resume_from = 0;
    wcfg.initial_line_number = null;
    wcfg.max_source_bytes = null;
    wcfg.max_request_bytes = null;
    wcfg.time_budget_ns = config.time_budget_ns;
    wcfg.clock = config.clock;
    wcfg.clock_ctx = config.clock_ctx;
    wcfg.log = null;
    wcfg.log_ctx = null;
    wcfg.close_input = null;
    wcfg.close_ctx = null;
    wcfg.scratch = null;
    wcfg.allocator = allocator;
    wcfg.decode_allocator = null;
    wcfg.seek_input = null;
    wcfg.seek_ctx = null;
    wcfg.read_at = null;
    wcfg.read_at_ctx = null;
    wcfg.line_filter = null;
    wcfg.line_filter_ctx = null;
    if (config.line_filter != null) {
        wcfg.max_count = null;
        wcfg.max_results = null;
        wcfg.exists = false;
    }
    if (R.count_mode) {
        // Count-mode workers keep exact output accounting but never block; the emitter applies the real cap.
        if (config.max_output_bytes != null) wcfg.max_output_bytes = std.math.maxInt(u64);
    } else {
        // Record-mode replay applies output and queue caps exactly, line by line.
        wcfg.max_output_bytes = null;
        wcfg.max_queued_event_bytes = null;
    }

    wcfg.line_numbers = numbering;
    wcfg.line_number_mode = if (numbering) .from_one else .unknown;

    const slots = try allocator.alloc(Slot, window);
    for (slots) |*s| s.* = .{};
    defer {
        for (slots) |*s| s.deinit(allocator);
        allocator.free(slots);
    }

    const fixed_count_overlap: ?usize = blk: {
        if (!R.count_mode) break :blk null;
        if (numbering) break :blk null;
        if (config.whole_word or config.whole_line or config.invert or config.null_data) break :blk null;
        if (config.max_count != null or config.max_results != null or config.exists) break :blk null;
        if (config.max_output_bytes != null or config.max_queued_event_bytes != null) break :blk null;
        if (config.contains.len != 0 or config.excludes.len != 0 or config.contains_regexes.len != 0 or config.excludes_regexes.len != 0) break :blk null;
        if (config.line_filter != null) break :blk null;
        const exact_max = state_mod.exactMatcherMaxLen(matcher) orelse break :blk null;
        if (exact_max == 0 or @as(u64, exact_max) > chunk) break :blk null;
        break :blk exact_max - 1;
    };

    var run = R{
        .allocator = allocator,
        .io = io,
        .matcher = matcher,
        .config = config,
        .wcfg = wcfg,
        .worker_cont = .{
            .line_number = 1,
            .started_ns = G.started_ns,
            .deadline_armed = G.deadline_armed,
            .skip_begin = true,
        },
        .input = input,
        .vs = view.vs,
        .ve = view.ve,
        .chunk = chunk,
        .n_chunks = n_chunks,
        .slots = slots,
        .window = window,
        .rec_cap = @max(opts.max_buffered_bytes / window, 1),
        .buf_cap = @intCast(chunk + ra_overhang),
        .numbering = numbering,
        .sep = sep,
        .fixed_count_overlap = fixed_count_overlap,
    };
    run.wcfg.stop = &run.abort;
    if (run.wcfg.cancel == null and config.stop != null) run.wcfg.cancel = config.stop;
    if (G.deadline_armed) run.wcfg.continuation = &run.worker_cont;
    defer run.span_tmp.deinit(allocator);

    var ew = Worker.init(allocator);
    defer ew.deinit(allocator);

    const finish = struct {
        fn f(r: *R, s: *B, g: *State) Result {
            if (r.input == .ra) g.bytes_read = r.total_read.load(.monotonic);
            return state_mod.finishSink(B, s, g, r.config);
        }
    }.f;

    switch (state_mod.callSinkAction(B, "begin", sink, .{name})) {
        .cont => {},
        .skip_to => |target| {
            if (target > G.abs_base) G.pending_skip_to = target;
        },
        .pause => {
            G.paused = true;
            G.stopped = true;
            G.resume_at = G.abs_base;
            G.resume_line = G.line_number orelse 0;
            return finish(&run, sink, &G);
        },
        .stop => {
            G.stopped = true;
            return finish(&run, sink, &G);
        },
    }
    if (state_mod.rejectEmptyResults(&G, config)) return finish(&run, sink, &G);
    if (state_mod.stopForBudget(&G, config)) return finish(&run, sink, &G);
    if (G.pending_skip_to != null) run.fixed_count_overlap = null;

    var group: std.Io.Group = .init;
    {
        const helpers: usize = @min(@as(usize, workers - 1), n_chunks - 1);
        var i: usize = 0;
        while (i < helpers) : (i += 1) {
            group.concurrent(io, R.workerMain, .{&run}) catch break;
        }
    }
    defer {
        run.stopAll();
        group.await(io) catch {};
    }

    var line_base: ?u64 = G.line_number;
    var open_matched_line = false;
    var term: ?Term = null;
    var k: usize = 0;
    while (k < n_chunks) : (k += 1) {
        if (state_mod.flagIsSet(config)) {
            G.stopped = true;
            term = .stop;
            break;
        }
        if (state_mod.stopForBudget(&G, config)) {
            term = .stop;
            break;
        }
        const slot = run.waitChunk(k, &ew);
        const t = run.processChunk(sink, &G, slot, line_base, &ew, &open_matched_line) catch |err| {
            run.release(k);
            return err;
        };
        if (line_base) |b| line_base = b + slot.newlines;
        run.release(k);
        if (t) |tt| {
            term = tt;
            break;
        }
    }
    run.stopAll();

    if (term) |tt| if (tt == .nul) {
        if (G.hit_byte_cap) state_mod.noteLimit(&G, .max_bytes);
        return finish(&run, sink, &G);
    };
    if (term == null) {
        G.pos = @intCast(view_len);
        if (G.pending_skip_to != null) {
            // A skip past the view end makes the sequential engine count lines through the whole view.
            G.pending_skip_to = null;
            if (numbering) G.line_number = line_base;
        }
    }
    const consumed_w = (!G.stopped or G.pos >= view_len) and !G.output_blocked;
    if (consumed_w and !G.hit_byte_cap and G.soft_error == null) G.scanned_all = true;
    if (G.hit_byte_cap) state_mod.noteLimit(&G, .max_bytes);
    return finish(&run, sink, &G);
}

fn narrowSlice(err: ReadError) SliceError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.ContextLinesExceeded => error.ContextLinesExceeded,
        error.BufferLimit => error.BufferLimit,
        error.BudgetExceeded => error.BudgetExceeded,
        error.DecodeLimit => error.DecodeLimit,
        else => unreachable, // slice inputs perform no reads
    };
}

// ============================================================================
// Public entry points
// ============================================================================

/// Legacy callback entry point: parallel equivalent of `searchSlice` (`Line` callbacks on the calling thread).
/// `allocator` must be thread-safe. Falls back to `searchSlice` when the configuration is not chunk-safe.
pub fn searchSliceParallel(
    comptime S: type,
    allocator: std.mem.Allocator,
    io: std.Io,
    sink: *S,
    haystack: []const u8,
    name: []const u8,
    matcher: anytype,
    config: SearchConfig,
    opts: ParallelOptions,
) SliceError!Result {
    matcher_mod.validateMatcher(@TypeOf(matcher));
    state_mod.resetStats(matcher);
    const maybe = tryParallel(S, allocator, io, sink, .{ .slice = haystack }, name, matcher, config, opts) catch |err| return narrowSlice(err);
    if (maybe) |res| return res;
    return sequentialSlice(S, sink, haystack, name, matcher, config);
}

/// Service entry point: parallel equivalent of `searchSourceSlice` for one large in-memory source.
/// Events are delivered on the calling thread in byte order. `allocator` must be thread-safe.
pub fn searchSourceSliceParallel(
    comptime S: type,
    allocator: std.mem.Allocator,
    io: std.Io,
    sink: *S,
    source_id: []const u8,
    haystack: []const u8,
    matcher: anytype,
    config: SearchConfig,
    opts: ParallelOptions,
) SliceError!Result {
    const cfg = cfg_mod.serviceConfig(config);
    var bridge = pull_mod.EventBridge(S){
        .inner = sink,
        .source_id = source_id,
        .config = cfg,
    };
    const result = try searchSliceParallel(pull_mod.EventBridge(S), allocator, io, &bridge, haystack, "", matcher, cfg, opts);
    pull_mod.emitSummary(S, sink, source_id, cfg, result);
    return result;
}

/// Legacy callback entry point: parallel search of `config.byte_range` (or the whole source) over a
/// handle-free `RandomAccess` source. Falls back to `searchRange` when the configuration is not chunk-safe
/// or `source.size` is unknown. `allocator` must be thread-safe.
pub fn searchParallelAt(
    comptime S: type,
    allocator: std.mem.Allocator,
    io: std.Io,
    sink: *S,
    source: RandomAccess,
    name: []const u8,
    matcher: anytype,
    config: SearchConfig,
    opts: ParallelOptions,
) ReadError!Result {
    matcher_mod.validateMatcher(@TypeOf(matcher));
    state_mod.resetStats(matcher);
    if (try tryParallel(S, allocator, io, sink, .{ .ra = source }, name, matcher, config, opts)) |res| return res;
    return searcher.searchRange(S, allocator, sink, source, config.byte_range orelse .{}, name, matcher, config);
}

/// Service entry point: parallel search of `config.byte_range` (or the whole source) over a handle-free
/// `RandomAccess` source with multi-tenant budgets. Events are delivered on the calling thread in byte order.
pub fn searchSourceParallelAt(
    comptime S: type,
    allocator: std.mem.Allocator,
    io: std.Io,
    sink: *S,
    source: RandomAccess,
    source_id: []const u8,
    matcher: anytype,
    config: SearchConfig,
    opts: ParallelOptions,
) ReadError!Result {
    const cfg = cfg_mod.serviceConfig(config);
    var bridge = pull_mod.EventBridge(S){
        .inner = sink,
        .source_id = source_id,
        .config = cfg,
    };
    const result = try searchParallelAt(pull_mod.EventBridge(S), allocator, io, &bridge, source, "", matcher, cfg, opts);
    pull_mod.emitSummary(S, sink, source_id, cfg, result);
    return result;
}

/// Counts matching lines of one in-memory source in parallel without delivering line events.
/// Equivalent to `searchSlice` with a sink that has no `matched` callback.
pub fn countSliceParallel(
    allocator: std.mem.Allocator,
    io: std.Io,
    haystack: []const u8,
    matcher: anytype,
    config: SearchConfig,
    opts: ParallelOptions,
) SliceError!Result {
    var cs = CountSink{};
    return searchSliceParallel(CountSink, allocator, io, &cs, haystack, "", matcher, config, opts);
}

/// Counts matching lines of a `RandomAccess` source in parallel without delivering line events.
pub fn countParallelAt(
    allocator: std.mem.Allocator,
    io: std.Io,
    source: RandomAccess,
    matcher: anytype,
    config: SearchConfig,
    opts: ParallelOptions,
) ReadError!Result {
    var cs = CountSink{};
    return searchParallelAt(CountSink, allocator, io, &cs, source, "", matcher, config, opts);
}
