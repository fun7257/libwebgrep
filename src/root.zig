//! libwebgrep: Embeddable high-performance SIMD text and regex search engine library.
//!
//! Public functions that allocate or perform I/O accept an explicit allocator and `std.Io`.
//! Pure slice search requires neither. The library holds no mutable global state.
//! Complete caller documentation is in `docs/API.md`.

const std = @import("std");

/// Literal matching conventions: pattern count caps, byte caps, and case folding modes.
pub const matcher = @import("matcher.zig");
/// Events, lines, and result types. Borrowed slices are valid only until the callback returns.
pub const sink_mod = @import("sink.zig");
/// Search configuration and service entry points. Re-exported functions at the root are the primary API.
pub const searcher = @import("searcher.zig");

/// `earliest` selects the match that ends earliest; `leftmost_first` selects the leftmost start offset.
pub const MatchMode = matcher.MatchMode;
/// Half-open byte range `[start, end)` relative to the haystack passed to `find`.
pub const Match = matcher.Match;
/// Required literal extracted from a matcher (`bytes` and `offset_in_match`) for SIMD prefiltering.
pub const RequiredLiteral = matcher.RequiredLiteral;
/// `sensitive`, `insensitive`, or `smart`. Smart case is evaluated per pattern independently.
pub const CaseMode = matcher.CaseMode;
/// Options for constructing `Finder` or `Multi`. Pattern count and byte limits can only be lowered below hard caps.
pub const FindOptions = matcher.FindOptions;
/// Runtime-polymorphic immutable matcher wrapper for `Finder`, `Multi`, `Regex`, `RegexSet`, or custom matchers.
pub const AnyMatcher = matcher.AnyMatcher;

/// Half-open byte span within a line, carrying precomputed UTF-16 code-unit endpoints and `pattern_id`.
pub const Span = sink_mod.Span;
/// A matched or context line on legacy callbacks. `bytes`, `text`, `raw`, and `matches` are valid only until the callback returns.
pub const Line = sink_mod.Line;
/// Binary detection status: `none`, `detected`, or `suppressed`.
pub const BinaryStatus = sink_mod.BinaryStatus;
/// Service entry event union: `begin`, `match`, `context`, `context_break`, `progress`, `heartbeat`, `end`, `summary`.
pub const Event = sink_mod.Event;
/// A line delivered on service entry points with `source_id`, line number, byte/UTF-16 columns, offsets, and spans.
pub const LineEvent = sink_mod.LineEvent;
/// Source completion event. Sources with zero matches still emit `begin` and `end`.
pub const EndEvent = sink_mod.EndEvent;
/// Runtime-polymorphic legacy sink wrapper. Its vtable must outlive `AnySink`.
pub const AnySink = sink_mod.AnySink;
/// Builds a vtable for a legacy sink type `S` without heap allocation.
pub const anyVtable = sink_mod.anyVtable;
/// Runtime-polymorphic service event sink wrapper (`Event` -> `Flow`).
pub const AnyEventSink = sink_mod.AnyEventSink;
/// Context-free pull iterator over a slice. `Line.bytes` borrows directly from `haystack`.
pub const SliceIter = sink_mod.SliceIter;
/// Search result returned on completion. Distinguishes matches, no matches, and per-source soft errors from fatal errors.
pub const Result = sink_mod.Result;
/// Search termination outcome: `complete`, `stopped`, `binary_quit`, or `binary_matched`.
pub const Outcome = sink_mod.Outcome;
/// Budget limit reached during search: `none`, `max_results`, `max_bytes`, `deadline`, `decompressed_bytes`, or `cancelled`.
pub const LimitHit = sink_mod.LimitHit;
/// Per-source soft error (`read_failed`), sanitized of any internal server paths.
pub const SoftError = sink_mod.SoftError;
/// Flow control returned by service event callbacks: `cont`, `pause`, or `stop` (plus `Flow.skipTo(offset)`).
pub const Flow = sink_mod.Flow;
/// Extended flow control action union (`cont`, `pause`, `stop`, `skip_to: u64`) returned by callbacks for in-stream byte jumps.
pub const FlowAction = sink_mod.FlowAction;
/// Final request summary emitted when the input finishes without pause or open live stream.
pub const Summary = sink_mod.Summary;
/// Periodic progress snapshot emitted at `progress_interval`.
pub const Progress = sink_mod.Progress;
/// Idle heartbeat emitted on a live stream when a read produces zero bytes.
pub const Heartbeat = sink_mod.Heartbeat;
/// Saved counters used by `resumeSourceSlice` to continue after `Flow.pause`.
pub const ResumeState = sink_mod.ResumeState;

/// Binary handling policy. Defaults to `quit` (binary inputs are skipped by default).
pub const BinaryPolicy = searcher.BinaryPolicy;
/// Half-open byte range `[start, end)` within a source (`end == null` searches through EOF).
pub const ByteRange = searcher.ByteRange;
/// Line numbering policy (`auto`, `from_one`, or `unknown`) for mid-file range and reverse tail searches.
pub const LineNumberMode = searcher.LineNumberMode;
/// Candidate line inspected by `SearchConfig.line_filter` strictly before consuming `max_count`, `max_results`, or match counters.
pub const LineFilterCandidate = searcher.LineFilterCandidate;
/// Input character encoding (`auto` sniffs UTF-8/UTF-16/UTF-32 BOM or uses `charset` hint; `detect` heuristically detects BOM-less encodings;
/// also `utf8`, `utf16le`, `utf16be`, `utf32le`, `utf32be`, `gbk`, `gb18030`, `shift_jis`, `euc_jp`, `big5`, `euc_kr`, `windows1251`, `windows1252`, `latin1`, `none`).
pub const Encoding = searcher.Encoding;
/// In-process streaming decompression mode: `none`, `auto`, `gzip`, `zstd`, `xz`, `bzip2`, `lz4`, `brotli`, or `zlib`.
pub const Compression = searcher.Compression;
/// In-process bomb-safe streaming decompression and raw offset mapping module.
pub const decompress = @import("codec/decompress.zig");
/// Search configuration. Service entry points populate default multi-tenant budgets when left null.
pub const SearchConfig = searcher.SearchConfig;
/// Reusable per-worker scratch buffer pool for zero steady-state allocations across slice and streaming searches.
pub const Scratch = searcher.Scratch;
/// Legacy callback entry point for searching an in-memory slice without default service budgets.
pub const searchSlice = searcher.searchSlice;
/// Legacy callback entry point for searching a `std.Io.Reader`. Prefer `searchSource` for service workloads.
pub const searchReader = searcher.searchReader;
/// Legacy callback entry point for searching a `ByteRange` over a handle-free `RandomAccess` source without reading outside the range.
pub const searchRange = searcher.searchRange;
/// Service entry point: searches a `std.Io.Reader` with caller-assigned `source_id` and multi-tenant budgets.
pub const searchSource = searcher.searchSource;
/// Service entry point: searches a `ByteRange` over a handle-free `RandomAccess` source with multi-tenant budgets.
pub const searchSourceRange = searcher.searchSourceRange;
/// Resumes searching a `std.Io.Reader` from a previous `Flow.pause` state without re-emitting `begin`.
pub const resumeSource = searcher.resumeSource;
/// Service entry point: searches an in-memory slice with zero heap allocation when no transcoding is needed.
pub const searchSourceSlice = searcher.searchSourceSlice;
/// Resumes searching the same slice from a previous `Flow.pause` state without re-emitting `begin`.
pub const resumeSourceSlice = searcher.resumeSourceSlice;
/// Legacy callback entry point: searches an in-memory slice backward from the tail, emitting matches newest-first.
pub const searchReverseSlice = searcher.searchReverseSlice;
/// Service entry point: searches an in-memory slice backward from the tail with multi-tenant budgets.
pub const searchSourceReverseSlice = searcher.searchSourceReverseSlice;
/// Legacy callback entry point: searches backward over a handle-free `RandomAccess` source in O(tail) positional reads.
pub const searchReverseAt = searcher.searchReverseAt;
/// Service entry point: searches backward over a handle-free `RandomAccess` source with multi-tenant budgets.
pub const searchSourceReverseAt = searcher.searchSourceReverseAt;
/// Tuning knobs (`workers`, `chunk_size`, `max_inflight`, `max_buffered_bytes`) for intra-source parallel search.
pub const ParallelOptions = searcher.ParallelOptions;
/// Legacy callback entry point: searches one in-memory slice on multiple cores, delivering `Line` callbacks in byte order.
pub const searchSliceParallel = searcher.searchSliceParallel;
/// Service entry point: searches one in-memory source on multiple cores with multi-tenant budgets, events in byte order.
pub const searchSourceSliceParallel = searcher.searchSourceSliceParallel;
/// Legacy callback entry point: searches a handle-free `RandomAccess` source on multiple cores in byte order.
pub const searchParallelAt = searcher.searchParallelAt;
/// Service entry point: searches a handle-free `RandomAccess` source on multiple cores with multi-tenant budgets.
pub const searchSourceParallelAt = searcher.searchSourceParallelAt;
/// Counts matching lines of one in-memory source on multiple cores without delivering line events.
pub const countSliceParallel = searcher.countSliceParallel;
/// Counts matching lines of a handle-free `RandomAccess` source on multiple cores without delivering line events.
pub const countParallelAt = searcher.countParallelAt;
/// Event structure yielded by `SourcePull.next()` and `ReaderPull.next()`.
/// Events returned by `SourcePull.next()` are owned by the iterator and remain valid until `SourcePull.deinit()`.
/// Events returned by `ReaderPull.next()` are owned by the iterator and remain valid until the next `next()` or `deinit()` call.
/// Callers must not free iterator-owned events unless detaching; `PullEvent.deinit()` zeroes freed slices so it is idempotent.
pub const PullEvent = searcher.PullEvent;
/// Pull-based iterator type over service events for an in-memory slice.
pub const SourcePull = searcher.SourcePull;
/// Pull-based iterator over service events for an in-memory slice.
pub const openSourcePull = searcher.openSourcePull;
/// True streaming pull-based state machine type over a `*std.Io.Reader`.
pub const ReaderPull = searcher.ReaderPull;
/// Opens a true streaming pull-based iterator (`ReaderPull`) over a `*std.Io.Reader`.
pub const openReaderPull = searcher.openReaderPull;

/// Byte-offset line probing and handle-free positional `RandomAccess` module.
pub const probe = @import("probe.zig");
/// Handle-free, path-free positional byte reader interface (`read_at` callback + optional `size`).
pub const RandomAccess = probe.RandomAccess;
/// Configuration for byte-offset line probing (`delimiter`, `strip_crlf`, `max_line_bytes`, `window_chunk_bytes`).
pub const ProbeOptions = probe.ProbeOptions;
/// Extracted line or bounded window enclosing a probed byte offset, satisfying the partition invariant.
pub const LineProbe = probe.LineProbe;
/// Zero-allocation byte-offset line probe over an in-memory `haystack` slice.
pub const probeLineSlice = probe.probeLineSlice;
/// Zero-heap-allocation byte-offset line probe over `RandomAccess` into a caller-provided buffer.
pub const probeLineAtBuf = probe.probeLineAtBuf;
/// Allocator-backed byte-offset line probe over `RandomAccess`.
pub const probeLineAt = probe.probeLineAt;

/// Seekable compressed random-access module (`ZstdSeekTable` and `GzipIndex`).
pub const seekable = @import("codec/seekable.zig");
/// Zstandard Seekable Format (`0x184D2A5E` / `0x8F92EAB1`) frame index and O(log F) random-access reader.
pub const ZstdSeekTable = seekable.ZstdSeekTable;
/// Adapter wrapping `ZstdSeekTable` + compressed `RandomAccess` into an uncompressed `RandomAccess`.
pub const SeekableZstdReader = seekable.SeekableZstdReader;
/// Pure-Zig RFC 1951/1952 multi-member Gzip / Deflate checkpoint index and O(log C) random-access reader.
pub const GzipIndex = seekable.GzipIndex;
/// Adapter wrapping `GzipIndex` + compressed `RandomAccess` into an uncompressed `RandomAccess`.
pub const IndexedGzipReader = seekable.IndexedGzipReader;

test "default search configuration" {
    const cfg: SearchConfig = .{};
    try std.testing.expectEqual(SearchConfig.default_buffer_size, cfg.buffer_size);
    try std.testing.expectEqual(SearchConfig.default_max_line_len, cfg.max_line_len);
    try std.testing.expectEqual(BinaryPolicy.quit, cfg.binary);
    try std.testing.expectEqual(Encoding.auto, cfg.encoding);
    try std.testing.expect(!cfg.null_data);
    try std.testing.expectEqual(MatchMode.earliest, cfg.match_mode);
    try std.testing.expect(cfg.max_count == null);
    try std.testing.expect(cfg.max_source_bytes == null);
    try std.testing.expect(cfg.max_request_bytes == null);
    try std.testing.expect(cfg.time_budget_ns == null);
    try std.testing.expect(cfg.cancel == null);
    try std.testing.expect(!cfg.exists);
    try std.testing.expect(cfg.max_concurrency == null);
    try std.testing.expect(cfg.byte_range == null);
    try std.testing.expect(!cfg.range_align_lines);
    try std.testing.expect(cfg.initial_line_number == null);
    try std.testing.expectEqual(LineNumberMode.auto, cfg.line_number_mode);
    try std.testing.expect(cfg.line_filter == null);
}

fn checkSearchFn(comptime F: type) !void {
    const info = @typeInfo(F);
    try std.testing.expect(info == .@"fn");
    inline for (info.@"fn".param_types) |maybe| {
        const T = maybe orelse continue;
        try std.testing.expect(T != std.Io.File);
        try std.testing.expect(T != std.Io.Dir);
        try std.testing.expect(T != *std.Io.File);
        try std.testing.expect(T != *std.Io.Dir);
    }
}

test "public search entry points accept no filesystem handles or paths" {
    try std.testing.expect(!@hasDecl(@This(), "searchFile"));
    try std.testing.expect(!@hasDecl(@This(), "parallel"));
    try std.testing.expect(!@hasDecl(@This(), "walker"));
    try checkSearchFn(@TypeOf(searchSlice));
    try checkSearchFn(@TypeOf(searchReader));
    try checkSearchFn(@TypeOf(searchRange));
    try checkSearchFn(@TypeOf(searchSource));
    try checkSearchFn(@TypeOf(searchSourceRange));
    try checkSearchFn(@TypeOf(resumeSource));
    try checkSearchFn(@TypeOf(searchSourceSlice));
    try checkSearchFn(@TypeOf(resumeSourceSlice));
    try checkSearchFn(@TypeOf(searchReverseSlice));
    try checkSearchFn(@TypeOf(searchSourceReverseSlice));
    try checkSearchFn(@TypeOf(searchReverseAt));
    try checkSearchFn(@TypeOf(searchSourceReverseAt));
    try checkSearchFn(@TypeOf(searchSliceParallel));
    try checkSearchFn(@TypeOf(searchSourceSliceParallel));
    try checkSearchFn(@TypeOf(searchParallelAt));
    try checkSearchFn(@TypeOf(searchSourceParallelAt));
    try checkSearchFn(@TypeOf(countSliceParallel));
    try checkSearchFn(@TypeOf(countParallelAt));
    try checkSearchFn(@TypeOf(openSourcePull));
    try checkSearchFn(@TypeOf(openReaderPull));
    try checkSearchFn(@TypeOf(probeLineSlice));
    try checkSearchFn(@TypeOf(probeLineAtBuf));
    try checkSearchFn(@TypeOf(probeLineAt));
    try checkSearchFn(@TypeOf(searchTree));
    try checkSearchFn(@TypeOf(searchArchiveSlice));
    try checkSearchFn(@TypeOf(searchArchive));
    try checkSearchFn(@TypeOf(searchTarStream));

    const Collect = struct {
        left: bool = false,
        right: bool = false,
        matches: u32 = 0,
        pub fn event(self: *@This(), ev: Event) bool {
            switch (ev) {
                .begin => |b| {
                    if (std.mem.eql(u8, b.source_id, "left")) self.left = true;
                    if (std.mem.eql(u8, b.source_id, "right")) self.right = true;
                },
                .match => self.matches += 1,
                else => {},
            }
            return true;
        }
    };
    var found = Collect{};
    var left = try finder.Finder.init("LEFT", .{});
    var right = try finder.Finder.init("RIGHT", .{});
    const left_result = try searchSourceSlice(Collect, &found, "left", "LEFT\n", &left, .{});
    const right_result = try searchSourceSlice(Collect, &found, "right", "RIGHT\n", &right, .{});
    try std.testing.expectEqual(sink_mod.Outcome.complete, left_result.outcome);
    try std.testing.expectEqual(sink_mod.Outcome.complete, right_result.outcome);
    try std.testing.expect(found.left);
    try std.testing.expect(found.right);
    try std.testing.expectEqual(@as(u32, 2), found.matches);
}

/// Vectorized single-byte search (`find`, `findEither`, `findAny`, `findLast`, `count`). Zero allocation; width is 16, 32, or 64.
pub const memchr = @import("finder/memchr.zig");
/// `Finder` definition module for single-literal SIMD search.
pub const finder = @import("finder/finder.zig");
/// Single-literal SIMD finder. Pattern bytes are borrowed from the caller; empty pattern matches zero-width.
pub const Finder = finder.Finder;
/// `Multi` definition module for multi-literal OR search.
pub const multi = @import("finder/multi.zig");
/// Multi-literal OR search engine (`ByteSet`, `RarePair`, `Teddy`, `AhoCorasick`).
pub const Multi = multi.Multi;
/// `Regex` definition module for linear-time Thompson NFA & Hybrid Lazy DFA search with SIMD literal prefiltering.
pub const regex = @import("regex.zig");
/// Linear-time regular expression matcher with compile size hard caps and bounded multiline windows.
pub const Regex = regex.Regex;
/// Options for constructing `Regex` and `RegexSet`: case mode, bounded multiline, `dot_all`, and instruction caps.
pub const RegexOptions = regex.RegexOptions;
/// Regex submatch capture result holding full match (`match`) and up to 32 numbered or named groups `$1`..`$32` (`groups[0..31]`).
pub const Captures = regex.Captures;
/// Reusable per-thread scratch space for `Regex.findWithScratch` and 256-state `HeapDfa`.
pub const RegexScratch = regex.RegexScratch;
/// Multi-regex engine evaluating up to 1,024 regular expressions simultaneously in a single pass.
pub const RegexSet = regex.RegexSet;
/// Structured error classification enum for `CompileDiagnostic`.
pub const DiagnosticCode = regex.DiagnosticCode;
/// Structured regex compilation error diagnostic reporting exact byte offset, 1-based line/column, and error code.
pub const CompileDiagnostic = regex.CompileDiagnostic;

test {
    _ = @import("codec/offset_map.zig");
    _ = @import("codec/decompress.zig");
    _ = @import("codec/encoding.zig");
    _ = @import("codec/archive.zig");
    _ = @import("codec/archive_adversarial_tests.zig");
    _ = @import("tables/unicode_case_table.zig");
    _ = @import("tables/unicode_prop_table.zig");
    _ = @import("matcher.zig");
    _ = @import("sink.zig");
    _ = @import("searcher.zig");
    _ = @import("search/tree.zig");
    _ = @import("search/challenger_test.zig");
    _ = @import("regex.zig");
    _ = @import("regex/dfa.zig");
    _ = @import("regex/set.zig");
    _ = @import("regex/adversarial_tests.zig");
    _ = @import("ndjson_fixture.zig");
    _ = @import("finder/memchr.zig");
    _ = @import("finder/two_way.zig");
    _ = @import("finder/ascii.zig");
    _ = @import("finder/unicode_fold.zig");
    _ = @import("finder/frequency.zig");
    _ = @import("finder/packed_pair.zig");
    _ = @import("finder/finder.zig");
    _ = @import("finder/byteset.zig");
    _ = @import("finder/aho.zig");
    _ = @import("finder/pairs.zig");
    _ = @import("finder/multi.zig");
    if (@import("build_options").teddy != .off) {
        _ = @import("finder/teddy.zig");
        switch (@import("build_options").teddy) {
            .neon => _ = @import("finder/teddy_neon.zig"),
            .ssse3 => _ = @import("finder/teddy_ssse3.zig"),
            .avx2 => _ = @import("finder/teddy_avx2.zig"),
            .runtime => {
                _ = @import("finder/teddy_ssse3.zig");
                _ = @import("finder/teddy_avx2_rt.zig");
            },
            .off => {},
        }
    }
}

/// Worst-case linear-time Two-Way substring finder without heap allocation.
pub const two_way = @import("finder/two_way.zig");
/// N-gram / Trigram Bloom filter and zero-false-negative matcher pre-screener module.
pub const bloom = @import("finder/bloom.zig");
/// Configuration for `NgramBloom` (`bit_count`, `num_hashes`, `ngram_len`, `ascii_lower`).
pub const BloomConfig = bloom.BloomConfig;
/// Space-efficient N-gram / Trigram Bloom filter with zero-false-negative matcher pre-screening.
pub const NgramBloom = bloom.NgramBloom;

/// Abstract in-memory tree source interface for archive or virtual tree inputs.
pub const source = @import("source.zig");
/// Zero-disk-landing in-memory archive unpacking module (`.tar`, `.tar.gz`, `.tar.zst`, `.tar.xz`, `.tar.bz2`, `.tar.lz4`, `.zip`).
pub const archive = @import("codec/archive.zig");
/// Archive container format selector (`auto`, `tar`, `tar_gz`, `tar_zst`, `tar_xz`, `tar_bz2`, `tar_lz4`, `zip`).
pub const ArchiveFormat = archive.ArchiveFormat;
/// Entry metadata (`path`, `kind`, `size`, `compressed_size`, `mtime`) passed to `ArchiveOptions.entry_filter` before decompression.
pub const ArchiveEntryMeta = archive.ArchiveEntryMeta;
/// Safety and resource limits for in-memory archive unpacking.
pub const ArchiveOptions = archive.ArchiveOptions;
/// Error set returned when unpacking an archive fails or violates safety caps.
pub const ArchiveError = archive.ArchiveError;
/// Arena-backed virtual file tree unpacked in memory from an archive slice or stream.
pub const ArchiveTree = archive.ArchiveTree;
/// Virtual tree and archive search module (`TreeConfig`, `searchTree`, `searchArchiveSlice`, `searchArchive`).
pub const tree = @import("search/tree.zig");
/// Configuration for `searchTree`, `searchArchiveSlice`, and `searchArchive`.
pub const TreeConfig = tree.TreeConfig;
/// Searches a virtual `source.Source` hierarchy with `.gitignore`/`.ignore`/`.rgignore`, globs, and file types.
pub const searchTree = tree.searchTree;
/// Unpacks an archive byte slice in memory and searches its virtual tree without touching disk.
pub const searchArchiveSlice = tree.searchArchiveSlice;
/// Unpacks an archive stream from `*std.Io.Reader` in memory and searches its virtual tree without touching disk.
pub const searchArchive = tree.searchArchive;
/// Streams a `.tar`, `.tar.gz`/`.tgz`, `.tar.zst`, or `.tar.xz` archive in constant O(buffer_size) memory without buffering the archive in RAM.
pub const searchTarStream = tree.searchTarStream;
/// Generic path-free Chase-Lev work-stealing task scheduler module.
pub const scheduler = @import("scheduler.zig");
/// Configuration (`max_threads`, `stop`, `cancel`) for `Scheduler(Task, Context).run`.
pub const SchedulerConfig = scheduler.SchedulerConfig;
/// Generic Chase-Lev work-stealing scheduler parameterized over value type `Task` and shared `Context`.
pub const Scheduler = scheduler.Scheduler;
/// Byte-oriented glob matcher supporting nested brace expansion, rule caps, and ASCII case insensitivity.
pub const walk_glob = @import("walk/glob.zig");
/// In-memory gitignore/ignore rule parser and hierarchical matcher with fine-grained switches.
pub const walk_ignore = @import("walk/ignore.zig");
/// Chase-Lev lock-free work-stealing deque for pointer elements.
pub const walk_deque = @import("walk/deque.zig");
/// Device and inode identifier helper for opened `std.Io.Dir` and `std.Io.File` handles.
pub const walk_file_id = @import("walk/file_id.zig");
/// File-type table filter supporting custom caller-injected type tables and glob expansion.
pub const walk_types = @import("walk/types.zig");
/// Batched directory entry reader over an already opened `std.Io.Dir`.
pub const walk_list = @import("walk/list_dir.zig");

test {
    _ = @import("io/cpuid.zig");
    _ = @import("probe.zig");
    _ = @import("codec/seekable.zig");
    _ = @import("finder/bloom.zig");
    _ = @import("scheduler.zig");
    _ = @import("search/reverse.zig");
    _ = @import("search/parallel_source.zig");
    _ = @import("search/parallel_tests.zig");
    _ = @import("source.zig");
    _ = @import("walk/glob.zig");
    _ = @import("walk/ignore.zig");
    _ = @import("walk/deque.zig");
    _ = @import("walk/file_id.zig");
    _ = @import("walk/types.zig");
    _ = @import("walk/list_dir.zig");
    _ = @import("walk/walker.zig");
    _ = @import("parallel.zig");
    _ = @import("c_api.zig");
    _ = @import("fuzz.zig");
    _ = @import("e2e_tests.zig");
    _ = @import("adversarial_probe_m5.zig");
}

