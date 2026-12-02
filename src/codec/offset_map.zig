//! [Module] codec/offset_map.zig
//! [Layer] Layer 3 — Stream Codec & Coordinate Mapping
//! [Role] Monotonic piecewise-linear coordinate mapper from searchable UTF-8 stream offsets (`SearchByteOffset`)
//!        back to pre-transcode / pre-decompression raw byte offsets (`RawByteOffset`).
//! [Invariants]
//!   1. Recorded `(out_offset, raw_offset)` anchors must be monotonically non-decreasing in `out_offset`.
//!   2. Consecutive collinear steps (e.g., 2 raw bytes -> 1 UTF-8 byte across ASCII runs in UTF-16LE)
//!      are coalesced in-place in O(1) space.
//! [HotPath] `record` (collinear fast path) and `map` (binary search + linear interpolation).

const std = @import("std");

/// Byte offset within the decoded, searchable UTF-8 byte stream.
pub const SearchByteOffset = u64;

/// Byte offset within the original raw input stream (before BOM stripping, transcoding, or decompression).
pub const RawByteOffset = u64;

/// Block-level and character-run offset map: maps searchable stream offsets after decompression or transcoding
/// back to raw input byte offsets.
pub const OffsetMap = struct {
    pub const Anchor = struct {
        out_offset: SearchByteOffset,
        raw_offset: RawByteOffset,
    };

    anchors: std.ArrayList(Anchor) = .empty,
    /// Fixed leading offset (e.g., `base_raw_offset = 3` after stripping a 3-byte UTF-8 BOM).
    base_raw_offset: RawByteOffset = 0,
    active: bool = false,

    pub fn deinit(self: *OffsetMap, allocator: std.mem.Allocator) void {
        self.anchors.deinit(allocator);
        self.* = .{};
    }

    pub fn record(
        self: *OffsetMap,
        allocator: std.mem.Allocator,
        out_offset: SearchByteOffset,
        raw_offset: RawByteOffset,
    ) error{OutOfMemory}!void {
        self.active = true;
        const len = self.anchors.items.len;
        if (len > 0) {
            const last = &self.anchors.items[len - 1];
            if (last.out_offset == out_offset) {
                if (last.raw_offset == raw_offset) return;
                // Only overwrite `last.raw_offset` if no prior non-empty span depends on `last` as its right endpoint.
                if (len == 1 or self.anchors.items[len - 2].out_offset == out_offset) {
                    last.raw_offset = raw_offset;
                    return;
                }
                // Otherwise append a step-discontinuity anchor so the preceding span's right endpoint stays intact.
                try self.anchors.append(allocator, .{
                    .out_offset = out_offset,
                    .raw_offset = raw_offset,
                });
                return;
            }
            if (out_offset < last.out_offset) return;
            if (len >= 2) {
                const prev = self.anchors.items[len - 2];
                const d_out1 = last.out_offset - prev.out_offset;
                const d_raw1 = last.raw_offset -| prev.raw_offset;
                const d_out2 = out_offset - last.out_offset;
                const d_raw2 = raw_offset -| last.raw_offset;
                if (d_out1 > 0 and d_out2 > 0 and last.raw_offset >= prev.raw_offset and raw_offset >= last.raw_offset) {
                    const collinear = if ((d_raw1 | d_out2 | d_raw2 | d_out1) <= std.math.maxInt(u32))
                        d_raw1 * d_out2 == d_raw2 * d_out1
                    else
                        @as(u128, d_raw1) * @as(u128, d_out2) == @as(u128, d_raw2) * @as(u128, d_out1);
                    if (collinear) {
                        last.out_offset = out_offset;
                        last.raw_offset = raw_offset;
                        return;
                    }
                }
            }
        }
        try self.anchors.append(allocator, .{
            .out_offset = out_offset,
            .raw_offset = raw_offset,
        });
    }

    /// Records a constant-slope run `[start_out..end_out] -> [start_raw..end_raw]` in O(1),
    /// producing anchors identical to calling `record` for each collinear step in the run.
    pub inline fn recordRun(
        self: *OffsetMap,
        allocator: std.mem.Allocator,
        start_out: SearchByteOffset,
        start_raw: RawByteOffset,
        end_out: SearchByteOffset,
        end_raw: RawByteOffset,
    ) error{OutOfMemory}!void {
        try self.record(allocator, start_out, start_raw);
        try self.record(allocator, end_out, end_raw);
    }

    /// Given an absolute offset `out_offset` in the searchable stream, returns the corresponding raw byte stream offset.
    pub fn map(self: *const OffsetMap, out_offset: SearchByteOffset) RawByteOffset {
        if (!self.active) return out_offset + self.base_raw_offset;
        const items = self.anchors.items;
        if (items.len == 0) return out_offset + self.base_raw_offset;

        // Binary search for the last `anchor.out_offset <= out_offset`
        const lo = std.sort.partitionPoint(Anchor, items, out_offset, struct {
            fn pred(target: SearchByteOffset, a: Anchor) bool {
                return a.out_offset <= target;
            }
        }.pred);
        if (lo == 0) return items[0].raw_offset;
        const idx = lo - 1;
        const cur = items[idx];
        if (idx + 1 < items.len) {
            const next = items[idx + 1];
            if (next.out_offset > cur.out_offset and next.raw_offset == cur.raw_offset) {
                // Bytes produced within the same compressed block map back to the starting raw offset of that block
                return cur.raw_offset;
            }
            if (next.out_offset > cur.out_offset and next.raw_offset > cur.raw_offset) {
                const out_span = next.out_offset - cur.out_offset;
                const raw_span = next.raw_offset - cur.raw_offset;
                const rel = out_offset - cur.out_offset;
                if (raw_span == out_span) return cur.raw_offset + rel;
                const delta: u64 = @intCast((@as(u128, rel) * @as(u128, raw_span)) / @as(u128, out_span));
                return cur.raw_offset + delta;
            }
        }
        return cur.raw_offset;
    }
};

test "offset_map: collinear compaction and exact interpolation" {
    const gpa = std.testing.allocator;
    var om: OffsetMap = .{};
    defer om.deinit(gpa);

    // Simulate UTF-16LE after 2-byte BOM: each ASCII byte advances out by 1 and raw by 2
    var i: u64 = 0;
    while (i <= 100) : (i += 1) {
        try om.record(gpa, i, 2 + i * 2);
    }
    // Collinear compaction must collapse all 101 points into just 2 anchors!
    try std.testing.expectEqual(@as(usize, 2), om.anchors.items.len);
    for (0..101) |k| {
        const out_off: u64 = @intCast(k);
        try std.testing.expectEqual(2 + out_off * 2, om.map(out_off));
    }
}

test "offset_map: recordRun matches step-by-step record across mixed slopes" {
    const gpa = std.testing.allocator;
    var by_step: OffsetMap = .{};
    defer by_step.deinit(gpa);
    var by_run: OffsetMap = .{};
    defer by_run.deinit(gpa);

    // 10 ASCII bytes (1:1), 4 GBK Hanzi (2 raw -> 3 UTF-8), 8 ASCII bytes (1:1)
    var out_off: u64 = 0;
    var raw_off: u64 = 0;
    for (0..10) |_| {
        try by_step.record(gpa, out_off, raw_off);
        out_off += 1;
        raw_off += 1;
        try by_step.record(gpa, out_off, raw_off);
    }
    for (0..4) |_| {
        try by_step.record(gpa, out_off, raw_off);
        out_off += 3;
        raw_off += 2;
        try by_step.record(gpa, out_off, raw_off);
    }
    for (0..8) |_| {
        try by_step.record(gpa, out_off, raw_off);
        out_off += 1;
        raw_off += 1;
        try by_step.record(gpa, out_off, raw_off);
    }

    try by_run.recordRun(gpa, 0, 0, 10, 10);
    try by_run.recordRun(gpa, 10, 10, 22, 18);
    try by_run.recordRun(gpa, 22, 18, 30, 26);

    try std.testing.expectEqual(by_step.anchors.items.len, by_run.anchors.items.len);
    for (0..31) |k| {
        const off: u64 = @intCast(k);
        try std.testing.expectEqual(by_step.map(off), by_run.map(off));
    }
}

test "offset_map: u128 interpolation avoids >4.3 GiB overflow and preserves prior span on same-out_offset step" {
    const gpa = std.testing.allocator;
    var om: OffsetMap = .{};
    defer om.deinit(gpa);

    // 1. >4.3 GiB UTF-16LE run where `rel * raw_span` exceeds maxInt(u64) (5 GiB out -> 10 GiB raw).
    const five_gib: u64 = 5 * 1024 * 1024 * 1024;
    const ten_gib: u64 = 10 * 1024 * 1024 * 1024;
    try om.record(gpa, 0, 2);
    try om.record(gpa, five_gib, 2 + ten_gib);
    try std.testing.expectEqual(2 + five_gib * 2 - 2, om.map(five_gib - 1));
    try std.testing.expectEqual(2 + (five_gib / 2) * 2, om.map(five_gib / 2));

    // 2. Recording a 0-output raw jump at the right endpoint must NOT corrupt the preceding span.
    var om2: OffsetMap = .{};
    defer om2.deinit(gpa);
    try om2.record(gpa, 0, 0);
    try om2.record(gpa, 100, 100);
    try om2.record(gpa, 100, 140); // e.g., trailing skippable frame or footer
    try om2.record(gpa, 200, 240);

    try std.testing.expectEqual(@as(u64, 0), om2.map(0));
    try std.testing.expectEqual(@as(u64, 50), om2.map(50));
    try std.testing.expectEqual(@as(u64, 99), om2.map(99));
    try std.testing.expectEqual(@as(u64, 140), om2.map(100));
    try std.testing.expectEqual(@as(u64, 190), om2.map(150));
    try std.testing.expectEqual(@as(u64, 240), om2.map(200));
}
