//! [Module] regex/tests.zig
//! [Layer] Layer 2 — Regex Unit & Property Tests
//! [Role] Verifies linear-time Thompson NFA execution, instruction caps, SIMD prefilter extraction,
//!        alternation priority, bounded multiline windows, UTF-8 character classes, capture groups,
//!        F1 (`*const Regex`, `RegexScratch`), F3 (`RegexSet`), F5 (`BoundedDfa`), F6 (Unicode properties & UAX #29),
//!        and F13 (`CompileDiagnostic`).

const std = @import("std");
const vm = @import("vm.zig");
const set_mod = @import("set.zig");
const inst_mod = @import("inst.zig");
const dfa_mod = @import("dfa.zig");
const Regex = vm.Regex;
const RegexScratch = vm.RegexScratch;
const RegexSet = set_mod.RegexSet;
const CompileDiagnostic = inst_mod.CompileDiagnostic;
const DiagnosticCode = inst_mod.DiagnosticCode;
const isWordChar = inst_mod.isWordChar;

test "regex compilation size exceeding hard cap is rejected" {
    try std.testing.expectError(
        error.RegexTooLarge,
        Regex.init(std.testing.allocator, "a{5000}", .{}),
    );
    try std.testing.expectError(
        error.RegexTooLarge,
        Regex.init(std.testing.allocator, "abcdefghij", .{ .max_inst = 5 }),
    );
}

test "pathological pattern steps scale linearly with input length" {
    var re = try Regex.init(std.testing.allocator, "(a+)+b", .{});
    defer re.deinit();

    const small_input: [64]u8 = @splat('a');
    re.resetStats();
    try std.testing.expect(re.find(&small_input, 0, .earliest) == null);
    const steps_64 = re.steps;

    const large_input: [256]u8 = @splat('a');
    re.resetStats();
    try std.testing.expect(re.find(&large_input, 0, .earliest) == null);
    const steps_256 = re.steps;

    try std.testing.expect(steps_256 <= steps_64 * 5);
    try std.testing.expect(steps_256 <= 256 * re.insts.len * 2);
}

test "RequiredLiteral extraction and SIMD prefilter hit" {
    var re = try Regex.init(std.testing.allocator, "ERROR_[0-9]+:.*timeout", .{});
    defer re.deinit();

    const req = re.requiredLiteral().?;
    try std.testing.expectEqualStrings("ERROR_", req.bytes);
    try std.testing.expectEqual(@as(usize, 0), req.offset_in_match);

    const hay = "INFO ok\nWARN retry\nERROR_404: gateway timeout after 30s\n";
    const hit = re.find(hay, 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("ERROR_404: gateway timeout", hay[hit.start..hit.end]);
}

test "bounded multiline window matches within limit and fails immediately when exceeded" {
    var re = try Regex.init(std.testing.allocator, "BEGIN.*END", .{
        .multiline = true,
        .dot_all = true,
        .max_multiline_window = 32,
    });
    defer re.deinit();

    const short_hay = "header\nBEGIN\nmid\nEND\nfooter\n";
    const hit = re.find(short_hay, 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("BEGIN\nmid\nEND", short_hay[hit.start..hit.end]);

    const filler: [40]u8 = @splat('x');
    const long_hay = "BEGIN\n" ++ filler ++ "\nEND\n";
    try std.testing.expect(re.find(long_hay, 0, .leftmost_first) == null);
}

test "caret start-of-line anchor matches on subsequent lines and with start > 0" {
    var re = try Regex.init(std.testing.allocator, "^ERROR", .{});
    defer re.deinit();

    const hay = "INFO ok\nERROR failed\n";
    const hit1 = re.find(hay, 0, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 8), hit1.start);
    try std.testing.expectEqual(@as(usize, 13), hit1.end);

    const hit2 = re.find(hay, 4, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 8), hit2.start);
    try std.testing.expectEqual(@as(usize, 13), hit2.end);
}

test "acceptsSpan and findAllowed respect lower-priority alternation branches" {
    var re_whole = try Regex.init(std.testing.allocator, "a|ab", .{});
    defer re_whole.deinit();
    try std.testing.expect(re_whole.acceptsSpan("ab", .leftmost_first));
    try std.testing.expect(re_whole.acceptsSpan("a", .leftmost_first));
    try std.testing.expect(!re_whole.acceptsSpan("abc", .leftmost_first));

    var re_word = try Regex.init(std.testing.allocator, "foo|foobar", .{});
    defer re_word.deinit();
    const WordCheck = struct {
        fn allow(h: []const u8, s: usize, e: usize) bool {
            const left = s > 0 and isWordChar(h[s - 1]);
            const right = e < h.len and isWordChar(h[e]);
            return !left and !right;
        }
    };
    const hit = re_word.findAllowed("foobar", 0, .leftmost_first, WordCheck.allow).?;
    try std.testing.expectEqual(@as(usize, 0), hit.start);
    try std.testing.expectEqual(@as(usize, 6), hit.end);
}

test "patterns starting with \\b or \\B match on indented lines and after non-word prefixes" {
    var re_lit = try Regex.init(std.testing.allocator, "\\bErrorCode\\b", .{});
    defer re_lit.deinit();
    const indented = "    if (err == ErrorCode) return;\n";
    const hit_lit = re_lit.find(indented, 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("ErrorCode", indented[hit_lit.start..hit_lit.end]);
    const hit_ro = re_lit.findReadOnly(indented, 0, .leftmost_first).?;
    try std.testing.expectEqual(hit_lit, hit_ro);

    var re_short = try Regex.init(std.testing.allocator, "\\bid\\b", .{});
    defer re_short.deinit();
    const tab_line = "\tconst my_id = id;\n";
    const hit_short = re_short.find(tab_line, 0, .leftmost_first).?;
    try std.testing.expectEqual(@as(usize, 15), hit_short.start);
    try std.testing.expectEqual(@as(usize, 17), hit_short.end);

    var re_digits = try Regex.init(std.testing.allocator, "\\b\\d{4}\\b", .{});
    defer re_digits.deinit();
    const punct_line = "  [status: 2026]\n";
    const hit_digits = re_digits.find(punct_line, 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("2026", punct_line[hit_digits.start..hit_digits.end]);

    var re_non_wb = try Regex.init(std.testing.allocator, "\\BCode\\b", .{});
    defer re_non_wb.deinit();
    const word_start_line = "ErrorCode = 1;\n";
    const hit_non_wb = re_non_wb.find(word_start_line, 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("Code", word_start_line[hit_non_wb.start..hit_non_wb.end]);
}

test "multi-byte UTF-8 atoms, Unicode case folding, inline flags, [!...] negation, and capture groups" {
    var re_utf8 = try Regex.init(std.testing.allocator, "中+", .{});
    defer re_utf8.deinit();
    const hay_utf8 = "a中中中b";
    const hit_utf8 = re_utf8.find(hay_utf8, 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("中中中", hay_utf8[hit_utf8.start..hit_utf8.end]);

    var re_dot = try Regex.init(std.testing.allocator, "^.$", .{});
    defer re_dot.deinit();
    try std.testing.expect(re_dot.acceptsSpan("中", .leftmost_first));
    try std.testing.expect(re_dot.acceptsSpan("😀", .leftmost_first));

    var re_neg = try Regex.init(std.testing.allocator, "^[^a-z]{2}$", .{});
    defer re_neg.deinit();
    try std.testing.expect(re_neg.acceptsSpan("你好", .leftmost_first));
    try std.testing.expect(!re_neg.acceptsSpan("你a", .leftmost_first));

    var re_bang = try Regex.init(std.testing.allocator, "^[!a-z]+$", .{});
    defer re_bang.deinit();
    try std.testing.expect(re_bang.acceptsSpan("123", .leftmost_first));
    try std.testing.expect(!re_bang.acceptsSpan("1a3", .leftmost_first));

    var re_uclass = try Regex.init(std.testing.allocator, "[你好α-ω]+", .{});
    defer re_uclass.deinit();
    const hit_uclass = re_uclass.find("x你好β你y", 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("你好β你", "x你好β你y"[hit_uclass.start..hit_uclass.end]);

    var re_ufold = try Regex.init(std.testing.allocator, "ω+", .{ .case = .smart });
    defer re_ufold.deinit();
    const hit_ufold = re_ufold.find("xΩωΩy", 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("ΩωΩ", "xΩωΩy"[hit_ufold.start..hit_ufold.end]);

    var re_inline = try Regex.init(std.testing.allocator, "(?i:foo)bar", .{});
    defer re_inline.deinit();
    try std.testing.expect(re_inline.find("FOObar", 0, .leftmost_first) != null);
    try std.testing.expect(re_inline.find("FOOBAR", 0, .leftmost_first) == null);

    var re_uwb = try Regex.init(std.testing.allocator, "\\b你好\\b", .{});
    defer re_uwb.deinit();
    try std.testing.expect(re_uwb.find(" (你好) ", 0, .leftmost_first) != null);
    try std.testing.expect(re_uwb.find("世界你好吗", 0, .leftmost_first) == null);

    var re_cap = try Regex.init(std.testing.allocator, "([a-z]+)=([0-9]+)", .{});
    defer re_cap.deinit();
    const caps = re_cap.findCaptures("id=42", 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("id=42", caps.slice("id=42", 0).?);
    try std.testing.expectEqualStrings("id", caps.slice("id=42", 1).?);
    try std.testing.expectEqualStrings("42", caps.slice("id=42", 2).?);
    try std.testing.expectEqual(@as(usize, 0), caps.fullMatch().start);
    try std.testing.expectEqual(@as(usize, 5), caps.fullMatch().end);
}

test "M2 F1: *const Regex thread-safe search and RegexScratch reuse" {
    var re = try Regex.init(std.testing.allocator, "[a-z]{3}_[0-9]{2,4}", .{});
    defer re.deinit();

    const const_re: *const Regex = &re;
    try std.testing.expect(const_re.isMatch("prefix abc_123 suffix"));
    const hit = const_re.find("prefix abc_123 suffix", 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("abc_123", "prefix abc_123 suffix"[hit.start..hit.end]);

    var scratch = RegexScratch.init(std.testing.allocator);
    defer scratch.deinit();
    try std.testing.expect(const_re.isMatchWithScratch("prefix xyz_99 suffix", &scratch));
    const hit2 = const_re.findWithScratch("prefix xyz_99 suffix", 0, .leftmost_first, &scratch).?;
    try std.testing.expectEqualStrings("xyz_99", "prefix xyz_99 suffix"[hit2.start..hit2.end]);
    try std.testing.expect(scratch.dfa != null);
    try std.testing.expect(scratch.dfa_scratch != null);
}

test "M2 F3: RegexSet single-pass evaluation, pattern_id, and Multi prefilter" {
    var set = try RegexSet.init(std.testing.allocator, &.{
        "ERROR_[0-9]+",
        "WARN_[a-z]+",
        "FATAL: .*",
    }, .{});
    defer set.deinit();

    try std.testing.expectEqual(@as(usize, 3), set.len());
    try std.testing.expect(!set.isEmpty());
    try std.testing.expect(set.prefilter != null);

    const hay = "INFO ok\nWARN_disk: full\nERROR_503\nFATAL: crash\n";
    try std.testing.expect(set.isMatch(hay));

    const first = set.find(hay, 0, .leftmost_first).?;
    try std.testing.expectEqual(@as(?u32, 1), first.pattern_id);
    try std.testing.expectEqualStrings("WARN_disk", hay[first.start..first.end]);

    var ids: [8]u32 = undefined;
    const count = set.matches(hay, &ids);
    try std.testing.expectEqual(@as(usize, 3), count);
    try std.testing.expectEqualSlices(u32, &.{ 0, 1, 2 }, ids[0..count]);
}

test "M2 F6: Unicode property classes \\p{...}, \\P{...}, scripts, and UAX #29 word boundaries" {
    var re_han = try Regex.init(std.testing.allocator, "\\p{Han}+", .{});
    defer re_han.deinit();
    const hit_han = re_han.find("abc你好世界123", 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("你好世界", "abc你好世界123"[hit_han.start..hit_han.end]);

    var re_norm = try Regex.init(std.testing.allocator, "\\p{ gc = Uppercase_Letter }+", .{});
    defer re_norm.deinit();
    const hit_norm = re_norm.find("123ABCdef", 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("ABC", "123ABCdef"[hit_norm.start..hit_norm.end]);

    var re_icase = try Regex.init(std.testing.allocator, "\\p{Lu}+", .{ .case = .insensitive });
    defer re_icase.deinit();
    const hit_icase = re_icase.find("123AbCdEf456", 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("AbCdEf", "123AbCdEf456"[hit_icase.start..hit_icase.end]);

    var re_neg = try Regex.init(std.testing.allocator, "\\P{Han}+", .{});
    defer re_neg.deinit();
    const hit_neg = re_neg.find("abc\n你好", 0, .leftmost_first).?;
    try std.testing.expectEqualStrings("abc", "abc\n你好"[hit_neg.start..hit_neg.end]);

    var re_wb = try Regex.init(std.testing.allocator, "\\bcafé\\b", .{});
    defer re_wb.deinit();
    try std.testing.expect(re_wb.isMatch("🚀café。"));
}

test "M2 F13: CompileDiagnostic line, column, offset, and reuse reset" {
    var diag: CompileDiagnostic = .{};
    try std.testing.expectError(
        error.RegexSyntax,
        Regex.initDiagnostic(std.testing.allocator, "abc\ndef(ghi", .{ .multiline = true }, &diag),
    );
    try std.testing.expectEqual(DiagnosticCode.unclosed_group, diag.code);
    try std.testing.expectEqual(@as(usize, 7), diag.offset);
    try std.testing.expectEqual(@as(usize, 2), diag.line);
    try std.testing.expectEqual(@as(usize, 4), diag.column);

    // Reuse diag on a valid pattern: must reset to .none and .err = null
    var ok_re = try Regex.initDiagnostic(std.testing.allocator, "abc", .{}, &diag);
    defer ok_re.deinit();
    try std.testing.expectEqual(DiagnosticCode.none, diag.code);
    try std.testing.expectEqual(@as(?inst_mod.Error, null), diag.err);
}

test "v0.7.0: named capture groups, up to 32 captures, diagnostics, and smart-case" {
    const alloc = std.testing.allocator;

    // 1. (?P<name>...) and (?<name>...)
    {
        var re = try Regex.init(alloc, "(?P<user>[a-z]+):(?<id>[0-9]+):([a-z]+)", .{});
        defer re.deinit();
        try std.testing.expectEqual(@as(?usize, 1), re.groupIndexByName("user"));
        try std.testing.expectEqual(@as(?usize, 2), re.groupIndexByName("id"));
        try std.testing.expectEqual(@as(?usize, null), re.groupIndexByName("missing"));
        try std.testing.expectEqual(@as(u8, 3), re.group_count);

        const hay = "  alice:1024:admin  ";
        const caps = re.findCaptures(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        const u_span = caps.byName(&re, "user") orelse return error.TestUnexpectedResult;
        const id_span = caps.byName(&re, "id") orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("alice", hay[u_span.start..u_span.end]);
        try std.testing.expectEqualStrings("1024", hay[id_span.start..id_span.end]);
        try std.testing.expectEqualStrings("admin", caps.slice(hay, 3).?);
    }

    // 2. Named group inside {m,n} bounded repeat does not trigger duplicate_group_name
    {
        var re = try Regex.init(alloc, "(?P<pair>[a-z][0-9]){2,3}", .{});
        defer re.deinit();
        try std.testing.expectEqual(@as(?usize, 1), re.groupIndexByName("pair"));
        const hay = "a1b2c3";
        const caps = re.findCaptures(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        const span = caps.byName(&re, "pair") orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("c3", hay[span.start..span.end]);
    }

    // 3. Smart case must NOT treat uppercase inside group name (?P<ID>...) as case-sensitive literal
    {
        var re = try Regex.init(alloc, "(?P<ID>[a-z]+)", .{ .case = .smart });
        defer re.deinit();
        try std.testing.expect(re.ignore_case);
        const hay = "HELLO";
        const caps = re.findCaptures(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        const span = caps.byName(&re, "ID") orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("HELLO", hay[span.start..span.end]);
    }

    // 4. Up to 32 capture groups (e.g. 12 and 32)
    {
        var re12 = try Regex.init(alloc, "(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(?P<last>l)", .{});
        defer re12.deinit();
        try std.testing.expectEqual(@as(u8, 12), re12.group_count);
        const caps = re12.findCaptures("abcdefghijkl", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("j", caps.slice("abcdefghijkl", 10).?);
        try std.testing.expectEqualStrings("k", caps.slice("abcdefghijkl", 11).?);
        try std.testing.expectEqualStrings("l", caps.slice("abcdefghijkl", 12).?);
        const named_last = caps.byName(&re12, "last") orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("l", "abcdefghijkl"[named_last.start..named_last.end]);

        var re32 = try Regex.init(
            alloc,
            "(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)(l)(m)(n)(o)(p)(q)(r)(s)(t)(u)(v)(w)(x)(y)(z)(0)(1)(2)(3)(4)(?P<g32>5)",
            .{},
        );
        defer re32.deinit();
        try std.testing.expectEqual(@as(u8, 32), re32.group_count);
        const hay32 = "abcdefghijklmnopqrstuvwxyz012345";
        const caps32 = re32.findCaptures(hay32, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("4", caps32.slice(hay32, 31).?);
        try std.testing.expectEqualStrings("5", caps32.slice(hay32, 32).?);
        try std.testing.expectEqualStrings("5", hay32[caps32.byName(&re32, "g32").?.start..caps32.byName(&re32, "g32").?.end]);
    }

    // 5. Invalid and duplicate group name diagnostics
    {
        var diag: CompileDiagnostic = .{};
        try std.testing.expectError(
            error.RegexSyntax,
            Regex.initDiagnostic(alloc, "(?P<1bad>a)", .{}, &diag),
        );
        try std.testing.expectEqual(DiagnosticCode.invalid_group_name, diag.code);

        try std.testing.expectError(
            error.RegexSyntax,
            Regex.initDiagnostic(alloc, "(?P<dup>a)(?<dup>b)", .{}, &diag),
        );
        try std.testing.expectEqual(DiagnosticCode.duplicate_group_name, diag.code);
    }
}

test "v0.7.0: hex/unicode escapes, \\Q..\\E, \\a/\\f/\\v/\\Z, POSIX classes, (?x), and (?U)" {
    const alloc = std.testing.allocator;

    // 1. \xHH, \x{...}, \uHHHH, \u{...} outside and inside [...]
    {
        var re = try Regex.init(alloc, "\\x41\\x{1F600}\\u0042\\u{4E2D}", .{});
        defer re.deinit();
        const hay = "prefix A😀B中 suffix";
        const m = re.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("A😀B中", hay[m.start..m.end]);

        var re_cls = try Regex.init(alloc, "[\\x41-\\x43\\u{4E00}-\\u{9FFF}]+", .{});
        defer re_cls.deinit();
        const hay_cls = "zzAB你好Czz";
        const m_cls = re_cls.find(hay_cls, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("AB你好C", hay_cls[m_cls.start..m_cls.end]);

        var diag: CompileDiagnostic = .{};
        try std.testing.expectError(error.RegexSyntax, Regex.initDiagnostic(alloc, "\\uD800", .{}, &diag));
        try std.testing.expectEqual(DiagnosticCode.invalid_escape, diag.code);
        try std.testing.expectError(error.RegexSyntax, Regex.initDiagnostic(alloc, "\\x{110000}", .{}, &diag));
        try std.testing.expectEqual(DiagnosticCode.invalid_escape, diag.code);
    }

    // 2. \Q...\E literal quoting (outside and inside [...], plus empty and unclosed to EOF)
    {
        var re = try Regex.init(alloc, "\\Q[a]+.*(b)\\E!", .{});
        defer re.deinit();
        try std.testing.expect(re.find("[a]+.*(b)!", 0, .leftmost_first) != null);
        try std.testing.expect(re.find("aaaxxxb!", 0, .leftmost_first) == null);

        var re_opt = try Regex.init(alloc, "\\Qabc\\E?", .{});
        defer re_opt.deinit();
        try std.testing.expect(re_opt.isMatch("xyz"));

        var re_cls_q = try Regex.init(alloc, "[\\Qa-z\\E]+", .{});
        defer re_cls_q.deinit();
        try std.testing.expect(re_cls_q.acceptsSpan("a-z", .leftmost_first));
        try std.testing.expect(!re_cls_q.acceptsSpan("b", .leftmost_first));

        var re_unclosed = try Regex.init(alloc, "\\Qfoo[0", .{});
        defer re_unclosed.deinit();
        try std.testing.expect(re_unclosed.isMatch("foo[0"));

        var re_empty_q = try Regex.init(alloc, "a\\Q\\Eb", .{});
        defer re_empty_q.deinit();
        try std.testing.expect(re_empty_q.isMatch("ab"));
    }

    // 3. \a, \f, \v, \Z
    {
        var re_ctrl = try Regex.init(alloc, "\\a\\f\\v", .{});
        defer re_ctrl.deinit();
        try std.testing.expect(re_ctrl.isMatch("ok\x07\x0C\x0Bdone"));

        var re_z = try Regex.init(alloc, "end\\Z", .{});
        defer re_z.deinit();
        const m_eof = re_z.find("end", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("end", "end"[m_eof.start..m_eof.end]);
        const m_nl = re_z.find("end\n", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("end", "end\n"[m_nl.start..m_nl.end]);
        try std.testing.expect(re_z.find("end\nmore", 0, .leftmost_first) == null);
    }

    // 4. All 14 POSIX character classes and negation
    {
        const cases = [_]struct { pat: []const u8, yes: []const u8, no: []const u8 }{
            .{ .pat = "^[[:alnum:]]+$", .yes = "aZ09", .no = "a_9" },
            .{ .pat = "^[[:alpha:]]+$", .yes = "aZb", .no = "a1b" },
            .{ .pat = "^[[:ascii:]]+$", .yes = "abc~!", .no = "α" },
            .{ .pat = "^[[:blank:]]+$", .yes = " \t ", .no = " \n " },
            .{ .pat = "^[[:cntrl:]]+$", .yes = "\x01\x7F", .no = "a" },
            .{ .pat = "^[[:digit:]]+$", .yes = "0129", .no = "0a" },
            .{ .pat = "^[[:graph:]]+$", .yes = "a!~", .no = "a b" },
            .{ .pat = "^[[:lower:]]+$", .yes = "abc", .no = "aBc" },
            .{ .pat = "^[[:print:]]+$", .yes = "a !~", .no = "a\x07" },
            .{ .pat = "^[[:punct:]]+$", .yes = ".,!?@[]{}", .no = "a!" },
            .{ .pat = "^[[:space:]]+$", .yes = " \t\r\x0B\x0C", .no = " x" },
            .{ .pat = "^[[:upper:]]+$", .yes = "XYZ", .no = "XyZ" },
            .{ .pat = "^[[:word:]]+$", .yes = "ab_09", .no = "ab-09" },
            .{ .pat = "^[[:xdigit:]]+$", .yes = "09afAF", .no = "09fg" },
            .{ .pat = "^[[:^digit:]]+$", .yes = "ab你好!", .no = "a5b" },
        };
        for (cases) |tc| {
            var re = try Regex.init(alloc, tc.pat, .{});
            defer re.deinit();
            try std.testing.expect(re.acceptsSpan(tc.yes, .leftmost_first));
            try std.testing.expect(!re.acceptsSpan(tc.no, .leftmost_first));
        }

        // Case-insensitive [[:lower:]] and [[:upper:]]
        var re_ic = try Regex.init(alloc, "(?i)[[:lower:]]+", .{});
        defer re_ic.deinit();
        try std.testing.expect(re_ic.acceptsSpan("aBc", .leftmost_first));

        var diag: CompileDiagnostic = .{};
        try std.testing.expectError(error.RegexSyntax, Regex.initDiagnostic(alloc, "[[:bogus:]]", .{}, &diag));
        try std.testing.expectEqual(DiagnosticCode.invalid_posix_class, diag.code);
        try std.testing.expectError(error.RegexSyntax, Regex.initDiagnostic(alloc, "[[:digit:", .{}, &diag));
        try std.testing.expectEqual(DiagnosticCode.invalid_posix_class, diag.code);
    }

    // 5. Extended mode (?x) with multi-line layout & comments in single-line mode + (?-x) + RegexSet
    {
        const pat =
            \\(?x)
            \\  foo     # match prefix
            \\  _       # underscore
            \\  [0-9]+  # digits
            \\  (?-x: bar) # trailing literal space inside non-x group
        ;
        var re = try Regex.init(alloc, pat, .{});
        defer re.deinit();
        const m = re.find("xxx foo_123 bar yyy", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("foo_123 bar", "xxx foo_123 bar yyy"[m.start..m.end]);

        var set = try RegexSet.init(alloc, &.{
            "(?x)\n  alpha  # first\n  _[0-9]+\n",
            "(?x)\n  beta   # second\n  _[a-z]+\n",
        }, .{});
        defer set.deinit();
        const mset = set.find("test beta_ok done", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(?u32, 1), mset.pattern_id);
        try std.testing.expectEqualStrings("beta_ok", "test beta_ok done"[mset.start..mset.end]);
    }

    // 6. Ungreedy flag (?U) and toggle (?U:...) / (?-U)
    {
        var re_u = try Regex.init(alloc, "(?U)a+b+", .{});
        defer re_u.deinit();
        const mu = re_u.find("aaabbb", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("aaab", "aaabbb"[mu.start..mu.end]);

        var re_u_flip = try Regex.init(alloc, "(?U)a+?b+?", .{});
        defer re_u_flip.deinit();
        const mf = re_u_flip.find("aaabbb", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("aaabbb", "aaabbb"[mf.start..mf.end]);

        var re_u_neg = try Regex.init(alloc, "(?U)(?-U)a+b+", .{});
        defer re_u_neg.deinit();
        const mn = re_u_neg.find("aaabbb", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("aaabbb", "aaabbb"[mn.start..mn.end]);

        var re_u_one = try Regex.init(alloc, "(?U)a+", .{});
        defer re_u_one.deinit();
        const m1 = re_u_one.find("aaa", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("a", "aaa"[m1.start..m1.end]);

        var re_u_scoped = try Regex.init(alloc, "(?U:a+)a+b", .{});
        defer re_u_scoped.deinit();
        const ms = re_u_scoped.find("aaaab", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("aaaab", "aaaab"[ms.start..ms.end]);
    }
}

test "regex v0.8: unicode_classes option and (?u)/(?-u) inline flags for \\d \\w \\s" {
    const alloc = std.testing.allocator;

    // 1. ASCII default vs unicode_classes = true for \d (Arabic-Indic ٠١٢ & Fullwidth ０１２)
    {
        var re_ascii = try Regex.init(alloc, "\\d+", .{});
        defer re_ascii.deinit();
        try std.testing.expect(re_ascii.find("٠١٢", 0, .leftmost_first) == null);

        var re_uni = try Regex.init(alloc, "\\d+", .{ .unicode_classes = true });
        defer re_uni.deinit();
        const hay = "val=٠١٢/０１２!";
        const m1 = re_uni.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("٠١٢", hay[m1.start..m1.end]);
        const m2 = re_uni.find(hay, m1.end, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("０１２", hay[m2.start..m2.end]);
    }

    // 2. Unicode \w and \W (Han, Cyrillic, Latin accents, underscore, punctuation exclusion)
    {
        var re_w = try Regex.init(alloc, "(?u)\\w+", .{});
        defer re_w.deinit();
        const hay = "。中文_café123，Привет!";
        const m1 = re_w.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("中文_café123", hay[m1.start..m1.end]);
        const m2 = re_w.find(hay, m1.end, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("Привет", hay[m2.start..m2.end]);

        var re_W = try Regex.init(alloc, "(?u)\\W+", .{});
        defer re_W.deinit();
        const mw = re_W.find("中文，Привет", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("，", "中文，Привет"[mw.start..mw.end]);
    }

    // 3. Unicode \s and \S (NBSP U+00A0 and Ideographic Space U+3000)
    {
        var re_s = try Regex.init(alloc, "(?u)\\s+", .{});
        defer re_s.deinit();
        const hay = "a\u{00A0}\u{3000}b";
        const ms = re_s.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("\u{00A0}\u{3000}", hay[ms.start..ms.end]);
    }

    // 4. Inside character classes [...] and scoped (?u:...) / (?-u:...)
    {
        var re_cls = try Regex.init(alloc, "(?u)[\\d\\s]+", .{});
        defer re_cls.deinit();
        const hay = "x٠\u{3000}９y";
        const mc = re_cls.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("٠\u{3000}９", hay[mc.start..mc.end]);

        var re_toggle = try Regex.init(alloc, "(?u:\\w+)-(?-u:\\d+)", .{ .unicode_classes = true });
        defer re_toggle.deinit();
        try std.testing.expect(re_toggle.find("中文-42", 0, .leftmost_first) != null);
        try std.testing.expect(re_toggle.find("中文-٠١", 0, .leftmost_first) == null);
    }
}

test "Regex SIMD ByteContextPrefilter, 4-byte suffix Teddy promotion, and Unicode prefix fast path" {
    const alloc = std.testing.allocator;

    // 1. \p{Han}+_[0-9]{4}: uses ByteContextPrefilter + direct reverse Unicode class verification
    {
        var re = try Regex.init(alloc, "\\p{Han}+_[0-9]{4}", .{ .unicode_classes = true });
        defer re.deinit();
        try std.testing.expect(re.byte_ctx_prefilter != null);
        try std.testing.expect(re.req_prefix_uclass_pc != std.math.maxInt(u32));
        try std.testing.expect(re.dfa_suffix_is_exact);

        var buf: [260]u8 = @splat(' ');
        const noise = "user_session_9012 Café_LATTE ";
        @memcpy(buf[10..][0..noise.len], noise);
        const target = "异常订单超时_2026";
        @memcpy(buf[160..][0..target.len], target);

        const m = re.find(&buf, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(target, buf[m.start..m.end]);

        const m_e = re.find(&buf, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings(target, buf[m_e.start..m_e.end]);

        var nul: ?usize = null;
        buf[100] = 0;
        try std.testing.expect(re.findWatched(&buf, 0, &nul) == null);
        try std.testing.expectEqual(@as(?usize, 100), nul);

        buf[100] = ' ';
        buf[160 + target.len + 2] = 0;
        nul = null;
        const mw = re.findWatched(&buf, 0, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul == null);
        try std.testing.expectEqualStrings(target, buf[mw.start..mw.end]);
    }

    // 2. (a|b){15}c: promotes 3 preceding bytes into 8 4-byte patterns (aaac..bbbc)
    {
        var re = try Regex.init(alloc, "(a|b){15}c", .{});
        defer re.deinit();
        try std.testing.expect(re.pair_prefilter != null);
        try std.testing.expectEqual(@as(u8, 3), re.pair_prefilter_prefix_len);

        const hay = "service=cache compaction_cycle ababababaabbabac_sentinel";
        const m = re.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("ababababaabbabac", hay[m.start..m.end]);

        var nul: ?usize = null;
        const mw = re.findWatched(hay, 0, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul == null);
        try std.testing.expectEqualStrings("ababababaabbabac", hay[mw.start..mw.end]);
    }

    // 3. Disjointness guard: \p{L}+a[0-9]* must NOT take uclass fast path because 'a' is in \p{L}
    {
        var re = try Regex.init(alloc, "\\p{L}+a[0-9]*", .{ .unicode_classes = true });
        defer re.deinit();
        try std.testing.expectEqual(std.math.maxInt(u32), re.req_prefix_uclass_pc);
        const hay = "baa1";
        const m = re.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("baa1", hay[m.start..m.end]);
    }
}

test "P0-1: Unanchored DFA with \\b[a-z]{6,10}\\s+[0-9]{3,5}\\b (ASCII & Unicode, find & findWatched)" {
    const alloc = std.testing.allocator;

    // 1. ASCII mode
    {
        var re = try Regex.init(alloc, "\\b[a-z]{6,10}\\s+[0-9]{3,5}\\b", .{});
        defer re.deinit();
        try std.testing.expect(re.prefilter == null);
        try std.testing.expect(re.alt_prefilter == null);
        try std.testing.expect(re.unanchored_dfa != null);
        const udfa = re.unanchored_dfa.?;
        try std.testing.expect(!udfa.start_reentrant);
        try std.testing.expect(udfa.start_skip == .range1);
        try std.testing.expectEqual(@as(u8, 'a'), udfa.start_skip.range1.lo);
        try std.testing.expectEqual(@as(u8, 25), udfa.start_skip.range1.span);

        const hay =
            "2026-11-23T12:00:00Z [INFO] short 123 toolongwordx 456 Xabcdef 789 user_abcdef 123\n" ++
            "abcdef 12 abcdef 123456 abcdef\n999 Xabcdef 123  latency  12345  done\n" ++
            "another 987\n";
        const m1 = re.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("latency  12345", hay[m1.start..m1.end]);
        const m1_e = re.find(hay, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("latency  12345", hay[m1_e.start..m1_e.end]);

        const m2 = re.find(hay, m1.end, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("another 987", hay[m2.start..m2.end]);
        try std.testing.expect(re.find(hay, m2.end, .leftmost_first) == null);

        // findWatched: no NUL
        var nul: ?usize = null;
        const mw = re.findWatched(hay, 0, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul == null);
        try std.testing.expectEqualStrings("latency  12345", hay[mw.start..mw.end]);

        // findWatched: NUL before match
        var nul_buf: [128]u8 = @splat(' ');
        const prefix = "2026 [INFO] Xabcdef 123 ";
        @memcpy(nul_buf[0..prefix.len], prefix);
        nul_buf[40] = 0;
        const good = "worker 4321";
        @memcpy(nul_buf[60..][0..good.len], good);
        var nul_at: ?usize = null;
        try std.testing.expect(re.findWatched(&nul_buf, 0, &nul_at) == null);
        try std.testing.expectEqual(@as(?usize, 40), nul_at);

        // findWatched: NUL right at m.end (`worker 4321\x00`) must return match with nul == null
        nul_buf[40] = ' ';
        nul_buf[60 + good.len] = 0;
        nul_at = null;
        const mw2 = re.findWatched(&nul_buf, 0, &nul_at) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul_at == null);
        try std.testing.expectEqualStrings("worker 4321", nul_buf[mw2.start..mw2.end]);
    }

    // 2. Unicode mode (`\s+` matches NBSP U+00A0 and Ideographic Space U+3000)
    {
        var re_u = try Regex.init(alloc, "\\b[a-z]{6,10}\\s+[0-9]{3,5}\\b", .{ .unicode_classes = true });
        defer re_u.deinit();
        try std.testing.expect(re_u.unanchored_dfa != null);

        const hay_u = "前缀测试 Xabcdef\u{3000}123  metric\u{00A0}\u{3000}2048  后缀";
        const mu = re_u.find(hay_u, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("metric\u{00A0}\u{3000}2048", hay_u[mu.start..mu.end]);

        var nul_u: ?usize = null;
        const mwu = re_u.findWatched(hay_u, 0, &nul_u) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul_u == null);
        try std.testing.expectEqualStrings("metric\u{00A0}\u{3000}2048", hay_u[mwu.start..mwu.end]);

        // ASCII mode must NOT match U+00A0/U+3000
        var re_a = try Regex.init(alloc, "\\b[a-z]{6,10}\\s+[0-9]{3,5}\\b", .{ .unicode_classes = false });
        defer re_a.deinit();
        try std.testing.expect(re_a.find(hay_u, 0, .leftmost_first) == null);
    }

    // 3. Zero-length match stays on PikeVM; start-reentrant pattern remains exact
    {
        var re_empty = try Regex.init(alloc, "[a-z]*", .{});
        defer re_empty.deinit();
        try std.testing.expect(re_empty.unanchored_dfa == null);
        const me = re_empty.find("123", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 0), me.start);
        try std.testing.expectEqual(@as(usize, 0), me.end);

        var re_reent = try Regex.init(alloc, "(?:[a-b][c-d])*[0-9]{2}", .{});
        defer re_reent.deinit();
        if (re_reent.unanchored_dfa) |ud| {
            try std.testing.expect(ud.start_reentrant);
        }
        const mr = re_reent.find("zzacbd42yy", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("acbd42", "zzacbd42yy"[mr.start..mr.end]);
    }
}

test "P1: Leading group alternation prefilter (?:err|warn|fail|crit|fatal)_[a-z]+_[0-9]{3}" {
    const alloc = std.testing.allocator;

    // 1. Main leading group + suffix `_`
    {
        var re = try Regex.init(alloc, "(?:err|warn|fail|crit|fatal)_[a-z]+_[0-9]{3}", .{});
        defer re.deinit();
        try std.testing.expect(re.prefilter == null);
        try std.testing.expect(re.alt_prefilter != null);
        try std.testing.expect(re.alt_is_prefix);
        try std.testing.expect(!re.alt_is_exact);
        try std.testing.expect(re.precomputed_dfa != null);
        try std.testing.expectEqual(@as(usize, 5), re.alt_literal_slices.len);
        try std.testing.expectEqualStrings("err_", re.alt_literal_slices[0]);
        try std.testing.expectEqualStrings("fatal_", re.alt_literal_slices[4]);

        const hay = "ok err_123 warn_abc_12 fail_abc_xyz crit_timeout_503 fatal_oom_999\n";
        const m1 = re.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("crit_timeout_503", hay[m1.start..m1.end]);
        const m2 = re.find(hay, m1.end, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("fatal_oom_999", hay[m2.start..m2.end]);

        var nul: ?usize = null;
        const mw = re.findWatched(hay, 0, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul == null);
        try std.testing.expectEqualStrings("crit_timeout_503", hay[mw.start..mw.end]);

        const hay_nul = "err_123\x00crit_timeout_503\n";
        var nul2: ?usize = null;
        try std.testing.expect(re.findWatched(hay_nul, 0, &nul2) == null);
        try std.testing.expectEqual(@as(?usize, 7), nul2);

        const hay_nul_after = "crit_timeout_503\x00";
        var nul3: ?usize = null;
        const mw3 = re.findWatched(hay_nul_after, 0, &nul3) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul3 == null);
        try std.testing.expectEqualStrings("crit_timeout_503", hay_nul_after[mw3.start..mw3.end]);
    }

    // 2. Optional leading group must NOT assume required alt prefix
    {
        var re_opt = try Regex.init(alloc, "(?:err|warn)?_[a-z]+", .{});
        defer re_opt.deinit();
        try std.testing.expect(!re_opt.alt_is_prefix);
        const mo = re_opt.find("foo _abc bar", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("_abc", "foo _abc bar"[mo.start..mo.end]);
    }

    // 3. Repeated leading group with `+` must NOT append post-group suffix
    {
        var re_plus = try Regex.init(alloc, "(?:err|warn)+_[0-9]{2}", .{});
        defer re_plus.deinit();
        try std.testing.expect(re_plus.alt_prefilter != null);
        try std.testing.expect(re_plus.alt_is_prefix);
        const mp = re_plus.find("xx errwarn_42 yy", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("errwarn_42", "xx errwarn_42 yy"[mp.start..mp.end]);
    }
}

test "P4: Uniform terminal prefix DFA chain for \"uid\":[0-9]{7} on single-line JSON" {
    const alloc = std.testing.allocator;
    var re = try Regex.init(alloc, "\"uid\":[0-9]{7}", .{});
    defer re.deinit();

    try std.testing.expect(re.req_is_prefix);
    try std.testing.expect(re.precomputed_dfa != null);
    const dfa = re.precomputed_dfa.?;
    try std.testing.expect(dfa.stops_on_crlf);
    try std.testing.expectEqual(@as(usize, 6), re.dfa_prefix_len);
    const s0 = re.dfa_prefix_state;
    try std.testing.expectEqual(@as(u8, 7), dfa.chain_len[s0]);
    try std.testing.expectEqual(@as(u8, '0'), dfa.chain_uniform_lo[s0]);
    try std.testing.expectEqual(@as(u8, 9), dfa.chain_uniform_span[s0]);
    try std.testing.expect(dfa.is_terminal[s0 + 7]);

    const json = "[{\"uid\":123456,\"n\":\"a\"},{\"uid\":\"bad\"},{\"uid\":7654321,\"ok\":true}]";
    const m = re.find(json, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("\"uid\":7654321", json[m.start..m.end]);

    var nul: ?usize = null;
    const mw = re.findWatched(json, 0, &nul) orelse return error.TestUnexpectedResult;
    try std.testing.expect(nul == null);
    try std.testing.expectEqualStrings("\"uid\":7654321", json[mw.start..mw.end]);

    const json_nul = "{\"uid\":123456,\x00\"uid\":7654321}";
    var nul2: ?usize = null;
    try std.testing.expect(re.findWatched(json_nul, 0, &nul2) == null);
    try std.testing.expectEqual(@as(?usize, 14), nul2);
}

test "X01 & X01u: exact ASCII \\b/\\B UnanchoredDfa, ByteClasses, findEnd/findEndWatched parity, and UTF-8 boundaries" {
    const alloc = std.testing.allocator;

    // 1. X01 exact ASCII `\b` properties & compact u8 ByteClasses
    {
        var re = try Regex.init(alloc, "\\b[a-z]{6,10}\\s+[0-9]{3,5}\\b", .{});
        defer re.deinit();
        const udfa = re.unanchored_dfa orelse return error.TestUnexpectedResult;
        try std.testing.expect(udfa.has_word_boundary);
        try std.testing.expect(udfa.has_exact_match);
        try std.testing.expect(udfa.use_u8);
        try std.testing.expect(!udfa.start_reentrant);
        try std.testing.expect(udfa.start_skip == .range1);

        // BOF & EOF
        const bof_eof = "worker 1280";
        const m_be = re.find(bof_eof, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("worker 1280", bof_eof[m_be.start..m_be.end]);
        try std.testing.expectEqual(@as(?usize, m_be.end), re.findEnd(bof_eof, 0, .earliest));
        var nul_be: ?usize = null;
        try std.testing.expectEqual(@as(?usize, m_be.end), re.findEndWatched(bof_eof, 0, .earliest, &nul_be));
        try std.testing.expect(nul_be == null);

        // Stale active_since regression line (mid-stride start-state transitions)
        const line9 = "2026-11-23T12:00:00Z [INFO] svc=router  routing table refresh router 404 ok\n";
        const m9 = re.find(line9, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("router 404", line9[m9.start..m9.end]);
        try std.testing.expectEqual(@as(?usize, m9.end), re.findEnd(line9, 0, .earliest));

        // start > 0 preceded by ASCII word vs non-word vs UTF-8 word vs UTF-8 non-word
        const s_word = "Xworker 1280 ";
        try std.testing.expect(re.find(s_word, 1, .earliest) == null);
        try std.testing.expect(re.findEnd(s_word, 1, .earliest) == null);

        const s_nonword = " worker 1280 ";
        const mnw = re.find(s_nonword, 1, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("worker 1280", s_nonword[mnw.start..mnw.end]);
        try std.testing.expectEqual(@as(?usize, mnw.end), re.findEnd(s_nonword, 1, .earliest));

        const s_cjk_word = "你worker 1280 ";
        try std.testing.expect(re.find(s_cjk_word, 0, .earliest) == null);
        try std.testing.expect(re.findEnd(s_cjk_word, 0, .earliest) == null);
        try std.testing.expect(re.find(s_cjk_word, 3, .earliest) == null);
        try std.testing.expect(re.findEnd(s_cjk_word, 3, .earliest) == null);

        const s_cjk_punct = "。worker 1280 ";
        const mcp = re.find(s_cjk_punct, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("worker 1280", s_cjk_punct[mcp.start..mcp.end]);
        try std.testing.expectEqual(@as(?usize, mcp.end), re.findEnd(s_cjk_punct, 0, .earliest));
        const mcp3 = re.find(s_cjk_punct, 3, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("worker 1280", s_cjk_punct[mcp3.start..mcp3.end]);
        try std.testing.expectEqual(@as(?usize, mcp3.end), re.findEnd(s_cjk_punct, 3, .earliest));

        // Trailing UTF-8 word vs non-word
        const trail_word = "worker 1280你";
        try std.testing.expect(re.find(trail_word, 0, .earliest) == null);
        try std.testing.expect(re.findEnd(trail_word, 0, .earliest) == null);

        const trail_punct = "worker 1280。";
        const mtp = re.find(trail_punct, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("worker 1280", trail_punct[mtp.start..mtp.end]);
        try std.testing.expectEqual(@as(?usize, mtp.end), re.findEnd(trail_punct, 0, .earliest));

        // Dirty delayed match ending at `\n` followed by clean match on next line
        const nl_dirty = "你worker 1280\nrouter 404\n";
        const mnd = re.find(nl_dirty, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("router 404", nl_dirty[mnd.start..mnd.end]);
        try std.testing.expectEqual(@as(?usize, mnd.end), re.findEnd(nl_dirty, 0, .earliest));

        const nl_punct = "。worker 1280\nrouter 404\n";
        const mnp = re.find(nl_punct, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("worker 1280", nl_punct[mnp.start..mnp.end]);
        try std.testing.expectEqual(@as(?usize, mnp.end), re.findEnd(nl_punct, 0, .earliest));

        // findEndWatched with NUL before, inside, right at m.end, and after
        const nul_before = "abc \x00 worker 1280 ";
        var n1: ?usize = null;
        try std.testing.expect(re.findEndWatched(nul_before, 0, .earliest, &n1) == null);
        try std.testing.expectEqual(@as(?usize, 4), n1);

        const nul_inside = "worker \x001280 ";
        var n2: ?usize = null;
        try std.testing.expect(re.findEndWatched(nul_inside, 0, .earliest, &n2) == null);
        try std.testing.expectEqual(@as(?usize, 7), n2);

        const nul_at_end = "worker 1280\x00";
        var n3: ?usize = null;
        try std.testing.expectEqual(@as(?usize, 11), re.findEndWatched(nul_at_end, 0, .earliest, &n3));
        try std.testing.expect(n3 == null);
    }

    // 2. Negated word boundary `\B` in UnanchoredDfa
    {
        var re_nb = try Regex.init(alloc, "\\B[a-z]{4}\\s+[0-9]{3}\\B", .{});
        defer re_nb.deinit();
        try std.testing.expect(re_nb.unanchored_dfa != null);
        try std.testing.expect(re_nb.unanchored_dfa.?.has_exact_match);

        const good = "Xabcd 123Y";
        const mg = re_nb.find(good, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("abcd 123", good[mg.start..mg.end]);
        try std.testing.expectEqual(@as(?usize, mg.end), re_nb.findEnd(good, 0, .earliest));

        // start > 0 preceded by word char satisfies leading \B
        const mg1 = re_nb.find(good, 1, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("abcd 123", good[mg1.start..mg1.end]);
        try std.testing.expectEqual(@as(?usize, mg1.end), re_nb.findEnd(good, 1, .earliest));

        try std.testing.expect(re_nb.find(" abcd 123Y", 0, .earliest) == null);
        try std.testing.expect(re_nb.findEnd(" abcd 123Y", 0, .earliest) == null);
        try std.testing.expect(re_nb.find("Xabcd 123 ", 0, .earliest) == null);
        try std.testing.expect(re_nb.findEnd("Xabcd 123 ", 0, .earliest) == null);
        try std.testing.expect(re_nb.find("Xabcd 123", 0, .earliest) == null);
        try std.testing.expect(re_nb.findEnd("Xabcd 123", 0, .earliest) == null);
    }

    // 3. X01u Unicode mode: ASCII hits take exact_match, UTF-8 hits fall back cleanly to verify_match
    {
        var re_u = try Regex.init(alloc, "\\b[a-z]{6,10}\\s+[0-9]{3,5}\\b", .{ .unicode_classes = true });
        defer re_u.deinit();
        const udfa = re_u.unanchored_dfa orelse return error.TestUnexpectedResult;
        try std.testing.expect(udfa.has_word_boundary);
        try std.testing.expect(udfa.has_exact_match);

        const hay_ascii = "前缀 worker 1280 后缀";
        const ma = re_u.find(hay_ascii, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("worker 1280", hay_ascii[ma.start..ma.end]);
        try std.testing.expectEqual(@as(?usize, ma.end), re_u.findEnd(hay_ascii, 0, .earliest));

        const hay_uni = "前缀测试 你worker 1280  metric\u{00A0}\u{3000}2048  后缀";
        const mu = re_u.find(hay_uni, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("metric\u{00A0}\u{3000}2048", hay_uni[mu.start..mu.end]);
        try std.testing.expectEqual(@as(?usize, mu.end), re_u.findEnd(hay_uni, 0, .earliest));

        var nul_u: ?usize = null;
        try std.testing.expectEqual(@as(?usize, mu.end), re_u.findEndWatched(hay_uni, 0, .earliest, &nul_u));
        try std.testing.expect(nul_u == null);
    }

    // 4. Case-insensitive `\b` with ASCII and non-ASCII boundaries
    {
        var re_ci = try Regex.init(alloc, "\\b[a-z]{6,8}\\s+[0-9]{3}\\b", .{ .case = .insensitive });
        defer re_ci.deinit();
        try std.testing.expect(re_ci.unanchored_dfa != null);
        const h1 = "你WORKER 123  ROUTER 404 ";
        const m1 = re_ci.find(h1, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("ROUTER 404", h1[m1.start..m1.end]);
        try std.testing.expectEqual(@as(?usize, m1.end), re_ci.findEnd(h1, 0, .earliest));
    }
}

test "X02 & X13: fused Fast Path 4 alt-prefix skip and L2-chunked NUL prepass across high-decoy buffers" {
    const alloc = std.testing.allocator;

    // 1. X02: (?:err|warn|fail|crit|fatal)_[a-z]+_[0-9]{3}
    {
        var re = try Regex.init(alloc, "(?:err|warn|fail|crit|fatal)_[a-z]+_[0-9]{3}", .{});
        defer re.deinit();
        try std.testing.expect(re.precomputed_dfa != null);
        try std.testing.expect(!re.precomputed_dfa.?.has_loop_exits);
        try std.testing.expectEqual(@as(u8, 4), re.alt_dfa_prefix_len[0]); // "err_"
        try std.testing.expectEqual(@as(u8, 5), re.alt_dfa_prefix_len[1]); // "warn_"
        try std.testing.expectEqual(@as(u8, 6), re.alt_dfa_prefix_len[4]); // "fatal_"

        // Build a 160 KiB buffer with hundreds of decoys before a match past 64 KiB
        const buf_len: usize = 160 * 1024;
        const buf = try alloc.alloc(u8, buf_len);
        defer alloc.free(buf);
        @memset(buf, ' ');

        const decoys = [_][]const u8{ "err_999 ", "warn_abc_12 ", "fail_123 ", "crit_xyz ", "fatal_00 " };
        var off: usize = 16;
        var idx: usize = 0;
        while (off + 32 < buf_len) : (off += 128) {
            const d = decoys[idx % decoys.len];
            @memcpy(buf[off..][0..d.len], d);
            idx += 1;
        }

        // 0-match high-decoy buffer (triggers L2-chunked NUL prepass)
        var nul0: ?usize = null;
        try std.testing.expect(re.find(buf, 0, .earliest) == null);
        try std.testing.expect(re.findWatched(buf, 0, &nul0) == null);
        try std.testing.expect(nul0 == null);

        // 0-match with NUL in second chunk (~100 KiB)
        const late_nul: usize = 100 * 1024 + 7;
        buf[late_nul] = 0;
        var nul1: ?usize = null;
        try std.testing.expect(re.findWatched(buf, 0, &nul1) == null);
        try std.testing.expectEqual(@as(?usize, late_nul), nul1);
        buf[late_nul] = ' ';

        // True match straddling 64 KiB chunk boundary
        const straddle_pos: usize = 64 * 1024 - 2;
        const hit_str = "crit_timeout_503";
        @memcpy(buf[straddle_pos..][0..hit_str.len], hit_str);

        const ms = re.find(buf, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(straddle_pos, ms.start);
        try std.testing.expectEqual(straddle_pos + hit_str.len, ms.end);

        var nul_s: ?usize = null;
        const msw = re.findWatched(buf, 0, &nul_s) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul_s == null);
        try std.testing.expectEqual(ms, msw);

        // NUL right at m.end -> must return match with nul == null
        buf[straddle_pos + hit_str.len] = 0;
        var nul_eq: ?usize = null;
        const msw_eq = re.findWatched(buf, 0, &nul_eq) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul_eq == null);
        try std.testing.expectEqual(ms, msw_eq);
        buf[straddle_pos + hit_str.len] = ' ';

        // NUL inside match -> must return null with nul at exact offset
        const saved_ch = buf[straddle_pos + 8];
        buf[straddle_pos + 8] = 0;
        var nul_in: ?usize = null;
        try std.testing.expect(re.findWatched(buf, 0, &nul_in) == null);
        try std.testing.expectEqual(@as(?usize, straddle_pos + 8), nul_in);
        buf[straddle_pos + 8] = saved_ch;

        // NUL before match (among decoys at ~20 KiB) -> must return null with nul at exact offset
        const mid_nul: usize = 20 * 1024 + 3;
        buf[mid_nul] = 0;
        var nul_mid: ?usize = null;
        try std.testing.expect(re.findWatched(buf, 0, &nul_mid) == null);
        try std.testing.expectEqual(@as(?usize, mid_nul), nul_mid);
    }

    // 2. X13: "uid":[0-9]{7} on 160 KiB high-decoy buffer (Fast Path 2 uniform chain chunked prepass)
    {
        var re = try Regex.init(alloc, "\"uid\":[0-9]{7}", .{});
        defer re.deinit();
        try std.testing.expect(re.precomputed_dfa != null);
        try std.testing.expect(!re.precomputed_dfa.?.has_loop_exits);

        const buf_len: usize = 160 * 1024;
        const buf = try alloc.alloc(u8, buf_len);
        defer alloc.free(buf);
        @memset(buf, ' ');

        var off: usize = 8;
        while (off + 24 < buf_len) : (off += 96) {
            @memcpy(buf[off..][0..12], "\"uid\":123456");
        }

        // 0-match
        var nul0: ?usize = null;
        try std.testing.expect(re.findWatched(buf, 0, &nul0) == null);
        try std.testing.expect(nul0 == null);

        // True match at 110 KiB
        const hit_pos: usize = 110 * 1024 + 13;
        const good = "\"uid\":7654321";
        @memcpy(buf[hit_pos..][0..good.len], good);

        var nul1: ?usize = null;
        const mw = re.findWatched(buf, 0, &nul1) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul1 == null);
        try std.testing.expectEqual(hit_pos, mw.start);
        try std.testing.expectEqual(hit_pos + good.len, mw.end);

        // NUL before match in chunked region (at 80 KiB)
        const nul_pos: usize = 80 * 1024 + 5;
        buf[nul_pos] = 0;
        var nul2: ?usize = null;
        try std.testing.expect(re.findWatched(buf, 0, &nul2) == null);
        try std.testing.expectEqual(@as(?usize, nul_pos), nul2);
    }

    // 3. Fast Path 1b (`\bneedle\b`) & Fast Path 3 (`[a-z]{4,7}=[0-9]{3,4}ms`) L2-chunked NUL prepass
    {
        var re_wb = try Regex.init(alloc, "\\bneedle\\b", .{});
        defer re_wb.deinit();
        try std.testing.expect(re_wb.req_word_bounded);

        const buf_len: usize = 140 * 1024;
        const buf = try alloc.alloc(u8, buf_len);
        defer alloc.free(buf);
        @memset(buf, ' ');
        var off: usize = 8;
        while (off + 16 < buf_len) : (off += 128) {
            @memcpy(buf[off..][0..8], "xneedlex");
        }
        const match_at: usize = 90 * 1024 + 32;
        @memcpy(buf[match_at..][0..6], "needle");

        var n_wb: ?usize = null;
        const m_wb = re_wb.findWatched(buf, 0, &n_wb) orelse return error.TestUnexpectedResult;
        try std.testing.expect(n_wb == null);
        try std.testing.expectEqual(match_at, m_wb.start);
        try std.testing.expectEqual(match_at + 6, m_wb.end);

        buf[70 * 1024] = 0;
        var n_wb2: ?usize = null;
        try std.testing.expect(re_wb.findWatched(buf, 0, &n_wb2) == null);
        try std.testing.expectEqual(@as(?usize, 70 * 1024), n_wb2);
    }

    {
        var re_int = try Regex.init(alloc, "[a-z]{4,7}=[0-9]{3,4}ms", .{});
        defer re_int.deinit();
        try std.testing.expect(re_int.prefilter != null);
        try std.testing.expect(!re_int.req_is_prefix);

        const buf_len: usize = 140 * 1024;
        const buf = try alloc.alloc(u8, buf_len);
        defer alloc.free(buf);
        @memset(buf, ' ');
        var off: usize = 8;
        while (off + 16 < buf_len) : (off += 128) {
            @memcpy(buf[off..][0..10], "abcd=123xx");
        }
        const match_at: usize = 95 * 1024 + 4;
        const good = "latency=1234ms";
        @memcpy(buf[match_at..][0..good.len], good);

        var n_int: ?usize = null;
        const m_int = re_int.findWatched(buf, 0, &n_int) orelse return error.TestUnexpectedResult;
        try std.testing.expect(n_int == null);
        try std.testing.expectEqual(match_at, m_int.start);
        try std.testing.expectEqual(match_at + good.len, m_int.end);

        buf[75 * 1024 + 2] = 0;
        var n_int2: ?usize = null;
        try std.testing.expect(re_int.findWatched(buf, 0, &n_int2) == null);
        try std.testing.expectEqual(@as(?usize, 75 * 1024 + 2), n_int2);
    }
}

test "P0-1 RegexSet: 10 prefix-literal set (FP1), findWatched NULs, findEnd parity, and matches()" {
    const alloc = std.testing.allocator;
    const patterns = [_][]const u8{
        "ERR_AUTH_[0-9]{3}",
        "ERR_DISK_[a-z]+",
        "^WARN_NET_[0-9]{2,4}",
        "\\bCRIT_DB_[0-9]{4}\\b",
        "(?:FATAL|PANIC)_OOM_[0-9]+",
        "TIMEOUT_RPC_[0-9]{2}ms",
        "RETRY_QUEUE_[a-z]{3,6}",
        "DROP_PKT_[0-9]{4}",
        "SYNC_FAIL_[0-9]{3}",
        "LEASE_EXP_[a-z0-9]{4}",
    };

    var set = try RegexSet.init(alloc, &patterns, .{});
    defer set.deinit();

    try std.testing.expectEqual(@as(usize, 10), set.len());
    try std.testing.expect(set.prefilter != null);
    try std.testing.expect(set.all_prefix);
    try std.testing.expect(!set.all_exact);
    // All 10 prefix patterns require a constrained trailing byte class -> next-byte mask active
    try std.testing.expect(set.pf_has_next_mask.len > 0);
    for (set.pf_has_next_mask) |has_m| {
        try std.testing.expect(has_m);
    }
    // EOF right after prefix literal must cleanly reject without OOB
    try std.testing.expect(set.find("ERR_AUTH_", 0, .earliest) == null);
    try std.testing.expect(set.find("ERR_AUTH_x", 0, .earliest) == null);

    // Pattern with optional suffix (`[0-9]*`) must NOT reject on next-byte mask
    {
        var opt_set = try RegexSet.init(alloc, &.{ "ERR_OPT_[0-9]*", "WARN_OPT_[a-z]+" }, .{});
        defer opt_set.deinit();
        try std.testing.expect(!opt_set.pf_has_next_mask[0]);
        try std.testing.expect(opt_set.pf_has_next_mask[1]);
        const mo = opt_set.find("ERR_OPT_!", 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("ERR_OPT_", "ERR_OPT_!"[mo.start..mo.end]);
        const mo_eof = opt_set.find("ERR_OPT_", 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("ERR_OPT_", "ERR_OPT_"[mo_eof.start..mo_eof.end]);
    }

    const hay =
        "INFO ok ERR_AUTH_12 WARN_NET_99\n" ++
        "WARN_NET_404 recovered\n" ++
        "xCRIT_DB_1234x  CRIT_DB_9876!\n" ++
        "svc PANIC_OOM_512 and LEASE_EXP_a9z0\n";

    // Line 1: WARN_NET_99 is not at start of line, so first match is line 2 `WARN_NET_404` (pat 2)
    const m1 = set.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?u32, 2), m1.pattern_id);
    try std.testing.expectEqualStrings("WARN_NET_404", hay[m1.start..m1.end]);
    try std.testing.expectEqual(@as(?usize, m1.end), set.findEnd(hay, 0, .leftmost_first));

    const m1_e = set.find(hay, 0, .earliest) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?u32, 2), m1_e.pattern_id);
    try std.testing.expectEqual(m1.start, m1_e.start);
    try std.testing.expectEqualStrings("WARN_NET_40", hay[m1_e.start..m1_e.end]);
    try std.testing.expectEqual(@as(?usize, m1_e.end), set.findEnd(hay, 0, .earliest));
    try std.testing.expect(set.isMatch(hay));

    // Line 3: `xCRIT_DB_1234x` fails `\b`, `CRIT_DB_9876` matches pat 3
    const m2 = set.find(hay, m1.end, .leftmost_first) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?u32, 3), m2.pattern_id);
    try std.testing.expectEqualStrings("CRIT_DB_9876", hay[m2.start..m2.end]);
    try std.testing.expectEqual(@as(?usize, m2.end), set.findEnd(hay, m1.end, .earliest));

    // matches() returns sorted matching pattern IDs: 2, 3, 4, 9
    var ids: [16]u32 = undefined;
    const n_ids = set.matches(hay, &ids);
    try std.testing.expectEqual(@as(usize, 4), n_ids);
    try std.testing.expectEqualSlices(u32, &.{ 2, 3, 4, 9 }, ids[0..n_ids]);

    // findWatched & L2-chunked NUL prepass on 140 KiB high-decoy buffer
    const buf = try alloc.alloc(u8, 140 * 1024);
    defer alloc.free(buf);
    @memset(buf, ' ');
    var off: usize = 16;
    while (off + 32 < buf.len) : (off += 128) {
        @memcpy(buf[off..][0..12], "ERR_AUTH_xx ");
    }
    const target_pos: usize = 92 * 1024 + 10;
    const target_str = "SYNC_FAIL_503";
    @memcpy(buf[target_pos..][0..target_str.len], target_str);

    var nul0: ?usize = null;
    const mw = set.findWatched(buf, 0, &nul0) orelse return error.TestUnexpectedResult;
    try std.testing.expect(nul0 == null);
    try std.testing.expectEqual(@as(?u32, 8), mw.pattern_id);
    try std.testing.expectEqual(target_pos, mw.start);
    try std.testing.expectEqual(target_pos + target_str.len, mw.end);

    var nul_e: ?usize = null;
    try std.testing.expectEqual(@as(?usize, mw.end), set.findEndWatched(buf, 0, .earliest, &nul_e));
    try std.testing.expect(nul_e == null);

    // NUL right at m.end -> match succeeds with nul == null
    buf[target_pos + target_str.len] = 0;
    var nul_at_end: ?usize = null;
    const mw_end = set.findWatched(buf, 0, &nul_at_end) orelse return error.TestUnexpectedResult;
    try std.testing.expect(nul_at_end == null);
    try std.testing.expectEqual(mw, mw_end);
    buf[target_pos + target_str.len] = ' ';

    // NUL before match in chunked region -> null with exact nul offset
    const nul_before: usize = 70 * 1024 + 5;
    buf[nul_before] = 0;
    var nul_b: ?usize = null;
    try std.testing.expect(set.findWatched(buf, 0, &nul_b) == null);
    try std.testing.expectEqual(@as(?usize, nul_before), nul_b);
}

test "P0-1 RegexSet: 50 interior-literal set (FP2 single-hit & multi-hit lines, chunked NUL)" {
    const alloc = std.testing.allocator;

    var pat_bufs: [50][32]u8 = undefined;
    var pat_slices: [50][]const u8 = undefined;
    for (0..50) |i| {
        pat_slices[i] = try std.fmt.bufPrint(&pat_bufs[i], "[a-z]{{3,6}}_EVT_{d:0>2}_[0-9]{{3}}", .{i});
    }

    var set = try RegexSet.init(alloc, &pat_slices, .{});
    defer set.deinit();

    try std.testing.expectEqual(@as(usize, 50), set.len());
    try std.testing.expect(set.prefilter != null);
    try std.testing.expect(!set.all_prefix);
    try std.testing.expect(!set.all_exact);

    // Single-hit line + decoy line + multi-hit line
    const hay =
        "decoy 12_EVT_05_999 short\n" ++
        "svc alpha_EVT_27_404 done\n" ++
        "two hits: zzz_EVT_49_111 and beta_EVT_03_222 end\n";

    const m1 = set.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?u32, 27), m1.pattern_id);
    try std.testing.expectEqualStrings("alpha_EVT_27_404", hay[m1.start..m1.end]);
    try std.testing.expectEqual(@as(?usize, m1.end), set.findEnd(hay, 0, .earliest));

    // Multi-hit line: `zzz_EVT_49_111` starts & ends before `beta_EVT_03_222`
    const m2 = set.find(hay, m1.end, .leftmost_first) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(?u32, 49), m2.pattern_id);
    try std.testing.expectEqualStrings("zzz_EVT_49_111", hay[m2.start..m2.end]);
    try std.testing.expectEqual(@as(?usize, m2.end), set.findEnd(hay, m1.end, .earliest));

    // matches() must discover all 3 matched patterns: 3, 27, 49
    var ids: [64]u32 = undefined;
    const n_ids = set.matches(hay, &ids);
    try std.testing.expectEqual(@as(usize, 3), n_ids);
    try std.testing.expectEqualSlices(u32, &.{ 3, 27, 49 }, ids[0..n_ids]);

    // 140 KiB high-decoy buffer with a match straddling the 64 KiB chunk boundary
    const buf = try alloc.alloc(u8, 140 * 1024);
    defer alloc.free(buf);
    @memset(buf, ' ');
    var off: usize = 16;
    while (off + 40 < buf.len) : (off += 128) {
        @memcpy(buf[off..][0..16], "99_EVT_12_xxx\n  ");
    }
    const straddle: usize = 64 * 1024 - 4;
    const good = "node_EVT_38_808";
    @memcpy(buf[straddle..][0..good.len], good);

    var nul0: ?usize = null;
    const mw = set.findWatched(buf, 0, &nul0) orelse return error.TestUnexpectedResult;
    try std.testing.expect(nul0 == null);
    try std.testing.expectEqual(@as(?u32, 38), mw.pattern_id);
    try std.testing.expectEqual(straddle, mw.start);
    try std.testing.expectEqual(straddle + good.len, mw.end);

    // NUL inside match -> null with exact NUL offset
    const saved = buf[straddle + 6];
    buf[straddle + 6] = 0;
    var nul_in: ?usize = null;
    try std.testing.expect(set.findWatched(buf, 0, &nul_in) == null);
    try std.testing.expectEqual(@as(?usize, straddle + 6), nul_in);
    buf[straddle + 6] = saved;
}

test "P0-1 RegexSet: 20 zero-literal \\b patterns (Unicode & ASCII --no-unicode), SetUnanchoredDfa & findEnd parity" {
    const alloc = std.testing.allocator;
    const patterns = [_][]const u8{
        "\\b[a-z]{6,10}\\s+[0-9]{3,5}\\b",
        "\\b[A-Z]{3}-[0-9]{4}\\b",
        "\\b[0-9]{2}:[0-9]{2}:[0-9]{2}\\b",
        "\\b[a-f0-9]{8}-[a-f0-9]{4}\\b",
        "\\b[A-Z]{2}_[0-9]{3}\\b",
        "\\b[a-z]{4}=[0-9]{4}\\b",
        "\\b[0-9]{3}\\.[0-9]{3}\\b",
        "\\b[a-z]{5}/[0-9]{3}\\b",
        "\\b[A-Z]{4}#[0-9]{2}\\b",
        "\\b[a-z]{3}:[0-9]{5}\\b",
        "\\b[0-9]{4}ms\\b",
        "\\b[0-9]{4}kb\\b",
        "\\b[0-9]{4}mb\\b",
        "\\b[0-9]{4}gb\\b",
        "\\b[A-Z]{3}\\+[0-9]{2}\\b",
        "\\b[a-z]{4}@[0-9]{3}\\b",
        "\\b[0-9]{2}%[a-z]{3}\\b",
        "\\b[A-Z]{2}:[A-Z]{2}:[0-9]{2}\\b",
        "\\b[a-z]{3}_[a-z]{3}_[0-9]{2}\\b",
        "\\b[0-9]{3}-[a-z]{4}\\b",
    };

    // 1. Default Unicode word boundaries
    {
        var set_u = try RegexSet.init(alloc, &patterns, .{});
        defer set_u.deinit();

        try std.testing.expect(set_u.prefilter == null);
        try std.testing.expect(set_u.has_byte_classes);

        const hay = "你worker 1280  。worker 1280  code=9999  ABC-2026\n";
        const m = set_u.find(hay, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(?u32, 0), m.pattern_id);
        try std.testing.expectEqualStrings("worker 1280", hay[m.start..m.end]);
        try std.testing.expectEqual(@as(?usize, m.end), set_u.findEnd(hay, 0, .earliest));

        var nul: ?usize = null;
        const mw = set_u.findWatched(hay, 0, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul == null);
        try std.testing.expectEqual(m, mw);
        try std.testing.expectEqual(@as(?usize, m.end), set_u.findEndWatched(hay, 0, .earliest, &nul));

        var ids: [32]u32 = undefined;
        const n = set_u.matches(hay, &ids);
        try std.testing.expectEqual(@as(usize, 3), n);
        try std.testing.expectEqualSlices(u32, &.{ 0, 1, 5 }, ids[0..n]);

        // NUL before match
        const hay_nul = "prefix \x00 worker 1280\n";
        var nul2: ?usize = null;
        try std.testing.expect(set_u.findWatched(hay_nul, 0, &nul2) == null);
        try std.testing.expectEqual(@as(?usize, 7), nul2);
        var nul3: ?usize = null;
        try std.testing.expect(set_u.findEndWatched(hay_nul, 0, .earliest, &nul3) == null);
        try std.testing.expectEqual(@as(?usize, 7), nul3);
    }

    // 2. ASCII word boundaries (`--no-unicode` -> `unicode_word_boundary = false`)
    {
        var opts = inst_mod.RegexOptions{};
        if (@hasField(inst_mod.RegexOptions, "unicode_word_boundary")) {
            opts.unicode_word_boundary = false;
        }
        var set_a = try RegexSet.init(alloc, &patterns, opts);
        defer set_a.deinit();

        try std.testing.expect(set_a.prefilter == null);
        const hay_cjk = "你worker 1280\n";
        if (@hasField(inst_mod.RegexOptions, "unicode_word_boundary")) {
            const ma = set_a.find(hay_cjk, 0, .earliest) orelse return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings("worker 1280", hay_cjk[ma.start..ma.end]);
            try std.testing.expectEqual(@as(?usize, ma.end), set_a.findEnd(hay_cjk, 0, .earliest));
            var nul: ?usize = null;
            try std.testing.expectEqual(@as(?usize, ma.end), set_a.findEndWatched(hay_cjk, 0, .earliest, &nul));
            try std.testing.expect(nul == null);
        }
    }
}

test "P0-1 RegexSet: FP0 exact literals, smart-case & mixed-case soundness, and overlapping prefixes" {
    const alloc = std.testing.allocator;

    // 1. FP0 exact literals with duplicate & overlapping literals
    {
        var set = try RegexSet.init(alloc, &.{ "err", "error", "err", "warn" }, .{});
        defer set.deinit();
        try std.testing.expect(set.all_exact);
        try std.testing.expect(set.has_prefix_overlap);

        const hay = "ok error warn";
        const ml = set.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(?u32, 0), ml.pattern_id);
        try std.testing.expectEqualStrings("err", hay[ml.start..ml.end]);
        try std.testing.expectEqual(@as(?usize, ml.end), set.findEnd(hay, 0, .leftmost_first));

        var ids: [8]u32 = undefined;
        const n = set.matches(hay, &ids);
        try std.testing.expectEqual(@as(usize, 4), n);
        try std.testing.expectEqualSlices(u32, &.{ 0, 1, 2, 3 }, ids[0..n]);
    }

    // 2. Smart-case mixed set: lowercase pattern ignores case, uppercase pattern is strictly case-sensitive
    {
        var set = try RegexSet.init(alloc, &.{ "foo", "BAR", "baz_[0-9]+" }, .{ .case = .smart });
        defer set.deinit();
        try std.testing.expect(set.prefilter != null);
        try std.testing.expect(!set.all_exact); // mixed case must verify per-pattern case!

        try std.testing.expect(set.find("bar", 0, .leftmost_first) == null);
        const m_bar = set.find("bar BAR", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(?u32, 1), m_bar.pattern_id);
        try std.testing.expectEqualStrings("BAR", "bar BAR"[m_bar.start..m_bar.end]);

        const m_foo = set.find("xx FOO yy", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(?u32, 0), m_foo.pattern_id);
        try std.testing.expectEqualStrings("FOO", "xx FOO yy"[m_foo.start..m_foo.end]);

        const m_baz = set.find("BAZ_42", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(?u32, 2), m_baz.pattern_id);
        try std.testing.expectEqualStrings("BAZ_42", "BAZ_42"[m_baz.start..m_baz.end]);
    }

    // 3. Inline (?i) mixed with case-sensitive sibling
    {
        var set = try RegexSet.init(alloc, &.{ "(?i)alpha", "BETA" }, .{ .case = .sensitive });
        defer set.deinit();
        try std.testing.expect(set.prefilter != null);
        try std.testing.expect(!set.all_exact);

        try std.testing.expect(set.find("beta", 0, .leftmost_first) == null);
        const m_a = set.find("beta ALPHA", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(?u32, 0), m_a.pattern_id);
    }
}

test "P0-1 RegexSet: LazySetDfa bounded cache flush, graceful PikeVM bailout, and >=16 KiB Tier-B scan" {
    const alloc = std.testing.allocator;

    // Direct LazySetDfa unit test forcing flushes and bailout via tight max_states_override = 6
    {
        var set = try RegexSet.init(alloc, &.{
            "\\b[a-z]{6}\\b",
            "\\b[0-9]{6}\\b",
            "\\b[A-Z]{6}\\b",
        }, .{});
        defer set.deinit();

        const bc = dfa_mod.ByteClasses.compute(set.insts, set.unicode_ranges, set.multiline);
        var lazy = dfa_mod.LazySetDfa.init(alloc, set.insts, set.unicode_ranges, &bc, set.start_pc, set.multiline, 6, 2) orelse
            return error.TestUnexpectedResult;
        defer lazy.deinit();

        const feed = "abcde 12345 ABCDE fghij 67890 FGHIJ klmno 13579 KLMNO pqrst 24680 PQRST ";
        var s: u16 = lazy.startStateAt(feed, 0);
        var saw_bailout = false;
        for (feed) |b| {
            const ns = lazy.step(s, b);
            if (ns == dfa_mod.LazySetDfa.bailout_trans) {
                saw_bailout = true;
                break;
            }
            if (ns < dfa_mod.LazySetDfa.sentinel_min) {
                s = ns;
            } else {
                s = lazy.startStateForByte(b);
            }
        }
        try std.testing.expectEqual(@as(u32, 2), lazy.flushes);
        try std.testing.expect(saw_bailout);
        try std.testing.expect(lazy.bailed_out);
    }

    // End-to-end >= 16 KiB scan on a zero-literal set (verifies Tier A or Tier B + PikeVM parity)
    {
        var set = try RegexSet.init(alloc, &.{
            "\\b[a-z]{5,8}_[0-9]{4}\\b",
            "\\b[A-Z]{4}:[0-9]{3,5}\\b",
        }, .{});
        defer set.deinit();

        const buf = try alloc.alloc(u8, 24 * 1024);
        defer alloc.free(buf);
        @memset(buf, ' ');
        const hit_pos: usize = 20 * 1024 + 13;
        const target = "worker_9001";
        @memcpy(buf[hit_pos..][0..target.len], target);

        const m = set.find(buf, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(?u32, 0), m.pattern_id);
        try std.testing.expectEqual(hit_pos, m.start);
        try std.testing.expectEqual(hit_pos + target.len, m.end);
        try std.testing.expectEqual(@as(?usize, m.end), set.findEnd(buf, 0, .earliest));

        var nul: ?usize = null;
        try std.testing.expectEqual(@as(?usize, m.end), set.findEndWatched(buf, 0, .earliest, &nul));
        try std.testing.expect(nul == null);
    }
}

test "P0-3 contract: dfa.isExactOnAsciiAnyInsts allows .any and rejects .assert / utf8_negated" {
    const alloc = std.testing.allocator;

    var re_any = try Regex.init(alloc, "ERROR.{1,5}timeout", .{ .multiline = true, .dot_all = true });
    defer re_any.deinit();
    try std.testing.expect(!dfa_mod.isExactOnAsciiInsts(re_any.insts));
    try std.testing.expect(dfa_mod.isExactOnAsciiAnyInsts(re_any.insts));

    var re_wb = try Regex.init(alloc, "\\bERROR\\b", .{});
    defer re_wb.deinit();
    try std.testing.expect(!dfa_mod.isExactOnAsciiAnyInsts(re_wb.insts));

    var re_neg = try Regex.init(alloc, "[^a]+", .{});
    defer re_neg.deinit();
    try std.testing.expect(!dfa_mod.isExactOnAsciiAnyInsts(re_neg.insts));
}

test "Regex >300-inst literal-less Tier A SetUnanchoredDfa (Unicode & ASCII \\b, NULs, PikeVM parity)" {
    const alloc = std.testing.allocator;
    const pat =
        "\\b(?:" ++
        "[a-z]{6,10}_[0-9]{4,7}|" ++
        "[A-Z]{5,9}-[0-9]{4,7}|" ++
        "[0-9]{4,7}:[0-9]{4,7}|" ++
        "[a-z]{5,9}=[0-9]{4,7}|" ++
        "[A-Z]{4,8}#[0-9]{4,7}|" ++
        "[a-z]{5,9}/[0-9]{4,7}|" ++
        "[0-9]{4,7}\\.[0-9]{4,7}|" ++
        "[A-Z]{4,8}\\+[0-9]{4,7}|" ++
        "[a-z]{5,9}@[0-9]{4,7}|" ++
        "[0-9]{4,7}%[a-z]{4,7}|" ++
        "[A-Z]{4,8}_[A-Z]{4,8}|" ++
        "[a-z]{5,9}:[a-z]{5,9}" ++
        ")\\b";

    // Test both Unicode `\b` (default) and ASCII `\b` (`unicode_word_boundary = false`)
    for ([_]bool{ true, false }) |unicode_wb| {
        var re = try Regex.init(alloc, pat, .{ .unicode_word_boundary = unicode_wb });
        defer re.deinit();
        var re_ref = try Regex.init(alloc, pat, .{ .unicode_word_boundary = unicode_wb, .max_dfa_states = 0 });
        defer re_ref.deinit();

        try std.testing.expect(re.insts.len > 300);
        try std.testing.expect(re.prefilter == null);
        try std.testing.expect(re.alt_prefilter == null);
        try std.testing.expect(re.unanchored_dfa == null);
        try std.testing.expect(re.set_byte_classes != null);
        try std.testing.expect(re.set_unanchored_dfa != null);
        try std.testing.expect(re.set_unanchored_dfa.?.has_exact_match);
        try std.testing.expect(re_ref.unanchored_dfa == null);
        try std.testing.expect(re_ref.set_unanchored_dfa == null);
        try std.testing.expect(re_ref.set_byte_classes == null);

        const cases = [_][]const u8{
            "no matches on this line at all 12345 xyz\n",
            "xworker_12345x  worker_12345  ALPHA-98765\n",
            "你worker_12345  。worker_12345  code=9876\n",
            "leading 1234:5678",
            "boundary_at_eoi 2026.9999",
            "你alpha=12345\n",
        };

        for (cases) |hay| {
            for ([_]inst_mod.MatchMode{ .earliest, .leftmost_first }) |mode| {
                const got = re.find(hay, 0, mode);
                const exp = re_ref.find(hay, 0, mode);
                try std.testing.expectEqual(exp, got);

                const got_end = re.findEnd(hay, 0, mode);
                const exp_end = if (exp) |m| m.end else null;
                try std.testing.expectEqual(exp_end, got_end);
            }

            var nul_got: ?usize = null;
            var nul_exp: ?usize = null;
            const mw = re.findWatched(hay, 0, &nul_got);
            const mw_ref = re_ref.findWatched(hay, 0, &nul_exp);
            try std.testing.expectEqual(mw_ref, mw);
            try std.testing.expectEqual(nul_exp, nul_got);

            var nule_got: ?usize = null;
            var nule_exp: ?usize = null;
            const mew = re.findEndWatched(hay, 0, .earliest, &nule_got);
            const mew_ref = re_ref.findEndWatched(hay, 0, .earliest, &nule_exp);
            try std.testing.expectEqual(mew_ref, mew);
            try std.testing.expectEqual(nule_exp, nule_got);
        }

        // Verify exact Unicode vs ASCII `\b` semantics on CJK-adjacent token
        const cjk_hay = "你alpha=12345\n";
        if (unicode_wb) {
            try std.testing.expect(re.find(cjk_hay, 0, .earliest) == null);
            try std.testing.expect(re.findEnd(cjk_hay, 0, .earliest) == null);
        } else {
            const mc = re.find(cjk_hay, 0, .earliest) orelse return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings("alpha=12345", cjk_hay[mc.start..mc.end]);
            try std.testing.expectEqual(@as(?usize, mc.end), re.findEnd(cjk_hay, 0, .earliest));
        }

        // Large 40 KiB buffer crossing the 32 KiB periodic NUL-check boundary
        const buf = try alloc.alloc(u8, 40 * 1024);
        defer alloc.free(buf);
        @memset(buf, ' ');
        const hit_pos: usize = 36 * 1024 + 17;
        const token = "server_8080";
        @memcpy(buf[hit_pos..][0..token.len], token);

        // 1. Clean match past 32 KiB
        const m_clean = re.find(buf, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(re_ref.find(buf, 0, .earliest), @as(?inst_mod.Match, m_clean));
        try std.testing.expectEqual(@as(?usize, m_clean.end), re.findEnd(buf, 0, .earliest));
        var n_clean: ?usize = null;
        try std.testing.expectEqual(@as(?inst_mod.Match, m_clean), re.findWatched(buf, 0, &n_clean));
        try std.testing.expect(n_clean == null);
        var ne_clean: ?usize = null;
        try std.testing.expectEqual(@as(?usize, m_clean.end), re.findEndWatched(buf, 0, .earliest, &ne_clean));
        try std.testing.expect(ne_clean == null);

        // 2. NUL strictly after match.end -> match succeeds, nul == null
        buf[m_clean.end + 3] = 0;
        var n_after: ?usize = null;
        try std.testing.expectEqual(@as(?inst_mod.Match, m_clean), re.findWatched(buf, 0, &n_after));
        try std.testing.expect(n_after == null);
        var ne_after: ?usize = null;
        try std.testing.expectEqual(@as(?usize, m_clean.end), re.findEndWatched(buf, 0, .earliest, &ne_after));
        try std.testing.expect(ne_after == null);
        buf[m_clean.end + 3] = ' ';

        // 3. NUL right at match.end -> match succeeds, nul == null
        buf[m_clean.end] = 0;
        var n_at_end: ?usize = null;
        try std.testing.expectEqual(@as(?inst_mod.Match, m_clean), re.findWatched(buf, 0, &n_at_end));
        try std.testing.expect(n_at_end == null);
        var ne_at_end: ?usize = null;
        try std.testing.expectEqual(@as(?usize, m_clean.end), re.findEndWatched(buf, 0, .earliest, &ne_at_end));
        try std.testing.expect(ne_at_end == null);
        buf[m_clean.end] = ' ';

        // 4. NUL inside match -> null with exact NUL offset
        const nul_in_pos = hit_pos + 5;
        const saved_in = buf[nul_in_pos];
        buf[nul_in_pos] = 0;
        var n_in: ?usize = null;
        try std.testing.expect(re.findWatched(buf, 0, &n_in) == null);
        try std.testing.expectEqual(@as(?usize, nul_in_pos), n_in);
        var ne_in: ?usize = null;
        try std.testing.expect(re.findEndWatched(buf, 0, .earliest, &ne_in) == null);
        try std.testing.expectEqual(@as(?usize, nul_in_pos), ne_in);
        buf[nul_in_pos] = saved_in;

        // 5. NUL strictly before match -> null with exact NUL offset
        const nul_before_pos: usize = 33 * 1024 + 9;
        buf[nul_before_pos] = 0;
        var n_before: ?usize = null;
        try std.testing.expect(re.findWatched(buf, 0, &n_before) == null);
        try std.testing.expectEqual(@as(?usize, nul_before_pos), n_before);
        var ne_before: ?usize = null;
        try std.testing.expect(re.findEndWatched(buf, 0, .earliest, &ne_before) == null);
        try std.testing.expectEqual(@as(?usize, nul_before_pos), ne_before);
    }
}

test "Regex >300-inst literal-less Tier B LazySetDfa (>=16 KiB, flush/bailout, ASCII & Unicode \\b, NULs, PikeVM parity)" {
    const alloc = std.testing.allocator;
    // `[a-z][a-z0-9]{13}` creates >= 2^13 unanchored DFA states, exceeding Tier A's 4096-state cap,
    // while total NFA exceeds 300 instructions -> exercises stack-scoped Tier B LazySetDfa!
    const pat =
        "(?:" ++
        "[a-z][a-z0-9]{13}[0-9]{2}|" ++
        "[A-Z][A-Z0-9]{13}[0-9]{2}|" ++
        "[a-z]{5,12}_[0-9]{4,8}|" ++
        "[0-9]{4,8}:[0-9]{4,8}|" ++
        "[a-f0-9]{8,12}-[a-f0-9]{4,8}|" ++
        "[A-Z]{4,8}-[0-9]{4,8}|" ++
        "[a-z]{4,8}=[0-9]{4,8}|" ++
        "[0-9]{3,6}\\.[0-9]{3,6}|" ++
        "[a-z]{5,9}/[0-9]{3,6}|" ++
        "[A-Z]{4,8}#[0-9]{3,6}|" ++
        "[a-z]{4,8}@[0-9]{3,6}|" ++
        "[0-9]{3,6}%[a-z]{3,6}|" ++
        "[a-z]{6,10}_[a-z]{6,10}|" ++
        "[A-Z]{5,9}\\+[0-9]{3,6}" ++
        ")\\b";

    for ([_]bool{ true, false }) |unicode_wb| {
        var re = try Regex.init(alloc, pat, .{ .unicode_word_boundary = unicode_wb });
        defer re.deinit();
        var re_ref = try Regex.init(alloc, pat, .{ .unicode_word_boundary = unicode_wb, .max_dfa_states = 0 });
        defer re_ref.deinit();

        try std.testing.expect(re.insts.len > 300);
        try std.testing.expect(re.prefilter == null);
        try std.testing.expect(re.alt_prefilter == null);
        try std.testing.expect(re.unanchored_dfa == null);
        try std.testing.expect(re.set_unanchored_dfa == null);
        try std.testing.expect(re.set_byte_classes != null);

        // 1. >= 16 KiB buffer (40 KiB) exercising LazySetDfa exact & verify paths + 32 KiB NUL chunking
        const buf = try alloc.alloc(u8, 40 * 1024);
        defer alloc.free(buf);
        @memset(buf, ' ');

        // Place a CJK-followed false-boundary candidate before the real match to exercise Unicode vs ASCII `\b`
        const cjk_pos: usize = 35 * 1024;
        const cjk_tok = "code=1234你";
        @memcpy(buf[cjk_pos..][0..cjk_tok.len], cjk_tok);

        const hit_pos: usize = 37 * 1024 + 5;
        const real_tok = "worker_9001";
        @memcpy(buf[hit_pos..][0..real_tok.len], real_tok);

        for ([_]inst_mod.MatchMode{ .earliest, .leftmost_first }) |mode| {
            const got = re.find(buf, 0, mode);
            const exp = re_ref.find(buf, 0, mode);
            try std.testing.expectEqual(exp, got);
            try std.testing.expectEqual(if (exp) |m| m.end else null, re.findEnd(buf, 0, mode));
        }

        const exp_e = re_ref.find(buf, 0, .earliest) orelse return error.TestUnexpectedResult;
        if (unicode_wb) {
            try std.testing.expectEqual(hit_pos, exp_e.start);
        } else {
            try std.testing.expectEqual(cjk_pos, exp_e.start);
        }

        // Clean findWatched & findEndWatched
        var n0: ?usize = null;
        try std.testing.expectEqual(@as(?inst_mod.Match, exp_e), re.findWatched(buf, 0, &n0));
        try std.testing.expect(n0 == null);
        var ne0: ?usize = null;
        try std.testing.expectEqual(@as(?usize, exp_e.end), re.findEndWatched(buf, 0, .earliest, &ne0));
        try std.testing.expect(ne0 == null);

        // NUL after match
        buf[exp_e.end + 4] = 0;
        var n_after: ?usize = null;
        try std.testing.expectEqual(@as(?inst_mod.Match, exp_e), re.findWatched(buf, 0, &n_after));
        try std.testing.expect(n_after == null);
        var ne_after: ?usize = null;
        try std.testing.expectEqual(@as(?usize, exp_e.end), re.findEndWatched(buf, 0, .earliest, &ne_after));
        try std.testing.expect(ne_after == null);
        buf[exp_e.end + 4] = ' ';

        // NUL right at match.end -> succeeds with nul == null
        const saved_at_end = buf[exp_e.end];
        buf[exp_e.end] = 0;
        var n_at_end: ?usize = null;
        var n_at_end_ref: ?usize = null;
        try std.testing.expectEqual(re_ref.findWatched(buf, 0, &n_at_end_ref), re.findWatched(buf, 0, &n_at_end));
        try std.testing.expectEqual(n_at_end_ref, n_at_end);
        var ne_at_end: ?usize = null;
        try std.testing.expectEqual(@as(?usize, exp_e.end), re.findEndWatched(buf, 0, .earliest, &ne_at_end));
        try std.testing.expect(ne_at_end == null);
        buf[exp_e.end] = saved_at_end;

        // NUL inside match -> null with exact NUL offset
        const nul_in = exp_e.start + 3;
        const saved_in = buf[nul_in];
        buf[nul_in] = 0;
        var n_in: ?usize = null;
        try std.testing.expect(re.findWatched(buf, 0, &n_in) == null);
        try std.testing.expectEqual(@as(?usize, nul_in), n_in);
        var ne_in: ?usize = null;
        try std.testing.expect(re.findEndWatched(buf, 0, .earliest, &ne_in) == null);
        try std.testing.expectEqual(@as(?usize, nul_in), ne_in);
        buf[nul_in] = saved_in;

        // NUL strictly before match -> null with exact NUL offset
        const nul_before: usize = 33 * 1024 + 11;
        buf[nul_before] = 0;
        var n_before: ?usize = null;
        try std.testing.expect(re.findWatched(buf, 0, &n_before) == null);
        try std.testing.expectEqual(@as(?usize, nul_before), n_before);
        var ne_before: ?usize = null;
        try std.testing.expect(re.findEndWatched(buf, 0, .earliest, &ne_before) == null);
        try std.testing.expectEqual(@as(?usize, nul_before), ne_before);
        buf[nul_before] = ' ';

        // 2. EOI match at the very end of a >= 16 KiB buffer (tests `lazy.eoiKind`)
        const eoi_buf = try alloc.alloc(u8, 20 * 1024);
        defer alloc.free(eoi_buf);
        @memset(eoi_buf, ' ');
        const eoi_tok = "1234.5678";
        @memcpy(eoi_buf[eoi_buf.len - eoi_tok.len ..], eoi_tok);
        const exp_eoi = re_ref.find(eoi_buf, 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(?inst_mod.Match, exp_eoi), re.find(eoi_buf, 0, .earliest));
        try std.testing.expectEqual(@as(?usize, exp_eoi.end), re.findEnd(eoi_buf, 0, .earliest));
        var n_eoi: ?usize = null;
        try std.testing.expectEqual(@as(?usize, exp_eoi.end), re.findEndWatched(eoi_buf, 0, .earliest, &n_eoi));
        try std.testing.expect(n_eoi == null);

        // 3. Thrashing buffer forcing LazySetDfa flush limit -> graceful PikeVM bailout with NUL checks
        const thrash = try alloc.alloc(u8, 24 * 1024);
        defer alloc.free(thrash);
        var prng = std.Random.DefaultPrng.init(0x5eed1234);
        const rnd = prng.random();
        for (thrash) |*b| {
            // Mix of lowercase letters & digits without spaces/boundaries to explode LazySetDfa states
            const v = rnd.uintLessThan(u8, 36);
            b.* = if (v < 26) 'a' + v else '0' + (v - 26);
        }
        // Break lines periodically so PikeVM stays fast and avoid accidental matches before target
        var li: usize = 64;
        while (li < thrash.len) : (li += 64) {
            thrash[li] = '\n';
            // Ensure no 16-char match on decoy lines by breaking every 10 chars with ';'
            if (li >= 54) thrash[li - 54] = ';';
            if (li >= 40) thrash[li - 40] = ';';
            if (li >= 26) thrash[li - 26] = ';';
            if (li >= 12) thrash[li - 12] = ';';
        }
        const t_pos: usize = 22 * 1024 + 4;
        const t_tok = " alpha=9876 ";
        @memcpy(thrash[t_pos..][0..t_tok.len], t_tok);

        const exp_t = re_ref.find(thrash, 0, .earliest);
        try std.testing.expectEqual(exp_t, re.find(thrash, 0, .earliest));
        try std.testing.expectEqual(if (exp_t) |m| m.end else null, re.findEnd(thrash, 0, .earliest));
        var nt: ?usize = null;
        var nt_ref: ?usize = null;
        try std.testing.expectEqual(re_ref.findWatched(thrash, 0, &nt_ref), re.findWatched(thrash, 0, &nt));
        try std.testing.expectEqual(nt_ref, nt);
        var net: ?usize = null;
        var net_ref: ?usize = null;
        try std.testing.expectEqual(re_ref.findEndWatched(thrash, 0, .earliest, &net_ref), re.findEndWatched(thrash, 0, .earliest, &net));
        try std.testing.expectEqual(net_ref, net);

        // NUL before match in thrashing buffer -> null with exact NUL offset
        const thrash_nul: usize = 18 * 1024 + 7;
        thrash[thrash_nul] = 0;
        var nt2: ?usize = null;
        try std.testing.expect(re.findWatched(thrash, 0, &nt2) == null);
        try std.testing.expectEqual(@as(?usize, thrash_nul), nt2);
        var net2: ?usize = null;
        try std.testing.expect(re.findEndWatched(thrash, 0, .earliest, &net2) == null);
        try std.testing.expectEqual(@as(?usize, thrash_nul), net2);
    }
}

test "UTF-8 byte-class exact UnanchoredDfa for Cyrillic, CJK, and mixed Unicode char classes" {
    const alloc = std.testing.allocator;

    // 1. U05 pattern: [А-Яа-я]{6,10} compiles to exact UTF-8 byte DFA with byte2 StartSkip {0xD0, 0xD1}
    {
        var re = try Regex.init(alloc, "[А-Яа-я]{6,10}", .{});
        defer re.deinit();
        var re_ref = try Regex.init(alloc, "[А-Яа-я]{6,10}", .{ .max_dfa_states = 0 });
        defer re_ref.deinit();

        try std.testing.expect(re.unanchored_dfa != null);
        const udfa = re.unanchored_dfa.?;
        try std.testing.expect(udfa.has_exact_match);
        try std.testing.expect(udfa.use_u8);
        try std.testing.expectEqual(dfa_mod.StartSkip{ .byte2 = .{ 0xD0, 0xD1 } }, udfa.start_skip);

        const sample =
            "2026-05-01 INFO service=search msg=系统运行正常 café naïve αβγδ\n" ++
            "2026-05-01 WARN service=auth msg=Кириллица тест performancebenchmarking\n" ++
            "2026-05-01 ERROR service=db msg=错误代码 E500 Σίγμα σίγμα localization\n" ++
            "2026-05-01 INFO service=cache msg=性能基准测试 кириллица caféx café\n";

        var pos: usize = 0;
        var count: usize = 0;
        while (pos < sample.len) {
            const m = re.find(sample, pos, .leftmost_first);
            const m_ref = re_ref.find(sample, pos, .leftmost_first);
            try std.testing.expectEqual(m_ref, m);
            const me = re.find(sample, pos, .earliest);
            const me_ref = re_ref.find(sample, pos, .earliest);
            try std.testing.expectEqual(me_ref, me);
            const fend = re.findEnd(sample, pos, .earliest);
            if (me_ref) |x| {
                // findEnd stops at the earliest accepting byte (after 6 Cyrillic chars = 12 bytes)
                try std.testing.expectEqual(@as(?usize, x.start + 12), fend);
            } else {
                try std.testing.expectEqual(@as(?usize, null), fend);
            }
            if (m) |hit| {
                count += 1;
                pos = hit.end;
            } else break;
        }
        try std.testing.expectEqual(@as(usize, 2), count);

        // Invalid UTF-8 sequences (overlong, bare continuation, surrogates, out-of-range D0 80 / D1 90) MUST NOT match
        const bad = "\xD0\x80\xD0\x81\xD0\x82\xD0\x83\xD0\x84\xD0\x85\xD1\x90\xD1\x91\xD1\x92\xD1\x93\xD1\x94\xD1\x95\xFF\xFE\x80\x80\x80\x80\x80\x80";
        try std.testing.expect(re.find(bad, 0, .earliest) == null);
        try std.testing.expect(re.findEnd(bad, 0, .earliest) == null);

        // NUL watching before and after match
        var nbuf: [200]u8 = @splat(' ');
        const word = "Кириллица";
        @memcpy(nbuf[120..][0..word.len], word);
        nbuf[50] = 0;
        var nul: ?usize = null;
        try std.testing.expect(re.findWatched(&nbuf, 0, &nul) == null);
        try std.testing.expectEqual(@as(?usize, 50), nul);
        nul = null;
        try std.testing.expect(re.findEndWatched(&nbuf, 0, .earliest, &nul) == null);
        try std.testing.expectEqual(@as(?usize, 50), nul);

        nbuf[50] = ' ';
        nbuf[150] = 0;
        nul = null;
        const mw = re.findWatched(&nbuf, 0, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul == null);
        try std.testing.expectEqual(@as(usize, 120), mw.start);
        nul = null;
        const ew = re.findEndWatched(&nbuf, 0, .earliest, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expect(nul == null);
        try std.testing.expectEqual(@as(usize, 120 + 12), ew);
    }

    // 2. Case-insensitive Cyrillic class (?i)[а-я]{6,10} and 3-byte CJK [一-龥]{3,5}
    {
        var re_ci = try Regex.init(alloc, "(?i)[а-я]{6,10}", .{});
        defer re_ci.deinit();
        try std.testing.expect(re_ci.unanchored_dfa != null);
        try std.testing.expect(re_ci.unanchored_dfa.?.has_exact_match);
        const m_ci = re_ci.find("abc Кириллица xyz", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("Кириллица", "abc Кириллица xyz"[m_ci.start..m_ci.end]);

        var re_cjk = try Regex.init(alloc, "[一-龥]{3,5}", .{});
        defer re_cjk.deinit();
        try std.testing.expect(re_cjk.unanchored_dfa != null);
        try std.testing.expect(re_cjk.unanchored_dfa.?.has_exact_match);
        const hay_cjk = "prefix 系统运行正常 suffix";
        const m_cjk = re_cjk.find(hay_cjk, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("系统运行正", hay_cjk[m_cjk.start..m_cjk.end]);
    }
}

test "AltSmallPrefilter 4-way no-LCP alternation parity, uniform chain, case-insensitive, and NUL watch" {
    const alloc = std.testing.allocator;
    const prefilter_mod = @import("prefilter.zig");

    // 1. X02 pattern: (alpha[0-9]{4}|bravo[0-9]{4}|charlie[0-9]{4}|delta[0-9]{4})
    {
        const pat = "(alpha[0-9]{4}|bravo[0-9]{4}|charlie[0-9]{4}|delta[0-9]{4})";
        var re = try Regex.init(alloc, pat, .{ .unicode_classes = false, .unicode_word_boundary = false, .unicode_case = false });
        defer re.deinit();
        var re_ref = try Regex.init(alloc, pat, .{ .unicode_classes = false, .unicode_word_boundary = false, .unicode_case = false, .max_dfa_states = 0 });
        defer re_ref.deinit();

        if (comptime prefilter_mod.has_alt_small_simd) {
            try std.testing.expect(re.alt_small_prefilter != null);
            const asp = re.alt_small_prefilter.?;
            try std.testing.expect(asp.all_range16);
            try std.testing.expect(asp.has_uniform_chains);
        }

        const sample =
            "the quick brown fox jumps over the lazy dog near silent riverbanks today\n" ++
            "systematic optimization yields remarkable performance across modern silicon\n" ++
            "alpha123x bravo99 charlie000 delta12 benchmark avoids modern\n" ++
            "prefix alpha1234 connects to bravo5678 while charlie9012 monitors delta3456\n" ++
            "tail delta9999";

        var pos: usize = 0;
        var hits: usize = 0;
        while (pos < sample.len) {
            const m = re.find(sample, pos, .leftmost_first);
            const m_ref = re_ref.find(sample, pos, .leftmost_first);
            try std.testing.expectEqual(m_ref, m);
            const fend = re.findEnd(sample, pos, .earliest);
            const m_e = re_ref.find(sample, pos, .earliest);
            try std.testing.expectEqual(if (m_e) |x| x.end else null, fend);
            if (m) |hit| {
                hits += 1;
                pos = hit.end;
            } else break;
        }
        try std.testing.expectEqual(@as(usize, 5), hits);

        // Test every offset across 16B probe, 64B loop, 16B remainder, scalar tail, and NUL watching
        const targets = [_][]const u8{ "alpha1234", "bravo5678", "charlie9012", "delta3456" };
        const offsets = [_]usize{ 0, 1, 13, 15, 16, 17, 63, 64, 79, 80, 130, 185 };
        for (targets, 0..) |tok, t_idx| {
            for (offsets) |off| {
                var buf: [210]u8 = @splat(' ');
                // Sprinkle false-positive decoys before `off`
                if (off > 30) {
                    const decoy = "modern benchmark avoids alpha12 ";
                    @memcpy(buf[0..decoy.len], decoy);
                }
                @memcpy(buf[off..][0..tok.len], tok);

                const m = re.find(&buf, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
                try std.testing.expectEqual(off, m.start);
                try std.testing.expectEqual(off + tok.len, m.end);
                try std.testing.expectEqual(@as(?usize, off + tok.len), re.findEnd(&buf, 0, .earliest));

                var nul: ?usize = null;
                const mw = re.findWatched(&buf, 0, &nul) orelse return error.TestUnexpectedResult;
                try std.testing.expect(nul == null);
                try std.testing.expectEqual(off, mw.start);
                try std.testing.expectEqual(off + tok.len, mw.end);

                // NUL after match
                if (off + tok.len + 2 < buf.len) {
                    buf[off + tok.len + 2] = 0;
                    nul = null;
                    const mw2 = re.findWatched(&buf, 0, &nul) orelse return error.TestUnexpectedResult;
                    try std.testing.expect(nul == null);
                    try std.testing.expectEqual(off, mw2.start);
                    buf[off + tok.len + 2] = ' ';
                }

                // NUL before match
                if (off > 0 and t_idx == 0) {
                    const zpos = off - 1;
                    buf[zpos] = 0;
                    nul = null;
                    try std.testing.expect(re.findWatched(&buf, 0, &nul) == null);
                    try std.testing.expectEqual(@as(?usize, zpos), nul);
                    nul = null;
                    try std.testing.expect(re.findEndWatched(&buf, 0, .earliest, &nul) == null);
                    try std.testing.expectEqual(@as(?usize, zpos), nul);
                }
            }
        }
    }

    // 2. General nibble path (!all_range16) & case-insensitive alternation
    {
        const pat = "(FATAL \\[auth\\]|PANIC \\[kernel\\]|DEADLOCK \\[tx\\]|req=04203afdc6de)";
        var re = try Regex.init(alloc, pat, .{ .unicode_classes = false, .unicode_word_boundary = false, .unicode_case = false });
        defer re.deinit();
        var buf: [200]u8 = @splat('.');
        @memcpy(buf[140..][0.."DEADLOCK [tx]".len], "DEADLOCK [tx]");
        const m = re.find(&buf, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("DEADLOCK [tx]", buf[m.start..m.end]);

        var re_ci = try Regex.init(alloc, "(?i)(alpha[0-9]{4}|bravo[0-9]{4}|charlie[0-9]{4}|delta[0-9]{4})", .{ .unicode_case = false });
        defer re_ci.deinit();
        var buf_ci: [200]u8 = @splat(' ');
        @memcpy(buf_ci[133..][0.."ChArLiE9012".len], "ChArLiE9012");
        const m_ci = re_ci.find(&buf_ci, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualStrings("ChArLiE9012", buf_ci[m_ci.start..m_ci.end]);
    }
}

test "AltSmallPrefilter edge bytes 0x00/0x7F/0x80/0xFF in range16 and nibble modes plus pshufb saturation math" {
    const prefilter_mod = @import("prefilter.zig");

    // Exhaustively verify x86_64 pshufb/vpshufb range16 saturation mapping:
    // `(b -% base) +| 0x70` must have bit 7 clear with low nibble == (b -% base) iff (b -% base) < 16,
    // and bit 7 set (zeroing the lane) for all 16..255, including edge bases 0x00, 0x70, 0x80, 0xF0, 0xFF.
    const edge_ranges = [_]struct { lo: u8, hi: u8 }{
        .{ .lo = 0x00, .hi = 0x00 },
        .{ .lo = 0x00, .hi = 0x0F },
        .{ .lo = 0x70, .hi = 0x7F },
        .{ .lo = 0x7F, .hi = 0x7F },
        .{ .lo = 0x80, .hi = 0x80 },
        .{ .lo = 0x80, .hi = 0x8F },
        .{ .lo = 0xF0, .hi = 0xFF },
        .{ .lo = 0xFF, .hi = 0xFF },
    };
    for (edge_ranges) |er| {
        var lut: [16]u8 = @splat(0);
        lut[0] |= 0x01;
        lut[er.hi - er.lo] |= 0x02;
        for (0..256) |bi| {
            const b: u8 = @intCast(bi);
            const diff: u8 = b -% er.lo;
            const sat: u8 = diff +| 0x70;
            const pshufb_out: u8 = if ((sat & 0x80) != 0) 0 else lut[sat & 0x0F];
            const tbl_out: u8 = if (diff < 16) lut[diff] else 0;
            try std.testing.expectEqual(tbl_out, pshufb_out);
            const expected: u8 = (if (b == er.lo) @as(u8, 0x01) else 0) | (if (b == er.hi) @as(u8, 0x02) else 0);
            try std.testing.expectEqual(expected, pshufb_out);
        }
    }

    if (comptime !prefilter_mod.has_alt_small_simd) return;

    const ExactVerifier = struct {
        pub inline fn verify(_: @This(), _: []const u8, _: usize, pat_end: usize, _: usize) ?usize {
            return pat_end;
        }
    };

    const Case = struct {
        pats: []const []const u8,
        expect_range16: bool,
        fill: u8,
        decoy: []const u8,
        watch_nul: bool,
    };
    const cases = [_]Case{
        // all_range16 across 0x00..0x0F
        .{
            .pats = &.{ "\x00\x01\x02\x0f", "\x0f\x0e\x0d\x00" },
            .expect_range16 = true,
            .fill = 0x10,
            .decoy = "\x00\x01\x7f\x80\xff\x0f\x0e",
            .watch_nul = false,
        },
        // all_range16 across 0x70..0x7F
        .{
            .pats = &.{ "\x70\x71\x7f\x72", "\x7f\x7e\x70\x73" },
            .expect_range16 = true,
            .fill = 0x6F,
            .decoy = "\x6f\x70\x71\x80\xff\x7f\x7e",
            .watch_nul = true,
        },
        // all_range16 across 0x80..0x8F
        .{
            .pats = &.{ "\x80\x81\x8f\x82", "\x8f\x8e\x80\x83" },
            .expect_range16 = true,
            .fill = 0x7F,
            .decoy = "\x7f\x80\x81\x90\xff\x8f\x8e",
            .watch_nul = true,
        },
        // all_range16 across 0xF0..0xFF
        .{
            .pats = &.{ "\xf0\xf1\xff\xf2", "\xff\xfe\xf0\xf3" },
            .expect_range16 = true,
            .fill = 0xEF,
            .decoy = "\xef\xf0\xf1\x7f\x80\xff\xfe",
            .watch_nul = true,
        },
        // Nibble mode (!all_range16) mixing 0x00, 0x7F, 0x80, 0xFF
        .{
            .pats = &.{ "\x00\x7f\x80\xff", "\xff\x80\x7f\x00", "\x7f\x00\xff\x80", "\x80\xff\x00\x7f" },
            .expect_range16 = false,
            .fill = 0x55,
            .decoy = "\x00\x7f\x81\xff\x80\x7e\x7f\x00",
            .watch_nul = false,
        },
        // Nibble mode (!all_range16) with watch_nul enabled (non-NUL edge bytes 0x01, 0x7F, 0x80, 0xFF)
        .{
            .pats = &.{ "\x01\x7f\x80\xff", "\xff\x80\x7f\x01", "\x7f\x01\xff\x80", "\x80\xff\x01\x7f" },
            .expect_range16 = false,
            .fill = 0x55,
            .decoy = "\x01\x7f\x81\xff\x80\x7e\x7f\x01",
            .watch_nul = true,
        },
    };

    const offsets = [_]usize{ 0, 1, 14, 15, 16, 17, 31, 32, 33, 63, 64, 79, 80, 127, 128, 159, 160, 196, 210 };
    for (cases) |c| {
        const asp = prefilter_mod.AltSmallPrefilter.tryInit(c.pats, false) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(c.expect_range16, asp.all_range16);

        for (c.pats) |pat| {
            for (offsets) |off| {
                var buf: [220]u8 = @splat(c.fill);
                if (off > c.decoy.len + 2) {
                    @memcpy(buf[1..][0..c.decoy.len], c.decoy);
                }
                @memcpy(buf[off..][0..pat.len], pat);

                inline for (.{ .leftmost_first, .earliest }) |mode| {
                    var nul: ?usize = null;
                    const hit = asp.findVerified(&buf, 0, mode, false, &nul, ExactVerifier{}) orelse return error.TestUnexpectedResult;
                    try std.testing.expectEqual(off, hit.start);
                    try std.testing.expectEqual(off + pat.len, hit.end);

                    if (c.watch_nul) {
                        nul = null;
                        const hit_w = asp.findVerified(&buf, 0, mode, true, &nul, ExactVerifier{}) orelse return error.TestUnexpectedResult;
                        try std.testing.expect(nul == null);
                        try std.testing.expectEqual(off, hit_w.start);
                        try std.testing.expectEqual(off + pat.len, hit_w.end);

                        // NUL strictly before match must abort and report exact zpos
                        if (off > 0) {
                            buf[off - 1] = 0;
                            nul = null;
                            try std.testing.expect(asp.findVerified(&buf, 0, mode, true, &nul, ExactVerifier{}) == null);
                            try std.testing.expectEqual(@as(?usize, off - 1), nul);
                            buf[off - 1] = c.fill;
                        }
                        // NUL after match must still return the match
                        if (off + pat.len + 1 < buf.len) {
                            buf[off + pat.len + 1] = 0;
                            nul = null;
                            const hit_after = asp.findVerified(&buf, 0, mode, true, &nul, ExactVerifier{}) orelse return error.TestUnexpectedResult;
                            try std.testing.expect(nul == null);
                            try std.testing.expectEqual(off, hit_after.start);
                            buf[off + pat.len + 1] = c.fill;
                        }
                    }
                }
            }
        }
    }
}

test "UnanchoredDfa skipStartVec 4x unroll boundaries for range1, range2, range3" {
    const UnanchoredDfa = dfa_mod.UnanchoredDfa;
    const ByteRange = dfa_mod.ByteRange;
    const StartSkip = dfa_mod.StartSkip;

    const r1 = StartSkip{ .range1 = .{ .lo = '0', .span = '9' - '0' } };
    const r2 = StartSkip{ .range2 = .{
        .{ .lo = 'A', .span = 'F' - 'A' },
        .{ .lo = 0x80, .span = 0x8F - 0x80 },
    } };
    const r3 = StartSkip{ .range3 = .{
        .{ .lo = 0x00, .span = 0x03 },
        .{ .lo = 0x7E, .span = 0x01 },
        .{ .lo = 0xFC, .span = 0x03 },
    } };

    const v1 = UnanchoredDfa.initSkipVecs(.range1, r1);
    const v2 = UnanchoredDfa.initSkipVecs(.range2, r2);
    const v3 = UnanchoredDfa.initSkipVecs(.range3, r3);

    const matchByte = struct {
        fn r1Match(b: u8) bool {
            return (b -% '0') <= ('9' - '0');
        }
        fn r2Match(b: u8) bool {
            return (b -% 'A') <= ('F' - 'A') or (b -% 0x80) <= (0x8F - 0x80);
        }
        fn r3Match(b: u8) bool {
            return b <= 0x03 or (b -% 0x7E) <= 0x01 or (b -% 0xFC) <= 0x03;
        }
    };

    // Lengths spanning scalar tail, 1-vec, 4x unroll (64B / 128B), and 4x + remainder + tail.
    const lengths = [_]usize{ 0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 83, 127, 128, 129, 147, 195 };
    const froms = [_]usize{ 0, 1, 7, 15, 16, 31, 32, 63, 64 };

    var buf: [200]u8 = undefined;
    for (lengths) |len| {
        @memset(buf[0..len], '.');
        // No-hit case across all 3 tags
        try std.testing.expectEqual(@as(?usize, null), UnanchoredDfa.skipStartVec(.range1, v1, buf[0..len], 0, len));
        try std.testing.expectEqual(@as(?usize, null), UnanchoredDfa.skipStartVec(.range2, v2, buf[0..len], 0, len));
        try std.testing.expectEqual(@as(?usize, null), UnanchoredDfa.skipStartVec(.range3, v3, buf[0..len], 0, len));

        // Exhaustive single-hit position sweep for this length
        for (0..len) |pos| {
            // range1
            buf[pos] = '5';
            try std.testing.expectEqual(@as(?usize, pos), UnanchoredDfa.skipStartVec(.range1, v1, buf[0..len], 0, len));
            // Also verify two hits in the same vector always return the first
            if (pos + 1 < len) {
                buf[pos + 1] = '9';
                try std.testing.expectEqual(@as(?usize, pos), UnanchoredDfa.skipStartVec(.range1, v1, buf[0..len], 0, len));
                buf[pos + 1] = '.';
            }
            buf[pos] = '.';

            // range2 (alternate between first and second range)
            buf[pos] = if ((pos & 1) == 0) 'F' else 0x8F;
            try std.testing.expectEqual(@as(?usize, pos), UnanchoredDfa.skipStartVec(.range2, v2, buf[0..len], 0, len));
            buf[pos] = '.';

            // range3 (cycle through 0x00, 0x7F, 0xFF edge bytes)
            buf[pos] = switch (pos % 3) {
                0 => 0x00,
                1 => 0x7F,
                else => 0xFF,
            };
            try std.testing.expectEqual(@as(?usize, pos), UnanchoredDfa.skipStartVec(.range3, v3, buf[0..len], 0, len));
            buf[pos] = '.';
        }
    }

    // Check non-zero `from` and `limit < haystack.len` parity against scalar oracle
    @memset(&buf, '.');
    buf[10] = '0';
    buf[70] = '9';
    buf[140] = 'C';
    buf[141] = 0x80;
    buf[180] = 0xFF;
    buf[190] = 0x00;

    const limits = [_]usize{ 0, 10, 11, 64, 70, 71, 128, 140, 141, 180, 181, 200 };
    for (limits) |lim| {
        for (froms) |from| {
            if (from > lim) continue;
            var exp1: ?usize = null;
            var exp2: ?usize = null;
            var exp3: ?usize = null;
            for (from..lim) |idx| {
                if (exp1 == null and matchByte.r1Match(buf[idx])) exp1 = idx;
                if (exp2 == null and matchByte.r2Match(buf[idx])) exp2 = idx;
                if (exp3 == null and matchByte.r3Match(buf[idx])) exp3 = idx;
            }
            try std.testing.expectEqual(exp1, UnanchoredDfa.skipStartVec(.range1, v1, &buf, from, lim));
            try std.testing.expectEqual(exp2, UnanchoredDfa.skipStartVec(.range2, v2, &buf, from, lim));
            try std.testing.expectEqual(exp3, UnanchoredDfa.skipStartVec(.range3, v3, &buf, from, lim));
        }
    }

    // End-to-end Regex parity on UnanchoredDfa with range1/range2/range3 start skips
    const alloc = std.testing.allocator;
    const patterns = [_][]const u8{ "[0-9]{4}", "[A-F0-9]{4}", "[A-Za-z0-9]{4}" };
    var hay: [210]u8 = @splat(' ');
    @memcpy(hay[155..][0..4], "9A0F");
    for (patterns) |pat| {
        var re = try Regex.init(alloc, pat, .{ .unicode_classes = false });
        defer re.deinit();
        var re_ref = try Regex.init(alloc, pat, .{ .unicode_classes = false, .max_dfa_states = 0 });
        defer re_ref.deinit();
        try std.testing.expectEqual(re_ref.find(&hay, 0, .leftmost_first), re.find(&hay, 0, .leftmost_first));
        try std.testing.expectEqual(re_ref.findEnd(&hay, 0, .earliest), re.findEnd(&hay, 0, .earliest));
    }
    _ = ByteRange;
}

test "ByteContextPrefilter SIMD nibbleMask parity across 4x unroll, remainder, tail, and NUL watch" {
    const ByteContextPrefilter = vm.ByteContextPrefilter;

    const scalarOracle = struct {
        fn find(pf: ByteContextPrefilter, haystack: []const u8, pos: usize, min_lit_pos: usize, watch_nul: bool, nul_out: *?usize) ?usize {
            var start_i = @max(pos, min_lit_pos);
            if (pf.has_prev and start_i < 1) start_i = 1;
            const end_excl = if (pf.has_next) haystack.len -| 1 else haystack.len;
            if (watch_nul and start_i > pos) {
                const pre_lim = @min(start_i, haystack.len);
                var j = pos;
                while (j < pre_lim) : (j += 1) {
                    if (haystack[j] == 0) {
                        nul_out.* = j;
                        return null;
                    }
                }
            }
            var i = start_i;
            while (i < end_excl) : (i += 1) {
                const b = haystack[i];
                if (watch_nul and b == 0) {
                    nul_out.* = i;
                    return null;
                }
                if (b == pf.lit and
                    (!pf.has_prev or (haystack[i - 1] -% pf.prev_lo) <= pf.prev_span) and
                    (!pf.has_next or (haystack[i + 1] -% pf.next_lo) <= pf.next_span))
                {
                    return i;
                }
            }
            if (watch_nul) {
                var j = @max(start_i, end_excl);
                while (j < haystack.len) : (j += 1) {
                    if (haystack[j] == 0) {
                        nul_out.* = j;
                        return null;
                    }
                }
            }
            return null;
        }
    };

    const filters = [_]ByteContextPrefilter{
        // Both prev and next ranges (like \p{Han}+_[0-9])
        .{ .lit = '_', .has_prev = true, .prev_lo = 0x80, .prev_span = 0x3F, .has_next = true, .next_lo = '0', .next_span = 9 },
        // Prev only
        .{ .lit = '=', .has_prev = true, .prev_lo = 'a', .prev_span = 25, .has_next = false, .next_lo = 0, .next_span = 0 },
        // Next only
        .{ .lit = ':', .has_prev = false, .prev_lo = 0, .prev_span = 0, .has_next = true, .next_lo = 0xF0, .next_span = 0x0F },
    };

    const len: usize = 165;
    for (filters) |pf| {
        // 1. Exhaustive single-hit sweep across 4x unroll (0..128), 1x remainder (128..160), and scalar tail
        for (1..len - 1) |hit_pos| {
            var buf: [len]u8 = @splat(' ');
            // Sprinkle literal decoys with invalid prev/next bytes
            if (hit_pos > 10) {
                buf[4] = pf.lit;
                buf[5] = 0x7F;
            }
            if (pf.has_prev) buf[hit_pos - 1] = pf.prev_lo +% (pf.prev_span / 2);
            buf[hit_pos] = pf.lit;
            if (pf.has_next) buf[hit_pos + 1] = pf.next_lo +% (pf.next_span / 2);

            // Second hit later in the same vector (must still return `hit_pos`)
            if (hit_pos + 4 < len - 1) {
                if (pf.has_prev) buf[hit_pos + 3] = pf.prev_lo;
                buf[hit_pos + 4] = pf.lit;
                if (pf.has_next) buf[hit_pos + 5] = pf.next_lo;
            }

            var exp_nul: ?usize = null;
            const exp = scalarOracle.find(pf, &buf, 0, 0, false, &exp_nul);
            try std.testing.expectEqual(exp, pf.find(&buf, 0, 0));

            // Watched without NUL
            var got_nul: ?usize = null;
            exp_nul = null;
            const exp_w = scalarOracle.find(pf, &buf, 0, 0, true, &exp_nul);
            const got_w = pf.findWatched(&buf, 0, 0, &got_nul);
            try std.testing.expectEqual(exp_w, got_w);
            try std.testing.expectEqual(exp_nul, got_nul);

            // Watched with NUL right before hit_pos, in the same vector, and right after hit_pos
            const nul_positions = [_]usize{ 0, hit_pos - 1, hit_pos + 1 };
            for (nul_positions) |zpos| {
                const saved = buf[zpos];
                buf[zpos] = 0;
                got_nul = null;
                exp_nul = null;
                const exp_z = scalarOracle.find(pf, &buf, 0, 0, true, &exp_nul);
                const got_z = pf.findWatched(&buf, 0, 0, &got_nul);
                try std.testing.expectEqual(exp_z, got_z);
                try std.testing.expectEqual(exp_nul, got_nul);
                buf[zpos] = saved;
            }
        }

        // 2. No-hit buffer with NUL at boundary positions (including last byte `end_excl`)
        for ([_]usize{ 0, 1, 15, 16, 63, 64, 127, 128, 159, 160, len - 1 }) |zpos| {
            var buf: [len]u8 = @splat(' ');
            buf[zpos] = 0;
            var got_nul: ?usize = null;
            var exp_nul: ?usize = null;
            const exp_z = scalarOracle.find(pf, &buf, 0, 2, true, &exp_nul);
            const got_z = pf.findWatched(&buf, 0, 2, &got_nul);
            try std.testing.expectEqual(exp_z, got_z);
            try std.testing.expectEqual(exp_nul, got_nul);
        }
    }
}

test "regex unicode class RegexTooLarge does not double-free or leak" {
    const alloc = std.testing.allocator;

    // 1. Non-negated Unicode class exceeding instruction budget after emitUtf8ByteClass falls back
    //    to addUnicodeRangeList(owned_ranges, true) -> emitUnicodeClassInst(error.RegexTooLarge).
    try std.testing.expectError(
        error.RegexTooLarge,
        Regex.init(alloc, "a{1,8188}[一-龥]", .{}),
    );

    // 2. Negated Unicode class skips emitUtf8ByteClass and transfers owned_ranges directly.
    try std.testing.expectError(
        error.RegexTooLarge,
        Regex.init(alloc, "[^一-龥]", .{ .max_inst = 4 }),
    );
    try std.testing.expectError(
        error.RegexTooLarge,
        Regex.init(alloc, "a{1,8188}[^一-龥]", .{}),
    );

    // 3. Negated ASCII-after-invert class with Unicode case-folding (Kelvin 'K' / long s 'ſ').
    try std.testing.expectError(
        error.RegexTooLarge,
        Regex.init(alloc, "(?i)[^\\W]", .{ .max_inst = 4 }),
    );
    try std.testing.expectError(
        error.RegexTooLarge,
        Regex.init(alloc, "a{1,8188}(?i)[^\\W]", .{}),
    );

    // 4. Exhaustive OOM injection across both Unicode class and negated-fold ownership transfers.
    const oomCompile = struct {
        fn run(a: std.mem.Allocator, pat: []const u8) !void {
            var re = try Regex.init(a, pat, .{ .max_dfa_states = 0 });
            defer re.deinit();
        }
    }.run;
    try std.testing.checkAllAllocationFailures(alloc, oomCompile, .{"[^一-龥]"});
    try std.testing.checkAllAllocationFailures(alloc, oomCompile, .{"(?i)[^\\W]"});
}

test "RegexSet leading alternation group OOM rollback does not double-free or leak" {
    const oomLeadingAlt = struct {
        fn run(alloc: std.mem.Allocator) !void {
            var set = try RegexSet.init(alloc, &.{
                "(foo|bar)[0-9]+",
                "(baz|qux)[a-z]+",
            }, .{ .max_dfa_states = 0 });
            defer set.deinit();
            if (set.prefilter == null or set.pf_next_mask.len == 0 or set.pf_has_next_mask.len == 0) {
                return error.OutOfMemory;
            }
            try std.testing.expect(set.isMatch("xxbar42"));
            try std.testing.expect(set.isMatch("yyquxabc"));
            try std.testing.expect(!set.isMatch("zzz"));
        }
    }.run;

    try std.testing.checkAllAllocationFailures(std.testing.allocator, oomLeadingAlt, .{});
}

test "P1-9: BoundedDfa RegexScratch reuse across sequential Regex allocations has no ABA poisoning" {
    const alloc = std.testing.allocator;
    var scratch = RegexScratch.init(alloc);
    defer scratch.deinit();

    const hay_a: [130]u8 = @splat('a');
    const hay_0: [130]u8 = @splat('0');

    {
        var re1 = try Regex.init(alloc, "[a-z]{130}", .{});
        defer re1.deinit();
        const m1 = re1.findWithScratch(&hay_a, 0, .earliest, &scratch) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 0), m1.start);
        try std.testing.expectEqual(@as(usize, 130), m1.end);
    }

    // Re-allocate identically sized NFA immediately after freeing re1
    var re2 = try Regex.init(alloc, "[0-9]{130}", .{});
    defer re2.deinit();
    const m2 = re2.findWithScratch(&hay_0, 0, .earliest, &scratch) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 0), m2.start);
    try std.testing.expectEqual(@as(usize, 130), m2.end);
}

test "P1-10: AltSmallPrefilter and Teddy alt_prefilter honor MatchMode.earliest and pre-NUL matches" {
    const alloc = std.testing.allocator;

    // 1. AltSmallPrefilter .earliest vs .leftmost_first
    {
        var re = try Regex.init(alloc, "(?:abcd[0-9]{5}|bcd[0-9])", .{});
        defer re.deinit();
        const me = re.find("abcd12345", 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 1), me.start);
        try std.testing.expectEqual(@as(usize, 5), me.end);
        try std.testing.expectEqual(@as(?usize, 5), re.findEnd("abcd12345", 0, .earliest));

        const ml = re.find("abcd12345", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 0), ml.start);
        try std.testing.expectEqual(@as(usize, 9), ml.end);
        try std.testing.expectEqual(@as(?usize, 9), re.findEnd("abcd12345", 0, .leftmost_first));
    }

    // 2. AltSmallPrefilter pre-NUL match (both short scalar tail and 64B SIMD path)
    {
        var re = try Regex.init(alloc, "(?:abcd.{5}|bcd[0-9])", .{});
        defer re.deinit();

        var nul: ?usize = null;
        const m_short = re.findWatched("abcd123\x009", 0, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 1), m_short.start);
        try std.testing.expectEqual(@as(usize, 5), m_short.end);
        try std.testing.expect(nul == null);

        nul = null;
        try std.testing.expectEqual(@as(?usize, 5), re.findEndWatched("abcd123\x009", 0, .earliest, &nul));
        try std.testing.expect(nul == null);

        // 64B SIMD block path
        var buf: [64]u8 = @splat('x');
        @memcpy(buf[4..13], "abcd123\x009");
        nul = null;
        const m_simd = re.findWatched(&buf, 0, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 5), m_simd.start);
        try std.testing.expectEqual(@as(usize, 9), m_simd.end);
        try std.testing.expect(nul == null);

        // No pre-NUL match -> reports NUL offset 7
        var re_none = try Regex.init(alloc, "(?:abcd.{5}|xyz[0-9])", .{});
        defer re_none.deinit();
        nul = null;
        try std.testing.expect(re_none.findWatched("abcd123\x009", 0, &nul) == null);
        try std.testing.expectEqual(@as(?usize, 7), nul);
    }

    // 3. 9-branch Teddy alt_prefilter .earliest and pre-NUL match
    {
        const pat9 = "(?:abcd.{5}|bcd[0-9]|efg[0-9]|hij[0-9]|klm[0-9]|nop[0-9]|qrs[0-9]|tuv[0-9]|wxy[0-9])";
        var re9 = try Regex.init(alloc, pat9, .{});
        defer re9.deinit();

        const me9 = re9.find("abcd12345", 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 1), me9.start);
        try std.testing.expectEqual(@as(usize, 5), me9.end);

        var nul: ?usize = null;
        const mw9 = re9.findWatched("abcd123\x009", 0, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 1), mw9.start);
        try std.testing.expectEqual(@as(usize, 5), mw9.end);
        try std.testing.expect(nul == null);

        var buf9: [80]u8 = @splat('z');
        @memcpy(buf9[10..19], "abcd123\x009");
        nul = null;
        const mw9_simd = re9.findWatched(&buf9, 0, &nul) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 11), mw9_simd.start);
        try std.testing.expectEqual(@as(usize, 15), mw9_simd.end);
        try std.testing.expect(nul == null);
    }
}

test "P1-11: Wide Unicode ranges (>256) cross-ASCII case folding across PikeVM and DFAs" {
    const alloc = std.testing.allocator;
    const configs = [_]inst_mod.RegexOptions{
        .{ .unicode_case = true },
        .{ .unicode_case = true, .max_dfa_states = 0, .aot_dfa_max_insts = 0 },
    };
    for (configs) |opts| {
        // Contains U+017F ('ſ') -> folds to 's'/'S'
        var re_s = try Regex.init(alloc, "(?i)([\\u{0080}-\\u{0200}])", opts);
        defer re_s.deinit();
        for ([_][]const u8{ "s", "S" }) |hay| {
            const m = re_s.find(hay, 0, .leftmost_first) orelse return error.TestUnexpectedResult;
            try std.testing.expectEqual(@as(usize, 0), m.start);
            try std.testing.expectEqual(@as(usize, 1), m.end);
            const caps = re_s.extractCaptures(hay, m);
            try std.testing.expectEqualStrings(hay, caps.slice(hay, 1).?);
        }

        // Contains U+212A ('K') -> folds to 'k'/'K'
        var re_k = try Regex.init(alloc, "(?i)[\\u{2000}-\\u{2200}]", opts);
        defer re_k.deinit();
        try std.testing.expect(re_k.find("k", 0, .earliest) != null);
        try std.testing.expect(re_k.find("K", 0, .earliest) != null);

        // Straddling ASCII + wide Unicode range starting above 's'/'k'
        var re_straddle = try Regex.init(alloc, "(?i)[t-\\u{2200}]", opts);
        defer re_straddle.deinit();
        try std.testing.expect(re_straddle.find("s", 0, .earliest) != null);
        try std.testing.expect(re_straddle.find("k", 0, .earliest) != null);

        // Negated wide Unicode range must NOT match 's' or 'S'
        var re_neg = try Regex.init(alloc, "(?i)[^\\u{0080}-\\u{0200}]", opts);
        defer re_neg.deinit();
        try std.testing.expect(re_neg.find("s", 0, .earliest) == null);
        try std.testing.expect(re_neg.find("S", 0, .earliest) == null);
        try std.testing.expect(re_neg.find("a", 0, .earliest) != null);
    }

    // RegexSet parity
    var rs = try RegexSet.init(alloc, &.{ "(?i)[\\u{0080}-\\u{0200}]", "(?i)[\\u{2000}-\\u{2200}]" }, .{ .unicode_case = true });
    defer rs.deinit();
    var ids: [2]u32 = undefined;
    try std.testing.expectEqual(@as(usize, 1), rs.matches("s", &ids));
    try std.testing.expectEqual(@as(u32, 0), ids[0]);
    try std.testing.expectEqual(@as(usize, 1), rs.matches("k", &ids));
    try std.testing.expectEqual(@as(u32, 1), ids[0]);
}

test "P1-12: NFA-derived anchored_start handles quantified \\A accurately" {
    const alloc = std.testing.allocator;
    for ([_][]const u8{ "\\A?foo", "\\A*foo", "\\A{0}foo", "(\\Afoo)?bar" }) |pat| {
        var re = try Regex.init(alloc, pat, .{});
        defer re.deinit();
        try std.testing.expect(!re.isStartAnchored());
    }

    var re_opt = try Regex.init(alloc, "\\A?foo", .{});
    defer re_opt.deinit();
    const m0 = re_opt.find("xxfooyy", 0, .earliest) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 2), m0.start);
    try std.testing.expectEqual(@as(usize, 5), m0.end);
    const m1 = re_opt.find("xxfooyy", 1, .earliest) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 2), m1.start);

    var rs_opt = try RegexSet.init(alloc, &.{"\\A?foo"}, .{});
    defer rs_opt.deinit();
    try std.testing.expect(!rs_opt.isStartAnchored());
    var ids: [1]u32 = undefined;
    try std.testing.expectEqual(@as(usize, 1), rs_opt.matches("xxfooyy", &ids));
    try std.testing.expectEqual(@as(u32, 0), ids[0]);

    // Truly start-anchored patterns (including alternation where every branch has \A)
    var re_both = try Regex.init(alloc, "(?:\\Afoo|\\Abar)", .{});
    defer re_both.deinit();
    try std.testing.expect(re_both.isStartAnchored());
    try std.testing.expect(re_both.find("xfoo", 0, .earliest) == null);
    try std.testing.expect(re_both.find("bar", 0, .earliest) != null);
}

test "P1-14: RegexSet escaped UTF-8 quantifiers and bracket shorthand classes" {
    const alloc = std.testing.allocator;

    // 1. Escaped multi-byte UTF-8 + quantifier in RegexSet
    {
        var rs1 = try RegexSet.init(alloc, &.{"\\é?xyz"}, .{});
        defer rs1.deinit();
        try std.testing.expect(rs1.find("xyz", 0, .earliest) != null);
        var ids: [1]u32 = undefined;
        try std.testing.expectEqual(@as(usize, 1), rs1.matches("xyz", &ids));

        var rs2 = try RegexSet.init(alloc, &.{"\\🚀?xyz"}, .{});
        defer rs2.deinit();
        const hit = rs2.find("abxyz", 0, .earliest) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 2), hit.start);
        try std.testing.expectEqual(@as(usize, 5), hit.end);
        try std.testing.expectEqual(@as(usize, 1), rs2.matches("abxyz", &ids));
    }

    // 2. [\D], [\W], [\S], [\s] inside [...] preserve UTF-8 codepoints and single-line \n rule
    {
        var re_d = try Regex.init(alloc, "^[\\D]$", .{});
        defer re_d.deinit();
        const md = re_d.find("é", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 0), md.start);
        try std.testing.expectEqual(@as(usize, 2), md.end);

        var re_du = try Regex.init(alloc, "[\\D]", .{});
        defer re_du.deinit();
        const mdu = re_du.find("é", 0, .leftmost_first) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(usize, 0), mdu.start);
        try std.testing.expectEqual(@as(usize, 2), mdu.end);
        try std.testing.expect(re_du.find("\n", 0, .leftmost_first) == null);

        var re_s_sl = try Regex.init(alloc, "[\\s]", .{ .multiline = false });
        defer re_s_sl.deinit();
        try std.testing.expect(re_s_sl.find("\n", 0, .leftmost_first) == null);
        try std.testing.expect(re_s_sl.find(" ", 0, .leftmost_first) != null);

        var re_s_ml = try Regex.init(alloc, "[\\s]", .{ .multiline = true });
        defer re_s_ml.deinit();
        try std.testing.expect(re_s_ml.find("\n", 0, .leftmost_first) != null);
    }
}

test "P2-41a: hasLiteralUpper handles UTF-8 escapes and scoped (?x:...)" {
    const alloc = std.testing.allocator;

    // Escaped uppercase Greek Sigma triggers case-sensitive smart mode
    var re_sig = try Regex.init(alloc, "\\Σigma", .{ .case = .smart, .unicode_case = true });
    defer re_sig.deinit();
    try std.testing.expect(!re_sig.ignore_case);
    try std.testing.expect(re_sig.isMatch("Σigma"));
    try std.testing.expect(!re_sig.isMatch("σigma"));

    // Uppercase inside scoped (?x:...) comment does NOT trigger case-sensitive smart mode
    var re_ext = try Regex.init(alloc, "(?x:# COMMENT\nfoo)", .{ .case = .smart });
    defer re_ext.deinit();
    try std.testing.expect(re_ext.ignore_case);
    try std.testing.expect(re_ext.isMatch("FOO"));

    // Exiting (?x:...) restores extended=false, so trailing # NOTCOMMENT is literal uppercase
    var re_after = try Regex.init(alloc, "(?x:# COMMENT\nfoo)# NOTCOMMENT", .{ .case = .smart });
    defer re_after.deinit();
    try std.testing.expect(!re_after.ignore_case);
}

test "P2-Perf-6: Compiler {0} bounded repeat rolls back dead instructions and unicode_ranges" {
    const alloc = std.testing.allocator;

    var re_alt = try Regex.init(alloc, "((a|b|c|d)){0}", .{});
    defer re_alt.deinit();
    try std.testing.expect(re_alt.insts.len <= 2);

    var re_rep = try Regex.init(alloc, "(?:[a-z]{100}){0}", .{});
    defer re_rep.deinit();
    try std.testing.expect(re_rep.insts.len <= 2);

    var re_uni = try Regex.init(alloc, "[\\u{0080}-\\u{0200}]{0}", .{});
    defer re_uni.deinit();
    try std.testing.expect(re_uni.insts.len <= 2);
    try std.testing.expectEqual(@as(usize, 0), re_uni.unicode_ranges.len);

    var re_prop = try Regex.init(alloc, "\\p{L}{0}", .{});
    defer re_prop.deinit();
    try std.testing.expect(re_prop.insts.len <= 2);
    try std.testing.expectEqual(@as(usize, 0), re_prop.unicode_ranges.len);
}

test "P3-2: RegexOptions.bang_class_negation and literal [!] handling" {
    const alloc = std.testing.allocator;

    // Default bang_class_negation=true: [!] is literal '!', while [!@#] still negates
    var re_bang_only = try Regex.init(alloc, "[!]", .{});
    defer re_bang_only.deinit();
    try std.testing.expect(re_bang_only.acceptsSpan("!", .leftmost_first));
    try std.testing.expect(!re_bang_only.acceptsSpan("a", .leftmost_first));

    var re_bang_alt = try Regex.init(alloc, "[!]a|b", .{});
    defer re_bang_alt.deinit();
    try std.testing.expect(re_bang_alt.acceptsSpan("!a", .leftmost_first));
    try std.testing.expect(re_bang_alt.acceptsSpan("b", .leftmost_first));

    var re_neg = try Regex.init(alloc, "[!@#]", .{});
    defer re_neg.deinit();
    try std.testing.expect(re_neg.acceptsSpan("a", .leftmost_first));
    try std.testing.expect(!re_neg.acceptsSpan("@", .leftmost_first));

    // Opt-out bang_class_negation=false: standard POSIX/PCRE/RE2 literal '!'
    var re_lit = try Regex.init(alloc, "[!@#]", .{ .bang_class_negation = false });
    defer re_lit.deinit();
    try std.testing.expect(re_lit.acceptsSpan("!", .leftmost_first));
    try std.testing.expect(re_lit.acceptsSpan("@", .leftmost_first));
    try std.testing.expect(re_lit.acceptsSpan("#", .leftmost_first));
    try std.testing.expect(!re_lit.acceptsSpan("a", .leftmost_first));

    var rs_lit = try RegexSet.init(alloc, &.{"[!@#]"}, .{ .bang_class_negation = false });
    defer rs_lit.deinit();
    try std.testing.expect(rs_lit.isMatch("!"));
    try std.testing.expect(!rs_lit.isMatch("a"));
}
