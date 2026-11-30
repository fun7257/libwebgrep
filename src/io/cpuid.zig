//! Runtime CPU ISA feature detection without global mutable state.
//!
//! Queries CPUID / XGETBV on x86_64 and compile-time / zero-libc Linux `AT_HWCAP` on aarch64
//! when features are not already statically enabled at compile time, enabling safe baseline
//! distribution with dynamic SSSE3 / AVX2 / CRC32 / PMULL dispatch.

const builtin = @import("builtin");
const std = @import("std");

pub const X86Features = struct {
    ssse3: bool = false,
    sse4_2: bool = false,
    pclmul: bool = false,
    bmi1: bool = false,
    avx2: bool = false,
    avx512bw: bool = false,
    avx512vl: bool = false,
};

pub const CpuFeatures = X86Features;

pub const Arm64Features = struct {
    crc32: bool = false,
    pmull: bool = false,
};

/// Returns the host CPU's supported x86_64 SIMD/bit-manipulation features for the current target.
/// Safe to call concurrently from any thread; uses no global mutable state.
pub fn detectX86() X86Features {
    if (comptime builtin.cpu.arch != .x86_64) return .{};

    const static_ssse3 = comptime std.Target.x86.featureSetHas(builtin.cpu.features, .ssse3);
    const static_sse4_2 = comptime std.Target.x86.featureSetHas(builtin.cpu.features, .sse4_2);
    const static_pclmul = comptime std.Target.x86.featureSetHas(builtin.cpu.features, .pclmul);
    const static_bmi1 = comptime std.Target.x86.featureSetHas(builtin.cpu.features, .bmi);
    const static_avx2 = comptime std.Target.x86.featureSetHas(builtin.cpu.features, .avx2);
    const static_avx512bw = comptime std.Target.x86.featureSetHas(builtin.cpu.features, .avx512bw);
    const static_avx512vl = comptime std.Target.x86.featureSetHas(builtin.cpu.features, .avx512vl);

    if (comptime (static_ssse3 and static_sse4_2 and static_pclmul and static_bmi1 and static_avx2 and static_avx512bw and static_avx512vl)) {
        return .{
            .ssse3 = true,
            .sse4_2 = true,
            .pclmul = true,
            .bmi1 = true,
            .avx2 = true,
            .avx512bw = true,
            .avx512vl = true,
        };
    }

    var max_leaf: u32 = 0;
    asm volatile ("cpuid"
        : [eax] "={eax}" (max_leaf),
        : [leaf] "{eax}" (@as(u32, 0)),
        : .{ .ebx = true, .ecx = true, .edx = true });
    if (max_leaf < 1) {
        return .{
            .ssse3 = static_ssse3,
            .sse4_2 = static_sse4_2,
            .pclmul = static_pclmul,
            .bmi1 = static_bmi1,
            .avx2 = static_avx2,
            .avx512bw = static_avx512bw,
            .avx512vl = static_avx512vl,
        };
    }

    var ecx1: u32 = 0;
    asm volatile ("cpuid"
        : [ecx] "={ecx}" (ecx1),
        : [leaf] "{eax}" (@as(u32, 1)),
        : .{ .eax = true, .ebx = true, .edx = true });
    const has_pclmul = static_pclmul or ((ecx1 & (@as(u32, 1) << 1)) != 0);
    const has_ssse3 = static_ssse3 or ((ecx1 & (@as(u32, 1) << 9)) != 0);
    const has_sse4_2 = static_sse4_2 or ((ecx1 & (@as(u32, 1) << 20)) != 0);
    const has_osxsave = (ecx1 & (@as(u32, 1) << 27)) != 0;
    const has_avx = (ecx1 & (@as(u32, 1) << 28)) != 0;
    if (max_leaf < 7) {
        return .{
            .ssse3 = has_ssse3,
            .sse4_2 = has_sse4_2,
            .pclmul = has_pclmul,
            .bmi1 = static_bmi1,
            .avx2 = static_avx2,
            .avx512bw = static_avx512bw,
            .avx512vl = static_avx512vl,
        };
    }

    var ebx7: u32 = 0;
    asm volatile ("cpuid"
        : [ebx] "={ebx}" (ebx7),
        : [leaf] "{eax}" (@as(u32, 7)),
          [subleaf] "{ecx}" (@as(u32, 0)),
        : .{ .eax = true, .ecx = true, .edx = true });
    const has_bmi1 = static_bmi1 or ((ebx7 & (@as(u32, 1) << 3)) != 0);

    if (!has_osxsave or !has_avx) {
        return .{
            .ssse3 = has_ssse3,
            .sse4_2 = has_sse4_2,
            .pclmul = has_pclmul,
            .bmi1 = has_bmi1,
            .avx2 = static_avx2,
            .avx512bw = static_avx512bw,
            .avx512vl = static_avx512vl,
        };
    }

    var xcr0_lo: u32 = 0;
    var xcr0_hi: u32 = 0;
    asm volatile ("xgetbv"
        : [lo] "={eax}" (xcr0_lo),
          [hi] "={edx}" (xcr0_hi),
        : [idx] "{ecx}" (@as(u32, 0)),
    );
    // Both XMM (bit 1) and YMM (bit 2) OS state must be enabled for AVX2.
    const os_avx = (xcr0_lo & 0x6) == 0x6;
    // OPMASK (bit 5), ZMM_Hi256 (bit 6), and Hi16_ZMM (bit 7) plus XMM/YMM for AVX-512.
    const os_avx512 = (xcr0_lo & 0xE6) == 0xE6;

    const has_avx2 = static_avx2 or (os_avx and ((ebx7 & (@as(u32, 1) << 5)) != 0));
    const has_avx512f = (ebx7 & (@as(u32, 1) << 16)) != 0;
    const has_avx512bw = static_avx512bw or (os_avx512 and has_avx512f and ((ebx7 & (@as(u32, 1) << 30)) != 0));
    const has_avx512vl = static_avx512vl or (os_avx512 and has_avx512f and ((ebx7 & (@as(u32, 1) << 31)) != 0));

    return .{
        .ssse3 = has_ssse3,
        .sse4_2 = has_sse4_2,
        .pclmul = has_pclmul,
        .bmi1 = has_bmi1,
        .avx2 = has_avx2,
        .avx512bw = has_avx512bw,
        .avx512vl = has_avx512vl,
    };
}

/// Returns the host CPU's supported AArch64 CRC32 / PMULL features for the current target.
/// Uses compile-time guarantees on Darwin / static feature targets and zero-libc Linux `AT_HWCAP`
/// (checking `elf_aux_maybe` and falling back to `/proc/self/auxv` via raw syscalls).
/// Safe to call concurrently from any thread; uses no global mutable state.
pub fn detectArm64() Arm64Features {
    if (comptime builtin.cpu.arch != .aarch64) return .{};

    const static_crc32 = comptime std.Target.aarch64.featureSetHas(builtin.cpu.features, .crc);
    const static_pmull = comptime std.Target.aarch64.featureSetHas(builtin.cpu.features, .aes);

    if (comptime builtin.os.tag == .macos) {
        // All Apple Silicon macOS hardware implements ARMv8.4+ (CRC32 + PMULL).
        return .{ .crc32 = true, .pmull = true };
    }
    if (comptime (static_crc32 and static_pmull)) {
        return .{ .crc32 = true, .pmull = true };
    }
    if (comptime builtin.os.tag == .linux) {
        const hwcap = readLinuxAuxvHwcap();
        return .{
            .crc32 = static_crc32 or ((hwcap & std.os.linux.HWCAP.CRC32) != 0),
            .pmull = static_pmull or ((hwcap & std.os.linux.HWCAP.PMULL) != 0),
        };
    }
    return .{ .crc32 = static_crc32, .pmull = static_pmull };
}

fn readLinuxAuxvHwcap() usize {
    if (comptime builtin.os.tag != .linux) return 0;

    if (std.os.linux.elf_aux_maybe) |auxv| {
        var i: usize = 0;
        while (auxv[i].a_type != std.elf.AT.NULL) : (i += 1) {
            if (auxv[i].a_type == std.elf.AT.HWCAP) return @intCast(auxv[i].a_un.a_val);
        }
    }

    // Fallback for C-hosted static/shared libraries without libc where Zig's `_start` did not run.
    const fd_rc = std.os.linux.openat(
        std.os.linux.AT.FDCWD,
        "/proc/self/auxv",
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        0,
    );
    if (std.os.linux.errno(fd_rc) != .SUCCESS) return 0;
    const fd: std.os.linux.fd_t = @intCast(fd_rc);
    defer _ = std.os.linux.close(fd);

    var entries: [64]std.elf.Auxv = undefined;
    const raw = std.mem.sliceAsBytes(&entries);
    const n_rc = std.os.linux.read(fd, raw.ptr, raw.len);
    if (std.os.linux.errno(n_rc) != .SUCCESS) return 0;
    const count = n_rc / @sizeOf(std.elf.Auxv);
    for (entries[0..count]) |e| {
        if (e.a_type == std.elf.AT.NULL) break;
        if (e.a_type == std.elf.AT.HWCAP) return @intCast(e.a_un.a_val);
    }
    return 0;
}

test "cpuid detection matches static target feature guarantees" {
    const f = detectX86();
    const a = detectArm64();
    if (comptime builtin.cpu.arch != .x86_64) {
        try std.testing.expect(!f.ssse3);
        try std.testing.expect(!f.sse4_2);
        try std.testing.expect(!f.pclmul);
        try std.testing.expect(!f.bmi1);
        try std.testing.expect(!f.avx2);
        try std.testing.expect(!f.avx512bw);
        try std.testing.expect(!f.avx512vl);
    } else {
        if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .avx2)) {
            try std.testing.expect(f.avx2);
            try std.testing.expect(f.ssse3);
        }
        if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .ssse3)) {
            try std.testing.expect(f.ssse3);
        }
        if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .sse4_2)) {
            try std.testing.expect(f.sse4_2);
        }
        if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .pclmul)) {
            try std.testing.expect(f.pclmul);
        }
        if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .bmi)) {
            try std.testing.expect(f.bmi1);
        }
        if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .avx512bw)) {
            try std.testing.expect(f.avx512bw);
        }
        if (comptime std.Target.x86.featureSetHas(builtin.cpu.features, .avx512vl)) {
            try std.testing.expect(f.avx512vl);
        }
        if (f.avx2) {
            try std.testing.expect(f.ssse3);
        }
    }

    if (comptime builtin.cpu.arch != .aarch64) {
        try std.testing.expect(!a.crc32);
        try std.testing.expect(!a.pmull);
    } else {
        if (comptime builtin.os.tag == .macos) {
            try std.testing.expect(a.crc32);
            try std.testing.expect(a.pmull);
        }
        if (comptime std.Target.aarch64.featureSetHas(builtin.cpu.features, .crc)) {
            try std.testing.expect(a.crc32);
        }
        if (comptime std.Target.aarch64.featureSetHas(builtin.cpu.features, .aes)) {
            try std.testing.expect(a.pmull);
        }
    }
}
