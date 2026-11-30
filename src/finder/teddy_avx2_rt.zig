//! Runtime AVX2 Teddy 32-byte (4x32B = 128B unrolled) miss-skip kernels compiled without `-mavx2` target flags.
//!
//! Only invoked on `x86_64` when `-Dteddy=runtime` is active and `cpuid.detectX86().avx2`
//! confirmed OSXSAVE/YMM + AVX2 support. Keeps baseline binaries free of AVX2 instructions
//! outside these functions while scanning 128 bytes per unrolled iteration on capable CPUs.
//!
//! On a candidate hit (or NUL when `watch_nul` is true), writes the already-computed 32-byte
//! bucket mask to `acc_out` and extracts `acc_mask` (and `nul_mask`) via `vpmovmskb` before
//! `vzeroupper`, avoiding redundant SSSE3 reloads in callers (`teddy.zig`, `aho.zig`, `byteset.zig`).

const std = @import("std");

pub const ScanHit = struct {
    /// Byte offset of the 32-byte window with a hit/NUL, or `> limit` if the range is exhausted.
    pos: usize,
    /// Bit `lane` is 1 iff `acc_out[lane] != 0`.
    acc_mask: u32,
    /// Bit `lane` is 1 iff `hay_ptr[pos + lane] == 0` (only populated when `watch_nul` is true).
    nul_mask: u32,
};

fn buildSkipAsm(comptime fp: u8, comptime watch_nul: bool) []const u8 {
    comptime {
        @setEvalBranchQuota(20_000);
        var s: []const u8 =
            \\ vbroadcasti128 0(%[lo]), %%ymm4
            \\ vbroadcasti128 0(%[hi]), %%ymm5
            \\
        ;
        if (fp >= 2) {
            s = s ++
                \\ vbroadcasti128 16(%[lo]), %%ymm6
                \\ vbroadcasti128 16(%[hi]), %%ymm7
                \\
            ;
        }
        if (fp >= 3) {
            s = s ++
                \\ vbroadcasti128 32(%[lo]), %%ymm8
                \\ vbroadcasti128 32(%[hi]), %%ymm9
                \\
            ;
        }
        s = s ++
            \\ movl $0x0f0f0f0f, %%eax
            \\ vmovd %%eax, %%xmm10
            \\ vpbroadcastd %%xmm10, %%ymm10
            \\ vpxor %%ymm11, %%ymm11, %%ymm11
            \\1:
            \\ leaq 96(%[pos]), %%rax
            \\ cmpq %[end1], %%rax
            \\ jae 4f
            \\
        ;

        // 4x32B = 128B unrolled miss-skip loop: single `vptest` per 128 bytes.
        for (0..4) |w| {
            const d0 = std.fmt.comptimePrint("{d}", .{w * 32});
            const d1 = std.fmt.comptimePrint("{d}", .{w * 32 + 1});
            const d2 = std.fmt.comptimePrint("{d}", .{w * 32 + 2});
            s = s ++ " vmovdqu " ++ d0 ++ "(%[hay], %[pos], 1), %%ymm0\n";
            if (watch_nul) {
                if (w == 0) {
                    s = s ++ " vmovdqa %%ymm0, %%ymm13\n";
                } else {
                    s = s ++ " vpminub %%ymm0, %%ymm13, %%ymm13\n";
                }
            }
            s = s ++
                \\ vpand %%ymm10, %%ymm0, %%ymm1
                \\ vpsrlw $4, %%ymm0, %%ymm2
                \\ vpand %%ymm10, %%ymm2, %%ymm2
                \\ vpshufb %%ymm1, %%ymm4, %%ymm1
                \\ vpshufb %%ymm2, %%ymm5, %%ymm2
                \\ vpand %%ymm2, %%ymm1, %%ymm1
                \\
            ;
            if (fp >= 2) {
                s = s ++ " vmovdqu " ++ d1 ++ "(%[hay], %[pos], 1), %%ymm3\n" ++
                    \\ vpand %%ymm10, %%ymm3, %%ymm2
                    \\ vpsrlw $4, %%ymm3, %%ymm3
                    \\ vpand %%ymm10, %%ymm3, %%ymm3
                    \\ vpshufb %%ymm2, %%ymm6, %%ymm2
                    \\ vpshufb %%ymm3, %%ymm7, %%ymm3
                    \\ vpand %%ymm3, %%ymm2, %%ymm2
                    \\ vpand %%ymm2, %%ymm1, %%ymm1
                    \\
                ;
            }
            if (fp >= 3) {
                s = s ++ " vmovdqu " ++ d2 ++ "(%[hay], %[pos], 1), %%ymm3\n" ++
                    \\ vpand %%ymm10, %%ymm3, %%ymm2
                    \\ vpsrlw $4, %%ymm3, %%ymm3
                    \\ vpand %%ymm10, %%ymm3, %%ymm3
                    \\ vpshufb %%ymm2, %%ymm8, %%ymm2
                    \\ vpshufb %%ymm3, %%ymm9, %%ymm3
                    \\ vpand %%ymm3, %%ymm2, %%ymm2
                    \\ vpand %%ymm2, %%ymm1, %%ymm1
                    \\
                ;
            }
            if (w == 0) {
                s = s ++ " vmovdqa %%ymm1, %%ymm12\n";
            } else {
                s = s ++ " vpor %%ymm1, %%ymm12, %%ymm12\n";
            }
        }
        if (watch_nul) {
            s = s ++
                \\ vpcmpeqb %%ymm11, %%ymm13, %%ymm13
                \\ vpor %%ymm13, %%ymm12, %%ymm12
                \\
            ;
        }
        s = s ++
            \\ vptest %%ymm12, %%ymm12
            \\ jnz 4f
            \\ addq $128, %[pos]
            \\ jmp 1b
            \\4:
            \\ cmpq %[end1], %[pos]
            \\ jae 2f
            \\ vmovdqu 0(%[hay], %[pos], 1), %%ymm0
            \\ vpand %%ymm10, %%ymm0, %%ymm1
            \\ vpsrlw $4, %%ymm0, %%ymm2
            \\ vpand %%ymm10, %%ymm2, %%ymm2
            \\ vpshufb %%ymm1, %%ymm4, %%ymm1
            \\ vpshufb %%ymm2, %%ymm5, %%ymm2
            \\ vpand %%ymm2, %%ymm1, %%ymm1
            \\
        ;
        if (fp >= 2) {
            s = s ++
                \\ vmovdqu 1(%[hay], %[pos], 1), %%ymm3
                \\ vpand %%ymm10, %%ymm3, %%ymm2
                \\ vpsrlw $4, %%ymm3, %%ymm3
                \\ vpand %%ymm10, %%ymm3, %%ymm3
                \\ vpshufb %%ymm2, %%ymm6, %%ymm2
                \\ vpshufb %%ymm3, %%ymm7, %%ymm3
                \\ vpand %%ymm3, %%ymm2, %%ymm2
                \\ vpand %%ymm2, %%ymm1, %%ymm1
                \\
            ;
        }
        if (fp >= 3) {
            s = s ++
                \\ vmovdqu 2(%[hay], %[pos], 1), %%ymm3
                \\ vpand %%ymm10, %%ymm3, %%ymm2
                \\ vpsrlw $4, %%ymm3, %%ymm3
                \\ vpand %%ymm10, %%ymm3, %%ymm3
                \\ vpshufb %%ymm2, %%ymm8, %%ymm2
                \\ vpshufb %%ymm3, %%ymm9, %%ymm3
                \\ vpand %%ymm3, %%ymm2, %%ymm2
                \\ vpand %%ymm2, %%ymm1, %%ymm1
                \\
            ;
        }
        if (watch_nul) {
            s = s ++
                \\ vpcmpeqb %%ymm11, %%ymm0, %%ymm3
                \\ vpor %%ymm3, %%ymm1, %%ymm2
                \\ vptest %%ymm2, %%ymm2
                \\ jnz 5f
                \\
            ;
        } else {
            s = s ++
                \\ vptest %%ymm1, %%ymm1
                \\ jnz 5f
                \\
            ;
        }
        s = s ++
            \\ addq $32, %[pos]
            \\ jmp 4b
            \\5:
            \\ vmovdqu %%ymm1, (%[acc_out])
            \\ vpcmpeqb %%ymm11, %%ymm1, %%ymm2
            \\ vpmovmskb %%ymm2, %[acc_mask]
            \\ notl %[acc_mask]
            \\
        ;
        if (watch_nul) {
            s = s ++ " vpmovmskb %%ymm3, %[nul_mask]\n";
        }
        s = s ++
            \\2:
            \\ vzeroupper
            \\
        ;
        return s;
    }
}

/// Scans in 4x32B (128B) unrolled AVX2 steps starting at `pos_in` while `pos <= limit` for
/// fingerprint length `fp` (`1`, `2`, or `3`).
/// `lo_ptr` and `hi_ptr` must point to at least `fp` contiguous 16-byte nibble tables.
pub noinline fn skipMisses(
    comptime fp: u8,
    comptime watch_nul: bool,
    hay_ptr: [*]const u8,
    pos_in: usize,
    limit: usize,
    lo_ptr: [*]const u8,
    hi_ptr: [*]const u8,
    acc_out: *[32]u8,
) ScanHit {
    comptime if (fp < 1 or fp > 3) @compileError("teddy_avx2_rt fp must be 1, 2, or 3");
    if (pos_in > limit) return .{ .pos = pos_in, .acc_mask = 0, .nul_mask = 0 };

    var pos: usize = pos_in;
    var acc_mask: u32 = 0;
    var nul_mask: u32 = 0;
    const end1: usize = limit + 1;

    if (comptime watch_nul) {
        asm volatile (buildSkipAsm(fp, true)
            : [pos] "+r" (pos),
              [acc_mask] "+r" (acc_mask),
              [nul_mask] "+r" (nul_mask),
            : [hay] "r" (hay_ptr),
              [end1] "r" (end1),
              [lo] "r" (lo_ptr),
              [hi] "r" (hi_ptr),
              [acc_out] "r" (acc_out),
            : .{
              .rax = true, .cc = true, .memory = true,
              .xmm0 = true, .xmm1 = true, .xmm2 = true, .xmm3 = true,
              .xmm4 = true, .xmm5 = true, .xmm6 = true, .xmm7 = true,
              .xmm8 = true, .xmm9 = true, .xmm10 = true, .xmm11 = true,
              .xmm12 = true, .xmm13 = true,
            });
    } else {
        asm volatile (buildSkipAsm(fp, false)
            : [pos] "+r" (pos),
              [acc_mask] "+r" (acc_mask),
            : [hay] "r" (hay_ptr),
              [end1] "r" (end1),
              [lo] "r" (lo_ptr),
              [hi] "r" (hi_ptr),
              [acc_out] "r" (acc_out),
            : .{
              .rax = true, .cc = true, .memory = true,
              .xmm0 = true, .xmm1 = true, .xmm2 = true, .xmm3 = true,
              .xmm4 = true, .xmm5 = true, .xmm6 = true, .xmm7 = true,
              .xmm8 = true, .xmm9 = true, .xmm10 = true, .xmm11 = true,
              .xmm12 = true,
            });
    }
    return .{ .pos = pos, .acc_mask = acc_mask, .nul_mask = nul_mask };
}

pub inline fn skipMissesFp1(
    comptime watch_nul: bool,
    hay_ptr: [*]const u8,
    pos_in: usize,
    limit: usize,
    lo0: *const [16]u8,
    hi0: *const [16]u8,
    acc_out: *[32]u8,
) ScanHit {
    return skipMisses(1, watch_nul, hay_ptr, pos_in, limit, lo0, hi0, acc_out);
}

pub inline fn skipMissesFp2(
    comptime watch_nul: bool,
    hay_ptr: [*]const u8,
    pos_in: usize,
    limit: usize,
    lo: *const [3][16]u8,
    hi: *const [3][16]u8,
    acc_out: *[32]u8,
) ScanHit {
    return skipMisses(2, watch_nul, hay_ptr, pos_in, limit, @ptrCast(lo), @ptrCast(hi), acc_out);
}

pub inline fn skipMissesFp3(
    comptime watch_nul: bool,
    hay_ptr: [*]const u8,
    pos_in: usize,
    limit: usize,
    lo: *const [3][16]u8,
    hi: *const [3][16]u8,
    acc_out: *[32]u8,
) ScanHit {
    return skipMisses(3, watch_nul, hay_ptr, pos_in, limit, @ptrCast(lo), @ptrCast(hi), acc_out);
}
