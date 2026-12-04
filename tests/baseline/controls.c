/* Control programs of the baseline checks: each executes one instruction that
 * an x86-64 baseline (v1) CPU lacks, so on the v1 model it must die with
 * SIGILL, and on a newer CPU it prints its result. POPCNT is the order's
 * control; CMPXCHG16B and LAHF prove the two features the model takes away
 * from QEMU's qemu64, and HADDPD that SSE3 is gone too.
 *
 * Each instruction is written in inline assembly, so that the compiler cannot
 * turn it into something else: a horizontal add of which only one lane is read
 * compiles to a scalar addition, and the program then runs anywhere. The
 * Dockerfile checks that main holds each one. */
#include <emmintrin.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    /* Read at run time, so that nothing is known before the program runs. */
    unsigned long x = argc > 1 ? strtoul(argv[1], 0, 10) : 255;
#if defined(POPCNT)
    unsigned long n;
    __asm__ volatile("popcnt %1, %0" : "=r"(n) : "r"(x));
    printf("%lu\n", n);
#elif defined(CX16)
    static __int128 v __attribute__((aligned(16)));
    unsigned long lo = 0, hi = 0;
    unsigned char swapped;
    __asm__ volatile("lock cmpxchg16b %1\n\tsete %0"
                     : "=q"(swapped), "+m"(v), "+a"(lo), "+d"(hi)
                     : "b"(x), "c"(0UL)
                     : "cc");
    printf("%d\n", swapped);
#elif defined(LAHF)
    unsigned char ah;
    __asm__ volatile("lahf\n\tmovb %%ah, %0" : "=r"(ah) : : "ax", "cc");
    printf("ok %lu\n", x + (ah & 0));
#elif defined(SSE3)
    __m128d a = _mm_set_pd((double)x, 1.0);
    __asm__ volatile("haddpd %0, %0" : "+x"(a));
    printf("%g\n", _mm_cvtsd_f64(a));
#endif
    return 0;
}
