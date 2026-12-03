/* Control programs of the baseline checks: each executes one instruction that
 * an x86-64 baseline (v1) CPU lacks, so on the v1 model it must die with
 * SIGILL, and on a newer CPU it prints its result. POPCNT is the order's
 * control; CMPXCHG16B and LAHF prove the two features the model takes away
 * from QEMU's qemu64. */
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    /* Read at run time, so that the compiler cannot fold the instruction away. */
    volatile unsigned long x = argc > 1 ? strtoul(argv[1], 0, 10) : 255;
#if defined(POPCNT)
    printf("%d\n", __builtin_popcountl(x));
#elif defined(CX16)
    static __int128 v;
    printf("%d\n", (int)__sync_val_compare_and_swap(&v, (__int128)0, (__int128)x));
#elif defined(LAHF)
    unsigned char ah;
    __asm__ volatile("lahf; movb %%ah, %0" : "=r"(ah) : : "ax");
    printf("ok %lu\n", x + (ah & 0));
#endif
    return 0;
}
