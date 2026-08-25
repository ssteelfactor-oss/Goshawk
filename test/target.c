/*  test/target.c -- a target for gsk --scan-pid.
 *
 *  Not a second scanner. It reads nothing and inspects nothing; it
 *  places numbers in four different kinds of memory and waits, so
 *  that the scanner has something whose right answer is known in
 *  advance.
 *
 *  A single number in a heap block would only prove "we can read a
 *  process". These four exist to test the decisions the scanner
 *  actually makes:
 *
 *    heap    MEM_PRIVATE  -- must be found
 *    stack   MEM_PRIVATE  -- must be found
 *    static  MEM_IMAGE    -- must NOT be found by default, because
 *                            the image is where constants live and
 *                            where blind scanning drowns
 *    guarded PAGE_NOACCESS-- must NOT be read, and must appear in
 *                            the coverage report as skipped rather
 *                            than vanish
 *
 *  The last two are the interesting ones. Finding a number is easy;
 *  not finding one for a stated reason is what an assessor needs.
 *
 *  Numbers are published test values. Nothing here was ever issued.
 *
 *  Build:
 *      cl /nologo /W4 /std:c17 test\target.c /Fe:build\target.exe
 */

/*  Must precede the CRT headers. The strings copied below are
 *  literals of known length into buffers of known size, so the
 *  bounds-checked variants would add nothing but noise -- and the
 *  justification is written down because the macro does not know
 *  it. The day this file reads its number from somewhere else, the
 *  reasoning is gone and nothing here will say so.              */
#if defined(_MSC_VER)
#  define _CRT_SECURE_NO_WARNINGS 1
#endif

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*  Lands in .rdata of the image. volatile so the compiler cannot
 *  fold it away for being unused.                                 */
static const char k_in_image[] = "4111111111111111";

int main(void)
{
    char  *heap;
    char   stack[64];
    char  *guarded;
    DWORD  old = 0;

    heap = (char *)malloc(64);
    if (heap == NULL) return 1;
    strcpy(heap, "4012888888881881");

    memset(stack, 0, sizeof stack);
    strcpy(stack, "378282246310005");

    /*  Committed, then made unreadable. The scanner must classify it
     *  and count it, not fail on it.                              */
    guarded = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE,
                                   PAGE_READWRITE);
    if (guarded != NULL) {
        strcpy(guarded, "5555555555554444");
        VirtualProtect(guarded, 4096, PAGE_NOACCESS, &old);
    }

    printf("pid %lu\n", (unsigned long)GetCurrentProcessId());
    printf("  heap    %p  expect a hit\n", (void *)heap);
    printf("  stack   %p  expect a hit\n", (void *)stack);
    printf("  image   %p  expect NO hit without --include-image\n",
           (void *)k_in_image);
    printf("  guarded %p  expect NO hit, counted as skipped\n",
           (void *)guarded);
    printf("\nrun:  goshawk.exe --scan-pid %lu\n",
           (unsigned long)GetCurrentProcessId());
    printf("press enter to exit\n");

    (void)getchar();

    /*  Referenced so the image copy is not discarded by the linker. */
    if (k_in_image[0] == 0) printf("unreachable\n");

    free(heap);
    if (guarded != NULL) {
        VirtualProtect(guarded, 4096, PAGE_READWRITE, &old);
        VirtualFree(guarded, 0, MEM_RELEASE);
    }
    return 0;
}
