// Heap target: a few tcache-sized frees, plus an optional big heap (argv[1] chunks).
#include <stdlib.h>
#include <stdio.h>

void checkpoint(void) {}

int main(int argc, char **argv) {
    long many = argc > 1 ? atol(argv[1]) : 0;
    void *a = malloc(0x18), *b = malloc(0x18), *c = malloc(0x18);
    free(a); free(b);
    for (long i = 0; i < many; i++) { void *p = malloc(0x20 + (i % 32) * 0x10); if (i % 3 == 0) free(p); }
    checkpoint();
    printf("%p\n", c);
    return 0;
}
