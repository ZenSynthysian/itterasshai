// Heap scenarios for the heap map: frees into tcache and fastbins, a malloc back out, a
// corrupted (misaligned) tcache next, and a double free across bins.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void step(const char *what) { puts(what); }

int main(void) {
    char *a = malloc(0x28), *b = malloc(0x28), *c = malloc(0x28);
    strcpy(a, "AAAA"); strcpy(b, "BBBB"); strcpy(c, "CCCC");
    step("allocated");
    free(a); free(b);
    step("freed a, b");
    char *d = malloc(0x28);  // takes b back from tcache
    strcpy(d, "DDDD");
    step("malloc took b back");
    free(c);
    *(unsigned long *)c ^= 0x8;  // poison c's next: misaligned after unmangling
    step("poisoned c");
    return 0;
}
