// Function calls, locals and globals: stepping into user functions, the variables window,
// whole-function disassembly. calls_nodbg is the same source without debug info.
#include <stdio.h>
#include <string.h>

int counter = 7;                 // .data
static char banner[32] = "hi";   // .data, file-local
long total;                      // .bss

struct point { int x, y; };

int add(int a, int b) {
    int sum = a + b;
    counter += sum;
    return sum;
}

void vuln(const char *src) {
    char buf[40];
    long canary_like = 0x4141414141414141;
    struct point p = { 1, 2 };
    strcpy(buf, src);
    total += add(p.x, p.y) + (int)canary_like + buf[0];
}

int main(int argc, char **argv) {
    int r = add(2, 3);
    vuln(argc > 1 ? argv[1] : "AAAA");
    printf("%s %d %d %ld\n", banner, r, counter, total);
    return 0;
}
