// Writes N bytes of a deterministic pattern to stdout, then waits for a line.
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
    long n = argc > 1 ? atol(argv[1]) : 1 << 20;
    static unsigned char buf[65536];
    long sent = 0;
    while (sent < n) {
        long chunk = n - sent < (long)sizeof buf ? n - sent : (long)sizeof buf;
        for (long i = 0; i < chunk; i++) buf[i] = (unsigned char)((sent + i) * 31 + 7);
        long off = 0;
        while (off < chunk) { ssize_t w = write(1, buf + off, chunk - off); if (w <= 0) return 1; off += w; }
        sent += chunk;
    }
    char line[64];
    if (fgets(line, sizeof line, stdin)) printf("got:%s", line);
    return 0;
}
