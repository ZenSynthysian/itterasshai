// Freed chunks in tcache with the pointers kept (use-after-free style), like a CTF note manager:
// safe-linked `next` pointers (glibc >= 2.32) for the linked-list viewer and the Heap view.
#include <stdio.h>
#include <stdlib.h>

char *pages[3];

void checkpoint(void) { puts("checkpoint"); }

int main(void) {
    for (int i = 0; i < 3; i++) pages[i] = malloc(0x20);
    for (int i = 0; i < 3; i++) free(pages[i]);  // tcache 0x30: pages[2] -> pages[1] -> pages[0]
    checkpoint();
    return 0;
}
