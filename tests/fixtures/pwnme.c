// A small menu-style challenge for the payload checker, the ROP chain view and remote runs:
// stdio inputs that cut payloads (fgets at a newline/size, scanf at whitespace), a strcpy that
// stops at \0, and a read() overflow with gadgets for a ROP chain.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

char note[64];
char shell[] = "/bin/sh";

void gadgets(void) {
    __asm__ volatile("pop %rdi; ret");
    __asm__ volatile("pop %rsi; pop %r15; ret");
}

void step(const char *what) { puts(what); }

void vuln(void) {
    char buf[32];
    puts("payload:");
    read(0, buf, 0x200);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char name[32], word[32];
    printf("name: ");
    fgets(name, sizeof name, stdin);
    printf("word: ");
    scanf("%31s", word);
    getchar();
    strcpy(note, name);
    step("inputs done");
    vuln();
    puts("bye");
    return 0;
}
