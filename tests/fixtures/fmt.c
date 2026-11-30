// Format string bug for the format-string kit: printf(buf) with a stack buffer, a canary to leak,
// a constant-format printf next to it (safe), and a global to overwrite with %n.
#include <stdio.h>
#include <string.h>

int target = 0;

void step(const char *what) { puts(what); }

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    char buf[128];
    for (int round = 0; round < 2; round++) {
        printf("say: ");
        if (!fgets(buf, sizeof buf, stdin)) return 0;
        printf(buf);                            // the bug
        printf("\n%s\n", "constant format");    // safe
    }
    if (target == 0x1337) puts("pwned!");
    step("done");
    return 0;
}
