// Stack overflow target: the main demo binary used in the mockups.
#include <stdio.h>
#include <stdlib.h>

void win(void) { puts("win!"); exit(0); }

int main(void) {
    char name[64];
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("What's your name? ");
    gets(name);
    printf("Hello %s\n", name);
    return 0;
}
