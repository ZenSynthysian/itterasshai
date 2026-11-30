// Runs for a while so we can observe GDB while the inferior is running.
#include <stdio.h>
#include <unistd.h>

void tick(int i) { printf("tick %d\n", i); fflush(stdout); }

int main(void) {
    for (int i = 0; i < 4; i++) { tick(i); usleep(500 * 1000); }
    return 0;
}
