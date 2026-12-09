#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    int c = getchar();
    if (c == 'C') raise(SIGSEGV);
    if (c == 'A') abort();
    if (c == 'T') for (;;) pause();
    if (c == 'F') { if (fork() == 0) for (;;) pause(); return 0; }
    if (c == 'O') { for (unsigned i = 0; i < 100000; ++i) putchar('x'); return 0; }
    if (c == 'W') for (;;) { fputs("0123456789abcdef", stdout); fflush(stdout); }
    if (c == 'E') { fputs("diagnostic\n", stderr); return 0; }
    if (c == 'R') return 7;
    if (c == 'U') { volatile int32_t x = INT32_MAX; x += 1; return x == 0; }
    if (c == 'M') {
        volatile size_t index = 16;
        volatile char *p = malloc(1);
        if (!p) return 1;
        p[index] = 42; free((void *)p);
    }
    return 0;
}
