#ifndef TARGET_IO_H
#define TARGET_IO_H
#include <stdio.h>
#include <stdint.h>
#define TARGET_LIMIT 4096
static int load(uint8_t *data, size_t *len) {
    *len = fread(data, 1, TARGET_LIMIT + 1, stdin);
    if (ferror(stdin)) return 2;
    if (*len > TARGET_LIMIT) return 1;
    return 0;
}
static int reject(void) {
    if (fputs("invalid\n", stderr) == EOF || fflush(stderr)) return 2;
    return 1;
}
static int emit(const uint8_t *data, size_t len) {
    if (fwrite(data, 1, len, stdout) != len || fflush(stdout)) return 2;
    return 0;
}
#endif
