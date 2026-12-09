#ifndef TARGET_IO_H
#define TARGET_IO_H
#include <stdio.h>
#include <stdint.h>
#define TARGET_LIMIT 4096
static int load(uint8_t *data, size_t *len) {
    *len = fread(data, 1, TARGET_LIMIT + 1, stdin);
    if (ferror(stdin) || *len > TARGET_LIMIT) return -1;
    return 0;
}
static int reject(void) { fputs("invalid\n", stderr); return 1; }
#endif
