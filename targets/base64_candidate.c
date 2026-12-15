#include "io.h"

int main(void) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t data[TARGET_LIMIT + 1], output[TARGET_LIMIT];
    int table[256];
    for (int i = 0; i < 256; ++i) table[i] = -1;
    for (int i = 0; i < 64; ++i) table[(unsigned char)alphabet[i]] = i;
    size_t len, used = 0;
    int status = load(data, &len);
    if (status == 2) return 2;
    if (status || len % 4) return reject();
    size_t padding = 0;
    if (len && data[len-1] == '=') ++padding;
    if (len > 1 && data[len-2] == '=') ++padding;
    uint32_t accumulator = 0; unsigned bits = 0;
    for (size_t i = 0; i < len - padding; ++i) {
        int v = table[data[i]];
        if (v < 0) return reject();
        accumulator = (accumulator << 6) | (unsigned)v; bits += 6;
        if (bits >= 8) { bits -= 8; output[used++] = (uint8_t)(accumulator >> bits); }
    }
    /* Intentional teaching defect: unused padding bits are ignored. */
#ifdef FIX_PADDING
    if (bits && (accumulator & ((1u << bits) - 1))) return reject();
#endif
    return emit(output, used);
}
