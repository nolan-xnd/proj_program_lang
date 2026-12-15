#include "io.h"

static int value(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
int main(void) {
    uint8_t data[TARGET_LIMIT + 1], output[TARGET_LIMIT]; size_t len, used = 0;
    int status = load(data, &len);
    if (status == 2) return 2;
    if (status || len % 4) return reject();
    for (size_t i = 0; i < len; i += 4) {
        int a = value(data[i]), b = value(data[i+1]);
        int c = value(data[i+2]), d = value(data[i+3]);
        if (a < 0 || b < 0) return reject();
        if (data[i+2] == '=') {
            if (data[i+3] != '=' || i + 4 != len || (b & 15)) return reject();
            output[used++] = (uint8_t)((a << 2) | (b >> 4));
        } else if (data[i+3] == '=') {
            if (c < 0 || i + 4 != len || (c & 3)) return reject();
            output[used++] = (uint8_t)((a << 2) | (b >> 4));
            output[used++] = (uint8_t)((b << 4) | (c >> 2));
        } else {
            if (c < 0 || d < 0) return reject();
            output[used++] = (uint8_t)((a << 2) | (b >> 4));
            output[used++] = (uint8_t)((b << 4) | (c >> 2));
            output[used++] = (uint8_t)((c << 6) | d);
        }
    }
    return emit(output, used);
}
