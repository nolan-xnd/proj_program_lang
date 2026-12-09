#include <signal.h>
#include "dfuzz.h"
#include <string.h>

size_t mutate(Rng *rng, uint8_t *data, size_t len) {
    static const uint8_t interesting[] = {0, 1, 16, 31, 32, 63, 64, 127, 128, 254, 255};
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    size_t at = rng_below(rng, len);
    switch (rng_below(rng, 7)) {
    case 0:
        if (len) data[at] ^= (uint8_t)(1u << rng_below(rng, 8));
        break;
    case 1:
        if (len) data[at] = (uint8_t)rng_next(rng);
        break;
    case 2:
        if (len) data[at] = (uint8_t)(data[at] + (int)rng_below(rng, 35) - 17);
        break;
    case 3:
        if (len) data[at] = interesting[rng_below(rng, sizeof interesting)];
        break;
    case 4:
        if (len < DF_MAX_INPUT) {
            at = rng_below(rng, len + 1);
            memmove(data + at + 1, data + at, len - at);
            data[at] = (uint8_t)rng_next(rng);
            ++len;
        }
        break;
    case 5:
        if (len) { memmove(data + at, data + at + 1, len - at - 1); --len; }
        break;
    default:
        if (len) data[at] = (uint8_t)alphabet[rng_below(rng, sizeof alphabet - 1)];
        break;
    }
    if (!len && rng_below(rng, 2)) data[len++] = (uint8_t)rng_next(rng);
    return len;
}
