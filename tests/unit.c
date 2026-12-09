#include "dfuzz.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    Rng a = {1}, b = {1}; uint8_t x[DF_MAX_INPUT] = {0}, y[DF_MAX_INPUT] = {0};
    size_t nx = 0, ny = 0;
    for (unsigned i = 0; i < 100000; ++i) {
        nx = mutate(&a, x, nx); ny = mutate(&b, y, ny);
        assert(nx <= DF_MAX_INPUT && nx == ny && !memcmp(x, y, nx));
    }
    nx = DF_MAX_INPUT;
    for (unsigned i = 0; i < 10000; ++i) { nx = mutate(&a, x, nx); assert(nx <= DF_MAX_INPUT); }
    assert(hash_bytes((const uint8_t *)"abc", 3) == UINT64_C(0xe71fa2190541574b));
    puts("unit: 110000 mutation steps, deterministic output, bounds, FNV-1a PASS");
    return 0;
}
