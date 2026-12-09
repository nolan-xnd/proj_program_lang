#include <signal.h>
#include "dfuzz.h"
#include <stdlib.h>
#include <sys/shm.h>

static uint8_t *bitmap;
static uint32_t next_guard;

void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    if (start == stop || *start) return;
    for (uint32_t *p = start; p < stop; ++p) *p = ++next_guard;
    if (!bitmap) {
        const char *value = getenv("DFUZZ_SHM_ID");
        if (value) {
            char *end;
            long id = strtol(value, &end, 10);
            if (*value && !*end && id >= 0 && id <= 2147483647L) {
                void *p = shmat((int)id, NULL, 0);
                if (p != (void *)-1) bitmap = p;
            }
        }
    }
}
void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
    if (bitmap && *guard) bitmap[*guard % DF_MAP_SIZE] = 1;
}
