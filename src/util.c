#include <signal.h>
#include "dfuzz.h"
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

_Noreturn void die(const char *message) { perror(message); exit(2); }
void *xmalloc(size_t size) {
    void *p = malloc(size ? size : 1);
    if (!p) die("malloc");
    return p;
}
uint64_t hash_bytes(const uint8_t *data, size_t len) {
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; ++i) { hash ^= data[i]; hash *= UINT64_C(1099511628211); }
    return hash;
}
uint64_t rng_next(Rng *rng) {
    uint64_t x = rng->state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng->state = x;
    return x * UINT64_C(2685821657736338717);
}
size_t rng_below(Rng *rng, size_t bound) { return bound ? (size_t)(rng_next(rng) % bound) : 0; }
uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) die("clock_gettime");
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}
Input read_input(const char *path) {
    /* Opening a FIFO for reading must not block before we can check its type. */
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) die(path);
    struct stat st;
    if (fstat(fd, &st)) die(path);
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        fprintf(stderr, "expected a regular input file: %s\n", path);
        exit(2);
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) die(path);
    Input input = { xmalloc(DF_MAX_INPUT + 1), 0 };
    input.len = fread(input.data, 1, DF_MAX_INPUT + 1, f);
    if (ferror(f)) die("read input");
    if (fclose(f)) die("close input");
    if (input.len > DF_MAX_INPUT) { fprintf(stderr, "input exceeds %u bytes: %s\n", DF_MAX_INPUT, path); exit(2); }
    return input;
}
void write_file(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) die(path);
    const uint8_t *bytes = data;
    while (len) {
        ssize_t n = write(fd, bytes, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            int error = n < 0 ? errno : EIO;
            close(fd);
            unlink(path);
            errno = error;
            die(path);
        }
        bytes += n;
        len -= (size_t)n;
    }
    if (close(fd)) {
        int error = errno;
        unlink(path);
        errno = error;
        die(path);
    }
}
void make_dir(const char *path) {
    if (mkdir(path, 0700) && errno != EEXIST) die(path);
    struct stat st;
    if (stat(path, &st) || !S_ISDIR(st.st_mode)) { errno = ENOTDIR; die(path); }
}
void path_join(char *out, size_t cap, const char *dir, const char *name) {
    int n = snprintf(out, cap, "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= cap) { errno = ENAMETOOLONG; die("path"); }
}
