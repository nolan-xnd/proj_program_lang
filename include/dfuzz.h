#ifndef DFUZZ_H
#define DFUZZ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include <sys/types.h>

#define DF_MAP_SIZE 65536u
#define DF_MAX_INPUT 4096u
#define DF_MAX_CORPUS 1024u
#define DF_OUTPUT_LIMIT 65536u

typedef struct { uint64_t state; } Rng;
typedef struct { uint8_t *data; size_t len; } Input;
typedef struct { Input entries[DF_MAX_CORPUS]; size_t count; } Corpus;
typedef struct {
    pid_t pid;
    int status, exec_errno;
    bool timeout, limited;
    uint8_t out[DF_OUTPUT_LIMIT], err[DF_OUTPUT_LIMIT];
    size_t out_len, err_len;
} Result;
typedef struct {
    int id[2];
    uint8_t *map[2];
    uint8_t seen[2][DF_MAP_SIZE];
} Coverage;
typedef struct {
    const char *target[2];
    unsigned timeout_ms;
    bool ignore_stderr;
    Coverage coverage;
} Runner;

extern volatile sig_atomic_t df_stop;

_Noreturn void die(const char *message);
void *xmalloc(size_t size);
uint64_t hash_bytes(const uint8_t *data, size_t len);
uint64_t rng_next(Rng *rng);
size_t rng_below(Rng *rng, size_t bound);
uint64_t now_ms(void);
Input read_input(const char *path);
void write_file(const char *path, const void *data, size_t len);
void make_dir(const char *path);
void path_join(char *out, size_t cap, const char *dir, const char *name);
size_t mutate(Rng *rng, uint8_t *data, size_t len);
void runner_init(Runner *runner);
void runner_destroy(Runner *runner);
void run_pair(Runner *runner, const uint8_t *data, size_t len, Result result[2]);
unsigned classify(const Runner *runner, const Result result[2]);
uint64_t signature(const Runner *runner, const Result result[2]);
size_t coverage_update(Runner *runner);
void corpus_load(Corpus *corpus, const char *directory);
bool corpus_add(Corpus *corpus, const uint8_t *data, size_t len);
void corpus_free(Corpus *corpus);

#endif
