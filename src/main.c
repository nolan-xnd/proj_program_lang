#include "dfuzz.h"
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    Runner runner;
    const char *command, *seeds, *output, *input;
    uint64_t runs, seed, budget;
} Options;

static void usage(FILE *f) {
    fprintf(f, "dfuzz 1.0 - coverage-guided differential fuzzer (Linux, C11)\n"
        "Usage: dfuzz fuzz --left PATH --right PATH --seeds DIR --out NEW_DIR [options]\n"
        "       dfuzz replay --left PATH --right PATH --input FILE [options]\n"
        "       dfuzz minimize --left PATH --right PATH --input FILE --out NEW_FILE [options]\n"
        "Common: --timeout MS (1..60000, default 200), --ignore-stderr\n"
        "Fuzz only: --runs N (1000), --seed N (1)\n"
        "Minimize only: --budget N (1000 attempts)\n"
        "Targets: absolute or relative executable paths; input on stdin; no target arguments.\n"
        "Replay exits: 0 equal, 1 finding, 2 error, 130 interrupted.\n");
}
static _Noreturn void invalid(const char *text) { fprintf(stderr, "error: %s\n", text); usage(stderr); exit(2); }
static uint64_t number(const char *value) {
    if (!*value || *value == '-' || *value == '+') invalid("expected positive decimal integer");
    for (const char *p = value; *p; ++p) if (*p < '0' || *p > '9') invalid("expected decimal integer");
    errno = 0; char *end; unsigned long long n = strtoull(value, &end, 10);
    if (errno || *end || !n) invalid("integer must be in 1..UINT64_MAX");
    return (uint64_t)n;
}
static Options options(int argc, char **argv) {
    Options o = { .runner = { .timeout_ms = 200 }, .runs = 1000, .seed = 1, .budget = 1000 };
    if (argc == 2 && !strcmp(argv[1], "--help")) { usage(stdout); exit(0); }
    if (argc == 2 && !strcmp(argv[1], "--version")) { puts("dfuzz 1.0"); exit(0); }
    if (argc < 2) invalid("missing command");
    o.command = argv[1];
    enum { FUZZ = 1, REPLAY = 2, MINIMIZE = 4, ALL = FUZZ | REPLAY | MINIMIZE };
    enum { LEFT, RIGHT, TIMEOUT, IGNORE_STDERR, SEEDS, RUNS, SEED, INPUT, OUT, BUDGET, COUNT };
    static const struct { const char *name; unsigned modes; } spec[COUNT] = {
        [LEFT] = {"--left", ALL}, [RIGHT] = {"--right", ALL},
        [TIMEOUT] = {"--timeout", ALL}, [IGNORE_STDERR] = {"--ignore-stderr", ALL},
        [SEEDS] = {"--seeds", FUZZ}, [RUNS] = {"--runs", FUZZ}, [SEED] = {"--seed", FUZZ},
        [INPUT] = {"--input", REPLAY | MINIMIZE}, [OUT] = {"--out", FUZZ | MINIMIZE},
        [BUDGET] = {"--budget", MINIMIZE}
    };
    unsigned mode;
    if (!strcmp(o.command, "fuzz")) mode = FUZZ;
    else if (!strcmp(o.command, "replay")) mode = REPLAY;
    else if (!strcmp(o.command, "minimize")) mode = MINIMIZE;
    else invalid("unknown command");

    bool seen[COUNT] = {false};
    for (int i = 2; i < argc; ++i) {
        int key = 0;
        while (key < COUNT && strcmp(argv[i], spec[key].name)) ++key;
        if (key == COUNT) invalid("unknown option");
        if (!(spec[key].modes & mode)) invalid("option unavailable for this command");
        if (seen[key]) invalid("duplicate option");
        seen[key] = true;
        if (key == IGNORE_STDERR) {
            o.runner.ignore_stderr = true;
            continue;
        }
        if (++i == argc || !argv[i][0] || !strncmp(argv[i], "--", 2)) invalid("missing option value");
        const char *v = argv[i];
        switch (key) {
        case LEFT: o.runner.target[0] = v; break;
        case RIGHT: o.runner.target[1] = v; break;
        case SEEDS: o.seeds = v; break;
        case OUT: o.output = v; break;
        case INPUT: o.input = v; break;
        case RUNS: o.runs = number(v); break;
        case SEED: o.seed = number(v); break;
        case BUDGET: o.budget = number(v); break;
        case TIMEOUT: {
            uint64_t n = number(v);
            if (n > 60000) invalid("timeout must be <= 60000 ms");
            o.runner.timeout_ms = (unsigned)n;
            break;
        }
        }
    }
    if (!o.runner.target[0] || !o.runner.target[1]) invalid("--left and --right are required");
    for (int i = 0; i < 2; ++i) {
        struct stat st;
        if (stat(o.runner.target[i], &st) || !S_ISREG(st.st_mode) || access(o.runner.target[i], X_OK)) invalid("target must be an executable regular file");
    }
    if (!strcmp(o.command, "fuzz")) { if (!o.seeds || !o.output) invalid("fuzz requires --seeds and --out"); }
    else if (!o.input || (!strcmp(o.command, "minimize") && !o.output)) invalid("input/output missing");
    return o;
}
static void interrupted(int sig) { (void)sig; df_stop = 1; }
static void print_result(const Runner *runner, const Result r[2]) {
    printf("finding_flags=%u (timeout=1 crash=2 output_limit=4 status=8 stdout=16 stderr=32)\n", classify(runner, r));
    for (int i = 0; i < 2; ++i)
        printf("%s: exit=%d signal=%d timeout=%d limited=%d stdout=%zu stderr=%zu stdout_hash=%016" PRIx64 "\n",
            i ? "right" : "left", WIFEXITED(r[i].status) ? WEXITSTATUS(r[i].status) : -1,
            WIFSIGNALED(r[i].status) ? WTERMSIG(r[i].status) : 0, r[i].timeout, r[i].limited,
            r[i].out_len, r[i].err_len, hash_bytes(r[i].out, r[i].out_len));
}
static void artifact(const Options *o, const uint8_t *data, size_t len, const Result r[2], uint64_t iteration, size_t id) {
    char name[64], dir[4096], path[4096], json[2048];
    snprintf(name, sizeof name, "case-%06zu", id);
    path_join(path, sizeof path, o->output, "findings");
    path_join(dir, sizeof dir, path, name); make_dir(dir);
    path_join(path, sizeof path, dir, "input.bin"); write_file(path, data, len);
    for (int i = 0; i < 2; ++i) {
        snprintf(name, sizeof name, "%s.stdout", i ? "right" : "left");
        path_join(path, sizeof path, dir, name); write_file(path, r[i].out, r[i].out_len);
        snprintf(name, sizeof name, "%s.stderr", i ? "right" : "left");
        path_join(path, sizeof path, dir, name); write_file(path, r[i].err, r[i].err_len);
    }
    int n = snprintf(json, sizeof json,
        "{\n  \"iteration\": %" PRIu64 ", \"seed\": %" PRIu64 ", \"size\": %zu,\n"
        "  \"flags\": %u, \"signature\": \"%016" PRIx64 "\",\n"
        "  \"timeout_ms\": %u, \"ignore_stderr\": %s,\n"
        "  \"left\": {\"wait_status\": %d, \"timeout\": %s, \"output_limit\": %s},\n"
        "  \"right\": {\"wait_status\": %d, \"timeout\": %s, \"output_limit\": %s}\n}\n",
        iteration, o->seed, len, classify(&o->runner, r), signature(&o->runner, r), o->runner.timeout_ms,
        o->runner.ignore_stderr ? "true" : "false", r[0].status, r[0].timeout ? "true" : "false", r[0].limited ? "true" : "false",
        r[1].status, r[1].timeout ? "true" : "false", r[1].limited ? "true" : "false");
    if (n < 0 || (size_t)n >= sizeof json) invalid("metadata overflow");
    path_join(path, sizeof path, dir, "metadata.json"); write_file(path, json, (size_t)n);
}
static int fuzz(Options *o) {
    Corpus corpus = {0}; corpus_load(&corpus, o->seeds);
    /* A fresh directory avoids silent overwrites and ambiguous resumed state. */
    if (mkdir(o->output, 0700)) die("output directory must be new (parent must exist)");
    char path[4096]; path_join(path, sizeof path, o->output, "queue"); make_dir(path);
    path_join(path, sizeof path, o->output, "findings"); make_dir(path);
    uint64_t known[256]; size_t findings = 0, suppressed = 0, edges = 0, initial = corpus.count;
    uint64_t start = now_ms(), completed = 0;
    Rng rng = {o->seed};
    uint8_t input[DF_MAX_INPUT];
    Result *r = xmalloc(2 * sizeof *r);
    runner_init(&o->runner);
    printf("dfuzz: seed=%" PRIu64 " runs=%" PRIu64 " initial_corpus=%zu timeout=%ums\n", o->seed, o->runs, initial, o->runner.timeout_ms);
    fflush(stdout);
    for (uint64_t i = 0; i < o->runs && !df_stop; ++i) {
        Input source = corpus.entries[i < initial ? (size_t)i : rng_below(&rng, corpus.count)];
        size_t len = source.len; memcpy(input, source.data, len);
        if (i >= initial) {
            size_t mutations = 1 + rng_below(&rng, 4);
            for (size_t m = 0; m < mutations; ++m) len = mutate(&rng, input, len);
        }
        run_pair(&o->runner, input, len, r);
        if (df_stop) break;
        ++completed;
        size_t fresh = coverage_update(&o->runner); edges += fresh;
        if (fresh || i < initial) {
            char name[64], dir[4096]; snprintf(name, sizeof name, "id-%08" PRIu64 ".bin", i);
            path_join(dir, sizeof dir, o->output, "queue"); path_join(path, sizeof path, dir, name);
            write_file(path, input, len);
            if (i >= initial) corpus_add(&corpus, input, len);
        }
        unsigned flags = classify(&o->runner, r);
        if (flags) {
            uint64_t sig = signature(&o->runner, r); bool duplicate = false;
            for (size_t j = 0; j < findings; ++j) if (known[j] == sig) duplicate = true;
            if (!duplicate) {
                if (findings < 256) {
                    known[findings] = sig; artifact(o, input, len, r, i, findings++);
                    printf("finding %zu: iteration=%" PRIu64 " flags=%u size=%zu\n", findings, i, flags, len);
                } else ++suppressed;
            }
        }
    }
    uint64_t elapsed = now_ms() - start;
    char json[1024];
    int n = snprintf(json, sizeof json,
        "{\"runs\":%" PRIu64 ",\"seed\":%" PRIu64 ",\"corpus\":%zu,\"coverage_slots\":%zu,"
        "\"findings\":%zu,\"suppressed\":%zu,\"elapsed_ms\":%" PRIu64 ",\"interrupted\":%s}\n",
        completed, o->seed, corpus.count, edges, findings, suppressed, elapsed, df_stop ? "true" : "false");
    if (n < 0 || (size_t)n >= sizeof json) invalid("stats overflow");
    path_join(path, sizeof path, o->output, "stats.json"); write_file(path, json, (size_t)n);
    printf("done: runs=%" PRIu64 " corpus=%zu coverage_slots=%zu findings=%zu elapsed_ms=%" PRIu64 " pairs/sec=%.1f\n",
        completed, corpus.count, edges, findings, elapsed, elapsed ? completed * 1000.0 / (double)elapsed : 0.0);
    if (!edges) fprintf(stderr, "warning: no coverage observed; check target instrumentation\n");
    runner_destroy(&o->runner); corpus_free(&corpus); free(r);
    return df_stop ? 130 : 0;
}
static bool same_event(const Runner *runner, const Result original[2], const Result candidate[2]) {
    if (classify(runner, original) != classify(runner, candidate)) return false;
    for (int i = 0; i < 2; ++i)
        if (original[i].status != candidate[i].status || original[i].timeout != candidate[i].timeout ||
            original[i].limited != candidate[i].limited) return false;
    return true;
}
static int single(Options *o) {
    Input input = read_input(o->input);
    Result *original = xmalloc(2 * sizeof *original), *trial = xmalloc(2 * sizeof *trial);
    runner_init(&o->runner);
    run_pair(&o->runner, input.data, input.len, original);
    if (df_stop) { runner_destroy(&o->runner); free(input.data); free(original); free(trial); return 130; }
    print_result(&o->runner, original);
    int result = classify(&o->runner, original) ? 1 : 0;
    if (!strcmp(o->command, "minimize")) {
        if (!result) { fprintf(stderr, "input has no finding to minimize\n"); result = 2; }
        else {
            struct stat st;
            if (!lstat(o->output, &st) || errno != ENOENT) invalid("minimized output must not exist");
            uint8_t candidate[DF_MAX_INPUT]; uint64_t attempts = 0; size_t before = input.len;
            size_t chunk = input.len ? input.len : 1;
            while (chunk && attempts < o->budget && !df_stop) {
                bool changed = false;
                for (size_t at = 0; at < input.len && attempts < o->budget && !df_stop;) {
                    size_t removed = chunk < input.len - at ? chunk : input.len - at;
                    memcpy(candidate, input.data, at);
                    memcpy(candidate + at, input.data + at + removed, input.len - at - removed);
                    run_pair(&o->runner, candidate, input.len - removed, trial); ++attempts;
                    if (!df_stop && same_event(&o->runner, original, trial)) {
                        input.len -= removed; memcpy(input.data, candidate, input.len); changed = true;
                    } else at += removed;
                }
                if (!changed || chunk > input.len) chunk /= 2;
            }
            /* Greedy deletion gives a locally minimal input if budget permits. */
            if (!df_stop) {
                run_pair(&o->runner, input.data, input.len, trial);
                if (df_stop) result = 130;
                else if (!same_event(&o->runner, original, trial)) { fprintf(stderr, "unstable finding; refusing output\n"); result = 2; }
                else { write_file(o->output, input.data, input.len); printf("minimized: %zu -> %zu bytes, attempts=%" PRIu64 "\n", before, input.len, attempts); result = 0; }
            }
        }
    }
    runner_destroy(&o->runner); free(input.data); free(original); free(trial);
    return df_stop ? 130 : result;
}
int main(int argc, char **argv) {
    struct sigaction action; memset(&action, 0, sizeof action); action.sa_handler = interrupted;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL)) die("sigaction");
    Options o = options(argc, argv);
    return !strcmp(o.command, "fuzz") ? fuzz(&o) : single(&o);
}
