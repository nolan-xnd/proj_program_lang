#include "dfuzz.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

volatile sig_atomic_t df_stop;

void runner_init(Runner *runner) {
    for (int i = 0; i < 2; ++i) { runner->coverage.id[i] = -1; runner->coverage.map[i] = NULL; }
    for (int i = 0; i < 2; ++i) {
        int id = shmget(IPC_PRIVATE, DF_MAP_SIZE, IPC_CREAT | 0600);
        if (id < 0) { runner_destroy(runner); die("shmget"); }
        runner->coverage.id[i] = id;
        void *map = shmat(id, NULL, 0);
        if (map == (void *)-1) { runner_destroy(runner); die("shmat"); }
        runner->coverage.map[i] = map;
        /* Linux permits attachment after IPC_RMID while our attachment exists. */
        if (shmctl(id, IPC_RMID, NULL)) { runner_destroy(runner); die("shmctl"); }
    }
    memset(runner->coverage.seen, 0, sizeof runner->coverage.seen);
}
void runner_destroy(Runner *runner) {
    for (int i = 0; i < 2; ++i) {
        if (runner->coverage.map[i]) shmdt(runner->coverage.map[i]);
        if (runner->coverage.id[i] >= 0) shmctl(runner->coverage.id[i], IPC_RMID, NULL);
        runner->coverage.map[i] = NULL; runner->coverage.id[i] = -1;
    }
}
static void pipe_create(int fd[2]) {
    if (pipe(fd)) die("pipe");
    for (int i = 0; i < 2; ++i)
        if (fcntl(fd[i], F_SETFD, FD_CLOEXEC) < 0) die("fcntl");
}
static _Noreturn void child_error(int fd) {
    int saved = errno;
    (void)write(fd, &saved, sizeof saved);
    _exit(127);
}
static pid_t spawn(const Runner *runner, int index, const uint8_t *data, size_t len, int pipes[3][2]) {
    for (int i = 0; i < 3; ++i) pipe_create(pipes[i]);
    FILE *input = tmpfile();
    if (!input) die("tmpfile");
    if (fwrite(data, 1, len, input) != len || fflush(input) || fseek(input, 0, SEEK_SET)) die("prepare stdin");
    if (fcntl(fileno(input), F_SETFD, FD_CLOEXEC) < 0) die("fcntl stdin");
    pid_t pid = fork();
    if (pid < 0) die("fork");
    if (!pid) {
        if (setpgid(0, 0)) child_error(pipes[2][1]);
        struct rlimit core = {0, 0};
        if (setrlimit(RLIMIT_CORE, &core)) child_error(pipes[2][1]);
        if (dup2(fileno(input), STDIN_FILENO) < 0 || dup2(pipes[0][1], STDOUT_FILENO) < 0 ||
            dup2(pipes[1][1], STDERR_FILENO) < 0) child_error(pipes[2][1]);
        char id[32]; snprintf(id, sizeof id, "%d", runner->coverage.id[index]);
        if (setenv("DFUZZ_SHM_ID", id, 1) ||
            setenv("ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1:symbolize=0", 1) ||
            setenv("UBSAN_OPTIONS", "halt_on_error=1:abort_on_error=1:print_stacktrace=0", 1)) child_error(pipes[2][1]);
        char *const argv[] = {(char *)runner->target[index], NULL};
        execv(argv[0], argv);
        child_error(pipes[2][1]);
    }
    fclose(input);
    (void)setpgid(pid, pid);
    for (int i = 0; i < 3; ++i) {
        close(pipes[i][1]);
        int flags = fcntl(pipes[i][0], F_GETFL);
        if (flags < 0 || fcntl(pipes[i][0], F_SETFL, flags | O_NONBLOCK) < 0) die("nonblock");
    }
    return pid;
}
static void drain(int *fd, Result *r, int channel) {
    uint8_t buffer[4096];
    /* A budget prevents an endlessly writing target from starving the deadline. */
    for (int reads = 0; reads < 16; ++reads) {
        ssize_t n = read(*fd, buffer, sizeof buffer);
        if (!n) { close(*fd); *fd = -1; return; }
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            die("read child pipe");
        }
        if (channel == 2) {
            if ((size_t)n == sizeof(int)) memcpy(&r->exec_errno, buffer, sizeof(int));
            continue;
        }
        uint8_t *dest = channel ? r->err : r->out;
        size_t *used = channel ? &r->err_len : &r->out_len;
        size_t keep = (size_t)n;
        if (keep > DF_OUTPUT_LIMIT - *used) { keep = DF_OUTPUT_LIMIT - *used; r->limited = true; }
        memcpy(dest + *used, buffer, keep); *used += keep;
    }
}
void run_pair(Runner *runner, const uint8_t *data, size_t len, Result result[2]) {
    int pipes[2][3][2]; bool reaped[2] = {false, false};
    memset(result, 0, 2 * sizeof *result);
    uint64_t start = now_ms();
    for (int i = 0; i < 2; ++i) {
        memset(runner->coverage.map[i], 0, DF_MAP_SIZE);
        result[i].pid = spawn(runner, i, data, len, pipes[i]);
    }
    for (;;) {
        /* Use one decision for both children and the loop exit. A deadline
         * crossing mid-pass must never bypass the kill/wait cleanup. */
        const bool stopping = df_stop || now_ms() - start >= runner->timeout_ms;
        bool complete = true;
        for (int i = 0; i < 2; ++i) {
            if (!reaped[i]) {
                pid_t got = waitpid(result[i].pid, &result[i].status, WNOHANG);
                if (got < 0 && errno != EINTR) die("waitpid");
                if (got == result[i].pid) reaped[i] = true;
            }
            for (int j = 0; j < 3; ++j) if (pipes[i][j][0] >= 0) drain(&pipes[i][j][0], &result[i], j);
            bool open = false;
            for (int j = 0; j < 3; ++j) open |= pipes[i][j][0] >= 0;
            if (!reaped[i] || open) complete = false;
            if (stopping) {
                if (!reaped[i] || open) result[i].timeout = !df_stop;
                (void)kill(-result[i].pid, SIGKILL);
                for (int j = 0; j < 3; ++j) if (pipes[i][j][0] >= 0) { close(pipes[i][j][0]); pipes[i][j][0] = -1; }
                if (!reaped[i]) {
                    while (waitpid(result[i].pid, &result[i].status, 0) < 0) if (errno != EINTR) die("waitpid kill");
                    reaped[i] = true;
                }
            }
        }
        if (complete || stopping) break;
        if (df_stop) continue;
        struct pollfd fds[6]; size_t count = 0;
        for (int i = 0; i < 2; ++i) for (int j = 0; j < 3; ++j)
            if (pipes[i][j][0] >= 0) fds[count++] = (struct pollfd){pipes[i][j][0], POLLIN, 0};
        if (poll(fds, count, 1) < 0 && errno != EINTR) die("poll");
    }
    for (int i = 0; i < 2; ++i) {
        /* Clean up descendants even when the leader exited successfully. */
        (void)kill(-result[i].pid, SIGKILL);
        if (result[i].exec_errno) { errno = result[i].exec_errno; die(runner->target[i]); }
    }
}
static bool different(const uint8_t *a, size_t na, const uint8_t *b, size_t nb) {
    return na != nb || memcmp(a, b, na) != 0;
}
unsigned classify(const Runner *runner, const Result r[2]) {
    unsigned flags = 0;
    if (r[0].timeout || r[1].timeout) flags |= 1;
    if ((!r[0].timeout && WIFSIGNALED(r[0].status)) || (!r[1].timeout && WIFSIGNALED(r[1].status))) flags |= 2;
    if (r[0].limited || r[1].limited) flags |= 4;
    if (r[0].status != r[1].status) flags |= 8;
    if (different(r[0].out, r[0].out_len, r[1].out, r[1].out_len)) flags |= 16;
    if (!runner->ignore_stderr && different(r[0].err, r[0].err_len, r[1].err, r[1].err_len)) flags |= 32;
    return flags;
}
uint64_t signature(const Runner *runner, const Result r[2]) {
    unsigned flags = classify(runner, r);
    /* Faults group by signal/exit status, not unstable addresses or PIDs. */
    uint64_t words[9] = { flags, (unsigned)r[0].status, (unsigned)r[1].status,
        r[0].timeout, r[1].timeout, r[0].limited, r[1].limited, 0, 0 };
    if (!(flags & 7)) {
        words[7] = hash_bytes(r[0].out, r[0].out_len) ^ (hash_bytes(r[1].out, r[1].out_len) << 1);
        if (!runner->ignore_stderr) words[8] = hash_bytes(r[0].err, r[0].err_len) ^ (hash_bytes(r[1].err, r[1].err_len) << 1);
    }
    return hash_bytes((uint8_t *)words, sizeof words);
}
size_t coverage_update(Runner *runner) {
    size_t fresh = 0;
    for (int i = 0; i < 2; ++i) for (size_t j = 0; j < DF_MAP_SIZE; ++j)
        if (runner->coverage.map[i][j] && !runner->coverage.seen[i][j]) {
            runner->coverage.seen[i][j] = 1; ++fresh;
        }
    return fresh;
}
