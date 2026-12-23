#include "lantern_z.h"
#include <zlib.h>
#include <string.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>

extern char **environ;

static int run(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap,
               size_t *out_len, int window_bits) {
    z_stream s;
    memset(&s, 0, sizeof(s));
    if (inflateInit2(&s, window_bits) != Z_OK) return -1;
    s.next_in = (Bytef *)in;
    s.avail_in = (uInt)in_len;
    s.next_out = out;
    s.avail_out = (uInt)out_cap;
    int rc = inflate(&s, Z_FINISH);
    *out_len = s.total_out;
    inflateEnd(&s);
    if (rc == Z_STREAM_END) return 0;
    if (rc == Z_BUF_ERROR) return -100;
    return rc == Z_DATA_ERROR ? -3 : -2;
}

int lantern_raw_inflate(const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_cap, size_t *out_len) {
    return run(in, in_len, out, out_cap, out_len, -MAX_WBITS);
}

size_t lantern_raw_deflate_bound(size_t in_len) {
    z_stream s;
    memset(&s, 0, sizeof(s));
    deflateInit2(&s, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY);
    size_t bound = deflateBound(&s, (uLong)in_len);
    deflateEnd(&s);
    return bound + 16;
}

int lantern_raw_deflate(const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_cap, size_t *out_len) {
    z_stream s;
    memset(&s, 0, sizeof(s));
    if (deflateInit2(&s, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) != Z_OK)
        return -1;
    s.next_in = (Bytef *)in;
    s.avail_in = (uInt)in_len;
    s.next_out = out;
    s.avail_out = (uInt)out_cap;
    int rc = deflate(&s, Z_FINISH);
    *out_len = s.total_out;
    deflateEnd(&s);
    return rc == Z_STREAM_END ? 0 : -2;
}

static double monotonic_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

int lantern_spawn(const char *exe, char *const argv[],
                  const char *out_path, const char *err_path,
                  double timeout_seconds, int *exit_code) {
    if (exit_code) *exit_code = -1;
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, out_path,
                                     O_WRONLY | O_CREAT | O_TRUNC, 0600);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, err_path,
                                     O_WRONLY | O_CREAT | O_TRUNC, 0600);
    pid_t pid = 0;
    int rc = posix_spawn(&pid, exe, &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    if (rc != 0) return -1;

    int status = 0;
    double start = monotonic_seconds();
    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) break;
        if (w < 0) return -1;
        if (monotonic_seconds() - start >= timeout_seconds) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            return -2;
        }
        usleep(20000);
    }
    if (WIFEXITED(status)) {
        if (exit_code) *exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        if (exit_code) *exit_code = -WTERMSIG(status);
    }
    return 0;
}
