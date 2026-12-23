#ifndef LANTERN_Z_H
#define LANTERN_Z_H

#include <stddef.h>
#include <stdint.h>

// Raw inflate (zip/deflate stream, no zlib header).
// Returns 0 on success. On error returns a negative zlib code, or -100 if the
// output buffer is too small (then *out_len holds the required size).
int lantern_raw_inflate(const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_cap, size_t *out_len);

// Raw deflate. Returns 0 on success, negative on error.
int lantern_raw_deflate(const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_cap, size_t *out_len);

// Upper bound for raw_deflate output.
size_t lantern_raw_deflate_bound(size_t in_len);

// Runs an executable with argv (NULL-terminated, argv[0] = executable),
// redirecting stdout/stderr to the given files. Waits up to timeout_seconds.
// Returns 0 when the child exited (exit code or negative signal in *exit_code),
// -1 when the child could not be started, -2 on timeout (child killed).
int lantern_spawn(const char *exe, char *const argv[],
                  const char *out_path, const char *err_path,
                  double timeout_seconds, int *exit_code);

#endif
