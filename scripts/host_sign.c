// Host-side ad-hoc signer used while building the bundled helper binaries.
// Uses the same portable signing core as the device helper.
#include "lantern_sign.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long size = ftell(f);
    if (size < 0) { fclose(f); return NULL; }
    rewind(f);
    uint8_t *buf = malloc((size_t)size + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, (size_t)size, f);
    fclose(f);
    if (got != (size_t)size) { free(buf); return NULL; }
    buf[size] = 0;
    *out_len = (size_t)size;
    return buf;
}

static int write_file(const char *path, const uint8_t *data, size_t len, int mode) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    if (len && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
    fclose(f);
    chmod(path, (mode_t)mode);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: host_sign <input-macho> <output-macho> <entitlements.plist> [team-id]\n");
        return 2;
    }
    size_t in_len = 0, ent_len = 0;
    uint8_t *in = read_file(argv[1], &in_len);
    if (!in) { fprintf(stderr, "host_sign: cannot read %s\n", argv[1]); return 1; }
    uint8_t *ents = read_file(argv[3], &ent_len);
    if (!ents) { fprintf(stderr, "host_sign: cannot read %s\n", argv[3]); free(in); return 1; }

    uint8_t *out = NULL;
    size_t out_len = 0;
    char err[512] = {0};
    int rc = lantern_sign_adhoc(in, in_len,
                                ent_len ? ents : NULL, ent_len,
                                argc > 4 ? argv[4] : NULL,
                                &out, &out_len, err, sizeof(err));
    free(in);
    free(ents);
    if (rc != LANTERN_SIGN_OK) {
        fprintf(stderr, "host_sign: signing failed (%d): %s\n", rc, err);
        if (out) lantern_free(out);
        return 1;
    }
    if (write_file(argv[2], out, out_len, 0755) != 0) {
        fprintf(stderr, "host_sign: cannot write %s\n", argv[2]);
        lantern_free(out);
        return 1;
    }
    lantern_free(out);
    return 0;
}
