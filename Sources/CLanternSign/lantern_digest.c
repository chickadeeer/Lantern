#include "include/lantern_sign.h"
#include "lantern_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void lantern_free(void *p) { free(p); }

const char *lantern_version(void) { return "1.0.0"; }

void ls_buf_init(ls_buf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->failed = 0;
}

void ls_buf_free(ls_buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

int ls_buf_reserve(ls_buf *b, size_t extra) {
    if (b->failed) return -1;
    if (extra > SIZE_MAX - b->len) {
        b->failed = 1;
        return -1;
    }
    size_t need = b->len + extra;
    if (need <= b->cap) return 0;
    size_t cap = b->cap ? b->cap : 64;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    uint8_t *p = (uint8_t *)realloc(b->data, cap);
    if (!p) {
        b->failed = 1;
        return -1;
    }
    b->data = p;
    b->cap = cap;
    return 0;
}

int ls_buf_append(ls_buf *b, const void *bytes, size_t len) {
    if (len == 0) return b->failed ? -1 : 0;
    if (ls_buf_reserve(b, len) != 0) return -1;
    memcpy(b->data + b->len, bytes, len);
    b->len += len;
    return 0;
}

int ls_buf_append_u8(ls_buf *b, uint8_t v) {
    if (ls_buf_reserve(b, 1) != 0) return -1;
    b->data[b->len++] = v;
    return 0;
}

int ls_buf_append_be32(ls_buf *b, uint32_t v) {
    uint8_t t[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    return ls_buf_append(b, t, 4);
}

int ls_buf_append_be64(ls_buf *b, uint64_t v) {
    uint8_t t[8];
    for (int i = 0; i < 8; i++) t[i] = (uint8_t)(v >> (56 - i * 8));
    return ls_buf_append(b, t, 8);
}

static int put_der_length(ls_buf *b, size_t len) {
    if (len < 0x80) return ls_buf_append_u8(b, (uint8_t)len);
    uint8_t tmp[8];
    int n = 0;
    size_t v = len;
    while (v > 0) {
        tmp[n++] = (uint8_t)(v & 0xff);
        v >>= 8;
    }
    if (n > 4) return -1;
    if (ls_buf_append_u8(b, (uint8_t)(0x80 | n)) != 0) return -1;
    for (int i = n - 1; i >= 0; i--) {
        if (ls_buf_append_u8(b, tmp[i]) != 0) return -1;
    }
    return 0;
}

int ls_buf_append_tlv(ls_buf *b, uint8_t tag, const void *content, size_t content_len) {
    if (ls_buf_append_u8(b, tag) != 0) return -1;
    if (put_der_length(b, content_len) != 0) return -1;
    return ls_buf_append(b, content, content_len);
}

uint8_t *ls_buf_detach(ls_buf *b, size_t *out_len) {
    if (b->failed) {
        ls_buf_free(b);
        return NULL;
    }
    uint8_t *p = b->data;
    if (!p) {
        p = (uint8_t *)malloc(1);
        if (!p) return NULL;
    }
    if (out_len) *out_len = b->len;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    return p;
}

void ls_set_err(char *err, size_t errlen, const char *msg) {
    if (!err || errlen == 0) return;
    snprintf(err, errlen, "%s", msg ? msg : "");
}

void ls_set_errf(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

// MARK: - SHA-1

typedef struct {
    uint32_t h[5];
    uint64_t total;
    uint8_t block[64];
    size_t block_len;
} sha1_ctx;

static uint32_t rol32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

static void sha1_transform(sha1_ctx *c, const uint8_t *p) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    }
    for (int i = 16; i < 80; i++) w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = c->h[0], b = c->h[1], d = c->h[2], e = c->h[3], f = c->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t k, t;
        if (i < 20) {
            t = (b & d) | ((~b) & e);
            k = 0x5a827999;
        } else if (i < 40) {
            t = b ^ d ^ e;
            k = 0x6ed9eba1;
        } else if (i < 60) {
            t = (b & d) | (b & e) | (d & e);
            k = 0x8f1bbcdc;
        } else {
            t = b ^ d ^ e;
            k = 0xca62c1d6;
        }
        uint32_t tmp = rol32(a, 5) + t + f + k + w[i];
        f = e;
        e = d;
        d = rol32(b, 30);
        b = a;
        a = tmp;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += d;
    c->h[3] += e;
    c->h[4] += f;
}

void lantern_sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
    sha1_ctx c;
    c.h[0] = 0x67452301;
    c.h[1] = 0xefcdab89;
    c.h[2] = 0x98badcfe;
    c.h[3] = 0x10325476;
    c.h[4] = 0xc3d2e1f0;
    c.total = 0;
    c.block_len = 0;
    const uint8_t *p = data;
    size_t left = len;
    while (left > 0) {
        size_t take = 64 - c.block_len;
        if (take > left) take = left;
        memcpy(c.block + c.block_len, p, take);
        c.block_len += take;
        p += take;
        left -= take;
        c.total += take;
        if (c.block_len == 64) {
            sha1_transform(&c, c.block);
            c.block_len = 0;
        }
    }
    uint64_t bits = c.total * 8;
    c.block[c.block_len++] = 0x80;
    if (c.block_len > 56) {
        memset(c.block + c.block_len, 0, 64 - c.block_len);
        sha1_transform(&c, c.block);
        c.block_len = 0;
    }
    memset(c.block + c.block_len, 0, 56 - c.block_len);
    for (int i = 0; i < 8; i++) c.block[56 + i] = (uint8_t)(bits >> (56 - i * 8));
    sha1_transform(&c, c.block);
    for (int i = 0; i < 5; i++) {
        out[i * 4] = (uint8_t)(c.h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c.h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c.h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)c.h[i];
    }
}

// MARK: - SHA-256

typedef struct {
    uint32_t h[8];
    uint64_t total;
    uint8_t block[64];
    size_t block_len;
} sha256_ctx;

static const uint32_t sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static uint32_t ror32(uint32_t v, int n) { return (v >> n) | (v << (32 - n)); }

static void sha256_transform(sha256_ctx *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = c->h[0], b = c->h[1], d = c->h[2], e = c->h[3];
    uint32_t f = c->h[4], g = c->h[5], h = c->h[6], i0 = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(f, 6) ^ ror32(f, 11) ^ ror32(f, 25);
        uint32_t ch = (f & g) ^ ((~f) & h);
        uint32_t temp1 = i0 + S1 + ch + sha256_k[i] + w[i];
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & b) ^ (a & d) ^ (b & d);
        uint32_t temp2 = S0 + maj;
        i0 = h;
        h = g;
        g = f;
        f = e + temp1;
        e = d;
        d = b;
        b = a;
        a = temp1 + temp2;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += d;
    c->h[3] += e;
    c->h[4] += f;
    c->h[5] += g;
    c->h[6] += h;
    c->h[7] += i0;
}

void lantern_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    sha256_ctx c;
    static const uint32_t init[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    memcpy(c.h, init, sizeof(init));
    c.total = 0;
    c.block_len = 0;
    const uint8_t *p = data;
    size_t left = len;
    while (left > 0) {
        size_t take = 64 - c.block_len;
        if (take > left) take = left;
        memcpy(c.block + c.block_len, p, take);
        c.block_len += take;
        p += take;
        left -= take;
        c.total += take;
        if (c.block_len == 64) {
            sha256_transform(&c, c.block);
            c.block_len = 0;
        }
    }
    uint64_t bits = c.total * 8;
    c.block[c.block_len++] = 0x80;
    if (c.block_len > 56) {
        memset(c.block + c.block_len, 0, 64 - c.block_len);
        sha256_transform(&c, c.block);
        c.block_len = 0;
    }
    memset(c.block + c.block_len, 0, 56 - c.block_len);
    for (int i = 0; i < 8; i++) c.block[56 + i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_transform(&c, c.block);
    for (int i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(c.h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c.h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c.h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)c.h[i];
    }
}

// MARK: - Base64

static size_t ls_base64_encode(const uint8_t *in, size_t len, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
        i += 3;
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len) v |= (uint32_t)in[i + 1] << 8;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
    return o;
}

size_t ls_base64_encode_internal(const uint8_t *in, size_t len, char *out) {
    return ls_base64_encode(in, len, out);
}
