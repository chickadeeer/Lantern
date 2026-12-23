#include "include/lantern_sign.h"
#include "lantern_internal.h"

#include <stdlib.h>
#include <string.h>

// Minimal unsigned big integer in base 2^32, little-endian limbs.
// Only the operations needed for RSA PKCS#1 v1.5 signing are implemented.

typedef struct {
    uint32_t *d;
    size_t n; // allocated limb count
} bn;

static uint32_t *alloc_limbs(size_t n) {
    if (n == 0) n = 1;
    return (uint32_t *)calloc(n, sizeof(uint32_t));
}

static void bn_init(bn *a, size_t n) {
    a->d = alloc_limbs(n);
    a->n = n;
    if (!a->d) a->n = 0;
}

static void bn_free(bn *a) {
    free(a->d);
    a->d = NULL;
    a->n = 0;
}

static void bn_zero(bn *a) {
    if (a->d) memset(a->d, 0, a->n * sizeof(uint32_t));
}

static void bn_copy(bn *dst, const bn *src) {
    if (!dst->d || !src->d) return;
    size_t n = dst->n < src->n ? dst->n : src->n;
    memset(dst->d, 0, dst->n * sizeof(uint32_t));
    memcpy(dst->d, src->d, n * sizeof(uint32_t));
}

static void bn_from_be(bn *a, const uint8_t *bytes, size_t len) {
    bn_zero(a);
    if (!a->d) return;
    // Skip leading zero bytes so a 2048-bit value fits its intended limbs.
    while (len > 0 && *bytes == 0) {
        bytes++;
        len--;
    }
    for (size_t i = 0; i < len; i++) {
        size_t bitpos = (len - 1 - i) * 8;
        size_t limb = bitpos / 32;
        size_t shift = bitpos % 32;
        if (limb < a->n) a->d[limb] |= ((uint32_t)bytes[i]) << shift;
    }
}

static int bn_to_be(const bn *a, uint8_t *out, size_t out_len) {
    if (!a->d) return -1;
    for (size_t i = 0; i < out_len; i++) out[i] = 0;
    for (size_t i = 0; i < a->n; i++) {
        uint32_t limb = a->d[i];
        for (int b = 0; b < 4; b++) {
            size_t byte_index = i * 4 + (size_t)b;
            if (byte_index >= out_len) {
                if ((limb >> (b * 8)) & 0xff) return -1;
                continue;
            }
            out[out_len - 1 - byte_index] = (uint8_t)((limb >> (b * 8)) & 0xff);
        }
    }
    return 0;
}

static size_t bn_trim_len(const bn *a) {
    size_t n = a->n;
    while (n > 0 && a->d[n - 1] == 0) n--;
    return n;
}

static size_t bn_bitlen(const bn *a) {
    size_t n = bn_trim_len(a);
    if (n == 0) return 0;
    uint32_t top = a->d[n - 1];
    size_t bits = (n - 1) * 32;
    while (top) {
        bits++;
        top >>= 1;
    }
    return bits;
}

static int bn_getbit(const bn *a, size_t bit) {
    size_t limb = bit / 32;
    if (limb >= a->n) return 0;
    return (a->d[limb] >> (bit % 32)) & 1;
}

static int bn_cmp_len(const uint32_t *a, size_t an, const uint32_t *b, size_t bnlen) {
    while (an > 0 && a[an - 1] == 0) an--;
    while (bnlen > 0 && b[bnlen - 1] == 0) bnlen--;
    if (an != bnlen) return an > bnlen ? 1 : -1;
    for (size_t i = an; i > 0; i--) {
        if (a[i - 1] != b[i - 1]) return a[i - 1] > b[i - 1] ? 1 : -1;
    }
    return 0;
}

static int bn_cmp(const bn *a, const bn *b) {
    return bn_cmp_len(a->d, a->n, b->d, b->n);
}

// a = (a << 1) | bit; a must have one extra zero limb at the top.
static void bn_shift_left1_inplace(uint32_t *a, size_t n, int bit) {
    uint32_t carry = (uint32_t)bit;
    for (size_t i = 0; i < n; i++) {
        uint32_t next = a[i] >> 31;
        a[i] = (a[i] << 1) | carry;
        carry = next;
    }
}

// a -= b; assumes a >= b and same limb count. Returns the final borrow.
static uint32_t bn_sub_with_borrow(uint32_t *a, const uint32_t *b, size_t n) {
    uint64_t borrow = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t av = a[i];
        uint64_t bv = (uint64_t)b[i] + borrow;
        if (av >= bv) {
            a[i] = (uint32_t)(av - bv);
            borrow = 0;
        } else {
            a[i] = (uint32_t)(((uint64_t)1 << 32) + av - bv);
            borrow = 1;
        }
    }
    return (uint32_t)borrow;
}

static void bn_sub_inplace(uint32_t *a, const uint32_t *b, size_t n) {
    (void)bn_sub_with_borrow(a, b, n);
}

// out = a + b (same size n)
static void bn_add_inplace(uint32_t *a, const uint32_t *b, size_t n) {
    uint64_t carry = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t sum = (uint64_t)a[i] + b[i] + carry;
        a[i] = (uint32_t)sum;
        carry = sum >> 32;
    }
}

// out has a.n+b.n limbs
static void bn_mul(const bn *a, const bn *b, bn *out) {
    bn_zero(out);
    if (!out->d) return;
    for (size_t i = 0; i < a->n; i++) {
        unsigned __int128 carry = 0;
        uint64_t ai = a->d[i];
        if (ai == 0) continue;
        for (size_t j = 0; j < b->n; j++) {
            size_t k = i + j;
            if (k >= out->n) break;
            unsigned __int128 cur = (unsigned __int128)out->d[k] +
                                    (unsigned __int128)ai * b->d[j] + carry;
            out->d[k] = (uint32_t)cur;
            carry = cur >> 32;
        }
        size_t k = i + b->n;
        while (carry && k < out->n) {
            unsigned __int128 cur = (unsigned __int128)out->d[k] + carry;
            out->d[k] = (uint32_t)cur;
            carry = cur >> 32;
            k++;
        }
    }
}

// out = dividend mod m. out->n == m->n. tmp must have m->n+1 limbs.
static void bn_mod(const bn *dividend, const bn *m, bn *out, bn *tmp) {
    bn_zero(tmp);
    size_t bits = bn_bitlen(dividend);
    size_t rn = m->n + 1;
    for (size_t i = bits; i > 0; i--) {
        int bit = bn_getbit(dividend, i - 1);
        bn_shift_left1_inplace(tmp->d, rn, bit);
        if (bn_cmp_len(tmp->d, rn, m->d, m->n) >= 0) {
            uint32_t borrow = bn_sub_with_borrow(tmp->d, m->d, m->n);
            if (borrow && tmp->d[rn - 1] > 0) tmp->d[rn - 1]--;
        }
    }
    bn_zero(out);
    size_t copy = out->n < tmp->n ? out->n : tmp->n;
    memcpy(out->d, tmp->d, copy * sizeof(uint32_t));
}

// out = (a * b) mod m. prod and rem are scratch (prod 2*max limbs, rem m limbs, tmp m+1 limbs).
static void bn_modmul(const bn *a, const bn *b, const bn *m, bn *out, bn *prod, bn *rem, bn *tmp) {
    bn_mul(a, b, prod);
    bn_mod(prod, m, rem, tmp);
    bn_copy(out, rem);
}

// out = base^exp mod m. out may alias base.
static int bn_modexp(const bn *base, const bn *exp, const bn *m, bn *out) {
    size_t n = m->n;
    size_t pn = n * 2 + 2;
    bn prod, rem, tmp, bmod, result;
    bn_init(&prod, pn);
    bn_init(&rem, n);
    bn_init(&tmp, n + 1);
    bn_init(&bmod, n);
    bn_init(&result, n);
    int rc = -1;
    if (!prod.d || !rem.d || !tmp.d || !bmod.d || !result.d) goto done;

    bn_mod(base, m, &bmod, &tmp);
    bn_zero(&result);
    result.d[0] = 1;
    bn_mod(&result, m, &result, &tmp);

    size_t bits = bn_bitlen(exp);
    for (size_t i = bits; i > 0; i--) {
        bn_modmul(&result, &result, m, &result, &prod, &rem, &tmp);
        if (bn_getbit(exp, i - 1)) {
            bn_modmul(&result, &bmod, m, &result, &prod, &rem, &tmp);
        }
    }
    bn_copy(out, &result);
    rc = 0;
done:
    bn_free(&prod);
    bn_free(&rem);
    bn_free(&tmp);
    bn_free(&bmod);
    bn_free(&result);
    return rc;
}

// MARK: - PKCS#1 private key parsing

typedef struct {
    bn n, e, d, p, q, dP, dQ, qInv;
    int have_crt;
} rsa_key;

static void rsa_key_free(rsa_key *k) {
    bn_free(&k->n);
    bn_free(&k->e);
    bn_free(&k->d);
    bn_free(&k->p);
    bn_free(&k->q);
    bn_free(&k->dP);
    bn_free(&k->dQ);
    bn_free(&k->qInv);
    memset(k, 0, sizeof(*k));
}

static int parse_rsa_key(const uint8_t *der, size_t len, rsa_key *k, char *err, size_t errlen) {
    memset(k, 0, sizeof(*k));
    ls_tlv seq;
    if (ls_tlv_read(der, len, &seq) != 0 || seq.tag != 0x30) {
        ls_set_err(err, errlen, "RSA key is not a DER SEQUENCE");
        return LANTERN_SIGN_ERR_CRYPTO;
    }
    const uint8_t *p = seq.content;
    size_t left = seq.content_len;
    const uint8_t *ints[9];
    size_t int_lens[9];
    int count = 0;
    while (left > 0 && count < 9) {
        ls_tlv t;
        if (ls_tlv_read(p, left, &t) != 0) break;
        if (t.tag != 0x02) break;
        ints[count] = t.content;
        int_lens[count] = t.content_len;
        count++;
        if (t.total_len > left) break;
        p += t.total_len;
        left -= t.total_len;
    }
    if (count < 4) {
        ls_set_err(err, errlen, "RSA key has too few INTEGER fields");
        return LANTERN_SIGN_ERR_CRYPTO;
    }
    // n is the largest modulus, so size our limbs from it.
    size_t max_len = int_lens[1];
    while (max_len > 0 && ints[1][0] == 0) {
        ints[1]++;
        int_lens[1]--;
        max_len--;
    }
    size_t limbs = (max_len + 3) / 4;
    if (limbs < 8) {
        ls_set_err(err, errlen, "RSA key is too small");
        return LANTERN_SIGN_ERR_CRYPTO;
    }
    bn_init(&k->n, limbs);
    bn_init(&k->e, limbs);
    bn_init(&k->d, limbs);
    bn_init(&k->p, limbs);
    bn_init(&k->q, limbs);
    bn_init(&k->dP, limbs);
    bn_init(&k->dQ, limbs);
    bn_init(&k->qInv, limbs);
    if (!k->n.d || !k->e.d || !k->d.d || !k->p.d || !k->q.d || !k->dP.d || !k->dQ.d || !k->qInv.d) {
        rsa_key_free(k);
        ls_set_err(err, errlen, "Out of memory parsing RSA key");
        return LANTERN_SIGN_ERR_NOMEM;
    }
    bn_from_be(&k->n, ints[1], int_lens[1]);
    bn_from_be(&k->e, ints[2], int_lens[2]);
    bn_from_be(&k->d, ints[3], int_lens[3]);
    if (count >= 9) {
        bn_from_be(&k->p, ints[4], int_lens[4]);
        bn_from_be(&k->q, ints[5], int_lens[5]);
        bn_from_be(&k->dP, ints[6], int_lens[6]);
        bn_from_be(&k->dQ, ints[7], int_lens[7]);
        bn_from_be(&k->qInv, ints[8], int_lens[8]);
        k->have_crt = bn_trim_len(&k->p) > 0 && bn_trim_len(&k->q) > 0 &&
                      bn_trim_len(&k->dP) > 0 && bn_trim_len(&k->dQ) > 0 &&
                      bn_trim_len(&k->qInv) > 0;
    }
    return LANTERN_SIGN_OK;
}

int lantern_rsa_sign_sha256(const uint8_t *message, size_t message_len,
                            const uint8_t *key_pkcs1_der, size_t key_len,
                            uint8_t **signature, size_t *signature_len,
                            char *err, size_t errlen) {
    return ls_rsa_sign_sha256_internal(message, message_len, key_pkcs1_der, key_len,
                                       signature, signature_len, err, errlen);
}

int ls_rsa_sign_sha256_internal(const uint8_t *message, size_t message_len,
                                const uint8_t *key_pkcs1_der, size_t key_len,
                                uint8_t **signature, size_t *signature_len,
                                char *err, size_t errlen) {
    if (!key_pkcs1_der || !signature || !signature_len) {
        ls_set_err(err, errlen, "Invalid argument");
        return LANTERN_SIGN_ERR_ARG;
    }
    *signature = NULL;
    *signature_len = 0;

    rsa_key key;
    int rc = parse_rsa_key(key_pkcs1_der, key_len, &key, err, errlen);
    if (rc != LANTERN_SIGN_OK) return rc;

    static const uint8_t digest_info_prefix[19] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    };
    size_t k = (bn_bitlen(&key.n) + 7) / 8;
    if (k < 51 + 11) {
        ls_set_err(err, errlen, "RSA modulus too small for SHA-256 PKCS#1 v1.5");
        rsa_key_free(&key);
        return LANTERN_SIGN_ERR_CRYPTO;
    }
    uint8_t *em = (uint8_t *)malloc(k);
    if (!em) {
        rsa_key_free(&key);
        ls_set_err(err, errlen, "Out of memory");
        return LANTERN_SIGN_ERR_NOMEM;
    }
    uint8_t digest[32];
    lantern_sha256(message, message_len, digest);
    size_t ps_len = k - 3 - sizeof(digest_info_prefix) - 32;
    size_t o = 0;
    em[o++] = 0x00;
    em[o++] = 0x01;
    memset(em + o, 0xff, ps_len);
    o += ps_len;
    em[o++] = 0x00;
    memcpy(em + o, digest_info_prefix, sizeof(digest_info_prefix));
    o += sizeof(digest_info_prefix);
    memcpy(em + o, digest, 32);
    o += 32;
    if (o != k) {
        free(em);
        rsa_key_free(&key);
        ls_set_err(err, errlen, "Internal encoding error");
        return LANTERN_SIGN_ERR_CRYPTO;
    }

    size_t nlimbs = key.n.n;
    bn m, s, check, scratch;
    bn_init(&m, nlimbs);
    bn_init(&s, nlimbs);
    bn_init(&check, nlimbs);
    bn_init(&scratch, nlimbs * 2 + 4);
    uint8_t *sig = NULL;
    rc = LANTERN_SIGN_ERR_NOMEM;
    if (!m.d || !s.d || !check.d || !scratch.d) goto cleanup;

    bn_from_be(&m, em, k);
    if (bn_cmp(&m, &key.n) >= 0) {
        ls_set_err(err, errlen, "Encoded message is not smaller than the RSA modulus");
        rc = LANTERN_SIGN_ERR_CRYPTO;
        goto cleanup;
    }

    int crt_ok = 0;
    if (key.have_crt) {
        // s1 = m^dP mod p, s2 = m^dQ mod q, h = qInv * (s1 - s2) mod p, s = s2 + h*q
        bn mp, mq, s1, s2, diff, h, hq, sum;
        size_t pn = key.p.n;
        bn_init(&mp, pn);
        bn_init(&mq, pn);
        bn_init(&s1, pn);
        bn_init(&s2, pn);
        bn_init(&diff, pn);
        bn_init(&h, pn);
        bn_init(&hq, nlimbs * 2 + 2);
        bn_init(&sum, nlimbs + 2);
        int ok = mp.d && mq.d && s1.d && s2.d && diff.d && h.d && hq.d && sum.d;
        if (ok) {
            bn_mod(&m, &key.p, &mp, &scratch);
            bn_mod(&m, &key.q, &mq, &scratch);
            ok = bn_modexp(&mp, &key.dP, &key.p, &s1) == 0 &&
                 bn_modexp(&mq, &key.dQ, &key.q, &s2) == 0;
        }
        if (ok) {
            // diff = (s1 - s2) mod p
            bn mq_mod_p;
            bn_init(&mq_mod_p, pn);
            if (!mq_mod_p.d) {
                ok = 0;
            } else {
                bn_mod(&s2, &key.p, &mq_mod_p, &scratch);
                if (bn_cmp(&s1, &mq_mod_p) >= 0) {
                    bn_copy(&diff, &s1);
                    bn_sub_inplace(diff.d, mq_mod_p.d, pn);
                } else {
                    bn_copy(&diff, &s1);
                    bn_add_inplace(diff.d, key.p.d, pn);
                    bn_sub_inplace(diff.d, mq_mod_p.d, pn);
                }
                bn_free(&mq_mod_p);
            }
        }
        if (ok) {
            // h = qInv * diff mod p
            size_t p_scratch_n = pn * 2 + 2;
            bn pprod, prem, ptmp;
            bn_init(&pprod, p_scratch_n);
            bn_init(&prem, pn);
            bn_init(&ptmp, pn + 1);
            if (!pprod.d || !prem.d || !ptmp.d) {
                ok = 0;
            } else {
                bn_modmul(&key.qInv, &diff, &key.p, &h, &pprod, &prem, &ptmp);
            }
            bn_free(&pprod);
            bn_free(&prem);
            bn_free(&ptmp);
        }
        if (ok) {
            // s = s2 + h*q. h < p and q are about half the modulus, so the
            // product fits, but keep extra limbs to detect any overflow.
            bn_mul(&h, &key.q, &hq);
            bn_zero(&sum);
            size_t copy = hq.n < sum.n ? hq.n : sum.n;
            memcpy(sum.d, hq.d, copy * sizeof(uint32_t));
            uint64_t carry = 0;
            for (size_t i = 0; i < sum.n; i++) {
                uint64_t v = (uint64_t)sum.d[i] + (i < s2.n ? s2.d[i] : 0) + carry;
                sum.d[i] = (uint32_t)v;
                carry = v >> 32;
            }
            if (bn_trim_len(&hq) <= sum.n &&
                bn_cmp_len(sum.d, sum.n, key.n.d, key.n.n) < 0) {
                bn_copy(&s, &sum);
                crt_ok = 1;
            }
        }
        bn_free(&mp);
        bn_free(&mq);
        bn_free(&s1);
        bn_free(&s2);
        bn_free(&diff);
        bn_free(&h);
        bn_free(&hq);
        bn_free(&sum);
    }

    if (!crt_ok) {
        if (bn_modexp(&m, &key.d, &key.n, &s) != 0) {
            ls_set_err(err, errlen, "RSA exponentiation failed");
            rc = LANTERN_SIGN_ERR_CRYPTO;
            goto cleanup;
        }
    }

    // Verify s^e mod n == m.
    if (bn_modexp(&s, &key.e, &key.n, &check) != 0 || bn_cmp(&check, &m) != 0) {
        ls_set_err(err, errlen, "RSA signature self-check failed");
        rc = LANTERN_SIGN_ERR_CRYPTO;
        goto cleanup;
    }

    sig = (uint8_t *)malloc(k);
    if (!sig) {
        rc = LANTERN_SIGN_ERR_NOMEM;
        goto cleanup;
    }
    if (bn_to_be(&s, sig, k) != 0) {
        free(sig);
        ls_set_err(err, errlen, "Signature does not fit the modulus size");
        rc = LANTERN_SIGN_ERR_CRYPTO;
        goto cleanup;
    }
    *signature = sig;
    *signature_len = k;
    rc = LANTERN_SIGN_OK;

cleanup:
    free(em);
    bn_free(&m);
    bn_free(&s);
    bn_free(&check);
    bn_free(&scratch);
    rsa_key_free(&key);
    return rc;
}
