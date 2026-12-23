#ifndef LANTERN_INTERNAL_H
#define LANTERN_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

// Internal helpers shared by the C files of the signing core.

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    int failed;
} ls_buf;

void ls_buf_init(ls_buf *b);
void ls_buf_free(ls_buf *b);
int ls_buf_reserve(ls_buf *b, size_t extra);
int ls_buf_append(ls_buf *b, const void *bytes, size_t len);
int ls_buf_append_u8(ls_buf *b, uint8_t v);
int ls_buf_append_be32(ls_buf *b, uint32_t v);
int ls_buf_append_be64(ls_buf *b, uint64_t v);
int ls_buf_append_tlv(ls_buf *b, uint8_t tag, const void *content, size_t content_len);
uint8_t *ls_buf_detach(ls_buf *b, size_t *out_len);

void ls_set_err(char *err, size_t errlen, const char *msg);
void ls_set_errf(char *err, size_t errlen, const char *fmt, ...);

// DER
typedef struct {
    uint8_t tag;
    size_t hdr_len;
    size_t content_len;
    size_t total_len;
    const uint8_t *content;
} ls_tlv;

int ls_tlv_read(const uint8_t *buf, size_t len, ls_tlv *out);
int ls_der_oid(ls_buf *b, const char *dotted);
int ls_der_oid_tlv(ls_buf *b, const char *dotted);
int ls_der_integer_u32(ls_buf *b, uint32_t value);

// RSA
int ls_rsa_sign_sha256_internal(const uint8_t *message, size_t message_len,
                                const uint8_t *key_pkcs1_der, size_t key_len,
                                uint8_t **signature, size_t *signature_len,
                                char *err, size_t errlen);

// CMS
int ls_cms_add_signer_der(const uint8_t *cms_der, size_t cms_len,
                          const uint8_t *primary_cd, size_t primary_cd_len,
                          const uint8_t *alternate_cd, size_t alternate_cd_len,
                          const uint8_t *cert_der, size_t cert_len,
                          const uint8_t *key_pkcs1, size_t key_len,
                          uint8_t **out_der, size_t *out_der_len,
                          char *err, size_t errlen);

#endif
