#include "include/lantern_sign.h"
#include "lantern_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

size_t ls_base64_encode_internal(const uint8_t *in, size_t len, char *out);

int ls_tlv_read(const uint8_t *buf, size_t len, ls_tlv *out) {
    if (!buf || !out || len < 2) return -1;
    uint8_t tag = buf[0];
    if ((tag & 0x1f) == 0x1f) return -1; // high-tag-number form is not needed here
    size_t pos = 1;
    uint8_t l = buf[pos++];
    size_t clen = 0;
    if (l & 0x80) {
        size_t n = l & 0x7f;
        if (n == 0 || n > 4 || n > len - pos) return -1;
        for (size_t i = 0; i < n; i++) {
            if (clen > (SIZE_MAX >> 8)) return -1;
            clen = (clen << 8) | buf[pos++];
        }
    } else {
        clen = l;
    }
    if (clen > len - pos) return -1;
    out->tag = tag;
    out->hdr_len = pos;
    out->content_len = clen;
    out->total_len = pos + clen;
    out->content = buf + pos;
    return 0;
}

int ls_der_oid(ls_buf *b, const char *dotted) {
    // Parse dotted OID into subidentifiers (first two arcs combine).
    uint64_t arcs[32];
    int n = 0;
    const char *p = dotted;
    while (*p && n < 32) {
        uint64_t v = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (uint64_t)(*p - '0');
            p++;
        }
        arcs[n++] = v;
        if (*p == '.') p++;
        else if (*p != 0) return -1;
    }
    if (n < 2) return -1;
    uint8_t out[64];
    size_t o = 0;
    uint64_t first = arcs[0] * 40 + arcs[1];
    // first subidentifier
    {
        uint8_t tmp[10];
        int k = 0;
        do {
            tmp[k++] = (uint8_t)(first & 0x7f);
            first >>= 7;
        } while (first && k < 10);
        for (int i = k - 1; i >= 0; i--) out[o++] = (uint8_t)(tmp[i] | (i > 0 ? 0x80 : 0));
    }
    for (int i = 2; i < n; i++) {
        uint64_t v = arcs[i];
        uint8_t tmp[10];
        int k = 0;
        do {
            tmp[k++] = (uint8_t)(v & 0x7f);
            v >>= 7;
        } while (v && k < 10);
        for (int j = k - 1; j >= 0; j--) out[o++] = (uint8_t)(tmp[j] | (j > 0 ? 0x80 : 0));
    }
    return ls_buf_append(b, out, o);
}

int ls_der_oid_tlv(ls_buf *b, const char *dotted) {
    ls_buf content;
    ls_buf_init(&content);
    if (ls_der_oid(&content, dotted) != 0) {
        ls_buf_free(&content);
        return -1;
    }
    int rc = ls_buf_append_tlv(b, 0x06, content.data, content.len);
    ls_buf_free(&content);
    return rc;
}

int ls_der_integer_u32(ls_buf *b, uint32_t value) {
    uint8_t tmp[5];
    size_t n = 0;
    if (value == 0) {
        tmp[n++] = 0;
    } else {
        uint8_t raw[4];
        int k = 0;
        uint32_t v = value;
        while (v) {
            raw[k++] = (uint8_t)(v & 0xff);
            v >>= 8;
        }
        if (raw[k - 1] & 0x80) tmp[n++] = 0;
        for (int i = k - 1; i >= 0; i--) tmp[n++] = raw[i];
    }
    return ls_buf_append_tlv(b, 0x02, tmp, n);
}

static int append_oid_tlv(ls_buf *b, const char *oid) {
    return ls_der_oid_tlv(b, oid);
}

// MARK: - CMS

typedef struct {
    const uint8_t *issuer;
    size_t issuer_len;
    const uint8_t *serial;
    size_t serial_len;
} cert_names;

static int parse_cert_names(const uint8_t *cert, size_t cert_len, cert_names *out,
                            char *err, size_t errlen) {
    memset(out, 0, sizeof(*out));
    ls_tlv seq;
    if (ls_tlv_read(cert, cert_len, &seq) != 0 || seq.tag != 0x30) {
        ls_set_err(err, errlen, "Signer certificate is not a DER SEQUENCE");
        return LANTERN_SIGN_ERR_FORMAT;
    }
    ls_tlv tbs;
    if (ls_tlv_read(seq.content, seq.content_len, &tbs) != 0 || tbs.tag != 0x30) {
        ls_set_err(err, errlen, "Signer certificate has no tbsCertificate");
        return LANTERN_SIGN_ERR_FORMAT;
    }
    const uint8_t *p = tbs.content;
    size_t left = tbs.content_len;
    int step = 0;
    while (left > 0) {
        ls_tlv child;
        if (ls_tlv_read(p, left, &child) != 0) break;
        if (step == 0 && child.tag == 0xa0) {
            // optional version
            p += child.total_len;
            left -= child.total_len;
            continue;
        }
        if (step == 0) {
            if (child.tag != 0x02) break;
            out->serial = p;
            out->serial_len = child.total_len;
            step = 1;
        } else if (step == 1) {
            // signature AlgorithmIdentifier
            step = 2;
        } else if (step == 2) {
            if (child.tag != 0x30) break;
            out->issuer = p;
            out->issuer_len = child.total_len;
            return LANTERN_SIGN_OK;
        }
        p += child.total_len;
        left -= child.total_len;
    }
    ls_set_err(err, errlen, "Could not find issuer and serial in signer certificate");
    return LANTERN_SIGN_ERR_FORMAT;
}

static int append_attribute(ls_buf *attrs, const char *oid, const uint8_t *value_set_content,
                            size_t value_set_len) {
    ls_buf attr;
    ls_buf_init(&attr);
    int rc = 0;
    rc |= append_oid_tlv(&attr, oid);
    rc |= ls_buf_append_tlv(&attr, 0x31, value_set_content, value_set_len);
    if (rc == 0) rc = ls_buf_append_tlv(attrs, 0x30, attr.data, attr.len);
    ls_buf_free(&attr);
    return rc;
}

int ls_cms_add_signer_der(const uint8_t *cms_der, size_t cms_len,
                          const uint8_t *primary_cd, size_t primary_cd_len,
                          const uint8_t *alternate_cd, size_t alternate_cd_len,
                          const uint8_t *cert_der, size_t cert_len,
                          const uint8_t *key_pkcs1, size_t key_len,
                          uint8_t **out_der, size_t *out_der_len,
                          char *err, size_t errlen) {
    if (!cms_der || !primary_cd || !alternate_cd || !cert_der || !key_pkcs1 ||
        !out_der || !out_der_len) {
        ls_set_err(err, errlen, "Invalid argument");
        return LANTERN_SIGN_ERR_ARG;
    }
    *out_der = NULL;
    *out_der_len = 0;

    // Parse ContentInfo -> SignedData.
    ls_tlv ci;
    if (ls_tlv_read(cms_der, cms_len, &ci) != 0 || ci.tag != 0x30) {
        ls_set_err(err, errlen, "CMS is not a DER SEQUENCE");
        return LANTERN_SIGN_ERR_FORMAT;
    }
    ls_tlv oid;
    if (ls_tlv_read(ci.content, ci.content_len, &oid) != 0 || oid.tag != 0x06) {
        ls_set_err(err, errlen, "CMS has no contentType OID");
        return LANTERN_SIGN_ERR_FORMAT;
    }
    static const uint8_t signed_data_oid[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02};
    if (oid.content_len != sizeof(signed_data_oid) ||
        memcmp(oid.content, signed_data_oid, sizeof(signed_data_oid)) != 0) {
        ls_set_err(err, errlen, "CMS is not SignedData");
        return LANTERN_SIGN_ERR_FORMAT;
    }
    const uint8_t *after_oid = oid.content + oid.content_len;
    size_t after_oid_len = ci.content_len - (size_t)(after_oid - ci.content);
    ls_tlv explicit0;
    if (ls_tlv_read(after_oid, after_oid_len, &explicit0) != 0 || explicit0.tag != 0xa0) {
        ls_set_err(err, errlen, "CMS has no SignedData wrapper");
        return LANTERN_SIGN_ERR_FORMAT;
    }
    ls_tlv sd;
    if (ls_tlv_read(explicit0.content, explicit0.content_len, &sd) != 0 || sd.tag != 0x30) {
        ls_set_err(err, errlen, "CMS SignedData is not a SEQUENCE");
        return LANTERN_SIGN_ERR_FORMAT;
    }

    // Locate children of SignedData.
    const uint8_t *sd_start = sd.content;
    const uint8_t *sd_end = sd.content + sd.content_len;
    const uint8_t *certs_start = NULL, *certs_end = NULL;
    const uint8_t *signers_start = NULL, *signers_end = NULL;
    {
        const uint8_t *p = sd_start;
        size_t left = sd.content_len;
        while (left > 0) {
            ls_tlv child;
            if (ls_tlv_read(p, left, &child) != 0) {
                ls_set_err(err, errlen, "Malformed SignedData child");
                return LANTERN_SIGN_ERR_FORMAT;
            }
            if (child.tag == 0xa0 && !certs_start) {
                certs_start = p;
                certs_end = p + child.total_len;
            } else if (child.tag == 0x31) {
                // digestAlgorithms comes earlier; signerInfos is the last SET.
                signers_start = p;
                signers_end = p + child.total_len;
            }
            p += child.total_len;
            left -= child.total_len;
        }
    }
    if (!signers_start || !signers_end) {
        ls_set_err(err, errlen, "CMS has no signerInfos");
        return LANTERN_SIGN_ERR_FORMAT;
    }
    ls_tlv signers_tlv;
    if (ls_tlv_read(signers_start, (size_t)(sd_end - signers_start), &signers_tlv) != 0) {
        ls_set_err(err, errlen, "Malformed signerInfos");
        return LANTERN_SIGN_ERR_FORMAT;
    }
    ls_tlv certs_tlv;
    memset(&certs_tlv, 0, sizeof(certs_tlv));
    if (certs_start) {
        if (ls_tlv_read(certs_start, (size_t)(sd_end - certs_start), &certs_tlv) != 0) {
            ls_set_err(err, errlen, "Malformed certificate set");
            return LANTERN_SIGN_ERR_FORMAT;
        }
    }

    // Hashes and attributes.
    uint8_t cdhash1[20];
    uint8_t cdhash2[32];
    uint8_t message_digest[32];
    lantern_sha1(primary_cd, primary_cd_len, cdhash1);
    lantern_sha256(alternate_cd, alternate_cd_len, cdhash2);
    lantern_sha256(primary_cd, primary_cd_len, message_digest);

    cert_names names;
    int rc = parse_cert_names(cert_der, cert_len, &names, err, errlen);
    if (rc != LANTERN_SIGN_OK) return rc;

    ls_buf attrs;
    ls_buf_init(&attrs);
    int failed = 0;

    // 1. contentType = pkcs7-data
    {
        ls_buf val;
        ls_buf_init(&val);
        if (append_oid_tlv(&val, "1.2.840.113549.1.7.1") != 0) failed = 1;
        if (!failed && append_attribute(&attrs, "1.2.840.113549.1.9.3", val.data, val.len) != 0) failed = 1;
        ls_buf_free(&val);
    }
    // 2. messageDigest = SHA256(primary CD blob)
    if (!failed) {
        ls_buf val;
        ls_buf_init(&val);
        if (ls_buf_append_tlv(&val, 0x04, message_digest, sizeof(message_digest)) != 0) failed = 1;
        if (!failed && append_attribute(&attrs, "1.2.840.113549.1.9.4", val.data, val.len) != 0) failed = 1;
        ls_buf_free(&val);
    }
    // 3. 1.2.840.113635.100.9.2 = SET { SEQ{sha1 OID, OCTET cdhash1}, SEQ{sha256 OID, OCTET cdhash2} }
    if (!failed) {
        ls_buf val;
        ls_buf_init(&val);
        ls_buf inner;
        ls_buf_init(&inner);
        if (append_oid_tlv(&inner, "1.3.14.3.2.26") != 0) failed = 1;
        if (!failed && ls_buf_append_tlv(&inner, 0x04, cdhash1, sizeof(cdhash1)) != 0) failed = 1;
        if (!failed && ls_buf_append_tlv(&val, 0x30, inner.data, inner.len) != 0) failed = 1;
        ls_buf_free(&inner);
        ls_buf_init(&inner);
        if (!failed && append_oid_tlv(&inner, "2.16.840.1.101.3.4.2.1") != 0) failed = 1;
        if (!failed && ls_buf_append_tlv(&inner, 0x04, cdhash2, sizeof(cdhash2)) != 0) failed = 1;
        if (!failed && ls_buf_append_tlv(&val, 0x30, inner.data, inner.len) != 0) failed = 1;
        ls_buf_free(&inner);
        if (!failed && append_attribute(&attrs, "1.2.840.113635.100.9.2", val.data, val.len) != 0) failed = 1;
        ls_buf_free(&val);
    }
    // 4. 1.2.840.113635.100.9.1 = SET { OCTET STRING(xml plist) }
    if (!failed) {
        char b64_1[32], b64_2[32];
        ls_base64_encode_internal(cdhash1, sizeof(cdhash1), b64_1);
        ls_base64_encode_internal(cdhash2, 20, b64_2);
        char xml[1024];
        int n = snprintf(xml, sizeof(xml),
                         "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                         "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                         "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                         "<plist version=\"1.0\">\n"
                         "<dict>\n"
                         "\t<key>cdhashes</key>\n"
                         "\t<array>\n"
                         "\t\t<data>\n\t\t%s\n\t\t</data>\n"
                         "\t\t<data>\n\t\t%s\n\t\t</data>\n"
                         "\t</array>\n"
                         "</dict>\n"
                         "</plist>\n",
                         b64_1, b64_2);
        if (n <= 0 || (size_t)n >= sizeof(xml)) {
            failed = 1;
        } else {
            ls_buf val;
            ls_buf_init(&val);
            if (ls_buf_append_tlv(&val, 0x04, (const uint8_t *)xml, (size_t)n) != 0) failed = 1;
            if (!failed && append_attribute(&attrs, "1.2.840.113635.100.9.1", val.data, val.len) != 0) failed = 1;
            ls_buf_free(&val);
        }
    }

    uint8_t *signature = NULL;
    size_t signature_len = 0;
    if (!failed) {
        // Signature input is the DER SET OF signed attributes (tag 0x31).
        ls_buf signed_attrs_set;
        ls_buf_init(&signed_attrs_set);
        if (ls_buf_append_tlv(&signed_attrs_set, 0x31, attrs.data, attrs.len) != 0) {
            failed = 1;
        } else {
            int sr = ls_rsa_sign_sha256_internal(signed_attrs_set.data, signed_attrs_set.len,
                                                 key_pkcs1, key_len, &signature, &signature_len,
                                                 err, errlen);
            if (sr != LANTERN_SIGN_OK) {
                ls_buf_free(&signed_attrs_set);
                ls_buf_free(&attrs);
                return sr;
            }
        }
        ls_buf_free(&signed_attrs_set);
    }

    // Build SignerInfo.
    ls_buf signer_info;
    ls_buf_init(&signer_info);
    if (!failed) {
        ls_buf content;
        ls_buf_init(&content);
        if (ls_der_integer_u32(&content, 1) != 0) failed = 1;
        // issuerAndSerialNumber
        ls_buf ias;
        ls_buf_init(&ias);
        if (!failed && ls_buf_append(&ias, names.issuer, names.issuer_len) != 0) failed = 1;
        if (!failed && ls_buf_append(&ias, names.serial, names.serial_len) != 0) failed = 1;
        if (!failed && ls_buf_append_tlv(&content, 0x30, ias.data, ias.len) != 0) failed = 1;
        ls_buf_free(&ias);
        // digestAlgorithm
        ls_buf dalg;
        ls_buf_init(&dalg);
        if (!failed && append_oid_tlv(&dalg, "2.16.840.1.101.3.4.2.1") != 0) failed = 1;
        if (!failed && ls_buf_append_tlv(&dalg, 0x05, NULL, 0) != 0) failed = 1;
        if (!failed && ls_buf_append_tlv(&content, 0x30, dalg.data, dalg.len) != 0) failed = 1;
        ls_buf_free(&dalg);
        // signedAttrs [0] IMPLICIT
        if (!failed && ls_buf_append_tlv(&content, 0xa0, attrs.data, attrs.len) != 0) failed = 1;
        // signatureAlgorithm sha256WithRSAEncryption
        ls_buf salg;
        ls_buf_init(&salg);
        if (!failed && append_oid_tlv(&salg, "1.2.840.113549.1.1.11") != 0) failed = 1;
        if (!failed && ls_buf_append_tlv(&salg, 0x05, NULL, 0) != 0) failed = 1;
        if (!failed && ls_buf_append_tlv(&content, 0x30, salg.data, salg.len) != 0) failed = 1;
        ls_buf_free(&salg);
        // signature OCTET STRING
        if (!failed && ls_buf_append_tlv(&content, 0x04, signature, signature_len) != 0) failed = 1;
        if (!failed && ls_buf_append_tlv(&signer_info, 0x30, content.data, content.len) != 0) failed = 1;
        ls_buf_free(&content);
    }
    ls_buf_free(&attrs);
    free(signature);
    if (failed) {
        ls_buf_free(&signer_info);
        ls_set_err(err, errlen, "Out of memory building CMS");
        return LANTERN_SIGN_ERR_NOMEM;
    }

    // Augment certificates set.
    ls_buf new_certs;
    ls_buf_init(&new_certs);
    if (certs_start) {
        ls_buf_append(&new_certs, certs_tlv.content, certs_tlv.content_len);
    }
    ls_buf_append(&new_certs, cert_der, cert_len);
    // Augment signerInfos set.
    ls_buf new_signers;
    ls_buf_init(&new_signers);
    ls_buf_append(&new_signers, signers_tlv.content, signers_tlv.content_len);
    ls_buf_append(&new_signers, signer_info.data, signer_info.len);
    ls_buf_free(&signer_info);

    // Rebuild SignedData content.
    ls_buf sd_content;
    ls_buf_init(&sd_content);
    size_t certs_off = certs_start ? (size_t)(certs_start - sd_start) : SIZE_MAX;
    size_t certs_end_off = certs_end ? (size_t)(certs_end - sd_start) : SIZE_MAX;
    size_t signers_off = (size_t)(signers_start - sd_start);
    size_t signers_end_off = (size_t)(signers_end - sd_start);
    if (certs_start) {
        ls_buf_append(&sd_content, sd_start, certs_off);
        ls_buf_append_tlv(&sd_content, 0xa0, new_certs.data, new_certs.len);
        ls_buf_append(&sd_content, sd_start + certs_end_off, signers_off - certs_end_off);
        ls_buf_append_tlv(&sd_content, 0x31, new_signers.data, new_signers.len);
        if (signers_end_off < sd.content_len) {
            ls_buf_append(&sd_content, sd_start + signers_end_off, sd.content_len - signers_end_off);
        }
    } else {
        ls_buf_append(&sd_content, sd_start, signers_off);
        ls_buf_append_tlv(&sd_content, 0xa0, new_certs.data, new_certs.len);
        ls_buf_append_tlv(&sd_content, 0x31, new_signers.data, new_signers.len);
        if (signers_end_off < sd.content_len) {
            ls_buf_append(&sd_content, sd_start + signers_end_off, sd.content_len - signers_end_off);
        }
    }
    ls_buf_free(&new_certs);
    ls_buf_free(&new_signers);

    // Wrap SignedData, explicit [0], and ContentInfo.
    ls_buf out;
    ls_buf_init(&out);
    ls_buf new_sd;
    ls_buf_init(&new_sd);
    if (ls_buf_append_tlv(&new_sd, 0x30, sd_content.data, sd_content.len) != 0) {
        ls_buf_free(&sd_content);
        ls_buf_free(&out);
        ls_buf_free(&new_sd);
        ls_set_err(err, errlen, "Out of memory rebuilding CMS");
        return LANTERN_SIGN_ERR_NOMEM;
    }
    ls_buf_free(&sd_content);

    ls_buf ci_content;
    ls_buf_init(&ci_content);
    ls_buf_append(&ci_content, oid.content - oid.hdr_len, oid.total_len);
    ls_buf_append_tlv(&ci_content, 0xa0, new_sd.data, new_sd.len);
    ls_buf_free(&new_sd);
    if (ls_buf_append_tlv(&out, 0x30, ci_content.data, ci_content.len) != 0) {
        ls_buf_free(&ci_content);
        ls_buf_free(&out);
        ls_set_err(err, errlen, "Out of memory encoding CMS");
        return LANTERN_SIGN_ERR_NOMEM;
    }
    ls_buf_free(&ci_content);

    *out_der = ls_buf_detach(&out, out_der_len);
    if (!*out_der) {
        ls_set_err(err, errlen, "Out of memory encoding CMS");
        return LANTERN_SIGN_ERR_NOMEM;
    }
    return LANTERN_SIGN_OK;
}

int lantern_cms_add_signer(const uint8_t *cms_der, size_t cms_len,
                           const uint8_t *primary_cd, size_t primary_cd_len,
                           const uint8_t *alternate_cd, size_t alternate_cd_len,
                           const uint8_t *signer_cert_der, size_t signer_cert_len,
                           const uint8_t *signer_key_pkcs1_der, size_t signer_key_len,
                           uint8_t **out_blob, size_t *out_len,
                           char *err, size_t errlen) {
    if (!out_blob || !out_len) {
        ls_set_err(err, errlen, "Invalid argument");
        return LANTERN_SIGN_ERR_ARG;
    }
    *out_blob = NULL;
    *out_len = 0;
    uint8_t *der = NULL;
    size_t der_len = 0;
    int rc = ls_cms_add_signer_der(cms_der, cms_len, primary_cd, primary_cd_len,
                                   alternate_cd, alternate_cd_len,
                                   signer_cert_der, signer_cert_len,
                                   signer_key_pkcs1_der, signer_key_len,
                                   &der, &der_len, err, errlen);
    if (rc != LANTERN_SIGN_OK) return rc;
    if (der_len > UINT32_MAX - 8) {
        free(der);
        ls_set_err(err, errlen, "CMS blob too large");
        return LANTERN_SIGN_ERR_FORMAT;
    }
    size_t total = 8 + der_len;
    uint8_t *blob = (uint8_t *)malloc(total);
    if (!blob) {
        free(der);
        ls_set_err(err, errlen, "Out of memory");
        return LANTERN_SIGN_ERR_NOMEM;
    }
    blob[0] = 0xfa;
    blob[1] = 0xde;
    blob[2] = 0x0b;
    blob[3] = 0x01;
    blob[4] = (uint8_t)(total >> 24);
    blob[5] = (uint8_t)(total >> 16);
    blob[6] = (uint8_t)(total >> 8);
    blob[7] = (uint8_t)total;
    memcpy(blob + 8, der, der_len);
    free(der);
    *out_blob = blob;
    *out_len = total;
    return LANTERN_SIGN_OK;
}

int lantern_cms_looks_appstore(const uint8_t *cms, size_t len) {
    if (!cms) return 0;
    static const char *needles[] = {
        "Apple iPhone OS Application Signing",
        "Apple iPhone Certification Authority",
    };
    for (size_t n = 0; n < sizeof(needles) / sizeof(needles[0]); n++) {
        size_t nl = strlen(needles[n]);
        if (len < nl) continue;
        for (size_t i = 0; i + nl <= len; i++) {
            if (memcmp(cms + i, needles[n], nl) == 0) return 1;
        }
    }
    return 0;
}

