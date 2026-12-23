#ifndef LANTERN_SIGN_H
#define LANTERN_SIGN_H

#include <stddef.h>
#include <stdint.h>

// Portable Mach-O signing core for Lantern.
//
// Writes Lantern's own implementation of the code signing structures:
// CodeDirectory, entitlements blob, superblob, and the CoreTrust
// multiple-signer CMS blob. It does not use ChOma or any code from
// TrollStore.

#define LANTERN_SIGN_OK 0
#define LANTERN_SIGN_ERR_ARG 1
#define LANTERN_SIGN_ERR_MACHO 3
#define LANTERN_SIGN_ERR_ENCRYPTED 4
#define LANTERN_SIGN_ERR_UNSUPPORTED 5
#define LANTERN_SIGN_ERR_TEMPLATE 6
#define LANTERN_SIGN_ERR_CRYPTO 7
#define LANTERN_SIGN_ERR_NOMEM 8
#define LANTERN_SIGN_ERR_FORMAT 9

// Raw digest helpers (also used by the iOS helper).
void lantern_sha1(const uint8_t *data, size_t len, uint8_t out[20]);
void lantern_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

// Extracts the primary (SHA1) CodeDirectory blob and the CMS signature
// (raw DER, without the 8-byte CS_GenericBlob header) from an Apple-signed
// Mach-O. `macho` may be a thin or fat binary; the arm64 slice is used.
// `*cd` is the complete CodeDirectory blob (including its 8-byte header).
// Caller frees *cd and *cms with lantern_free().
int lantern_extract_appstore_template(const uint8_t *macho, size_t len,
                                      uint8_t **cd, size_t *cdlen,
                                      uint8_t **cms, size_t *cmslen,
                                      char *err, size_t errlen);

// Returns 1 when the CMS DER contains the App Store signing marker string
// ("Apple iPhone OS Application Signing"), otherwise 0.
int lantern_cms_looks_appstore(const uint8_t *cms, size_t len);

// Signs a Mach-O (thin or fat) ad-hoc. `entitlements` is the XML plist
// bytes that become the CSSLOT_ENTITLEMENTS blob (may be NULL/0 for none).
// `team_id` may be NULL. On success, *out is a malloc'd binary (a thin
// arm64 binary when the input was fat) and *outlen its size.
// The caller frees *out with lantern_free().
int lantern_sign_adhoc(const uint8_t *macho, size_t len,
                       const uint8_t *entitlements, size_t entitlements_len,
                       const char *team_id,
                       uint8_t **out, size_t *outlen,
                       char *err, size_t errlen);

// Applies the CoreTrust multiple-signer bypass to a Mach-O (thin or fat):
//   1. ad-hoc signs with a SHA256 CodeDirectory and the given entitlements,
//   2. puts the template App Store SHA1 CodeDirectory in slot 0,
//   3. moves the real SHA256 CodeDirectory to slot 0x1000,
//   4. copies the TeamID from the template into the real CodeDirectory,
//   5. writes a CMS blob that keeps the template Apple signer and adds one
//      more signer (cert_der + RSA private key in PKCS#1 DER form) whose
//      signed attributes carry the primary and alternate CD hashes.
// template_cd is the complete CodeDirectory blob (with 8-byte header),
// template_cms is raw CMS DER (no header).
int lantern_sign_coretrust(const uint8_t *macho, size_t len,
                           const uint8_t *entitlements, size_t entitlements_len,
                           const uint8_t *template_cd, size_t template_cd_len,
                           const uint8_t *template_cms, size_t template_cms_len,
                           const uint8_t *signer_cert_der, size_t signer_cert_len,
                           const uint8_t *signer_key_pkcs1_der, size_t signer_key_len,
                           uint8_t **out, size_t *outlen,
                           char *err, size_t errlen);

// Returns the TeamID string from a template CodeDirectory (malloc'd,
// NUL-terminated), or NULL when the CodeDirectory has no TeamID.
char *lantern_template_team_id(const uint8_t *cd, size_t len);

// Adds one signer to an existing CMS SignedData and returns the complete
// CS_GenericBlob (magic 0xfade0b01, big-endian length, DER). Exposed for
// tests. `primary_cd` is the template App Store CodeDirectory blob (with
// header) and `alternate_cd` is the real SHA256 CodeDirectory blob (with
// header).
int lantern_cms_add_signer(const uint8_t *cms_der, size_t cms_len,
                           const uint8_t *primary_cd, size_t primary_cd_len,
                           const uint8_t *alternate_cd, size_t alternate_cd_len,
                           const uint8_t *signer_cert_der, size_t signer_cert_len,
                           const uint8_t *signer_key_pkcs1_der, size_t signer_key_len,
                           uint8_t **out_blob, size_t *out_len,
                           char *err, size_t errlen);

// Returns 1 when the preferred slice has LC_ENCRYPTION_INFO with cryptid != 0.
int lantern_macho_is_encrypted(const uint8_t *macho, size_t len);

// Returns the Mach-O filetype of the preferred slice (2 = MH_EXECUTE), or -1.
int lantern_macho_filetype(const uint8_t *macho, size_t len);

// Reads the CDHash of a CodeDirectory slot from a binary signed with our
// signer or a regular signature. slot_index 0 = first CodeDirectory slot 0,
// slot_index 1 = first alternate CodeDirectory (0x1000). hash_type is
// 1 for SHA1 and 2 for SHA256. `out` must have room for 64 bytes.
int lantern_macho_cd_hash(const uint8_t *macho, size_t len, int slot_index,
                          int hash_type, uint8_t *out, size_t *out_len);

// Reads the XML entitlements blob (CSSLOT_ENTITLEMENTS, slot 5) into a
// malloc'd buffer. Returns LANTERN_SIGN_ERR_FORMAT when absent.
int lantern_macho_entitlements(const uint8_t *macho, size_t len,
                               uint8_t **out, size_t *out_len);

// Builds a DER PKCS#1 v1.5 SHA256 signature with an RSA private key in
// PKCS#1 DER form. Exposed for tests. Output is malloc'd, key-size bytes.
int lantern_rsa_sign_sha256(const uint8_t *message, size_t message_len,
                            const uint8_t *key_pkcs1_der, size_t key_len,
                            uint8_t **signature, size_t *signature_len,
                            char *err, size_t errlen);

void lantern_free(void *p);
const char *lantern_version(void);

#endif
