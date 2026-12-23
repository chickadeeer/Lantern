#include "include/lantern_sign.h"
#include "lantern_internal.h"

#include <stdlib.h>
#include <string.h>

#define LC_SEGMENT_64 0x19
#define LC_CODE_SIGNATURE 0x1d
#define LC_ENCRYPTION_INFO 0x21
#define LC_ENCRYPTION_INFO_64 0x2c

#define CSMAGIC_CODEDIRECTORY 0xfade0c02u
#define CSMAGIC_EMBEDDED_SIGNATURE 0xfade0cc0u
#define CSMAGIC_ENTITLEMENTS 0xfade7171u
#define CSMAGIC_BLOBWRAPPER 0xfade0b01u

#define CSSLOT_CODEDIRECTORY 0u
#define CSSLOT_ENTITLEMENTS 5u
#define CSSLOT_ALTERNATE_CODEDIRECTORIES 0x1000u
#define CSSLOT_SIGNATURESLOT 0x10000u

#define CPU_TYPE_ARM64 0x0100000cu
#define CPU_SUBTYPE_ARM64E 2u
#define CPU_SUBTYPE_ARM64_ALL 0u
#define CPU_SUBTYPE_ARM64_V8 1u

static uint32_t rd32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static uint32_t rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void wr32le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void wr32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void wr64be(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - i * 8));
}

// MARK: - Slice selection

typedef struct {
    const uint8_t *bytes;
    size_t len;
} slice_t;

static int is_thin64le(const uint8_t *p) {
    return p[0] == 0xcf && p[1] == 0xfa && p[2] == 0xed && p[3] == 0xfe;
}

static int select_slice(const uint8_t *macho, size_t len, slice_t *out, char *err, size_t errlen) {
    if (!macho || len < 32) {
        ls_set_err(err, errlen, "File is too small to be a Mach-O");
        return LANTERN_SIGN_ERR_MACHO;
    }
    if (is_thin64le(macho)) {
        out->bytes = macho;
        out->len = len;
        return LANTERN_SIGN_OK;
    }
    // Fat binary (big-endian arch table).
    int fat64 = 0;
    if (macho[0] == 0xca && macho[1] == 0xfe && macho[2] == 0xba && macho[3] == 0xbe) {
        fat64 = 0;
    } else if (macho[0] == 0xca && macho[1] == 0xfe && macho[2] == 0xba && macho[3] == 0xbf) {
        fat64 = 1;
    } else {
        ls_set_err(err, errlen, "Not a thin arm64 Mach-O or big-endian fat binary");
        return LANTERN_SIGN_ERR_UNSUPPORTED;
    }
    uint32_t count = rd32be(macho + 4);
    if (count == 0 || count > 64) {
        ls_set_err(err, errlen, "Unreasonable fat arch count");
        return LANTERN_SIGN_ERR_MACHO;
    }
    size_t entry_size = fat64 ? 32 : 20;
    if (8 + (size_t)count * entry_size > len) {
        ls_set_err(err, errlen, "Truncated fat arch table");
        return LANTERN_SIGN_ERR_MACHO;
    }
    const uint8_t *best = NULL;
    size_t best_len = 0;
    int best_score = -1;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *e = macho + 8 + (size_t)i * entry_size;
        uint32_t cputype = rd32be(e);
        uint32_t cpusubtype = rd32be(e + 4);
        uint64_t off, sz;
        if (fat64) {
            off = ((uint64_t)rd32be(e + 8) << 32) | rd32be(e + 12);
            sz = ((uint64_t)rd32be(e + 16) << 32) | rd32be(e + 20);
        } else {
            off = rd32be(e + 8);
            sz = rd32be(e + 12);
        }
        if (cputype != CPU_TYPE_ARM64) continue;
        if (off > len || sz > len - off || sz < 32) continue;
        int score = 1;
        uint32_t subtype = cpusubtype & 0x00ffffffu;
        if (subtype == CPU_SUBTYPE_ARM64E) score = 3;
        else if (subtype == CPU_SUBTYPE_ARM64_ALL || subtype == CPU_SUBTYPE_ARM64_V8) score = 2;
        if (score > best_score && is_thin64le(macho + off)) {
            best = macho + off;
            best_len = (size_t)sz;
            best_score = score;
        }
    }
    if (!best) {
        ls_set_err(err, errlen, "Fat binary has no arm64 slice");
        return LANTERN_SIGN_ERR_UNSUPPORTED;
    }
    out->bytes = best;
    out->len = best_len;
    return LANTERN_SIGN_OK;
}

// MARK: - Mach-O header parsing

typedef struct {
    uint32_t filetype;
    uint32_t ncmds;
    int has_code_signature;
    size_t cs_cmd_off;
    uint32_t cs_dataoff;
    uint32_t cs_datasize;
    int encrypted;
    uint64_t text_filesize;
    uint32_t cputype;
    uint32_t cpusubtype;
    uint32_t sizeofcmds;
    uint64_t min_data_offset;
    int has_linkedit;
    size_t linkedit_cmd_off;
    uint64_t linkedit_fileoff;
} macho_info;

#define SECTION_64_SIZE 80
#define MAX_SECTIONS 4096

static int parse_macho(const uint8_t *base, size_t len, macho_info *info, char *err, size_t errlen) {
    memset(info, 0, sizeof(*info));
    if (len < 32 || !is_thin64le(base)) {
        ls_set_err(err, errlen, "Not a 64-bit little-endian Mach-O");
        return LANTERN_SIGN_ERR_UNSUPPORTED;
    }
    info->cputype = rd32le(base + 4);
    info->cpusubtype = rd32le(base + 8);
    info->filetype = rd32le(base + 12);
    info->ncmds = rd32le(base + 16);
    info->sizeofcmds = rd32le(base + 20);
    info->min_data_offset = UINT64_MAX;
    if (info->ncmds > 65536 || 32 + (uint64_t)info->sizeofcmds > len) {
        ls_set_err(err, errlen, "Mach-O load commands exceed file size");
        return LANTERN_SIGN_ERR_MACHO;
    }
    size_t off = 32;
    size_t cmds_end = 32 + (size_t)info->sizeofcmds;
    for (uint32_t i = 0; i < info->ncmds; i++) {
        if (off + 8 > cmds_end || off + 8 > len) {
            ls_set_err(err, errlen, "Truncated Mach-O load command");
            return LANTERN_SIGN_ERR_MACHO;
        }
        uint32_t cmd = rd32le(base + off);
        uint32_t cmdsize = rd32le(base + off + 4);
        if (cmdsize < 8 || off + cmdsize > cmds_end || off + cmdsize > len) {
            ls_set_err(err, errlen, "Invalid Mach-O load command size");
            return LANTERN_SIGN_ERR_MACHO;
        }
        if (cmd == LC_CODE_SIGNATURE && cmdsize >= 16) {
            info->has_code_signature = 1;
            info->cs_cmd_off = off;
            info->cs_dataoff = rd32le(base + off + 8);
            info->cs_datasize = rd32le(base + off + 12);
        } else if (cmd == LC_SEGMENT_64 && cmdsize >= 72) {
            if (memcmp(base + off + 8, "__TEXT", 6) == 0) {
                info->text_filesize = rd64le(base + off + 48);
            }
            if (memcmp(base + off + 8, "__LINKEDIT", 10) == 0) {
                info->has_linkedit = 1;
                info->linkedit_cmd_off = off;
                info->linkedit_fileoff = rd64le(base + off + 40);
            }
            uint64_t fileoff = rd64le(base + off + 40);
            if (fileoff > 0 && fileoff < info->min_data_offset) info->min_data_offset = fileoff;
            uint32_t nsects = rd32le(base + off + 64);
            if (nsects > MAX_SECTIONS) nsects = MAX_SECTIONS;
            for (uint32_t s = 0; s < nsects; s++) {
                size_t sec = off + 72 + (size_t)s * SECTION_64_SIZE;
                if (sec + SECTION_64_SIZE > off + cmdsize) break;
                uint32_t sec_off = rd32le(base + sec + 48);
                if (sec_off > 0 && sec_off < info->min_data_offset) {
                    info->min_data_offset = sec_off;
                }
            }
        } else if ((cmd == LC_ENCRYPTION_INFO || cmd == LC_ENCRYPTION_INFO_64) && cmdsize >= 20) {
            uint32_t cryptid = rd32le(base + off + 16);
            if (cryptid != 0) info->encrypted = 1;
        }
        off += cmdsize;
    }
    if (info->min_data_offset == UINT64_MAX) info->min_data_offset = len;
    return LANTERN_SIGN_OK;
}

int lantern_macho_is_encrypted(const uint8_t *macho, size_t len) {
    slice_t s;
    char err[8];
    if (select_slice(macho, len, &s, err, sizeof(err)) != LANTERN_SIGN_OK) return 0;
    macho_info info;
    if (parse_macho(s.bytes, s.len, &info, err, sizeof(err)) != LANTERN_SIGN_OK) return 0;
    return info.encrypted ? 1 : 0;
}

int lantern_macho_filetype(const uint8_t *macho, size_t len) {
    slice_t s;
    char err[8];
    if (select_slice(macho, len, &s, err, sizeof(err)) != LANTERN_SIGN_OK) return -1;
    macho_info info;
    if (parse_macho(s.bytes, s.len, &info, err, sizeof(err)) != LANTERN_SIGN_OK) return -1;
    return (int)info.filetype;
}

// MARK: - Code signature reading

// Finds a slot in the signature of the given slice. Returns offset relative to
// the slice, or 0 when not found.
static size_t find_slot_in_slice(const uint8_t *base, size_t len, const macho_info *info,
                                 uint32_t want_type, char *err, size_t errlen) {
    if (!info->has_code_signature) {
        ls_set_err(err, errlen, "Mach-O has no LC_CODE_SIGNATURE");
        return 0;
    }
    uint64_t off = info->cs_dataoff;
    uint64_t size = info->cs_datasize;
    if (size < 12 || off > len || size > len - off) {
        ls_set_err(err, errlen, "Code signature is outside the file");
        return 0;
    }
    const uint8_t *p = base + off;
    if (rd32be(p) != CSMAGIC_EMBEDDED_SIGNATURE) {
        ls_set_err(err, errlen, "Code signature has no superblob magic");
        return 0;
    }
    uint32_t blob_len = rd32be(p + 4);
    if (blob_len < 12 || blob_len > size) {
        ls_set_err(err, errlen, "Truncated code signature superblob");
        return 0;
    }
    uint32_t count = rd32be(p + 8);
    if ((uint64_t)count * 8 + 12 > blob_len) {
        ls_set_err(err, errlen, "Invalid code signature index count");
        return 0;
    }
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *e = p + 12 + (size_t)i * 8;
        uint32_t type = rd32be(e);
        uint32_t slot_off = rd32be(e + 4);
        if (type != want_type) continue;
        if ((uint64_t)slot_off + 8 > blob_len) continue;
        const uint8_t *blob = p + slot_off;
        uint32_t blen = rd32be(blob + 4);
        if (blen < 8 || (uint64_t)slot_off + blen > blob_len) continue;
        return (size_t)(blob - base);
    }
    return 0;
}

int lantern_extract_appstore_template(const uint8_t *macho, size_t len,
                                      uint8_t **cd, size_t *cdlen,
                                      uint8_t **cms, size_t *cmslen,
                                      char *err, size_t errlen) {
    if (!macho || !cd || !cdlen || !cms || !cmslen) {
        ls_set_err(err, errlen, "Invalid argument");
        return LANTERN_SIGN_ERR_ARG;
    }
    *cd = NULL;
    *cdlen = 0;
    *cms = NULL;
    *cmslen = 0;
    slice_t s;
    int rc = select_slice(macho, len, &s, err, errlen);
    if (rc != LANTERN_SIGN_OK) return rc;
    macho_info info;
    rc = parse_macho(s.bytes, s.len, &info, err, errlen);
    if (rc != LANTERN_SIGN_OK) return rc;
    size_t cd_off = find_slot_in_slice(s.bytes, s.len, &info, CSSLOT_CODEDIRECTORY, err, errlen);
    if (!cd_off) {
        ls_set_err(err, errlen, "No primary CodeDirectory in template binary");
        return LANTERN_SIGN_ERR_TEMPLATE;
    }
    size_t sig_off = find_slot_in_slice(s.bytes, s.len, &info, CSSLOT_SIGNATURESLOT, err, errlen);
    if (!sig_off) {
        ls_set_err(err, errlen, "No CMS signature in template binary");
        return LANTERN_SIGN_ERR_TEMPLATE;
    }
    const uint8_t *cd_blob = s.bytes + cd_off;
    uint32_t cd_blob_len = rd32be(cd_blob + 4);
    if (rd32be(cd_blob) != CSMAGIC_CODEDIRECTORY || cd_blob_len < 44 || cd_blob_len > s.len - cd_off) {
        ls_set_err(err, errlen, "Template CodeDirectory is malformed");
        return LANTERN_SIGN_ERR_TEMPLATE;
    }
    const uint8_t *sig_blob = s.bytes + sig_off;
    uint32_t sig_blob_len = rd32be(sig_blob + 4);
    if (rd32be(sig_blob) != CSMAGIC_BLOBWRAPPER || sig_blob_len < 16 || sig_blob_len > s.len - sig_off) {
        ls_set_err(err, errlen, "Template signature blob is malformed");
        return LANTERN_SIGN_ERR_TEMPLATE;
    }
    uint8_t *cd_copy = (uint8_t *)malloc(cd_blob_len);
    uint8_t *cms_copy = (uint8_t *)malloc(sig_blob_len - 8);
    if (!cd_copy || !cms_copy) {
        free(cd_copy);
        free(cms_copy);
        ls_set_err(err, errlen, "Out of memory");
        return LANTERN_SIGN_ERR_NOMEM;
    }
    memcpy(cd_copy, cd_blob, cd_blob_len);
    memcpy(cms_copy, sig_blob + 8, sig_blob_len - 8);
    *cd = cd_copy;
    *cdlen = cd_blob_len;
    *cms = cms_copy;
    *cmslen = sig_blob_len - 8;
    return LANTERN_SIGN_OK;
}

int lantern_macho_cd_hash(const uint8_t *macho, size_t len, int slot_index,
                          int hash_type, uint8_t *out, size_t *out_len) {
    if (!macho || !out || !out_len) return LANTERN_SIGN_ERR_ARG;
    slice_t s;
    char err[16];
    int rc = select_slice(macho, len, &s, err, sizeof(err));
    if (rc != LANTERN_SIGN_OK) return rc;
    macho_info info;
    rc = parse_macho(s.bytes, s.len, &info, err, sizeof(err));
    if (rc != LANTERN_SIGN_OK) return rc;
    uint32_t want = slot_index == 0 ? CSSLOT_CODEDIRECTORY : CSSLOT_ALTERNATE_CODEDIRECTORIES;
    size_t off = find_slot_in_slice(s.bytes, s.len, &info, want, err, sizeof(err));
    if (!off) return LANTERN_SIGN_ERR_FORMAT;
    const uint8_t *blob = s.bytes + off;
    uint32_t blen = rd32be(blob + 4);
    if (blen < 8 || blen > s.len - off) return LANTERN_SIGN_ERR_FORMAT;
    if (hash_type == 1) {
        lantern_sha1(blob, blen, out);
        *out_len = 20;
    } else if (hash_type == 2) {
        lantern_sha256(blob, blen, out);
        *out_len = 32;
    } else {
        return LANTERN_SIGN_ERR_ARG;
    }
    return LANTERN_SIGN_OK;
}

int lantern_macho_entitlements(const uint8_t *macho, size_t len,
                               uint8_t **out, size_t *out_len) {
    if (!macho || !out || !out_len) return LANTERN_SIGN_ERR_ARG;
    *out = NULL;
    *out_len = 0;
    slice_t s;
    char err[16];
    int rc = select_slice(macho, len, &s, err, sizeof(err));
    if (rc != LANTERN_SIGN_OK) return rc;
    macho_info info;
    rc = parse_macho(s.bytes, s.len, &info, err, sizeof(err));
    if (rc != LANTERN_SIGN_OK) return rc;
    size_t off = find_slot_in_slice(s.bytes, s.len, &info, CSSLOT_ENTITLEMENTS, err, sizeof(err));
    if (!off) return LANTERN_SIGN_ERR_FORMAT;
    const uint8_t *blob = s.bytes + off;
    uint32_t blen = rd32be(blob + 4);
    if (rd32be(blob) != CSMAGIC_ENTITLEMENTS || blen < 8 || blen > s.len - off) {
        return LANTERN_SIGN_ERR_FORMAT;
    }
    size_t payload = blen - 8;
    uint8_t *copy = (uint8_t *)malloc(payload ? payload : 1);
    if (!copy) return LANTERN_SIGN_ERR_NOMEM;
    if (payload) memcpy(copy, blob + 8, payload);
    *out = copy;
    *out_len = payload;
    return LANTERN_SIGN_OK;
}

char *lantern_template_team_id(const uint8_t *cd, size_t len) {
    if (!cd || len < 52) return NULL;
    if (rd32be(cd) != CSMAGIC_CODEDIRECTORY) return NULL;
    uint32_t version = rd32be(cd + 8);
    if (version < 0x20100) return NULL;
    uint32_t team_off = rd32be(cd + 48);
    if (team_off == 0 || team_off >= len) return NULL;
    size_t end = team_off;
    while (end < len && cd[end] != 0) end++;
    if (end == team_off) return NULL;
    size_t n = end - team_off;
    char *team = (char *)malloc(n + 1);
    if (!team) return NULL;
    memcpy(team, cd + team_off, n);
    team[n] = 0;
    return team;
}

// MARK: - CodeDirectory / superblob construction

static int build_entitlements_blob(const uint8_t *ents, size_t ents_len, ls_buf *out) {
    if (!ents || ents_len == 0) return 0;
    if (ents_len > UINT32_MAX - 8) return -1;
    uint32_t total = (uint32_t)(8 + ents_len);
    if (ls_buf_append_be32(out, CSMAGIC_ENTITLEMENTS) != 0) return -1;
    if (ls_buf_append_be32(out, total) != 0) return -1;
    return ls_buf_append(out, ents, ents_len);
}

#define CD_HEADER_SIZE 96

static int build_code_directory(const char *ident, const char *team, uint32_t flags,
                                const uint8_t *code, size_t code_len,
                                const uint8_t *ent_blob, size_t ent_blob_len,
                                uint64_t exec_limit, uint64_t exec_flags,
                                uint8_t **out, size_t *out_len) {
    if (!ident || !out || !out_len) return LANTERN_SIGN_ERR_ARG;
    size_t ident_len = strlen(ident);
    size_t team_len = team ? strlen(team) : 0;
    size_t page_size = 4096;
    size_t hash_size = 32;
    size_t n_special = 5;
    size_t n_code = (code_len + page_size - 1) / page_size;
    if (n_code > UINT32_MAX) return LANTERN_SIGN_ERR_FORMAT;
    size_t ident_off = CD_HEADER_SIZE;
    size_t team_off = team_len ? ident_off + ident_len + 1 : 0;
    size_t hash_off = ident_off + ident_len + 1 + (team_len ? team_len + 1 : 0) + n_special * hash_size;
    size_t total = hash_off + n_code * hash_size;
    if (total > UINT32_MAX) return LANTERN_SIGN_ERR_FORMAT;
    uint8_t *cd = (uint8_t *)calloc(1, total);
    if (!cd) return LANTERN_SIGN_ERR_NOMEM;

    wr32be(cd + 0, CSMAGIC_CODEDIRECTORY);
    wr32be(cd + 4, (uint32_t)total);
    wr32be(cd + 8, 0x20400);
    wr32be(cd + 12, flags);
    wr32be(cd + 16, (uint32_t)hash_off);
    wr32be(cd + 20, (uint32_t)ident_off);
    wr32be(cd + 24, (uint32_t)n_special);
    wr32be(cd + 28, (uint32_t)n_code);
    wr32be(cd + 32, code_len > UINT32_MAX ? UINT32_MAX : (uint32_t)code_len);
    cd[36] = (uint8_t)hash_size;
    cd[37] = 2; // CS_HASHTYPE_SHA256
    cd[38] = 0; // platform
    cd[39] = 12; // log2(4096)
    wr32be(cd + 40, 0); // spare2
    wr32be(cd + 44, 0); // scatterOffset
    wr32be(cd + 48, (uint32_t)team_off);
    wr32be(cd + 52, 0); // spare3
    wr64be(cd + 56, (uint64_t)code_len); // codeLimit64
    wr64be(cd + 64, 0); // execSegBase
    wr64be(cd + 72, exec_limit); // execSegLimit
    wr64be(cd + 80, exec_flags); // execSegFlags
    wr32be(cd + 88, 0); // runtime
    wr32be(cd + 92, 0); // preEncryptOffset

    memcpy(cd + ident_off, ident, ident_len);
    if (team_len) memcpy(cd + team_off, team, team_len);

    if (ent_blob && ent_blob_len > 0) {
        uint8_t hash[32];
        lantern_sha256(ent_blob, ent_blob_len, hash);
        // special slot -5 (entitlements)
        memcpy(cd + hash_off - 5 * hash_size, hash, hash_size);
    }
    for (size_t i = 0; i < n_code; i++) {
        size_t start = i * page_size;
        size_t plen = code_len - start;
        if (plen > page_size) plen = page_size;
        uint8_t hash[32];
        lantern_sha256(code + start, plen, hash);
        memcpy(cd + hash_off + i * hash_size, hash, hash_size);
    }
    *out = cd;
    *out_len = total;
    return LANTERN_SIGN_OK;
}

typedef struct {
    uint32_t type;
    const uint8_t *data;
    size_t len;
} sb_blob;

static size_t align4(size_t v) { return (v + 3) & ~(size_t)3; }

static int build_superblob(const sb_blob *blobs, size_t count, uint8_t **out, size_t *out_len) {
    size_t header = 12 + count * 8;
    size_t total = align4(header);
    for (size_t i = 0; i < count; i++) {
        if (blobs[i].len > UINT32_MAX) return LANTERN_SIGN_ERR_FORMAT;
        total = align4(total + blobs[i].len);
    }
    if (total > UINT32_MAX) return LANTERN_SIGN_ERR_FORMAT;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    if (!buf) return LANTERN_SIGN_ERR_NOMEM;
    wr32be(buf + 0, CSMAGIC_EMBEDDED_SIGNATURE);
    wr32be(buf + 4, (uint32_t)total);
    wr32be(buf + 8, (uint32_t)count);
    size_t off = align4(header);
    for (size_t i = 0; i < count; i++) {
        wr32be(buf + 12 + i * 8, blobs[i].type);
        wr32be(buf + 12 + i * 8 + 4, (uint32_t)off);
        memcpy(buf + off, blobs[i].data, blobs[i].len);
        off = align4(off + blobs[i].len);
    }
    *out = buf;
    *out_len = total;
    return LANTERN_SIGN_OK;
}

static size_t align16(size_t v) { return (v + 15) & ~(size_t)15; }

typedef struct {
    int mode_coretrust; // 0 = adhoc, 1 = coretrust
    const uint8_t *ents;
    size_t ents_len;
    const char *team;
    // CoreTrust only
    const uint8_t *templ_cd;
    size_t templ_cd_len;
    const uint8_t *templ_cms;
    size_t templ_cms_len;
    const uint8_t *cert;
    size_t cert_len;
    const uint8_t *key;
    size_t key_len;
} sign_params;

static int sign_slice_impl(const uint8_t *slice, size_t slice_len, const sign_params *p,
                           uint8_t **out, size_t *out_len, char *err, size_t errlen) {
    macho_info info;
    int rc = parse_macho(slice, slice_len, &info, err, errlen);
    if (rc != LANTERN_SIGN_OK) return rc;
    if (info.filetype == 1 || info.filetype == 10) {
        ls_set_err(err, errlen, "Unsupported Mach-O type (object or dSYM)");
        return LANTERN_SIGN_ERR_UNSUPPORTED;
    }
    if (info.encrypted) {
        ls_set_err(err, errlen, "Mach-O is encrypted (cryptid != 0)");
        return LANTERN_SIGN_ERR_ENCRYPTED;
    }
    size_t cmds_end = 32 + (size_t)info.sizeofcmds;
    int adding_cs = 0;
    if (!info.has_code_signature) {
        // The linker output has no LC_CODE_SIGNATURE. Add one in the zero
        // padding between the load commands and the first section/segment.
        if (cmds_end + 16 > info.min_data_offset || cmds_end + 16 > slice_len) {
            ls_set_err(err, errlen, "Mach-O has no LC_CODE_SIGNATURE and no space in the header padding to add one");
            return LANTERN_SIGN_ERR_UNSUPPORTED;
        }
        for (size_t i = cmds_end; i < cmds_end + 16; i++) {
            if (slice[i] != 0) {
                ls_set_err(err, errlen, "Mach-O header padding is not empty; cannot add LC_CODE_SIGNATURE");
                return LANTERN_SIGN_ERR_UNSUPPORTED;
            }
        }
        info.has_code_signature = 1;
        info.cs_cmd_off = cmds_end;
        info.cs_dataoff = 0;
        info.cs_datasize = 0;
        adding_cs = 1;
    }
    if (info.cs_cmd_off + 16 > slice_len) {
        ls_set_err(err, errlen, "LC_CODE_SIGNATURE load command is truncated");
        return LANTERN_SIGN_ERR_MACHO;
    }

    size_t content_end = slice_len;
    if (info.cs_dataoff > 0 && (uint64_t)info.cs_dataoff <= slice_len) {
        uint64_t end = (uint64_t)info.cs_dataoff + info.cs_datasize;
        if (end <= slice_len) content_end = info.cs_dataoff;
    }
    size_t dataoff = align16(content_end);
    if (dataoff < (size_t)info.cs_cmd_off + 16) {
        ls_set_err(err, errlen, "Signature overlaps the load commands");
        return LANTERN_SIGN_ERR_MACHO;
    }
    uint8_t *base = (uint8_t *)calloc(1, dataoff);
    if (!base) {
        ls_set_err(err, errlen, "Out of memory");
        return LANTERN_SIGN_ERR_NOMEM;
    }
    memcpy(base, slice, content_end);
    if (adding_cs) {
        // Append a fresh LC_CODE_SIGNATURE command and grow the load commands.
        wr32le(base + info.cs_cmd_off, LC_CODE_SIGNATURE);
        wr32le(base + info.cs_cmd_off + 4, 16);
        wr32le(base + info.cs_cmd_off + 8, 0);
        wr32le(base + info.cs_cmd_off + 12, 0);
        wr32le(base + 16, rd32le(base + 16) + 1);
        wr32le(base + 20, rd32le(base + 20) + 16);
    }

    ls_buf ent_blob;
    ls_buf_init(&ent_blob);
    if (build_entitlements_blob(p->ents, p->ents_len, &ent_blob) != 0) {
        ls_buf_free(&ent_blob);
        free(base);
        ls_set_err(err, errlen, "Out of memory building entitlements blob");
        return LANTERN_SIGN_ERR_NOMEM;
    }

    uint64_t exec_flags = info.filetype == 2 ? 1 : 0;
    uint64_t exec_limit = info.text_filesize;

    const char *team = p->team;
    char *owned_team = NULL;
    if (p->mode_coretrust) {
        if (!p->templ_cd || !p->templ_cms) {
            free(base);
            ls_buf_free(&ent_blob);
            ls_set_err(err, errlen, "Missing CoreTrust template");
            return LANTERN_SIGN_ERR_TEMPLATE;
        }
        if (p->templ_cd_len < 44 || rd32be(p->templ_cd) != CSMAGIC_CODEDIRECTORY) {
            free(base);
            ls_buf_free(&ent_blob);
            ls_set_err(err, errlen, "Template CodeDirectory is malformed");
            return LANTERN_SIGN_ERR_TEMPLATE;
        }
        owned_team = lantern_template_team_id(p->templ_cd, p->templ_cd_len);
        if (!owned_team) {
            free(base);
            ls_buf_free(&ent_blob);
            ls_set_err(err, errlen, "Template CodeDirectory has no TeamID");
            return LANTERN_SIGN_ERR_TEMPLATE;
        }
        team = owned_team;
    }

    uint32_t cd_flags = p->mode_coretrust ? 0 : 2; // CS_ADHOC for ad-hoc
    const char *ident = "lantern";

    // Pass 1: placeholder CodeDirectory to compute exact superblob size.
    uint8_t *placeholder_cd = NULL;
    size_t placeholder_cd_len = 0;
    rc = build_code_directory(ident, team, cd_flags, base, dataoff,
                              ent_blob.data, ent_blob.len, exec_limit, exec_flags,
                              &placeholder_cd, &placeholder_cd_len);
    if (rc != LANTERN_SIGN_OK) {
        free(owned_team);
        free(base);
        ls_buf_free(&ent_blob);
        ls_set_err(err, errlen, "Could not build CodeDirectory");
        return rc;
    }
    uint8_t *placeholder_cms = NULL;
    size_t placeholder_cms_len = 0;
    if (p->mode_coretrust) {
        rc = lantern_cms_add_signer(p->templ_cms, p->templ_cms_len,
                                    p->templ_cd, p->templ_cd_len,
                                    placeholder_cd, placeholder_cd_len,
                                    p->cert, p->cert_len, p->key, p->key_len,
                                    &placeholder_cms, &placeholder_cms_len,
                                    err, errlen);
        if (rc != LANTERN_SIGN_OK) {
            free(placeholder_cd);
            free(owned_team);
            free(base);
            ls_buf_free(&ent_blob);
            return rc;
        }
    }
    sb_blob pblobs[4];
    size_t pcount = 0;
    if (p->mode_coretrust) {
        pblobs[pcount++] = (sb_blob){CSSLOT_CODEDIRECTORY, p->templ_cd, p->templ_cd_len};
    } else {
        pblobs[pcount++] = (sb_blob){CSSLOT_CODEDIRECTORY, placeholder_cd, placeholder_cd_len};
    }
    if (ent_blob.len > 0) pblobs[pcount++] = (sb_blob){CSSLOT_ENTITLEMENTS, ent_blob.data, ent_blob.len};
    if (p->mode_coretrust) {
        pblobs[pcount++] = (sb_blob){CSSLOT_ALTERNATE_CODEDIRECTORIES, placeholder_cd, placeholder_cd_len};
        pblobs[pcount++] = (sb_blob){CSSLOT_SIGNATURESLOT, placeholder_cms, placeholder_cms_len};
    }
    uint8_t *placeholder_super = NULL;
    size_t placeholder_super_len = 0;
    rc = build_superblob(pblobs, pcount, &placeholder_super, &placeholder_super_len);
    free(placeholder_cms);
    free(placeholder_cd);
    if (rc != LANTERN_SIGN_OK) {
        free(owned_team);
        free(base);
        ls_buf_free(&ent_blob);
        ls_set_err(err, errlen, "Could not build superblob");
        return rc;
    }
    free(placeholder_super);

    // Update LC_CODE_SIGNATURE with the final placement and size.
    if (placeholder_super_len > UINT32_MAX || dataoff > UINT32_MAX) {
        free(owned_team);
        free(base);
        ls_buf_free(&ent_blob);
        ls_set_err(err, errlen, "Binary is too large to sign");
        return LANTERN_SIGN_ERR_FORMAT;
    }
    wr32le(base + info.cs_cmd_off + 8, (uint32_t)dataoff);
    wr32le(base + info.cs_cmd_off + 12, (uint32_t)placeholder_super_len);
    if (info.has_linkedit && info.linkedit_cmd_off + 56 <= dataoff) {
        uint64_t total_size = (uint64_t)dataoff + placeholder_super_len;
        if (total_size >= info.linkedit_fileoff) {
            uint64_t new_filesize = total_size - info.linkedit_fileoff;
            // Keep __LINKEDIT covering the code signature at the end of the file.
            uint8_t *lcmd = base + info.linkedit_cmd_off;
            for (int i = 0; i < 8; i++) {
                // Mach-O load command fields are little-endian.
                lcmd[32 + i] = (uint8_t)(new_filesize >> (i * 8)); // vmsize
                lcmd[48 + i] = (uint8_t)(new_filesize >> (i * 8)); // filesize
            }
        }
    }

    // Final CodeDirectory with real page hashes over base[0..dataoff).
    uint8_t *final_cd = NULL;
    size_t final_cd_len = 0;
    rc = build_code_directory(ident, team, cd_flags, base, dataoff,
                              ent_blob.data, ent_blob.len, exec_limit, exec_flags,
                              &final_cd, &final_cd_len);
    free(owned_team);
    if (rc != LANTERN_SIGN_OK) {
        free(base);
        ls_buf_free(&ent_blob);
        ls_set_err(err, errlen, "Could not build CodeDirectory");
        return rc;
    }

    uint8_t *final_cms = NULL;
    size_t final_cms_len = 0;
    if (p->mode_coretrust) {
        rc = lantern_cms_add_signer(p->templ_cms, p->templ_cms_len,
                                    p->templ_cd, p->templ_cd_len,
                                    final_cd, final_cd_len,
                                    p->cert, p->cert_len, p->key, p->key_len,
                                    &final_cms, &final_cms_len,
                                    err, errlen);
        if (rc != LANTERN_SIGN_OK) {
            free(final_cd);
            free(base);
            ls_buf_free(&ent_blob);
            return rc;
        }
    }

    sb_blob blobs[4];
    size_t count = 0;
    if (p->mode_coretrust) {
        blobs[count++] = (sb_blob){CSSLOT_CODEDIRECTORY, p->templ_cd, p->templ_cd_len};
    } else {
        blobs[count++] = (sb_blob){CSSLOT_CODEDIRECTORY, final_cd, final_cd_len};
    }
    if (ent_blob.len > 0) blobs[count++] = (sb_blob){CSSLOT_ENTITLEMENTS, ent_blob.data, ent_blob.len};
    if (p->mode_coretrust) {
        blobs[count++] = (sb_blob){CSSLOT_ALTERNATE_CODEDIRECTORIES, final_cd, final_cd_len};
        blobs[count++] = (sb_blob){CSSLOT_SIGNATURESLOT, final_cms, final_cms_len};
    }
    uint8_t *super = NULL;
    size_t super_len = 0;
    rc = build_superblob(blobs, count, &super, &super_len);
    free(final_cms);
    free(final_cd);
    ls_buf_free(&ent_blob);
    if (rc != LANTERN_SIGN_OK) {
        free(base);
        ls_set_err(err, errlen, "Could not build superblob");
        return rc;
    }
    if (super_len != placeholder_super_len) {
        free(super);
        free(base);
        ls_set_err(err, errlen, "Superblob size changed between passes");
        return LANTERN_SIGN_ERR_FORMAT;
    }

    size_t total = dataoff + super_len;
    uint8_t *result = (uint8_t *)malloc(total);
    if (!result) {
        free(super);
        free(base);
        ls_set_err(err, errlen, "Out of memory");
        return LANTERN_SIGN_ERR_NOMEM;
    }
    memcpy(result, base, dataoff);
    memcpy(result + dataoff, super, super_len);
    free(super);
    free(base);
    *out = result;
    *out_len = total;
    return LANTERN_SIGN_OK;
}

static int sign_any(const uint8_t *macho, size_t len, const sign_params *p,
                    uint8_t **out, size_t *out_len, char *err, size_t errlen) {
    slice_t s;
    int rc = select_slice(macho, len, &s, err, errlen);
    if (rc != LANTERN_SIGN_OK) return rc;
    return sign_slice_impl(s.bytes, s.len, p, out, out_len, err, errlen);
}

int lantern_sign_adhoc(const uint8_t *macho, size_t len,
                       const uint8_t *entitlements, size_t entitlements_len,
                       const char *team_id,
                       uint8_t **out, size_t *outlen,
                       char *err, size_t errlen) {
    if (!macho || !out || !outlen) {
        ls_set_err(err, errlen, "Invalid argument");
        return LANTERN_SIGN_ERR_ARG;
    }
    *out = NULL;
    *outlen = 0;
    sign_params p;
    memset(&p, 0, sizeof(p));
    p.mode_coretrust = 0;
    p.ents = entitlements;
    p.ents_len = entitlements_len;
    p.team = team_id;
    return sign_any(macho, len, &p, out, outlen, err, errlen);
}

int lantern_sign_coretrust(const uint8_t *macho, size_t len,
                           const uint8_t *entitlements, size_t entitlements_len,
                           const uint8_t *template_cd, size_t template_cd_len,
                           const uint8_t *template_cms, size_t template_cms_len,
                           const uint8_t *signer_cert_der, size_t signer_cert_len,
                           const uint8_t *signer_key_pkcs1_der, size_t signer_key_len,
                           uint8_t **out, size_t *outlen,
                           char *err, size_t errlen) {
    if (!macho || !template_cd || !template_cms || !signer_cert_der || !signer_key_pkcs1_der ||
        !out || !outlen) {
        ls_set_err(err, errlen, "Invalid argument");
        return LANTERN_SIGN_ERR_ARG;
    }
    *out = NULL;
    *outlen = 0;
    sign_params p;
    memset(&p, 0, sizeof(p));
    p.mode_coretrust = 1;
    p.ents = entitlements;
    p.ents_len = entitlements_len;
    p.templ_cd = template_cd;
    p.templ_cd_len = template_cd_len;
    p.templ_cms = template_cms;
    p.templ_cms_len = template_cms_len;
    p.cert = signer_cert_der;
    p.cert_len = signer_cert_len;
    p.key = signer_key_pkcs1_der;
    p.key_len = signer_key_len;
    return sign_any(macho, len, &p, out, outlen, err, errlen);
}
