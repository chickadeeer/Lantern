#import "lantern_signer.h"
#import "lantern_sign.h"

#include <sys/stat.h>
#include <string.h>

// Generated at build time by scripts/gen-signer-identity.sh (not committed).
#include "lantern_identity.h"

static NSString *const kLanternHelperVersion = @"1.0.0";

NSString *LanternVersionString(void) {
    return kLanternHelperVersion;
}

// MARK: - Basic helpers

static BOOL LanternIsMachOData(NSData *data) {
    if (data.length < 4) return NO;
    const uint8_t *b = (const uint8_t *)data.bytes;
    switch (b[0]) {
        case 0xcf: return b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe;
        case 0xfe: return b[1] == 0xed && b[2] == 0xfa && (b[3] == 0xcf || b[3] == 0xce);
        case 0xce: return b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe;
        case 0xca: return b[1] == 0xfe && b[2] == 0xba && (b[3] == 0xbe || b[3] == 0xbf);
        case 0xbe: return b[1] == 0xba && b[2] == 0xfe && b[3] == 0xca;
        case 0xbf: return b[1] == 0xba && b[2] == 0xfe && b[3] == 0xca;
        default: return NO;
    }
}

static BOOL LanternIsRegularFile(NSString *path) {
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0) return NO;
    return S_ISREG(st.st_mode);
}

NSMutableDictionary *LanternEntitlementsFromBinaryData(NSData *data) {
    if (!data || data.length < 4) return [NSMutableDictionary dictionary];
    uint8_t *buf = NULL;
    size_t len = 0;
    if (lantern_macho_entitlements((const uint8_t *)data.bytes, data.length, &buf, &len) != 0 || !buf) {
        return [NSMutableDictionary dictionary];
    }
    const uint8_t *xml = buf;
    size_t xmlLen = len;
    if (len >= 8 && buf[0] == 0xfa && buf[1] == 0xde && buf[2] == 0x71 && buf[3] == 0x71) {
        size_t blobLen = ((size_t)buf[4] << 24) | ((size_t)buf[5] << 16) | ((size_t)buf[6] << 8) | (size_t)buf[7];
        if (blobLen >= 8 && blobLen <= len) {
            xml = buf + 8;
            xmlLen = blobLen - 8;
        } else {
            xml = buf + 8;
            xmlLen = len > 8 ? len - 8 : 0;
        }
    }
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    if (xmlLen > 0) {
        NSData *plistData = [NSData dataWithBytes:xml length:xmlLen];
        id plist = [NSPropertyListSerialization propertyListWithData:plistData
                                                             options:0
                                                              format:NULL
                                                               error:NULL];
        if ([plist isKindOfClass:[NSDictionary class]]) {
            result = [plist mutableCopy];
        }
    }
    lantern_free(buf);
    return result;
}

static NSData *LanternSerializePlist(NSDictionary *dict, NSString **errorOut) {
    NSError *error = nil;
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:dict
                                                              format:NSPropertyListXMLFormat_v1_0
                                                             options:0
                                                               error:&error];
    if (!data && errorOut) {
        *errorOut = [NSString stringWithFormat:@"could not serialize entitlements: %@",
                     error.localizedDescription ?: @"unknown error"];
    }
    return data;
}

static void LanternEnsureContainerRequired(NSMutableDictionary *ents, NSString *bundleID) {
    if (!bundleID.length) return;
    if (ents[@"com.apple.private.security.container-required"] != nil) return;
    id noContainer = ents[@"com.apple.private.security.no-container"];
    if ([noContainer isKindOfClass:[NSNumber class]] && [noContainer boolValue]) return;
    id noSandbox = ents[@"com.apple.private.security.no-sandbox"];
    if ([noSandbox isKindOfClass:[NSNumber class]] && [noSandbox boolValue]) return;
    ents[@"com.apple.private.security.container-required"] = bundleID;
}

// MARK: - Template cache

static void LanternAppendU32LE(NSMutableData *data, uint32_t value) {
    uint8_t b[4] = { (uint8_t)(value & 0xff), (uint8_t)((value >> 8) & 0xff),
                     (uint8_t)((value >> 16) & 0xff), (uint8_t)((value >> 24) & 0xff) };
    [data appendBytes:b length:4];
}

static uint32_t LanternReadU32LE(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

BOOL LanternReadTemplateCache(NSString *path, NSData **cd, NSData **cms) {
    if (!path.length) return NO;
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data || data.length < 20) return NO;
    const uint8_t *p = (const uint8_t *)data.bytes;
    if (memcmp(p, "LNTT", 4) != 0) return NO;
    uint32_t version = LanternReadU32LE(p + 4);
    if (version != 1) return NO;
    size_t off = 8;
    uint32_t cdLen = LanternReadU32LE(p + off); off += 4;
    if (cdLen < 8 || off + cdLen + 4 > data.length) return NO;
    NSData *cdData = [NSData dataWithBytes:p + off length:cdLen];
    off += cdLen;
    uint32_t cmsLen = LanternReadU32LE(p + off); off += 4;
    if (cmsLen < 32 || off + cmsLen > data.length) return NO;
    NSData *cmsData = [NSData dataWithBytes:p + off length:cmsLen];
    if (cd) *cd = cdData;
    if (cms) *cms = cmsData;
    return YES;
}

BOOL LanternWriteTemplateCache(NSString *path, NSData *cd, NSData *cms) {
    if (!path.length || !cd || !cms || cd.length < 8 || cms.length < 32) return NO;
    NSString *dir = [path stringByDeletingLastPathComponent];
    if (dir.length) {
        [[NSFileManager defaultManager] createDirectoryAtPath:dir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:NULL];
    }
    NSMutableData *data = [NSMutableData data];
    [data appendBytes:"LNTT" length:4];
    LanternAppendU32LE(data, 1);
    LanternAppendU32LE(data, (uint32_t)cd.length);
    [data appendData:cd];
    LanternAppendU32LE(data, (uint32_t)cms.length);
    [data appendData:cms];
    return [data writeToFile:path atomically:YES];
}

static BOOL LanternExtractTemplateFromBinary(NSData *data, NSData **cdOut, NSData **cmsOut) {
    if (!data || data.length < 64) return NO;
    uint8_t *cd = NULL, *cms = NULL;
    size_t cdLen = 0, cmsLen = 0;
    char err[256] = {0};
    int rc = lantern_extract_appstore_template((const uint8_t *)data.bytes, data.length,
                                               &cd, &cdLen, &cms, &cmsLen, err, sizeof(err));
    if (rc != 0 || !cd || !cms || cdLen < 8 || cmsLen < 32) {
        if (cd) lantern_free(cd);
        if (cms) lantern_free(cms);
        return NO;
    }
    BOOL appstore = lantern_cms_looks_appstore(cms, cmsLen) != 0;
    if (appstore) {
        if (cdOut) *cdOut = [NSData dataWithBytes:cd length:cdLen];
        if (cmsOut) *cmsOut = [NSData dataWithBytes:cms length:cmsLen];
    }
    lantern_free(cd);
    lantern_free(cms);
    return appstore;
}

static void LanternAddAppCandidatesInDirectory(NSString *directory, NSMutableArray *candidates) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *children = [fm contentsOfDirectoryAtPath:directory error:NULL];
    if (!children) return;
    for (NSString *child in children) {
        if (![child.pathExtension isEqualToString:@"app"]) continue;
        NSString *appPath = [directory stringByAppendingPathComponent:child];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                              [appPath stringByAppendingPathComponent:@"Info.plist"]];
        NSString *exe = info[@"CFBundleExecutable"];
        if (![exe isKindOfClass:[NSString class]] || !exe.length) continue;
        NSString *exePath = [appPath stringByAppendingPathComponent:exe];
        if ([fm fileExistsAtPath:exePath]) [candidates addObject:exePath];
    }
}

BOOL LanternResolveTemplate(NSString *cachePath, NSString *explicitBinary,
                            NSData **cd, NSData **cms, NSString **errorOut) {
    if (cachePath.length && [[NSFileManager defaultManager] fileExistsAtPath:cachePath]) {
        if (LanternReadTemplateCache(cachePath, cd, cms)) return YES;
    }

    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    if (explicitBinary.length) [candidates addObject:explicitBinary];
    NSArray *known = @[
        @"/System/Applications/Tips.app/Tips",
        @"/Applications/Tips.app/Tips",
        @"/System/Cryptexes/App/System/Applications/Tips.app/Tips",
        @"/private/preboot/Cryptexes/App/System/Applications/Tips.app/Tips",
        @"/System/Applications/AppStore.app/AppStore",
        @"/Applications/AppStore.app/AppStore",
        @"/System/Cryptexes/App/System/Applications/AppStore.app/AppStore",
        @"/Applications/Preferences.app/Preferences",
        @"/System/Library/CoreServices/SpringBoard.app/SpringBoard",
        @"/System/Applications/MobileSafari.app/MobileSafari",
        @"/Applications/MobileSafari.app/MobileSafari",
    ];
    [candidates addObjectsFromArray:known];

    // Installed App Store apps in bundle containers.
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *containers = [fm contentsOfDirectoryAtPath:@"/var/containers/Bundle/Application" error:NULL];
    for (NSString *container in containers) {
        NSString *dir = [@"/var/containers/Bundle/Application" stringByAppendingPathComponent:container];
        NSArray *apps = [fm contentsOfDirectoryAtPath:dir error:NULL];
        for (NSString *child in apps) {
            if (![child.pathExtension isEqualToString:@"app"]) continue;
            NSString *appPath = [dir stringByAppendingPathComponent:child];
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                                  [appPath stringByAppendingPathComponent:@"Info.plist"]];
            NSString *exe = info[@"CFBundleExecutable"];
            if (![exe isKindOfClass:[NSString class]] || !exe.length) continue;
            NSString *exePath = [appPath stringByAppendingPathComponent:exe];
            if ([fm fileExistsAtPath:exePath]) [candidates addObject:exePath];
        }
    }

    // System app folders, where Apple-signed apps may live on some iOS versions.
    LanternAddAppCandidatesInDirectory(@"/System/Applications", candidates);
    LanternAddAppCandidatesInDirectory(@"/System/Cryptexes/App/System/Applications", candidates);
    LanternAddAppCandidatesInDirectory(@"/Applications", candidates);

    for (NSString *path in candidates) {
        if (![fm fileExistsAtPath:path]) continue;
        NSData *data = [NSData dataWithContentsOfFile:path options:0 error:NULL];
        if (!data) continue;
        NSData *cdData = nil, *cmsData = nil;
        if (LanternExtractTemplateFromBinary(data, &cdData, &cmsData)) {
            if (cachePath.length) {
                LanternWriteTemplateCache(cachePath, cdData, cmsData);
            }
            if (cd) *cd = cdData;
            if (cms) *cms = cmsData;
            return YES;
        }
    }

    if (errorOut) {
        *errorOut = @"CoreTrust template not found. Lantern needs an Apple App Store signed app binary on this device (for example Tips).";
    }
    return NO;
}

// MARK: - Bundle signing

typedef struct {
    int signedCount;
    int skippedEncrypted;
} LanternSignStats;

static NSString *LanternStandardPath(NSString *path) {
    return [path stringByStandardizingPath];
}

int LanternSignBundle(NSString *appPath, NSString *mode, NSString *entitlementsPath,
                      NSString *templateCachePath, NSString *templateBinaryPath,
                      int *signedCountOut, NSString **errorOut) {
    if (signedCountOut) *signedCountOut = 0;
    NSFileManager *fm = [NSFileManager defaultManager];
    if (!appPath.length || ![fm fileExistsAtPath:appPath]) {
        if (errorOut) *errorOut = @"app bundle not found";
        return 2;
    }
    if (!entitlementsPath.length || ![fm fileExistsAtPath:entitlementsPath]) {
        if (errorOut) *errorOut = @"entitlements plist not found";
        return 2;
    }
    BOOL coretrust = [mode isEqualToString:@"coretrust"];
    BOOL adhoc = [mode isEqualToString:@"adhoc"];
    if (!coretrust && !adhoc) {
        if (errorOut) *errorOut = @"mode must be coretrust or adhoc";
        return 2;
    }

    NSString *standardApp = LanternStandardPath(appPath);
    NSDictionary *mainInfo = [NSDictionary dictionaryWithContentsOfFile:
                              [appPath stringByAppendingPathComponent:@"Info.plist"]];
    if (![mainInfo isKindOfClass:[NSDictionary class]]) {
        if (errorOut) *errorOut = @"Info.plist missing or unreadable in app bundle";
        return 20;
    }
    NSString *mainBundleID = mainInfo[@"CFBundleIdentifier"];
    NSString *mainExecutableName = mainInfo[@"CFBundleExecutable"];
    if (![mainBundleID isKindOfClass:[NSString class]] || !mainBundleID.length ||
        ![mainExecutableName isKindOfClass:[NSString class]] || !mainExecutableName.length) {
        if (errorOut) *errorOut = @"Info.plist has no CFBundleIdentifier or CFBundleExecutable";
        return 20;
    }
    NSString *mainExecutablePath = LanternStandardPath([appPath stringByAppendingPathComponent:mainExecutableName]);

    NSError *readError = nil;
    NSData *entData = [NSData dataWithContentsOfFile:entitlementsPath options:0 error:&readError];
    id entPlist = nil;
    if (entData) {
        entPlist = [NSPropertyListSerialization propertyListWithData:entData
                                                             options:0
                                                              format:NULL
                                                               error:NULL];
    }
    if (![entPlist isKindOfClass:[NSDictionary class]]) {
        if (errorOut) *errorOut = @"entitlements plist is not a dictionary";
        return 2;
    }
    NSMutableDictionary *baseEntitlements = [entPlist mutableCopy];

    // Map each nested bundle's main executable to its bundle ID.
    NSMutableDictionary<NSString *, NSDictionary *> *bundleExecutables = [NSMutableDictionary dictionary];
    NSDirectoryEnumerator *infoEnum = [fm enumeratorAtPath:appPath];
    NSString *rel = nil;
    while ((rel = [infoEnum nextObject])) {
        if (![[rel lastPathComponent] isEqualToString:@"Info.plist"]) continue;
        NSString *plistPath = [appPath stringByAppendingPathComponent:rel];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plistPath];
        if (![info isKindOfClass:[NSDictionary class]]) continue;
        NSString *bundleID = info[@"CFBundleIdentifier"];
        NSString *exe = info[@"CFBundleExecutable"];
        if (![bundleID isKindOfClass:[NSString class]] || !bundleID.length ||
            ![exe isKindOfClass:[NSString class]] || !exe.length) continue;
        NSString *dir = LanternStandardPath([plistPath stringByDeletingLastPathComponent]);
        NSString *exePath = LanternStandardPath([dir stringByAppendingPathComponent:exe]);
        if (![fm fileExistsAtPath:exePath]) continue;
        BOOL isMain = [dir isEqualToString:standardApp];
        bundleExecutables[exePath] = @{ @"bundleID": bundleID, @"isMain": @(isMain) };
    }
    bundleExecutables[mainExecutablePath] = @{ @"bundleID": mainBundleID, @"isMain": @YES };

    NSData *templateCD = nil, *templateCMS = nil;
    if (coretrust) {
        NSString *tErr = nil;
        if (!LanternResolveTemplate(templateCachePath, templateBinaryPath, &templateCD, &templateCMS, &tErr)) {
            if (errorOut) *errorOut = tErr ?: @"CoreTrust template not found";
            return 10;
        }
    }

    int signedCount = 0;
    int skippedEncrypted = 0;
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:appPath];
    NSString *relPath = nil;
    while ((relPath = [en nextObject])) {
        NSString *fullPath = [appPath stringByAppendingPathComponent:relPath];
        if (!LanternIsRegularFile(fullPath)) continue;
        NSData *data = [NSData dataWithContentsOfFile:fullPath options:0 error:NULL];
        if (!data || !LanternIsMachOData(data)) continue;
        NSString *standardFull = LanternStandardPath(fullPath);
        BOOL isMain = [standardFull isEqualToString:mainExecutablePath];

        if (lantern_macho_is_encrypted((const uint8_t *)data.bytes, data.length)) {
            if (isMain) {
                if (errorOut) *errorOut = [NSString stringWithFormat:
                                           @"main binary is encrypted and cannot be signed: %@", relPath];
                return 20;
            }
            fprintf(stderr, "warning: skipping encrypted nested binary %s\n", relPath.UTF8String);
            skippedEncrypted++;
            continue;
        }

        NSDictionary *bundleInfo = bundleExecutables[standardFull];
        NSMutableDictionary *ents = nil;
        BOOL hasEntitlements = NO;
        if (isMain) {
            ents = [baseEntitlements mutableCopy];
            hasEntitlements = YES;
        } else if (bundleInfo != nil) {
            ents = LanternEntitlementsFromBinaryData(data);
            hasEntitlements = YES;
        } else {
            NSMutableDictionary *existing = LanternEntitlementsFromBinaryData(data);
            if (existing.count > 0) {
                ents = existing;
                hasEntitlements = YES;
            }
        }

        if (isMain || bundleInfo != nil) {
            NSString *bundleID = isMain ? mainBundleID : bundleInfo[@"bundleID"];
            LanternEnsureContainerRequired(ents, bundleID);
            if (adhoc) {
                // Dopamine 2.1.5+ uses this to run ad-hoc apps with App Store trust.
                ents[@"jb.pmap_cs.custom_trust"] = @"PMAP_CS_APP_STORE";
            }
        }

        NSData *entsXML = nil;
        if (hasEntitlements) {
            NSString *serr = nil;
            entsXML = LanternSerializePlist(ents, &serr);
            if (!entsXML) {
                if (errorOut) *errorOut = serr ?: @"could not serialize entitlements";
                return 20;
            }
        }

        uint8_t *outBytes = NULL;
        size_t outLen = 0;
        char errBuf[512] = {0};
        int rc = 0;
        if (adhoc) {
            rc = lantern_sign_adhoc((const uint8_t *)data.bytes, data.length,
                                    entsXML ? (const uint8_t *)entsXML.bytes : NULL, entsXML.length,
                                    NULL, &outBytes, &outLen, errBuf, sizeof(errBuf));
        } else {
            rc = lantern_sign_coretrust((const uint8_t *)data.bytes, data.length,
                                        entsXML ? (const uint8_t *)entsXML.bytes : NULL, entsXML.length,
                                        (const uint8_t *)templateCD.bytes, templateCD.length,
                                        (const uint8_t *)templateCMS.bytes, templateCMS.length,
                                        lantern_signer_cert_der, lantern_signer_cert_der_len,
                                        lantern_signer_key_pkcs1_der, lantern_signer_key_pkcs1_der_len,
                                        &outBytes, &outLen, errBuf, sizeof(errBuf));
        }
        if (rc != 0 || !outBytes) {
            if (outBytes) lantern_free(outBytes);
            if (errorOut) {
                *errorOut = [NSString stringWithFormat:@"signing %@ failed (%d): %s",
                             relPath, rc, errBuf[0] ? errBuf : "unknown error"];
            }
            return (coretrust && rc == LANTERN_SIGN_ERR_TEMPLATE) ? 10 : 20;
        }

        NSData *signedData = [NSData dataWithBytesNoCopy:outBytes length:outLen freeWhenDone:YES];
        NSError *writeError = nil;
        if (![signedData writeToFile:fullPath options:NSDataWritingAtomic error:&writeError]) {
            if (errorOut) {
                *errorOut = [NSString stringWithFormat:@"could not write %@: %@",
                             relPath, writeError.localizedDescription ?: @"unknown error"];
            }
            return 20;
        }
        chmod(fullPath.fileSystemRepresentation, 0755);
        signedCount++;
    }

    if (signedCount == 0) {
        if (errorOut) *errorOut = @"no Mach-O binaries were found in the app bundle";
        return 20;
    }
    if (skippedEncrypted > 0) {
        fprintf(stderr, "warning: %d encrypted nested binaries were left unchanged\n", skippedEncrypted);
    }
    if (signedCountOut) *signedCountOut = signedCount;
    return 0;
}
