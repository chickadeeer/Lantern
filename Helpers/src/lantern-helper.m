#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <unistd.h>
#import <sys/stat.h>
#import <string.h>
#import "lantern_signer.h"
#import "lantern_sign.h"

// lantern-helper: privileged operations for Lantern.
// Every command prints one JSON object on stdout. See docs/HELPER_CONTRACT.md.

static NSString *const kLanternHelperVersion = @"1.0.0";

// MARK: - Output

static void PrintJSON(NSDictionary *dict) {
    NSError *error = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:dict options:0 error:&error];
    if (!data) {
        printf("{\"ok\":false,\"error\":\"json encoding failed\"}\n");
        fflush(stdout);
        return;
    }
    fwrite(data.bytes, 1, data.length, stdout);
    fputc('\n', stdout);
    fflush(stdout);
}

static int Fail(int code, NSString *message) {
    NSString *msg = message.length ? message : @"unknown error";
    PrintJSON(@{ @"ok": @NO, @"error": msg });
    fprintf(stderr, "error: %s\n", msg.UTF8String);
    return code;
}

// MARK: - Objective-C runtime helpers for private frameworks

static void LoadPrivateFrameworks(void) {
    NSArray<NSString *> *paths = @[
        @"/System/Library/Frameworks/CoreServices.framework/CoreServices",
        @"/System/Library/PrivateFrameworks/MobileCoreServices.framework/MobileCoreServices",
        @"/System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager",
        @"/System/Library/PrivateFrameworks/BackBoardServices.framework/BackBoardServices",
        @"/System/Library/PrivateFrameworks/FrontBoardServices.framework/FrontBoardServices",
        @"/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices",
    ];
    for (NSString *path in paths) {
        dlopen(path.fileSystemRepresentation, RTLD_NOW | RTLD_GLOBAL);
    }
}

static id LObj0(id obj, const char *sel) {
    return ((id (*)(id, SEL))objc_msgSend)(obj, sel_registerName(sel));
}

static id LObj1(id obj, const char *sel, id arg) {
    return ((id (*)(id, SEL, id))objc_msgSend)(obj, sel_registerName(sel), arg);
}

static BOOL LBool1(id obj, const char *sel, id arg) {
    return ((BOOL (*)(id, SEL, id))objc_msgSend)(obj, sel_registerName(sel), arg);
}

static id ProxyForBundle(NSString *bundleID) {
    if (!bundleID.length) return nil;
    Class cls = NSClassFromString(@"LSApplicationProxy");
    if (!cls) return nil;
    return ((id (*)(id, SEL, id))objc_msgSend)(cls,
                                               sel_registerName("applicationProxyForIdentifier:"),
                                               bundleID);
}

static NSString *ProxyBundlePath(id proxy) {
    if (!proxy) return nil;
    id url = LObj0(proxy, "bundleURL");
    if ([url isKindOfClass:[NSURL class]]) return [(NSURL *)url path];
    if ([url isKindOfClass:[NSString class]]) return url;
    return nil;
}

static NSString *ProxyDataContainerPath(id proxy) {
    if (!proxy) return nil;
    id url = LObj0(proxy, "dataContainerURL");
    if ([url isKindOfClass:[NSURL class]]) return [(NSURL *)url path];
    if ([url isKindOfClass:[NSString class]]) return url;
    return nil;
}

static NSString *ProxyBundleType(id proxy) {
    if (!proxy) return nil;
    id type = LObj0(proxy, "bundleType");
    if ([type isKindOfClass:[NSString class]]) return type;
    return nil;
}

static NSString *ContainerPath(NSString *className, NSString *bundleID, BOOL create) {
    if (!bundleID.length) return nil;
    Class cls = NSClassFromString(className);
    if (!cls) return nil;
    BOOL existed = NO;
    NSError *error = nil;
    id container = ((id (*)(id, SEL, id, BOOL, BOOL *, NSError **))objc_msgSend)(
        cls,
        sel_registerName("containerWithIdentifier:createIfNecessary:existed:error:"),
        bundleID, create, &existed, &error);
    if (!container) return nil;
    id url = LObj0(container, "url");
    if ([url isKindOfClass:[NSURL class]]) return [(NSURL *)url path];
    if ([url isKindOfClass:[NSString class]]) return url;
    return nil;
}

static id Workspace(void) {
    Class cls = NSClassFromString(@"LSApplicationWorkspace");
    if (!cls) return nil;
    return LObj0(cls, "defaultWorkspace");
}

static BOOL ShouldRegisterAsUser(void) {
    return [[NSFileManager defaultManager] fileExistsAtPath:
            @"/var/jb/Library/MobileSubstrate/DynamicLibraries/AppSyncUnified-FrontBoard.dylib"];
}

// MARK: - Small helpers

static BOOL IsMachOFileAtPath(NSString *path) {
    FILE *f = fopen(path.fileSystemRepresentation, "rb");
    if (!f) return NO;
    uint8_t b[4] = {0};
    size_t got = fread(b, 1, 4, f);
    fclose(f);
    if (got < 4) return NO;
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

static NSString *UTCStamp(void) {
    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    formatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    formatter.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
    formatter.dateFormat = @"yyyyMMdd-HHmmss";
    return [formatter stringFromDate:[NSDate date]];
}

static NSString *SanitizeComponent(NSString *value) {
    NSMutableString *out = [NSMutableString string];
    for (NSUInteger i = 0; i < value.length; i++) {
        unichar c = [value characterAtIndex:i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
            [out appendFormat:@"%C", c];
        } else {
            [out appendString:@"_"];
        }
    }
    return out.length ? out : @"app";
}

static void FixPermissions(NSString *path) {
    NSFileManager *fm = [NSFileManager defaultManager];
    struct stat rootSt;
    if (lstat(path.fileSystemRepresentation, &rootSt) != 0) return;
    chown(path.fileSystemRepresentation, 33, 33);
    chmod(path.fileSystemRepresentation, S_ISDIR(rootSt.st_mode) ? 0755 : 0644);
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:path];
    NSString *rel = nil;
    while ((rel = [en nextObject])) {
        NSString *full = [path stringByAppendingPathComponent:rel];
        struct stat st;
        if (lstat(full.fileSystemRepresentation, &st) != 0) continue;
        chown(full.fileSystemRepresentation, 33, 33);
        if (S_ISDIR(st.st_mode)) {
            chmod(full.fileSystemRepresentation, 0755);
        } else if (S_ISREG(st.st_mode)) {
            if ((st.st_mode & 0111) || IsMachOFileAtPath(full)) {
                chmod(full.fileSystemRepresentation, 0755);
            } else {
                chmod(full.fileSystemRepresentation, 0644);
            }
        }
    }
}

static NSDictionary *ReadInfoPlist(NSString *appPath) {
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                          [appPath stringByAppendingPathComponent:@"Info.plist"]];
    if (![info isKindOfClass:[NSDictionary class]]) return nil;
    return info;
}

static BOOL IsUnderBundleApplications(NSString *path) {
    return [path hasPrefix:@"/var/containers/Bundle/Application/"];
}

// MARK: - App lookup

static NSString *ResolveTargetPath(NSString *bundleID, NSString *explicitPath) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if (explicitPath.length && [fm fileExistsAtPath:explicitPath]) return explicitPath;

    id proxy = ProxyForBundle(bundleID);
    NSString *proxyPath = ProxyBundlePath(proxy);
    if (proxyPath.length && [fm fileExistsAtPath:proxyPath]) return proxyPath;

    NSMutableArray<NSString *> *bases = [NSMutableArray arrayWithObjects:
                                         @"/var/containers/Bundle/Application",
                                         @"/Applications",
                                         @"/System/Applications",
                                         @"/System/Cryptexes/App/System/Applications", nil];
    for (NSString *base in bases) {
        NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:base error:NULL];
        for (NSString *entry in entries) {
            NSMutableArray<NSString *> *appPaths = [NSMutableArray array];
            if ([base isEqualToString:@"/var/containers/Bundle/Application"]) {
                NSString *container = [base stringByAppendingPathComponent:entry];
                NSArray<NSString *> *kids = [fm contentsOfDirectoryAtPath:container error:NULL];
                for (NSString *kid in kids) {
                    if ([kid.pathExtension isEqualToString:@"app"]) {
                        [appPaths addObject:[container stringByAppendingPathComponent:kid]];
                    }
                }
            } else if ([entry.pathExtension isEqualToString:@"app"]) {
                [appPaths addObject:[base stringByAppendingPathComponent:entry]];
            }
            for (NSString *appPath in appPaths) {
                NSDictionary *info = ReadInfoPlist(appPath);
                NSString *bid = info[@"CFBundleIdentifier"];
                if ([bid isKindOfClass:[NSString class]] && [bid isEqualToString:bundleID]) {
                    return appPath;
                }
            }
        }
    }
    return nil;
}

static NSArray<NSDictionary *> *ListApps(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableDictionary<NSString *, NSDictionary *> *byBundleID = [NSMutableDictionary dictionary];

    NSArray<NSString *> *bases = @[
        @"/var/containers/Bundle/Application",
        @"/Applications",
        @"/System/Applications",
        @"/System/Cryptexes/App/System/Applications",
    ];
    for (NSString *base in bases) {
        NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:base error:NULL];
        for (NSString *entry in entries) {
            NSMutableArray<NSString *> *appPaths = [NSMutableArray array];
            if ([base isEqualToString:@"/var/containers/Bundle/Application"]) {
                NSString *container = [base stringByAppendingPathComponent:entry];
                NSArray<NSString *> *kids = [fm contentsOfDirectoryAtPath:container error:NULL];
                for (NSString *kid in kids) {
                    if ([kid.pathExtension isEqualToString:@"app"]) {
                        [appPaths addObject:[container stringByAppendingPathComponent:kid]];
                    }
                }
            } else if ([entry.pathExtension isEqualToString:@"app"]) {
                [appPaths addObject:[base stringByAppendingPathComponent:entry]];
            }
            for (NSString *foundPath in appPaths) {
                NSDictionary *info = ReadInfoPlist(foundPath);
                if (!info) continue;
                NSString *bid = info[@"CFBundleIdentifier"];
                if (![bid isKindOfClass:[NSString class]] || !bid.length) continue;
                if (byBundleID[bid]) continue;

                id proxy = ProxyForBundle(bid);
                NSString *lsPath = ProxyBundlePath(proxy);
                NSString *path = (lsPath.length && [fm fileExistsAtPath:lsPath]) ? lsPath : foundPath;
                NSString *name = info[@"CFBundleDisplayName"];
                if (![name isKindOfClass:[NSString class]] || !name.length) name = info[@"CFBundleName"];
                if (![name isKindOfClass:[NSString class]] || !name.length) {
                    name = path.lastPathComponent.stringByDeletingPathExtension;
                }
                NSString *version = info[@"CFBundleShortVersionString"];
                if (![version isKindOfClass:[NSString class]]) version = info[@"CFBundleVersion"];
                if (![version isKindOfClass:[NSString class]]) version = @"";

                NSString *state = ProxyBundleType(proxy);
                if (!state.length) {
                    state = [path hasPrefix:@"/var/containers/Bundle/Application/"] ? @"User" : @"System";
                }
                NSString *kind = @"unknown";
                if ([path hasPrefix:@"/var/containers/Bundle/Application/"]) {
                    kind = @"user";
                } else if ([path hasPrefix:@"/System/"] || [path hasPrefix:@"/Applications/"]) {
                    kind = @"system";
                }
                if ([path hasPrefix:@"/var/containers/Bundle/Application/"]) {
                    kind = @"user";
                }

                byBundleID[bid] = @{
                    @"bundleID": bid,
                    @"name": name,
                    @"version": version,
                    @"path": path,
                    @"containerPath": [path stringByDeletingLastPathComponent] ?: @"",
                    @"kind": kind,
                    @"state": state,
                };
            }
        }
    }

    NSArray<NSDictionary *> *apps = [byBundleID.allValues sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        BOOL aSystem = [a[@"kind"] isEqualToString:@"system"];
        BOOL bSystem = [b[@"kind"] isEqualToString:@"system"];
        if (aSystem != bSystem) return aSystem ? NSOrderedAscending : NSOrderedDescending;
        return [a[@"name"] localizedCaseInsensitiveCompare:b[@"name"]];
    }];
    return apps;
}

// MARK: - Registration

static NSDictionary *BuildRegistrationDictionary(NSString *appPath, NSString *dataContainerPath, BOOL asUser) {
    NSDictionary *info = ReadInfoPlist(appPath);
    NSString *bundleID = info[@"CFBundleIdentifier"];
    if (![bundleID isKindOfClass:[NSString class]]) bundleID = @"";
    NSString *executable = info[@"CFBundleExecutable"];

    NSMutableDictionary *ents = [NSMutableDictionary dictionary];
    if ([executable isKindOfClass:[NSString class]] && executable.length) {
        NSData *exeData = [NSData dataWithContentsOfFile:[appPath stringByAppendingPathComponent:executable]];
        if (exeData) ents = LanternEntitlementsFromBinaryData(exeData);
    }
    if (bundleID.length) {
        id noContainer = ents[@"com.apple.private.security.no-container"];
        BOOL noC = [noContainer isKindOfClass:[NSNumber class]] && [noContainer boolValue];
        if (ents[@"com.apple.private.security.container-required"] == nil && !noC) {
            ents[@"com.apple.private.security.container-required"] = bundleID;
        }
    }

    NSMutableDictionary *dict = [NSMutableDictionary dictionary];
    dict[@"ApplicationType"] = asUser ? @"User" : @"System";
    dict[@"CFBundleIdentifier"] = bundleID;
    dict[@"CodeInfoIdentifier"] = bundleID;
    dict[@"CompatibilityState"] = @0;
    dict[@"IsContainerized"] = @YES;
    if (dataContainerPath.length) dict[@"Container"] = dataContainerPath;
    dict[@"Path"] = appPath;
    dict[@"SignerOrganization"] = @"Apple Inc.";
    dict[@"SignatureVersion"] = @132352;
    dict[@"SignerIdentity"] = @"Apple iPhone OS Application Signing";
    dict[@"IsAdHocSigned"] = @YES;
    dict[@"LSInstallType"] = @1;
    dict[@"HasMIDBasedSINF"] = @0;
    dict[@"MissingSINF"] = @0;
    dict[@"FamilyID"] = @0;
    dict[@"IsOnDemandInstallCapable"] = @0;
    dict[@"IsDeletable"] = @YES;
    if (ents.count) dict[@"Entitlements"] = ents;
    id team = ents[@"com.apple.developer.team-identifier"];
    if ([team isKindOfClass:[NSString class]] && [team length]) dict[@"TeamIdentifier"] = team;
    return dict;
}

static BOOL RegisterAppAtPath(NSString *appPath, NSString *dataContainerPath, BOOL asUser,
                              BOOL unregisterFirst, NSString **errorOut) {
    id workspace = Workspace();
    if (!workspace) {
        if (errorOut) *errorOut = @"LSApplicationWorkspace is not available";
        return NO;
    }
    NSDictionary *info = ReadInfoPlist(appPath);
    NSString *bundleID = info[@"CFBundleIdentifier"];
    if (![bundleID isKindOfClass:[NSString class]] || !bundleID.length) {
        if (errorOut) *errorOut = @"bundle Info.plist has no CFBundleIdentifier";
        return NO;
    }
    if (unregisterFirst) {
        LBool1(workspace, "unregisterApplication:", [NSURL fileURLWithPath:appPath]);
    }
    NSDictionary *dict = BuildRegistrationDictionary(appPath, dataContainerPath, asUser);
    BOOL ok = LBool1(workspace, "registerApplicationDictionary:", dict);
    if (!ok && errorOut) {
        *errorOut = [NSString stringWithFormat:@"LaunchServices refused to register %@", appPath];
    }
    return ok;
}

// MARK: - Filesystem operations

static BOOL ReplaceBundleContents(NSString *sourceApp, NSString *targetApp, NSString **errorOut) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *error = nil;

    struct stat st;
    if (lstat(targetApp.fileSystemRepresentation, &st) != 0) {
        if (![fm createDirectoryAtPath:targetApp withIntermediateDirectories:YES attributes:nil error:&error]) {
            if (errorOut) *errorOut = [NSString stringWithFormat:@"could not create %@: %@",
                                        targetApp, error.localizedDescription ?: @"unknown"];
            return NO;
        }
    }
    NSArray<NSString *> *oldItems = [fm contentsOfDirectoryAtPath:targetApp error:&error];
    if (!oldItems) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"could not list %@: %@",
                                   targetApp, error.localizedDescription ?: @"unknown"];
        return NO;
    }
    for (NSString *item in oldItems) {
        NSString *itemPath = [targetApp stringByAppendingPathComponent:item];
        // Do not delete the target container itself; remove each child.
        if (![fm removeItemAtPath:itemPath error:&error]) {
            if (errorOut) *errorOut = [NSString stringWithFormat:@"could not remove %@: %@",
                                       itemPath, error.localizedDescription ?: @"unknown"];
            return NO;
        }
    }
    NSArray<NSString *> *newItems = [fm contentsOfDirectoryAtPath:sourceApp error:&error];
    if (!newItems) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"could not list %@: %@",
                                   sourceApp, error.localizedDescription ?: @"unknown"];
        return NO;
    }
    for (NSString *item in newItems) {
        NSString *from = [sourceApp stringByAppendingPathComponent:item];
        NSString *to = [targetApp stringByAppendingPathComponent:item];
        if (![fm copyItemAtPath:from toPath:to error:&error]) {
            if (errorOut) *errorOut = [NSString stringWithFormat:@"could not copy %@: %@",
                                       item, error.localizedDescription ?: @"unknown"];
            return NO;
        }
    }
    return YES;
}

static BOOL CopyDirectory(NSString *source, NSString *destination, NSString **errorOut) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *error = nil;
    if ([fm fileExistsAtPath:destination]) {
        if (![fm removeItemAtPath:destination error:&error]) {
            if (errorOut) *errorOut = [NSString stringWithFormat:@"could not remove %@: %@",
                                       destination, error.localizedDescription ?: @"unknown"];
            return NO;
        }
    }
    if (![fm copyItemAtPath:source toPath:destination error:&error]) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"could not copy %@ to %@: %@",
                                   source, destination, error.localizedDescription ?: @"unknown"];
        return NO;
    }
    return YES;
}

// MARK: - Commands

static NSString *Option(NSDictionary<NSString *, NSString *> *opts, NSString *key) {
    id value = opts[key];
    return [value isKindOfClass:[NSString class]] ? value : nil;
}

static int CommandSign(NSDictionary<NSString *, NSString *> *opts) {
    NSString *mode = Option(opts, @"mode");
    NSString *app = Option(opts, @"app");
    NSString *ents = Option(opts, @"entitlements");
    if (!mode.length || !app.length || !ents.length) {
        return Fail(2, @"sign needs --mode, --app and --entitlements");
    }
    NSString *error = nil;
    int signedCount = 0;
    int rc = LanternSignBundle(app, mode, ents, Option(opts, @"template-file"),
                               Option(opts, @"template-binary"), &signedCount, &error);
    if (rc != 0) return Fail(rc, error);
    NSDictionary *info = ReadInfoPlist(app);
    NSString *bundleID = info[@"CFBundleIdentifier"];
    PrintJSON(@{
        @"ok": @YES,
        @"mode": mode,
        @"bundleID": [bundleID isKindOfClass:[NSString class]] ? bundleID : @"",
        @"signedBinaries": @(signedCount),
    });
    return 0;
}

static int CommandInstall(NSDictionary<NSString *, NSString *> *opts) {
    NSString *mode = Option(opts, @"mode");
    NSString *app = Option(opts, @"app");
    NSString *ents = Option(opts, @"entitlements");
    if (!mode.length || !app.length || !ents.length) {
        return Fail(2, @"install needs --mode, --app and --entitlements");
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *error = nil;
    int signedCount = 0;
    int rc = LanternSignBundle(app, mode, ents, Option(opts, @"template-file"),
                               Option(opts, @"template-binary"), &signedCount, &error);
    if (rc != 0) return Fail(rc, error);

    NSDictionary *info = ReadInfoPlist(app);
    NSString *bundleID = info[@"CFBundleIdentifier"];
    if (![bundleID isKindOfClass:[NSString class]] || !bundleID.length) {
        return Fail(30, @"signed app has no CFBundleIdentifier");
    }

    // Locate or create the app bundle container.
    NSString *containerDir = ContainerPath(@"MCMAppContainer", bundleID, NO);
    NSString *existingAppPath = nil;
    if (containerDir.length) {
        NSArray<NSString *> *kids = [fm contentsOfDirectoryAtPath:containerDir error:NULL];
        for (NSString *kid in kids) {
            if ([kid.pathExtension isEqualToString:@"app"]) {
                existingAppPath = [containerDir stringByAppendingPathComponent:kid];
                break;
            }
        }
        if (existingAppPath && ![fm fileExistsAtPath:[containerDir stringByAppendingPathComponent:@"_Lantern"]]) {
            return Fail(30, [NSString stringWithFormat:
                             @"%@ is already installed and was not installed by Lantern", bundleID]);
        }
    } else {
        containerDir = ContainerPath(@"MCMAppContainer", bundleID, YES);
    }
    if (!containerDir.length) {
        containerDir = [@"/var/containers/Bundle/Application"
                        stringByAppendingPathComponent:[[NSUUID UUID] UUIDString]];
        NSError *createError = nil;
        if (![fm createDirectoryAtPath:containerDir withIntermediateDirectories:YES
                            attributes:nil error:&createError]) {
            return Fail(30, [NSString stringWithFormat:@"could not create app container: %@",
                             createError.localizedDescription ?: @"unknown"]);
        }
    }

    NSString *appName = app.lastPathComponent;
    if (!appName.length) appName = [NSString stringWithFormat:@"%@.app", bundleID];
    NSString *newAppPath = [containerDir stringByAppendingPathComponent:appName];

    if (existingAppPath.length) {
        NSError *removeError = nil;
        if (![fm removeItemAtPath:existingAppPath error:&removeError]) {
            return Fail(30, [NSString stringWithFormat:@"could not remove old app: %@",
                             removeError.localizedDescription ?: @"unknown"]);
        }
    }
    NSError *copyError = nil;
    if (![fm copyItemAtPath:app toPath:newAppPath error:&copyError]) {
        return Fail(30, [NSString stringWithFormat:@"could not copy app into container: %@",
                         copyError.localizedDescription ?: @"unknown"]);
    }
    FixPermissions(newAppPath);
    [[NSFileManager defaultManager] createFileAtPath:[containerDir stringByAppendingPathComponent:@"_Lantern"]
                                           contents:[NSData data] attributes:nil];
    chown(containerDir.fileSystemRepresentation, 33, 33);

    NSString *dataContainer = ContainerPath(@"MCMAppDataContainer", bundleID, YES);
    if (!dataContainer.length) {
        dataContainer = ProxyDataContainerPath(ProxyForBundle(bundleID));
    }
    BOOL asUser = ShouldRegisterAsUser();
    NSString *regError = nil;
    if (!RegisterAppAtPath(newAppPath, dataContainer, asUser, NO, &regError)) {
        return Fail(30, regError ?: @"registration failed");
    }

    PrintJSON(@{
        @"ok": @YES,
        @"mode": mode,
        @"bundleID": bundleID,
        @"appPath": newAppPath,
        @"containerPath": containerDir,
        @"dataContainerPath": dataContainer ?: @"",
        @"registeredAs": asUser ? @"User" : @"System",
        @"signedBinaries": @(signedCount),
    });
    return 0;
}

static int CommandSwap(NSDictionary<NSString *, NSString *> *opts) {
    NSString *mode = Option(opts, @"mode");
    NSString *app = Option(opts, @"app");
    NSString *target = Option(opts, @"target");
    NSString *backupDir = Option(opts, @"backup-dir");
    NSString *ents = Option(opts, @"entitlements");
    NSString *targetPathOverride = Option(opts, @"target-path");
    if (!mode.length || !app.length || !ents.length || !backupDir.length ||
        (!target.length && !targetPathOverride.length)) {
        return Fail(2, @"swap needs --mode, --app, --entitlements, --backup-dir and --target");
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *targetPath = ResolveTargetPath(target, targetPathOverride);
    if (!targetPath.length || ![fm fileExistsAtPath:targetPath]) {
        return Fail(30, [NSString stringWithFormat:@"target app not found: %@", target ?: targetPathOverride]);
    }
    NSString *resolvedTargetID = target;
    if (!resolvedTargetID.length) {
        NSDictionary *tinfo = ReadInfoPlist(targetPath);
        resolvedTargetID = tinfo[@"CFBundleIdentifier"] ?: @"";
    }

    NSString *error = nil;
    int signedCount = 0;
    int rc = LanternSignBundle(app, mode, ents, Option(opts, @"template-file"),
                               Option(opts, @"template-binary"), &signedCount, &error);
    if (rc != 0) return Fail(rc, error);

    // Back up the original bundle before touching it.
    NSError *dirError = nil;
    if (![fm createDirectoryAtPath:backupDir withIntermediateDirectories:YES
                        attributes:nil error:&dirError]) {
        return Fail(30, [NSString stringWithFormat:@"could not create backup folder: %@",
                         dirError.localizedDescription ?: @"unknown"]);
    }
    NSString *backupRoot = [backupDir stringByAppendingPathComponent:
                            [NSString stringWithFormat:@"%@-%@", SanitizeComponent(resolvedTargetID), UTCStamp()]];
    NSString *backupApp = [backupRoot stringByAppendingPathComponent:targetPath.lastPathComponent];
    if (![fm createDirectoryAtPath:backupRoot withIntermediateDirectories:YES attributes:nil error:&dirError]) {
        return Fail(30, [NSString stringWithFormat:@"could not create backup folder: %@",
                         dirError.localizedDescription ?: @"unknown"]);
    }
    NSError *backupError = nil;
    if (![fm copyItemAtPath:targetPath toPath:backupApp error:&backupError]) {
        return Fail(30, [NSString stringWithFormat:@"could not back up %@: %@",
                         targetPath, backupError.localizedDescription ?: @"unknown"]);
    }
    FixPermissions(backupApp);
    if (![fm fileExistsAtPath:[backupApp stringByAppendingPathComponent:@"Info.plist"]]) {
        return Fail(30, @"backup is missing Info.plist; target not changed");
    }

    NSString *replaceError = nil;
    if (!ReplaceBundleContents(app, targetPath, &replaceError)) {
        NSString *restoreError = nil;
        ReplaceBundleContents(backupApp, targetPath, &restoreError);
        FixPermissions(targetPath);
        return Fail(30, [NSString stringWithFormat:@"could not replace target: %@",
                         replaceError ?: @"unknown"]);
    }
    FixPermissions(targetPath);

    NSDictionary *newInfo = ReadInfoPlist(targetPath);
    NSString *installedBundleID = newInfo[@"CFBundleIdentifier"];
    if (![installedBundleID isKindOfClass:[NSString class]]) installedBundleID = @"";
    NSString *installedVersion = newInfo[@"CFBundleShortVersionString"];
    if (![installedVersion isKindOfClass:[NSString class]]) installedVersion = @"";

    NSString *dataContainer = ContainerPath(@"MCMAppDataContainer", installedBundleID, YES);
    if (!dataContainer.length) dataContainer = ProxyDataContainerPath(ProxyForBundle(installedBundleID));
    BOOL asUser = ShouldRegisterAsUser();
    NSString *regError = nil;
    if (!RegisterAppAtPath(targetPath, dataContainer, asUser, YES, &regError)) {
        NSString *restoreError = nil;
        ReplaceBundleContents(backupApp, targetPath, &restoreError);
        FixPermissions(targetPath);
        NSString *oldID = resolvedTargetID;
        NSString *oldData = ContainerPath(@"MCMAppDataContainer", oldID, YES);
        RegisterAppAtPath(targetPath, oldData, ShouldRegisterAsUser(), YES, NULL);
        return Fail(30, regError ?: @"registration failed; original restored");
    }

    PrintJSON(@{
        @"ok": @YES,
        @"mode": mode,
        @"targetBundleID": resolvedTargetID,
        @"targetAppPath": targetPath,
        @"backupPath": backupApp,
        @"installedBundleID": installedBundleID,
        @"installedVersion": installedVersion,
        @"registeredAs": asUser ? @"User" : @"System",
        @"signedBinaries": @(signedCount),
    });
    return 0;
}

static int CommandRestore(NSDictionary<NSString *, NSString *> *opts) {
    NSString *targetPath = Option(opts, @"target-path");
    NSString *backupApp = Option(opts, @"backup");
    if (!targetPath.length || !backupApp.length) {
        return Fail(2, @"restore needs --target-path and --backup");
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:backupApp]) {
        return Fail(30, [NSString stringWithFormat:@"backup not found: %@", backupApp]);
    }
    NSString *error = nil;
    if (!ReplaceBundleContents(backupApp, targetPath, &error)) {
        return Fail(30, error ?: @"restore failed");
    }
    FixPermissions(targetPath);
    NSDictionary *info = ReadInfoPlist(targetPath);
    NSString *bundleID = info[@"CFBundleIdentifier"];
    if (![bundleID isKindOfClass:[NSString class]]) bundleID = @"";
    NSString *dataContainer = ContainerPath(@"MCMAppDataContainer", bundleID, YES);
    if (!dataContainer.length) dataContainer = ProxyDataContainerPath(ProxyForBundle(bundleID));
    BOOL asUser = ShouldRegisterAsUser();
    NSString *regError = nil;
    if (!RegisterAppAtPath(targetPath, dataContainer, asUser, YES, &regError)) {
        return Fail(30, regError ?: @"restore: registration failed");
    }
    PrintJSON(@{
        @"ok": @YES,
        @"targetAppPath": targetPath,
        @"backupPath": backupApp,
        @"restoredBundleID": bundleID,
    });
    return 0;
}

static int CommandUninstall(NSDictionary<NSString *, NSString *> *opts) {
    NSString *bundleID = Option(opts, @"bundle");
    if (!bundleID.length) return Fail(2, @"uninstall needs --bundle");
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *appPath = ResolveTargetPath(bundleID, nil);
    id proxy = ProxyForBundle(bundleID);
    NSString *dataPath = ProxyDataContainerPath(proxy);
    if (!dataPath.length) dataPath = ContainerPath(@"MCMAppDataContainer", bundleID, NO);
    if (!appPath.length) {
        return Fail(30, [NSString stringWithFormat:@"app not found: %@", bundleID]);
    }

    NSString *appContainerDir = nil;
    if (IsUnderBundleApplications(appPath)) {
        appContainerDir = [appPath stringByDeletingLastPathComponent];
    }

    id workspace = Workspace();
    BOOL removed = NO;
    if (workspace) {
        removed = ((BOOL (*)(id, SEL, id, id))objc_msgSend)(
            workspace, sel_registerName("uninstallApplication:withOptions:"), bundleID, nil);
        if (!removed) {
            LBool1(workspace, "unregisterApplication:", [NSURL fileURLWithPath:appPath]);
        }
    }

    NSError *error = nil;
    if (appContainerDir.length) {
        if (![fm removeItemAtPath:appContainerDir error:&error]) {
            // Container may already be gone after uninstallApplication.
            if ([fm fileExistsAtPath:appContainerDir]) {
                return Fail(30, [NSString stringWithFormat:@"could not remove app container: %@",
                                 error.localizedDescription ?: @"unknown"]);
            }
        }
    }
    if (dataPath.length && [dataPath hasPrefix:@"/var/mobile/Containers/Data/Application/"]) {
        if ([fm fileExistsAtPath:dataPath]) {
            [fm removeItemAtPath:dataPath error:NULL];
        }
    }
    PrintJSON(@{
        @"ok": @YES,
        @"bundleID": bundleID,
        @"removedAppPath": appPath ?: @"",
        @"removedDataPath": dataPath ?: @"",
    });
    return 0;
}

// MARK: - Entry point

int main(int argc, char *argv[]) {
    @autoreleasepool {
        LoadPrivateFrameworks();
        if (argc < 2) {
            return Fail(2, @"usage: lantern-helper <list-apps|sign|install|swap|restore|uninstall|version> [options]");
        }
        NSString *command = [NSString stringWithUTF8String:argv[1]];
        if ([command isEqualToString:@"version"]) {
            PrintJSON(@{ @"ok": @YES, @"version": kLanternHelperVersion });
            return 0;
        }
        if ([command isEqualToString:@"list-apps"]) {
            NSArray<NSDictionary *> *apps = ListApps();
            PrintJSON(@{ @"ok": @YES, @"apps": apps });
            return 0;
        }

        NSMutableDictionary<NSString *, NSString *> *opts = [NSMutableDictionary dictionary];
        NSSet<NSString *> *valueOptions = [NSSet setWithArray:@[
            @"mode", @"app", @"entitlements", @"template-file", @"template-binary",
            @"target", @"target-path", @"backup-dir", @"backup", @"bundle",
        ]];
        for (int i = 2; i < argc; i++) {
            NSString *arg = [NSString stringWithUTF8String:argv[i]];
            if (![arg hasPrefix:@"--"]) {
                return Fail(2, [NSString stringWithFormat:@"unexpected argument: %@", arg]);
            }
            NSString *key = [arg substringFromIndex:2];
            if (![valueOptions containsObject:key]) {
                return Fail(2, [NSString stringWithFormat:@"unknown option: %@", arg]);
            }
            if (i + 1 >= argc) {
                return Fail(2, [NSString stringWithFormat:@"missing value for %@", arg]);
            }
            opts[key] = [NSString stringWithUTF8String:argv[++i]];
        }

        if ([command isEqualToString:@"sign"]) return CommandSign(opts);
        if ([command isEqualToString:@"install"]) return CommandInstall(opts);
        if ([command isEqualToString:@"swap"]) return CommandSwap(opts);
        if ([command isEqualToString:@"restore"]) return CommandRestore(opts);
        if ([command isEqualToString:@"uninstall"]) return CommandUninstall(opts);
        return Fail(2, [NSString stringWithFormat:@"unknown command: %@", command]);
    }
}
