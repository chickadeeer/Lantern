// lantern-takeover: stage 1 of the Lantern install flow.
//
// Runs the kernel step ported from TrollInstallerX (kfd, landed via the
// indirect method on arm64e iOS 16.5.1 - 16.6.1), backs up the target system
// app bundle, and replaces the target app's executable with the Lantern
// Helper app so Lantern Helper occupies that app slot (default: Tips).
// Also restores the original bundle from the backup.
//
// Portions of this file call code ported from TrollInstallerX
// (https://github.com/alfiecg24/TrollInstallerX, commit 863f3b7,
// MIT License, Copyright (c) 2024 alfiecg24). See Helpers/exploit/tix/LICENSE.md
// and THIRD_PARTY_NOTICES.md. No code from SideStore is used.

#import <Foundation/Foundation.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

#include <libjailbreak/info.h>
#include <libjailbreak/kernel.h>
#include <libjailbreak/primitives.h>
#include <libjailbreak/translation.h>
#include <libjailbreak/primitives_IOSurface.h>
#include <libjailbreak/util.h>
#include <libjailbreak/vnode.h>
#include "kfd.h"
#include "patchfind.h"
#include <libgrabkernel2/libgrabkernel2.h>

// Functions exported by the ported TIX vnode support.
extern uint64_t get_vnode_for_path_by_chdir(const char *path);
extern uint64_t vnode_redirect_folder(const char *to, const char *from);
extern bool vnode_unredirect_folder(const char *folder, uint64_t orig);
extern bool vnode_chown(uint64_t vnode, uid_t uid, gid_t gid);
extern bool vnode_chmod(uint64_t vnode, mode_t mode);

static NSString *const kLanternTakeoverVersion = @"1.0.0";
static NSString *const kLanternTipsMarker = @".LanternTips";

// Exit codes. The Swift layer maps them to user-visible errors.
enum {
    kTakeoverExitBadArgs = 2,
    kTakeoverExitUnsupported = 40,
    kTakeoverExitKernelCache = 41,
    kTakeoverExitPatchfind = 42,
    kTakeoverExitExploit = 43,
    kTakeoverExitTarget = 45,
    kTakeoverExitSwap = 46,
};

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

static int FailStage(int code, NSString *stage, NSString *message) {
    NSString *msg = message.length ? message : @"unknown error";
    PrintJSON(@{ @"ok": @NO, @"stage": stage ?: @"", @"error": msg });
    fprintf(stderr, "error: %s\n", msg.UTF8String);
    fflush(stderr);
    return code;
}

/// Progress line for the attempt log. The app parses "[step] name | ok=N | detail".
static void Step(NSString *name, BOOL ok, NSString *detail) {
    NSString *flat = [(detail ?: @"") stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
    fprintf(stderr, "[step] %s | ok=%d | %s\n", name.UTF8String, ok ? 1 : 0, flat.UTF8String);
    fflush(stderr);
}

// MARK: - Small helpers

static NSString *Option(NSDictionary<NSString *, NSString *> *opts, NSString *key) {
    id value = opts[key];
    return [value isKindOfClass:[NSString class]] ? value : nil;
}

static NSDictionary *ReadInfoPlist(NSString *appPath) {
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                          [appPath stringByAppendingPathComponent:@"Info.plist"]];
    return [info isKindOfClass:[NSDictionary class]] ? info : nil;
}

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
    static NSDateFormatter *formatter = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        formatter = [[NSDateFormatter alloc] init];
        formatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        formatter.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
        formatter.dateFormat = @"yyyyMMdd-HHmmss";
    });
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

/// Makes the files under `path` readable by SpringBoard and the app container
/// owner. Runs as the mobile user, so chown is best effort (same owner).
static void FixPermissions(NSString *path, uid_t owner, gid_t group) {
    NSFileManager *fm = [NSFileManager defaultManager];
    struct stat rootSt;
    if (lstat(path.fileSystemRepresentation, &rootSt) != 0) return;
    chown(path.fileSystemRepresentation, owner, group);
    chmod(path.fileSystemRepresentation, S_ISDIR(rootSt.st_mode) ? 0755 : 0644);
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:path];
    NSString *rel = nil;
    while ((rel = [en nextObject])) {
        NSString *full = [path stringByAppendingPathComponent:rel];
        struct stat st;
        if (lstat(full.fileSystemRepresentation, &st) != 0) continue;
        chown(full.fileSystemRepresentation, owner, group);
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

static BOOL RemoveIfExists(NSString *path) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm fileExistsAtPath:path]) return YES;
    NSError *error = nil;
    if ([fm removeItemAtPath:path error:&error]) return YES;
    fprintf(stderr, "warning: could not remove %s: %s\n", path.UTF8String,
            error.localizedDescription.UTF8String);
    return NO;
}

/// Copies a file or directory over `destination`, replacing anything there.
static BOOL CopyFresh(NSString *source, NSString *destination, NSString **errorOut) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *error = nil;
    if (![fm fileExistsAtPath:source]) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"source missing: %@", source];
        return NO;
    }
    if ([fm fileExistsAtPath:destination]) {
        if (![fm removeItemAtPath:destination error:&error]) {
            if (errorOut) *errorOut = [NSString stringWithFormat:@"could not replace %@: %@",
                                       destination, error.localizedDescription ?: @"unknown"];
            return NO;
        }
    }
    if (![fm copyItemAtPath:source toPath:destination error:&error]) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"could not copy %@ -> %@: %@",
                                   source, destination, error.localizedDescription ?: @"unknown"];
        return NO;
    }
    return YES;
}

static NSArray<NSString *> *DirectoryItems(NSString *path, NSString **errorOut) {
    NSError *error = nil;
    NSArray<NSString *> *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:path error:&error];
    if (!items && errorOut) {
        *errorOut = [NSString stringWithFormat:@"could not list %@: %@",
                     path, error.localizedDescription ?: @"unknown"];
    }
    return items;
}

// MARK: - Target lookup

/// Finds the `.app` bundle for `bundleID` under the known application folders.
/// Runs after the process is unsandboxed by the kernel step.
static NSString *ResolveTargetPath(NSString *bundleID, NSString *explicitPath) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if (explicitPath.length && [fm fileExistsAtPath:explicitPath]) return explicitPath;

    // LaunchServices knows the real location.
    dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices", RTLD_NOW);
    Class proxyClass = NSClassFromString(@"LSApplicationProxy");
    if (proxyClass) {
        id proxy = ((id (*)(id, SEL, id))objc_msgSend)(proxyClass,
                                                       sel_registerName("applicationProxyForIdentifier:"),
                                                       bundleID);
        id url = proxy ? ((id (*)(id, SEL))objc_msgSend)(proxy, sel_registerName("bundleURL")) : nil;
        NSString *path = [url isKindOfClass:[NSURL class]] ? [(NSURL *)url path]
                       : ([url isKindOfClass:[NSString class]] ? url : nil);
        if (path.length && [fm fileExistsAtPath:path]) return path;
    }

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

// MARK: - Device support

static NSString *DeviceSupportProblem(void) {
    struct utsname name;
    uname(&name);

    cpu_subtype_t cpusubtype = 0;
    size_t len = sizeof(cpusubtype);
    if (sysctlbyname("hw.cpusubtype", &cpusubtype, &len, NULL, 0) != 0) {
        return @"could not read hw.cpusubtype";
    }
    BOOL isArm64e = (cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E;
    if (!isArm64e) {
        return @"stage 1 needs an arm64e device (this port uses the indirect kfd path only)";
    }

    NSOperatingSystemVersion v = [[NSProcessInfo processInfo] operatingSystemVersion];
    // TrollInstallerX indirect (kfd + vnode) range for arm64e: iOS 16.5.1 - 16.6.1.
    BOOL atLeast1651 = v.majorVersion > 16 ||
        (v.majorVersion == 16 && (v.minorVersion > 5 || (v.minorVersion == 5 && v.patchVersion >= 1)));
    BOOL atMost1661 = v.majorVersion < 16 ||
        (v.majorVersion == 16 && (v.minorVersion < 6 || (v.minorVersion == 6 && v.patchVersion <= 1)));
    if (!atLeast1651 || !atMost1661) {
        return [NSString stringWithFormat:
                @"stage 1 supports arm64e iOS 16.5.1 - 16.6.1 only (found %ld.%ld.%ld)",
                (long)v.majorVersion, (long)v.minorVersion, (long)v.patchVersion];
    }
    return nil;
}

// MARK: - Kernel step

/// Gets the kernelcache, patchfinds it, runs kfd (landa) and prepares the
/// primitives. Returns 0 on success or one of the takeover exit codes.
static int PrepareKernelStep(NSString *kernelCachePath) {
    NSFileManager *fm = [NSFileManager defaultManager];
    if (!kernelCachePath.length) {
        return FailStage(kTakeoverExitBadArgs, @"args", @"missing --kernel-cache path");
    }
    NSString *dir = [kernelCachePath stringByDeletingLastPathComponent];
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:NULL];

    if (![fm fileExistsAtPath:kernelCachePath]) {
        Step(@"kernelcache", YES, @"downloading kernelcache for this device");
        BOOL grabbed = grab_kernelcache(kernelCachePath);
        if (!grabbed || ![fm fileExistsAtPath:kernelCachePath]) {
            Step(@"kernelcache", NO, @"could not download the kernelcache (check network)");
            return FailStage(kTakeoverExitKernelCache, @"kernelcache",
                             @"Could not download the kernelcache for this device. Connect to the network and try again.");
        }
    }
    Step(@"kernelcache", YES, kernelCachePath);

    Step(@"patchfind", YES, @"finding kernel offsets and symbols");
    if (!initialise_kernel_info(kernelCachePath.fileSystemRepresentation, false)) {
        Step(@"patchfind", NO, @"patchfind failed");
        return FailStage(kTakeoverExitPatchfind, @"patchfind",
                         @"Could not find the needed offsets in the kernelcache for this iOS build.");
    }
    Step(@"patchfind", YES, @"offsets ready");

    Step(@"kfd", YES, @"running kfd (landa)");
    if (!krw_init_landa()) {
        Step(@"kfd", NO, @"kernel exploit failed");
        return FailStage(kTakeoverExitExploit, @"kfd",
                         @"The kfd kernel step failed. Reboot the phone and try again.");
    }
    Step(@"kfd", YES, @"kernel read/write ready");

    jbinfo_initialize_boot_constants();
    libjailbreak_translation_init();
    libjailbreak_IOSurface_primitives_init();

    // Lift the app sandbox for this process only. No uid/gid change and no
    // persistent root: the kernel access ends when this process exits.
    uint64_t proc = proc_self();
    if (proc) {
        uint64_t ucred = proc_ucred(proc);
        if (ucred) {
            uint64_t label = kread_ptr(ucred + koffsetof(ucred, label));
            if (label) {
                mac_label_set(label, 1, -1);
                Step(@"unsandbox", YES, @"process sandbox lifted for this run");
            } else {
                Step(@"unsandbox", YES, @"no sandbox label found; continuing");
            }
        }
    }
    return 0;
}

static void FinishKernelStep(void) {
    krw_deinit();
}

// MARK: - Takeover

static int CommandTakeover(NSDictionary<NSString *, NSString *> *opts) {
    NSString *targetBundleID = Option(opts, @"target-bundle") ?: @"com.apple.tips";
    NSString *helperApp = Option(opts, @"helper-app");
    NSString *backupDir = Option(opts, @"backup-dir");
    NSString *workDir = Option(opts, @"work-dir");
    NSString *kernelCache = Option(opts, @"kernel-cache");
    NSString *targetPathOverride = Option(opts, @"target-path");
    if (!helperApp.length || !backupDir.length || !workDir.length || !kernelCache.length) {
        return FailStage(kTakeoverExitBadArgs, @"args",
                         @"takeover needs --helper-app, --backup-dir, --work-dir and --kernel-cache");
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *helperInfo = ReadInfoPlist(helperApp);
    if (!helperInfo) {
        return FailStage(kTakeoverExitTarget, @"helper",
                         [NSString stringWithFormat:@"helper app Info.plist missing: %@", helperApp]);
    }
    NSString *helperBundleID = helperInfo[@"CFBundleIdentifier"];
    NSString *helperExecutable = helperInfo[@"CFBundleExecutable"];
    if (![helperBundleID isKindOfClass:[NSString class]] || !helperBundleID.length ||
        ![helperExecutable isKindOfClass:[NSString class]] || !helperExecutable.length) {
        return FailStage(kTakeoverExitTarget, @"helper",
                         @"helper app Info.plist has no CFBundleIdentifier or CFBundleExecutable");
    }
    NSString *helperExePath = [helperApp stringByAppendingPathComponent:helperExecutable];
    if (![fm fileExistsAtPath:helperExePath]) {
        return FailStage(kTakeoverExitTarget, @"helper",
                         [NSString stringWithFormat:@"helper executable missing: %@", helperExePath]);
    }

    NSString *problem = DeviceSupportProblem();
    if (problem.length) {
        Step(@"device_check", NO, problem);
        return FailStage(kTakeoverExitUnsupported, @"device", problem);
    }
    Step(@"device_check", YES, @"arm64e device in the supported iOS range");

    int prep = PrepareKernelStep(kernelCache);
    if (prep != 0) return prep;

    int exitCode = 0;
    NSString *errorStage = nil;
    NSString *errorMessage = nil;

    NSString *targetPath = ResolveTargetPath(targetBundleID, targetPathOverride);
    NSDictionary *targetInfoOriginal = targetPath.length ? ReadInfoPlist(targetPath) : nil;
    if (!targetPath.length || !targetInfoOriginal) {
        FinishKernelStep();
        return FailStage(kTakeoverExitTarget, @"target",
                         [NSString stringWithFormat:@"target app not found: %@", targetBundleID]);
    }
    NSString *foundBundleID = targetInfoOriginal[@"CFBundleIdentifier"];
    if (![foundBundleID isKindOfClass:[NSString class]] || ![foundBundleID isEqualToString:targetBundleID]) {
        FinishKernelStep();
        return FailStage(kTakeoverExitTarget, @"target",
                         [NSString stringWithFormat:@"%@ at %@ is not %@",
                          foundBundleID ?: @"unknown", targetPath, targetBundleID]);
    }
    NSString *targetExecutable = targetInfoOriginal[@"CFBundleExecutable"];
    if (![targetExecutable isKindOfClass:[NSString class]] || !targetExecutable.length) {
        targetExecutable = targetPath.lastPathComponent.stringByDeletingPathExtension;
    }
    Step(@"resolve_target", YES, [NSString stringWithFormat:@"%@ at %@", targetBundleID, targetPath]);

    [fm createDirectoryAtPath:backupDir withIntermediateDirectories:YES attributes:nil error:NULL];
    struct stat backupSt;
    uid_t owner = 501;
    gid_t group = 501;
    if (stat(backupDir.fileSystemRepresentation, &backupSt) == 0) {
        owner = backupSt.st_uid;
        group = backupSt.st_gid;
    }

    // Fresh, empty work directory. This directory's vnode is redirected to the
    // target bundle, which is how a mobile-user process writes into Tips.app.
    RemoveIfExists(workDir);
    NSError *dirError = nil;
    if (![fm createDirectoryAtPath:workDir withIntermediateDirectories:YES attributes:nil error:&dirError]) {
        FinishKernelStep();
        return FailStage(kTakeoverExitSwap, @"work",
                         [NSString stringWithFormat:@"could not create work folder: %@",
                          dirError.localizedDescription ?: @"unknown"]);
    }

    uint64_t origData = vnode_redirect_folder(workDir.fileSystemRepresentation,
                                              targetPath.fileSystemRepresentation);
    if (origData == (uint64_t)-1) {
        FinishKernelStep();
        return FailStage(kTakeoverExitSwap, @"vnode",
                         [NSString stringWithFormat:@"could not open %@ for writing", targetPath]);
    }
    BOOL redirected = YES;

    NSDictionary *targetInfo = ReadInfoPlist(workDir);
    NSString *checkID = targetInfo[@"CFBundleIdentifier"];
    if (![checkID isKindOfClass:[NSString class]] || ![checkID isEqualToString:targetBundleID]) {
        exitCode = kTakeoverExitSwap;
        errorStage = @"vnode";
        errorMessage = @"redirected bundle does not match the target app";
    }

    NSString *markerPathInBundle = [workDir stringByAppendingPathComponent:kLanternTipsMarker];
    if (exitCode == 0 && [fm fileExistsAtPath:markerPathInBundle]) {
        exitCode = kTakeoverExitTarget;
        errorStage = @"target";
        errorMessage = [NSString stringWithFormat:
                        @"%@ is already occupied by Lantern Helper. Restore it first.", targetBundleID];
    }

    // Back up the complete original bundle before any change.
    NSString *backupRoot = nil;
    NSString *backupApp = nil;
    if (exitCode == 0) {
        Step(@"backup", YES, [NSString stringWithFormat:@"copying %@", targetPath]);
        backupRoot = [backupDir stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"%@-%@", SanitizeComponent(targetBundleID), UTCStamp()]];
        backupApp = [backupRoot stringByAppendingPathComponent:targetPath.lastPathComponent];
        NSError *createError = nil;
        if (![fm createDirectoryAtPath:backupRoot withIntermediateDirectories:YES
                            attributes:nil error:&createError]) {
            exitCode = kTakeoverExitSwap;
            errorStage = @"backup";
            errorMessage = [NSString stringWithFormat:@"could not create backup folder: %@",
                            createError.localizedDescription ?: @"unknown"];
        } else {
            NSString *copyError = nil;
            if (!CopyFresh(workDir, backupApp, &copyError)) {
                exitCode = kTakeoverExitSwap;
                errorStage = @"backup";
                errorMessage = copyError;
            } else if (![fm fileExistsAtPath:[backupApp stringByAppendingPathComponent:@"Info.plist"]]) {
                exitCode = kTakeoverExitSwap;
                errorStage = @"backup";
                errorMessage = @"backup is missing Info.plist; target was not changed";
            } else {
                FixPermissions(backupApp, owner, group);
                NSString *backupListError = nil;
                NSArray<NSString *> *backupItems = DirectoryItems(backupApp, &backupListError);
                NSUInteger backupFileCount = 0;
                for (NSString *item in backupItems) {
                    backupFileCount += DirectoryItems([backupApp stringByAppendingPathComponent:item], NULL).count;
                }
                Step(@"backup", YES, [NSString stringWithFormat:@"%@ (items=%lu %@)", backupApp,
                                       (unsigned long)(1 + backupItems.count + backupFileCount),
                                       [fm fileExistsAtPath:[backupApp stringByAppendingPathComponent:@"Info.plist"]]
                                           ? @"infoPlist=1" : @"infoPlist=0"]);
            }
        }
    }

    // Replace the target executable with the Lantern Helper executable and
    // copy the helper resources into the bundle. The target Info.plist keeps
    // its identity (bundle ID, executable name, name, icons) and gains the
    // UI keys the helper app needs that the original plist lacks.
    if (exitCode == 0) {
        Step(@"replace", YES, [NSString stringWithFormat:@"installing %@ into %@", helperBundleID, targetBundleID]);
        NSError *plistError = nil;
        NSMutableDictionary *merged = [targetInfo mutableCopy];
        for (NSString *key in helperInfo) {
            if (merged[key] == nil) merged[key] = helperInfo[key];
        }
        NSData *mergedData = [NSPropertyListSerialization dataWithPropertyList:merged
                                                                        format:NSPropertyListXMLFormat_v1_0
                                                                       options:0
                                                                         error:&plistError];
        NSString *writeError = nil;
        if (!mergedData ||
            ![mergedData writeToFile:[workDir stringByAppendingPathComponent:@"Info.plist"]
                          atomically:NO]) {
            exitCode = kTakeoverExitSwap;
            errorStage = @"replace";
            errorMessage = [NSString stringWithFormat:@"could not update Info.plist for the helper: %@",
                            plistError.localizedDescription ?: @"write failed"];
        }
        if (exitCode == 0) {
            // Info.plist merge check: read the written plist back and confirm the
            // target identity is unchanged and the helper keys were added.
            NSDictionary *mergedCheck = ReadInfoPlist(workDir);
            NSString *checkMergedID = mergedCheck[@"CFBundleIdentifier"];
            NSString *checkMergedExe = mergedCheck[@"CFBundleExecutable"];
            NSUInteger addedKeys = 0;
            for (NSString *key in helperInfo) {
                if (targetInfo[key] == nil) addedKeys++;
            }
            if (![checkMergedID isKindOfClass:[NSString class]] ||
                ![checkMergedID isEqualToString:targetBundleID] ||
                ![checkMergedExe isKindOfClass:[NSString class]] ||
                ![checkMergedExe isEqualToString:targetExecutable]) {
                exitCode = kTakeoverExitSwap;
                errorStage = @"replace";
                errorMessage = @"Info.plist merge check failed: target identity keys changed";
            } else {
                Step(@"plist_merge", YES, [NSString stringWithFormat:
                     @"kept CFBundleIdentifier=%@ CFBundleExecutable=%@; merged %lu helper keys",
                     checkMergedID, checkMergedExe, (unsigned long)addedKeys]);
            }
        }
        if (exitCode == 0) {
            NSString *replacedExe = [workDir stringByAppendingPathComponent:targetExecutable];
            if (!CopyFresh(helperExePath, replacedExe, &writeError)) {
                exitCode = kTakeoverExitSwap;
                errorStage = @"replace";
                errorMessage = writeError;
            } else if (chmod(replacedExe.fileSystemRepresentation, 0755) != 0) {
                exitCode = kTakeoverExitSwap;
                errorStage = @"replace";
                errorMessage = [NSString stringWithFormat:@"could not mark %@ executable", replacedExe];
            }
        }
        if (exitCode == 0) {
            NSArray<NSString *> *resources = @[
                @"lantern-helper", @"lantern-coretrust", @"lantern-takeover", @"libxpf.dylib",
            ];
            for (NSString *name in resources) {
                NSString *source = [helperApp stringByAppendingPathComponent:name];
                if (![fm fileExistsAtPath:source]) {
                    source = [[helperApp stringByAppendingPathComponent:@"Resources"]
                              stringByAppendingPathComponent:name];
                }
                if (![fm fileExistsAtPath:source]) continue;
                NSString *dest = [workDir stringByAppendingPathComponent:name];
                NSString *copyError = nil;
                if (!CopyFresh(source, dest, &copyError)) {
                    exitCode = kTakeoverExitSwap;
                    errorStage = @"replace";
                    errorMessage = copyError;
                    break;
                }
            }
        }
        if (exitCode == 0) {
            NSString *marker = [NSString stringWithFormat:@"LANTERN_TIPS_V1\n%@\n%@\n",
                                helperBundleID, backupApp ?: @""];
            NSData *markerData = [marker dataUsingEncoding:NSUTF8StringEncoding];
            if (![markerData writeToFile:markerPathInBundle atomically:NO]) {
                exitCode = kTakeoverExitSwap;
                errorStage = @"replace";
                errorMessage = @"could not write the Lantern Tips marker";
            }
        }
        if (exitCode == 0) {
            FixPermissions(workDir, owner, group);
            Step(@"replace", YES, [NSString stringWithFormat:@"%@ now runs the Lantern Helper binary", targetExecutable]);
        } else {
            // Put the backup back before reporting failure.
            NSString *restoreError = nil;
            if (backupApp.length && CopyFresh(backupApp, workDir, &restoreError)) {
                FixPermissions(workDir, owner, group);
            }
        }
    }

    if (redirected) {
        vnode_unredirect_folder(workDir.fileSystemRepresentation, origData);
    }
    FinishKernelStep();

    if (exitCode != 0) {
        NSDictionary *payload = @{ @"ok": @NO, @"stage": errorStage ?: @"", @"error": errorMessage ?: @"unknown error" };
        PrintJSON(payload);
        fprintf(stderr, "error: %s\n", (errorMessage ?: @"unknown error").UTF8String);
        return exitCode;
    }

    PrintJSON(@{
        @"ok": @YES,
        @"action": @"takeover",
        @"mode": @"kfd-landa-indirect",
        @"targetBundleID": targetBundleID,
        @"targetAppPath": targetPath,
        @"backupPath": backupApp ?: @"",
        @"installedExecutable": targetExecutable,
        @"helperBundleID": helperBundleID,
        @"markerPath": [targetPath stringByAppendingPathComponent:kLanternTipsMarker],
        @"kernelCache": kernelCache,
    });
    return 0;
}

// MARK: - Restore

static int CommandRestore(NSDictionary<NSString *, NSString *> *opts) {
    NSString *targetBundleID = Option(opts, @"target-bundle") ?: @"com.apple.tips";
    NSString *backupApp = Option(opts, @"backup");
    NSString *workDir = Option(opts, @"work-dir");
    NSString *kernelCache = Option(opts, @"kernel-cache");
    NSString *targetPathOverride = Option(opts, @"target-path");
    if (!backupApp.length || !workDir.length || !kernelCache.length) {
        return FailStage(kTakeoverExitBadArgs, @"args",
                         @"restore needs --backup, --work-dir and --kernel-cache");
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *backupInfo = ReadInfoPlist(backupApp);
    if (!backupInfo) {
        return FailStage(kTakeoverExitTarget, @"backup",
                         [NSString stringWithFormat:@"backup bundle not found or has no Info.plist: %@", backupApp]);
    }
    NSString *backupID = backupInfo[@"CFBundleIdentifier"];
    if (![backupID isKindOfClass:[NSString class]] || ![backupID isEqualToString:targetBundleID]) {
        return FailStage(kTakeoverExitTarget, @"backup",
                         [NSString stringWithFormat:@"backup is for %@, not %@", backupID ?: @"unknown", targetBundleID]);
    }

    NSString *problem = DeviceSupportProblem();
    if (problem.length) {
        Step(@"device_check", NO, problem);
        return FailStage(kTakeoverExitUnsupported, @"device", problem);
    }
    Step(@"device_check", YES, @"arm64e device in the supported iOS range");

    int prep = PrepareKernelStep(kernelCache);
    if (prep != 0) return prep;

    NSString *targetPath = ResolveTargetPath(targetBundleID, targetPathOverride);
    NSDictionary *targetInfo = targetPath.length ? ReadInfoPlist(targetPath) : nil;
    if (!targetPath.length || !targetInfo) {
        FinishKernelStep();
        return FailStage(kTakeoverExitTarget, @"target",
                         [NSString stringWithFormat:@"target app not found: %@", targetBundleID]);
    }
    Step(@"resolve_target", YES, [NSString stringWithFormat:@"%@ at %@", targetBundleID, targetPath]);

    [fm createDirectoryAtPath:workDir withIntermediateDirectories:YES attributes:nil error:NULL];
    struct stat st;
    uid_t owner = 501;
    gid_t group = 501;
    if (stat(workDir.fileSystemRepresentation, &st) == 0) {
        owner = st.st_uid;
        group = st.st_gid;
    }

    uint64_t origData = vnode_redirect_folder(workDir.fileSystemRepresentation,
                                              targetPath.fileSystemRepresentation);
    if (origData == (uint64_t)-1) {
        FinishKernelStep();
        return FailStage(kTakeoverExitSwap, @"vnode",
                         [NSString stringWithFormat:@"could not open %@ for writing", targetPath]);
    }

    int exitCode = 0;
    NSString *errorStage = nil;
    NSString *errorMessage = nil;

    Step(@"restore", YES, [NSString stringWithFormat:@"copying %@ back into %@", backupApp, targetPath]);
    NSString *listError = nil;
    NSArray<NSString *> *existing = DirectoryItems(workDir, &listError);
    if (!existing) {
        exitCode = kTakeoverExitSwap;
        errorStage = @"restore";
        errorMessage = listError;
    }
    if (exitCode == 0) {
        for (NSString *item in existing) {
            if (!RemoveIfExists([workDir stringByAppendingPathComponent:item])) {
                exitCode = kTakeoverExitSwap;
                errorStage = @"restore";
                errorMessage = [NSString stringWithFormat:@"could not clear %@", item];
                break;
            }
        }
    }
    NSArray<NSString *> *backupItems = exitCode == 0 ? DirectoryItems(backupApp, &listError) : nil;
    if (exitCode == 0 && !backupItems) {
        exitCode = kTakeoverExitSwap;
        errorStage = @"restore";
        errorMessage = listError;
    }
    if (exitCode == 0) {
        for (NSString *item in backupItems) {
            NSString *from = [backupApp stringByAppendingPathComponent:item];
            NSString *to = [workDir stringByAppendingPathComponent:item];
            NSString *copyError = nil;
            if (!CopyFresh(from, to, &copyError)) {
                exitCode = kTakeoverExitSwap;
                errorStage = @"restore";
                errorMessage = copyError;
                break;
            }
        }
    }
    if (exitCode == 0) {
        FixPermissions(workDir, owner, group);
        NSDictionary *restoredInfo = ReadInfoPlist(workDir);
        NSString *restoredID = restoredInfo[@"CFBundleIdentifier"];
        Step(@"restore", YES, [NSString stringWithFormat:@"%@ restored from backup", restoredID ?: @"unknown"]);
        if (![restoredID isEqualToString:targetBundleID]) {
            exitCode = kTakeoverExitSwap;
            errorStage = @"restore";
            errorMessage = @"restored bundle does not match the target app";
        }
    }

    vnode_unredirect_folder(workDir.fileSystemRepresentation, origData);
    FinishKernelStep();

    if (exitCode != 0) {
        PrintJSON(@{ @"ok": @NO, @"stage": errorStage ?: @"", @"error": errorMessage ?: @"unknown error" });
        fprintf(stderr, "error: %s\n", (errorMessage ?: @"unknown error").UTF8String);
        return exitCode;
    }

    PrintJSON(@{
        @"ok": @YES,
        @"action": @"restore",
        @"targetBundleID": targetBundleID,
        @"targetAppPath": targetPath,
        @"backupPath": backupApp,
        @"restoredBundleID": targetBundleID,
        @"kernelCache": kernelCache,
    });
    return 0;
}

// MARK: - Entry point

int main(int argc, char *argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            return FailStage(kTakeoverExitBadArgs, @"args",
                             @"usage: lantern-takeover <takeover|restore|version> [options]");
        }
        NSString *command = [NSString stringWithUTF8String:argv[1]];
        if ([command isEqualToString:@"version"]) {
            PrintJSON(@{ @"ok": @YES, @"version": kLanternTakeoverVersion,
                         @"credit": @"kfd/vnode code ported from TrollInstallerX (MIT, alfiecg24)" });
            return 0;
        }
        if (![command isEqualToString:@"takeover"] && ![command isEqualToString:@"restore"]) {
            return FailStage(kTakeoverExitBadArgs, @"args",
                             [NSString stringWithFormat:@"unknown command: %@", command]);
        }

        NSMutableDictionary<NSString *, NSString *> *opts = [NSMutableDictionary dictionary];
        NSSet<NSString *> *valueOptions = [NSSet setWithArray:@[
            @"target-bundle", @"target-path", @"helper-app", @"backup-dir", @"work-dir",
            @"kernel-cache", @"backup",
        ]];
        for (int i = 2; i < argc; i++) {
            NSString *arg = [NSString stringWithUTF8String:argv[i]];
            if (![arg hasPrefix:@"--"]) {
                return FailStage(kTakeoverExitBadArgs, @"args",
                                 [NSString stringWithFormat:@"unexpected argument: %@", arg]);
            }
            NSString *key = [arg substringFromIndex:2];
            if (![valueOptions containsObject:key]) {
                return FailStage(kTakeoverExitBadArgs, @"args",
                                 [NSString stringWithFormat:@"unknown option: %@", arg]);
            }
            if (i + 1 >= argc) {
                return FailStage(kTakeoverExitBadArgs, @"args",
                                 [NSString stringWithFormat:@"missing value for %@", arg]);
            }
            opts[key] = [NSString stringWithUTF8String:argv[++i]];
        }

        if ([command isEqualToString:@"takeover"]) return CommandTakeover(opts);
        return CommandRestore(opts);
    }
}
