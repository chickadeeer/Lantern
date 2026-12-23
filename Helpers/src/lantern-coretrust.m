#import <Foundation/Foundation.h>
#import "lantern_signer.h"
#import "lantern_sign.h"

// lantern-coretrust: command line signing tool bundled with Lantern.
// Usage:
//   lantern-coretrust version
//   lantern-coretrust sign --mode adhoc|coretrust --app <bundle.app> \
//       --entitlements <plist> [--template-file <path>] [--template-binary <path>]

static void PrintUsage(void) {
    fprintf(stderr,
            "usage:\n"
            "  lantern-coretrust version\n"
            "  lantern-coretrust sign --mode adhoc|coretrust --app <bundle.app>\n"
            "      --entitlements <plist> [--template-file <path>] [--template-binary <path>]\n");
}

static NSString *ValueAfter(NSArray<NSString *> *args, NSUInteger *index) {
    if (*index + 1 >= args.count) return nil;
    *index += 1;
    return args[*index];
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            PrintUsage();
            return 2;
        }
        NSString *command = [NSString stringWithUTF8String:argv[1]];
        if ([command isEqualToString:@"version"]) {
            printf("lantern-coretrust %s\n", LanternVersionString().UTF8String);
            return 0;
        }
        if (![command isEqualToString:@"sign"]) {
            fprintf(stderr, "error: unknown command %s\n", command.UTF8String);
            PrintUsage();
            return 2;
        }

        NSMutableArray<NSString *> *args = [NSMutableArray array];
        for (int i = 2; i < argc; i++) {
            [args addObject:[NSString stringWithUTF8String:argv[i]]];
        }
        NSString *mode = nil, *appPath = nil, *entitlementsPath = nil;
        NSString *templateFile = nil, *templateBinary = nil;

        for (NSUInteger i = 0; i < args.count; i++) {
            NSString *arg = args[i];
            if ([arg isEqualToString:@"--mode"]) {
                mode = ValueAfter(args, &i);
            } else if ([arg isEqualToString:@"--app"]) {
                appPath = ValueAfter(args, &i);
            } else if ([arg isEqualToString:@"--entitlements"]) {
                entitlementsPath = ValueAfter(args, &i);
            } else if ([arg isEqualToString:@"--template-file"]) {
                templateFile = ValueAfter(args, &i);
            } else if ([arg isEqualToString:@"--template-binary"]) {
                templateBinary = ValueAfter(args, &i);
            } else {
                fprintf(stderr, "error: unknown argument %s\n", arg.UTF8String);
                PrintUsage();
                return 2;
            }
        }

        if (!mode.length || !appPath.length || !entitlementsPath.length) {
            fprintf(stderr, "error: --mode, --app and --entitlements are required\n");
            PrintUsage();
            return 2;
        }

        NSString *error = nil;
        int count = 0;
        int rc = LanternSignBundle(appPath, mode, entitlementsPath, templateFile, templateBinary, &count, &error);
        if (rc != 0) {
            fprintf(stderr, "error: %s\n", (error ?: @"signing failed").UTF8String);
            return rc;
        }
        printf("signed %d binaries in %s with mode %s\n", count, appPath.UTF8String, mode.UTF8String);
        return 0;
    }
}
