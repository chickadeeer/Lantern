#import <Foundation/Foundation.h>

// Shared signing and template handling for the Lantern helper binaries.

NSString *LanternVersionString(void);

// Parses the XML entitlements blob out of a signed binary's data. Returns an
// empty mutable dictionary when the binary has no entitlements blob.
NSMutableDictionary *LanternEntitlementsFromBinaryData(NSData *data);

// Template cache (LNTT file) helpers.
BOOL LanternReadTemplateCache(NSString *path, NSData **cd, NSData **cms);
BOOL LanternWriteTemplateCache(NSString *path, NSData *cd, NSData *cms);

// Loads the template from the cache file, an explicit binary, or by
// searching known Apple-signed apps on the device. Writes the cache when a
// new template is found and cachePath is non-empty.
BOOL LanternResolveTemplate(NSString *cachePath, NSString *explicitBinary,
                            NSData **cd, NSData **cms, NSString **errorOut);

// Signs every Mach-O in appPath in place.
// mode: @"adhoc" or @"coretrust".
// Returns 0 on success, 10 when CoreTrust mode has no template, 20 on a
// signing failure, 2 on bad arguments. signedCountOut receives the number
// of signed binaries.
int LanternSignBundle(NSString *appPath, NSString *mode, NSString *entitlementsPath,
                      NSString *templateCachePath, NSString *templateBinaryPath,
                      int *signedCountOut, NSString **errorOut);
