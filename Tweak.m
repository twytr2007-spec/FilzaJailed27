@import UIKit;
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include "kexploit/kexploit_opa334.h"
#include "kexploit/kutils.h"
#include "sandbox_escape.h"
#include "apfs_own.h"
#include "terminus_bridge.h"
#include <dirent.h>
#include <sys/stat.h>

#pragma mark - Root Helper Hooks
static BOOL hook_isRootHelperAvailable(id self, SEL _cmd) { return NO; }
static int hook_spawnRootHelper(id self, SEL _cmd) { return 0; }
static int hook_spawnRootHelperIfNeeds(id self, SEL _cmd) { return 0; }
static int hook_respawnRootHelper(id self, SEL _cmd) { return 0; }
static void hook_tryLoadFilzaHelper(id self, SEL _cmd) {}
static void hook_createHelperConnectionIfNeeds(id self, SEL _cmd) {}
static int hook_spawnRoot_args_pid(id self, SEL _cmd, id path, id args, int *pid) {
    if (pid) *pid = 0;
    return -1;
}
static id hook_sendObjectWithReplySync(id self, SEL _cmd, id msg) {
    return (id)xpc_null_create();
}
static id hook_sendObjectWithReplySync_fd(id self, SEL _cmd, id msg, int *fd) {
    if (fd) *fd = -1;
    return (id)xpc_null_create();
}
static id hook_sendObjectWithReplySync_fd_logintty(id self, SEL _cmd, id msg, int *fd, BOOL logintty) {
    if (fd) *fd = -1;
    return (id)xpc_null_create();
}
static void hook_sendObjectNoReply(id self, SEL _cmd, id msg) {}
static void hook_sendObjectWithReplyAsync(id self, SEL _cmd, id msg, id queue, id completion) {
    if (completion) {
        void (^block)(id) = completion;
        block(nil);
    }
}

#pragma mark - Zip/Unzip via minizip C API
#include <dlfcn.h>
typedef void* zipFile64;
typedef void* unzFile64;

static zipFile64 (*p_zipOpen64)(const char*, int);
static int (*p_zipOpenNewFileInZip64)(zipFile64, const char*, const void*, const void*, unsigned, const void*, unsigned, const char*, int, int, int);
static int (*p_zipWriteInFileInZip)(zipFile64, const void*, unsigned);
static int (*p_zipCloseFileInZip)(zipFile64);
static int (*p_zipClose)(zipFile64, const char*);
static unzFile64 (*p_unzOpen64)(const char*);
static int (*p_unzGoToFirstFile)(unzFile64);
static int (*p_unzGoToNextFile)(unzFile64);
static int (*p_unzGetCurrentFileInfo64)(unzFile64, void*, char*, unsigned long, void*, unsigned long, char*, unsigned long);
static int (*p_unzOpenCurrentFilePassword)(unzFile64, const char*);
static int (*p_unzReadCurrentFile)(unzFile64, void*, unsigned);
static int (*p_unzCloseCurrentFile)(unzFile64);
static int (*p_unzClose)(unzFile64);
static bool g_minizipLoaded = false;

static void loadMinizip(void) {
    if (g_minizipLoaded) return;
    p_zipOpen64 = dlsym(RTLD_DEFAULT, "zipOpen64");
    p_zipOpenNewFileInZip64 = dlsym(RTLD_DEFAULT, "zipOpenNewFileInZip64");
    p_zipWriteInFileInZip = dlsym(RTLD_DEFAULT, "zipWriteInFileInZip");
    p_zipCloseFileInZip = dlsym(RTLD_DEFAULT, "zipCloseFileInZip");
    p_zipClose = dlsym(RTLD_DEFAULT, "zipClose");
    p_unzOpen64 = dlsym(RTLD_DEFAULT, "unzOpen64");
    p_unzGoToFirstFile = dlsym(RTLD_DEFAULT, "unzGoToFirstFile");
    p_unzGoToNextFile = dlsym(RTLD_DEFAULT, "unzGoToNextFile");
    p_unzGetCurrentFileInfo64 = dlsym(RTLD_DEFAULT, "unzGetCurrentFileInfo64");
    p_unzOpenCurrentFilePassword = dlsym(RTLD_DEFAULT, "unzOpenCurrentFilePassword");
    p_unzReadCurrentFile = dlsym(RTLD_DEFAULT, "unzReadCurrentFile");
    p_unzCloseCurrentFile = dlsym(RTLD_DEFAULT, "unzCloseCurrentFile");
    p_unzClose = dlsym(RTLD_DEFAULT, "unzClose");
    g_minizipLoaded = (p_zipOpen64 && p_unzOpen64);
    NSLog(@"[Tweak] minizip loaded: %d (zip=%p unz=%p)", g_minizipLoaded, p_zipOpen64, p_unzOpen64);
}

static IMP orig_ZipFiles = NULL, orig_unZipFile = NULL, orig_unZipFilePassword = NULL;

static void addFileToZip(zipFile64 zf, NSString *basePath, NSString *relativePath) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *fullPath = [basePath stringByAppendingPathComponent:relativePath];
    BOOL isDir = NO;
    [fm fileExistsAtPath:fullPath isDirectory:&isDir];
    if (isDir) {
        NSString *dirEntry = [relativePath stringByAppendingString:@"/"];
        p_zipOpenNewFileInZip64(zf, dirEntry.UTF8String, NULL, NULL, 0, NULL, 0, NULL, 0, 0, 0);
        p_zipCloseFileInZip(zf);
        for (NSString *item in [fm contentsOfDirectoryAtPath:fullPath error:nil])
            addFileToZip(zf, basePath, [relativePath stringByAppendingPathComponent:item]);
    } else {
        NSData *data = [NSData dataWithContentsOfFile:fullPath];
        if (!data) return;
        p_zipOpenNewFileInZip64(zf, relativePath.UTF8String, NULL, NULL, 0, NULL, 0, NULL, 8, -1, data.length > 0xFFFFFFFF);
        p_zipWriteInFileInZip(zf, data.bytes, (unsigned int)data.length);
        p_zipCloseFileInZip(zf);
    }
}

static id hook_ZipFiles(id self, SEL _cmd, id files, id toFilePath, id currentDirectory) {
    @try {
        loadMinizip();
        if (!g_minizipLoaded) return orig_ZipFiles ? ((id(*)(id,SEL,id,id,id))orig_ZipFiles)(self, _cmd, files, toFilePath, currentDirectory) : nil;
        zipFile64 zf = p_zipOpen64(((NSString *)toFilePath).UTF8String, 0);
        if (!zf) { NSLog(@"[Tweak] zipOpen64 failed"); return nil; }
        for (id fi in files) {
            NSString *fn = [fi performSelector:NSSelectorFromString(@"fileName")];
            if (fn) addFileToZip(zf, currentDirectory, fn);
        }
        p_zipClose(zf, NULL);
        return @YES;
    } @catch (NSException *e) {
        NSLog(@"[Tweak] Zip error: %@", e);
        return nil;
    }
}

static id hook_unZipFile(id self, SEL _cmd, id zipPath, id toPath, id currentDir, id *outMsg) {
    @try {
        loadMinizip();
        if (!g_minizipLoaded) return orig_unZipFile ? ((id(*)(id,SEL,id,id,id,id*))orig_unZipFile)(self, _cmd, zipPath, toPath, currentDir, outMsg) : nil;
        unzFile64 uf = p_unzOpen64(((NSString *)zipPath).UTF8String);
        if (!uf) { if (outMsg) *outMsg = @"Failed to open zip"; return nil; }
        NSString *destPath = (NSString *)toPath;
        NSFileManager *fm = [NSFileManager defaultManager];
        char buf[4096];
        int ret = p_unzGoToFirstFile(uf);
        while (ret == 0) {
            char filename[1024];
            p_unzGetCurrentFileInfo64(uf, NULL, filename, sizeof(filename), NULL, 0, NULL, 0);
            NSString *name = [NSString stringWithUTF8String:filename];
            NSString *fullPath = [destPath stringByAppendingPathComponent:name];
            if ([name hasSuffix:@"/"]) {
                [fm createDirectoryAtPath:fullPath withIntermediateDirectories:YES attributes:nil error:nil];
            } else {
                [fm createDirectoryAtPath:[fullPath stringByDeletingLastPathComponent] withIntermediateDirectories:YES attributes:nil error:nil];
                if (p_unzOpenCurrentFilePassword(uf, NULL) == 0) {
                    NSMutableData *fileData = [NSMutableData data];
                    int bytesRead;
                    while ((bytesRead = p_unzReadCurrentFile(uf, buf, sizeof(buf))) > 0)
                        [fileData appendBytes:buf length:bytesRead];
                    p_unzCloseCurrentFile(uf);
                    [fileData writeToFile:fullPath atomically:YES];
                }
            }
            ret = p_unzGoToNextFile(uf);
        }
        p_unzClose(uf);
        if (outMsg) *outMsg = @"OK";
        NSArray *contents = [fm contentsOfDirectoryAtPath:destPath error:nil];
        if (contents.count > 0) {
            Class FI = NSClassFromString(@"FileItem");
            if (FI) {
                id item = [[FI alloc] init];
                ((void(*)(id,SEL,id,id))objc_msgSend)(item, NSSelectorFromString(@"setFilePath:attribute:"), destPath, nil);
                return @[item];
            }
        }
        return nil;
    } @catch (NSException *e) {
        NSLog(@"[Tweak] Unzip error: %@", e);
        if (outMsg) *outMsg = [e reason];
        return nil;
    }
}

static id hook_unZipFilePassword(id self, SEL _cmd, id zipPath, id toPath, id currentDir, id password, id *outMsg) {
    return hook_unZipFile(self, @selector(unZipFile:toPath:currentDirectory:outMessage:), zipPath, toPath, currentDir, outMsg);
}

#pragma mark - Apps Manager Fix
@interface LSApplicationProxy : NSObject
+ (id)applicationProxyForIdentifier:(NSString *)bundleId;
- (NSString *)applicationIdentifier;
- (NSURL *)bundleURL;
- (NSURL *)dataContainerURL;
- (NSString *)localizedName;
- (NSString *)bundleVersion;
- (NSString *)shortVersionString;
- (NSString *)applicationType;
- (NSDictionary *)iconsDictionary;
- (NSNumber *)staticDiskUsage;
- (NSNumber *)dynamicDiskUsage;
@end
@interface LSApplicationWorkspace : NSObject
+ (id)defaultWorkspace;
- (NSArray *)allApplications;
@end

static NSString *findBundlePath(NSString *bundleId) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *appsDir = @"/var/containers/Bundle/Application";
    for (NSString *uuid in [fm contentsOfDirectoryAtPath:appsDir error:nil]) {
        NSString *uuidPath = [appsDir stringByAppendingPathComponent:uuid];
        for (NSString *item in [fm contentsOfDirectoryAtPath:uuidPath error:nil]) {
            if (![item hasSuffix:@".app"]) continue;
            NSString *appPath = [uuidPath stringByAppendingPathComponent:item];
            NSString *plist = [appPath stringByAppendingPathComponent:@"Info.plist"];
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
            if ([info[@"CFBundleIdentifier"] isEqualToString:bundleId]) return appPath;
        }
    }
    for (NSString *item in [fm contentsOfDirectoryAtPath:@"/Applications" error:nil]) {
        if (![item hasSuffix:@".app"]) continue;
        NSString *appPath = [@"/Applications" stringByAppendingPathComponent:item];
        NSString *plist = [appPath stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
        if ([info[@"CFBundleIdentifier"] isEqualToString:bundleId]) return appPath;
    }
    return nil;
}

static NSString *findDataContainer(NSString *bundleId) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *dataDir = @"/var/mobile/Containers/Data/Application";
    for (NSString *uuid in [fm contentsOfDirectoryAtPath:dataDir error:nil]) {
        NSString *uuidPath = [dataDir stringByAppendingPathComponent:uuid];
        NSString *metaPlist = [uuidPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
        NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPlist];
        if ([meta[@"MCMMetadataIdentifier"] isEqualToString:bundleId]) return uuidPath;
    }
    return nil;
}

static NSString *findIconPath(NSString *bundlePath, NSDictionary *infoPlist) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *icons = infoPlist[@"CFBundleIcons"];
    NSDictionary *primary = icons[@"CFBundlePrimaryIcon"];
    NSArray *iconFiles = primary[@"CFBundleIconFiles"];
    if (!iconFiles) iconFiles = infoPlist[@"CFBundleIconFiles"];
    NSString *bestIcon = nil;
    unsigned long long bestSize = 0;
    if (iconFiles.count > 0) {
        for (NSString *iconName in iconFiles) {
            NSArray *variants = @[
                iconName,
                [iconName stringByAppendingString:@"@2x.png"],
                [iconName stringByAppendingString:@"@3x.png"],
                [iconName stringByAppendingString:@"@2x~iphone.png"],
                [iconName stringByAppendingString:@"@3x~iphone.png"],
                [NSString stringWithFormat:@"%@.png", iconName],
            ];
            for (NSString *v in variants) {
                NSString *full = [bundlePath stringByAppendingPathComponent:v];
                NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
                unsigned long long sz = [attrs fileSize];
                if (sz > bestSize) { bestSize = sz; bestIcon = full; }
            }
        }
    }
    if (!bestIcon) {
        for (NSString *file in [fm contentsOfDirectoryAtPath:bundlePath error:nil]) {
            if (([file hasPrefix:@"Icon"] || [file hasPrefix:@"icon"] || [file hasPrefix:@"AppIcon"]) && [file hasSuffix:@".png"]) {
                NSString *full = [bundlePath stringByAppendingPathComponent:file];
                NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
                unsigned long long sz = [attrs fileSize];
                if (sz > bestSize) { bestSize = sz; bestIcon = full; }
            }
        }
    }
    return bestIcon;
}

static IMP orig_allApplications = NULL;
static id hook_allApplications(id self, SEL _cmd) {
    NSArray *origResult = ((id(*)(id,SEL))orig_allApplications)(self, _cmd);
    if (origResult && origResult.count > 0) return origResult;
    NSMutableArray *apps = [NSMutableArray array];
    NSFileManager *fm = [NSFileManager defaultManager];
    void (^scanDir)(NSString *) = ^(NSString *dir) {
        for (NSString *uuid in [fm contentsOfDirectoryAtPath:dir error:nil]) {
            NSString *uuidPath = [dir stringByAppendingPathComponent:uuid];
            for (NSString *item in [fm contentsOfDirectoryAtPath:uuidPath error:nil]) {
                if (![item hasSuffix:@".app"]) continue;
                NSString *plist = [[uuidPath stringByAppendingPathComponent:item] stringByAppendingPathComponent:@"Info.plist"];
                NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
                NSString *bid = info[@"CFBundleIdentifier"];
                if (bid) {
                    id proxy = [NSClassFromString(@"LSApplicationProxy") applicationProxyForIdentifier:bid];
                    if (proxy) [apps addObject:proxy];
                }
            }
        }
    };
    scanDir(@"/var/containers/Bundle/Application");
    for (NSString *item in [fm contentsOfDirectoryAtPath:@"/Applications" error:nil]) {
        if (![item hasSuffix:@".app"]) continue;
        NSString *plist = [[@"/Applications" stringByAppendingPathComponent:item] stringByAppendingPathComponent:@"Info.plist"];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:plist];
        NSString *bid = info[@"CFBundleIdentifier"];
        if (bid) {
            id proxy = [NSClassFromString(@"LSApplicationProxy") applicationProxyForIdentifier:bid];
            if (proxy) [apps addObject:proxy];
        }
    }
    NSLog(@"[Tweak] Apps Manager: found %lu apps via filesystem", (unsigned long)apps.count);
    return apps;
}

#pragma mark - Display Name Hook (FIXED)
static void (*orig_setAFileName)(id, SEL, NSString *) = NULL;

static NSString *resolveContainerDisplayName(NSString *path) {
    if (![path isKindOfClass:[NSString class]]) return nil;
    NSArray *comps = [path pathComponents];
    NSString *uuid = nil;
    BOOL isData = NO;
    BOOL isBundle = NO;

    for (NSUInteger i = 0; i < comps.count; i++) {
        if ([comps[i] isEqualToString:@"Application"] && i + 1 < comps.count) {
            NSString *next = comps[i + 1];
            if (next.length == 36 && [next containsString:@"-"]) {
                uuid = next;
                if (i >= 2 && [comps[i - 2] isEqualToString:@"Data"]) isData = YES;
                else if (i >= 2 && [comps[i - 2] isEqualToString:@"Bundle"]) isBundle = YES;
                break;
            }
        }
    }
    if (!uuid) return nil;

    NSString *uuidPath = nil;
    if (isData) {
        uuidPath = [NSString stringWithFormat:@"/var/mobile/Containers/Data/Application/%@", uuid];
    } else if (isBundle) {
        uuidPath = [NSString stringWithFormat:@"/var/containers/Bundle/Application/%@", uuid];
    }
    if (!uuidPath) return nil;

    NSString *bundleId = nil;
    NSString *metaPath = [uuidPath stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
    NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
    bundleId = meta[@"MCMMetadataIdentifier"];

    NSString *displayName = nil;
    if (bundleId) {
        NSString *bundlePath = findBundlePath(bundleId);
        if (bundlePath) {
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[bundlePath stringByAppendingPathComponent:@"Info.plist"]];
            displayName = info[@"CFBundleDisplayName"] ?: info[@"CFBundleName"];
        }
    }

    if (displayName && bundleId) {
        return [NSString stringWithFormat:@"%@ (%@)", displayName, bundleId];
    } else if (bundleId) {
        return bundleId;
    } else if (displayName) {
        return displayName;
    }
    return nil;
}

static void hook_setAFileName(id self, SEL _cmd, NSString *name) {
    NSString *finalName = name;
    @try {
        NSString *path = nil;
        if ([self respondsToSelector:NSSelectorFromString(@"filePath")]) {
            path = [self performSelector:NSSelectorFromString(@"filePath")];
        }
        if (![path isKindOfClass:[NSString class]] && [self respondsToSelector:NSSelectorFromString(@"path")]) {
            path = [self performSelector:NSSelectorFromString(@"path")];
        }
        if ([path isKindOfClass:[NSString class]]) {
            NSString *resolved = resolveContainerDisplayName(path);
            if (resolved.length > 0) {
                finalName = resolved;
            }
        }
    } @catch (NSException *e) {
        NSLog(@"[Tweak] hook_setAFileName error: %@", e);
    }
    if (orig_setAFileName) {
        orig_setAFileName(self, _cmd, finalName);
    }
}

#pragma mark - License / Integrity Bypass
static IMP orig_showAlertWithTitle = NULL;
static void hook_showAlertWithTitle(id self, SEL _cmd, NSString *title, NSString *text, id cancelButton, id otherButtons, id completion) {
    if ([text containsString:@"Main binary was modified"] || [text containsString:@"Not activated"]) {
        if (completion) ((void(^)(void))completion)();
        return;
    }
    ((void(*)(id,SEL,id,id,id,id,id))orig_showAlertWithTitle)(self, _cmd, title, text, cancelButton, otherButtons, completion);
}

#pragma mark - Activation
static NSString *readDeviceSerial(void) {
    NSString *log = [NSString stringWithContentsOfFile:@"/var/mobile/Library/Logs/AppleSupport/general.log" encoding:NSUTF8StringEncoding error:nil];
    if (!log) return nil;
    NSRegularExpression *pattern = [NSRegularExpression regularExpressionWithPattern:@"\"serial\"\\s*:\\s*\"([A-Z0-9]{8,16})\"" options:0 error:nil];
    NSTextCheckingResult *match = [pattern firstMatchInString:log options:0 range:NSMakeRange(0, MIN(log.length, (NSUInteger)1024))];
    return match ? [log substringWithRange:[match rangeAtIndex:1]] : nil;
}

static NSString *readDeviceUDID(void) {
    NSDictionary *store = [NSDictionary dictionaryWithContentsOfFile:@"/var/mobile/Library/Preferences/com.apple.appstored.plist"];
    NSString *value = store[@"ArcadeDeviceGUID"];
    if (![value isKindOfClass:[NSString class]]) return nil;
    NSRegularExpression *pattern = [NSRegularExpression regularExpressionWithPattern:@"^([0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}|[0-9a-f]{40})$" options:0 error:nil];
    return [pattern numberOfMatchesInString:value options:0 range:NSMakeRange(0, value.length)] ? value : nil;
}

static NSDictionary *deviceInfoForActivation(void) {
    NSString *cachePath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"device.plist"];
    NSMutableDictionary *info = [NSMutableDictionary dictionaryWithDictionary:[NSDictionary dictionaryWithContentsOfFile:cachePath] ?: @{}];
    NSString *serial = readDeviceSerial();
    NSString *udid = readDeviceUDID();
    BOOL changed = NO;
    if (serial && ![info[@"__s"] isEqual:serial]) { info[@"__s"] = serial; changed = YES; }
    if (udid && ![info[@"__u"] isEqual:udid]) { info[@"__u"] = udid; changed = YES; }
    if (changed) [info writeToFile:cachePath atomically:YES];
    return info.count ? info : nil;
}

static id hook_getDeviceInfo(id self, SEL _cmd) {
    return deviceInfoForActivation();
}

#pragma mark - Look choice
static IMP orig_applyLook = NULL;
static void hook_applyLook(id self, SEL _cmd, BOOL newLook) {
    ((void(*)(id,SEL,BOOL))orig_applyLook)(self, _cmd, newLook);
    NSDictionary *look = @{@"newLook": @(newLook)};
    [look writeToFile:[NSTemporaryDirectory() stringByAppendingPathComponent:@"look.plist"] atomically:YES];
}

#pragma mark - Auto-chown app bundles
static NSMutableSet *g_chowned_apps = nil;
static dispatch_queue_t g_chown_queue = NULL;
static BOOL g_legacy_krw_ready = NO;

static NSString *app_root_for_path(NSString *path) {
    if (![path hasPrefix:@"/var/containers/Bundle/Application/"]) return nil;
    NSArray *comps = [path pathComponents];
    for (NSUInteger i = 0; i < comps.count; i++) {
        if ([comps[i] hasSuffix:@".app"]) return [NSString pathWithComponents:[comps subarrayWithRange:NSMakeRange(0, i + 1)]];
    }
    return nil;
}

static void ensure_app_chowned_async(NSString *path) {
    if (!g_legacy_krw_ready) return;
    NSString *appRoot = app_root_for_path(path);
    if (!appRoot) return;
    @synchronized(g_chowned_apps) {
        if ([g_chowned_apps containsObject:appRoot]) return;
        [g_chowned_apps addObject:appRoot];
    }
    dispatch_async(g_chown_queue, ^{
        NSLog(@"[Tweak] auto-chown: %@", appRoot);
        apfs_own_tree([appRoot UTF8String], 501, 501);
    });
}

static BOOL own_unblock_listing(NSString *path) {
    return NO;
}

static IMP orig_contentsOfDirectory = NULL;
static id hook_contentsOfDirectory(id self, SEL _cmd, id path, NSError **error) {
    if ([path isKindOfClass:[NSString class]]) ensure_app_chowned_async((NSString *)path);
    id listing = ((id(*)(id,SEL,id,NSError**))orig_contentsOfDirectory)(self, _cmd, path, error);
    if (!listing && [path isKindOfClass:[NSString class]] && own_unblock_listing((NSString *)path)) {
        if (error) *error = nil;
        listing = ((id(*)(id,SEL,id,NSError**))orig_contentsOfDirectory)(self, _cmd, path, error);
    }
    return listing;
}

#pragma mark - Constructor
__attribute__((constructor)) static void initTweak(void) {
    NSLog(@"[Tweak] FilzaJailed27 loaded");
    g_chowned_apps = [NSMutableSet set];
    g_chown_queue = dispatch_queue_create("com.filza.chown", DISPATCH_QUEUE_SERIAL);

    // Root helper hooks
    Class rootHelperClass = NSClassFromString(@"TGRootHelper");
    if (rootHelperClass) {
        class_replaceMethod(rootHelperClass, @selector(isRootHelperAvailable), (IMP)hook_isRootHelperAvailable, "c@:");
        class_replaceMethod(rootHelperClass, @selector(spawnRootHelper), (IMP)hook_spawnRootHelper, "i@:");
        class_replaceMethod(rootHelperClass, @selector(spawnRootHelperIfNeeds), (IMP)hook_spawnRootHelperIfNeeds, "i@:");
        class_replaceMethod(rootHelperClass, @selector(respawnRootHelper), (IMP)hook_respawnRootHelper, "i@:");
        class_replaceMethod(rootHelperClass, @selector(tryLoadFilzaHelper), (IMP)hook_tryLoadFilzaHelper, "v@:");
        class_replaceMethod(rootHelperClass, @selector(createHelperConnectionIfNeeds), (IMP)hook_createHelperConnectionIfNeeds, "v@:");
    }

    // Zip hooks
    Class zipperClass = NSClassFromString(@"Zipper");
    if (zipperClass) {
        Method m = class_getInstanceMethod(zipperClass, @selector(ZipFiles:toFilePath:currentDirectory:));
        if (m) orig_ZipFiles = method_setImplementation(m, (IMP)hook_ZipFiles);
        m = class_getInstanceMethod(zipperClass, @selector(unZipFile:toPath:currentDirectory:outMessage:));
        if (m) orig_unZipFile = method_setImplementation(m, (IMP)hook_unZipFile);
        m = class_getInstanceMethod(zipperClass, @selector(unZipFile:toPath:currentDirectory:withPassword:outMessage:));
        if (m) orig_unZipFilePassword = method_setImplementation(m, (IMP)hook_unZipFilePassword);
    }

    // Apps Manager hooks
    Class appProxyClass = NSClassFromString(@"LSApplicationProxy");
    if (appProxyClass) {
        Method m = class_getClassMethod(appProxyClass, @selector(allApplications));
        if (m) orig_allApplications = method_setImplementation(m, (IMP)hook_allApplications);
    }

    // Display Name hook (FIXED cast)
    Class fileItemClass = NSClassFromString(@"FileItem");
    if (fileItemClass) {
        Method m = class_getInstanceMethod(fileItemClass, NSSelectorFromString(@"setAFileName:"));
        if (m) {
            orig_setAFileName = (void (*)(id, SEL, NSString *))method_setImplementation(m, (IMP)hook_setAFileName);
        }
    }

    // Alert bypass
    Class alertClass = NSClassFromString(@"TGAlertController");
    if (alertClass) {
        Method m = class_getClassMethod(alertClass, @selector(showAlertWithTitle:text:cancelButton:otherButtons:completion:));
        if (m) orig_showAlertWithTitle = method_setImplementation(m, (IMP)hook_showAlertWithTitle);
    }

    // Activation hooks
    Class rootFileManagerClass = NSClassFromString(@"TGRootFileManager");
    if (rootFileManagerClass) {
        Method m = class_getInstanceMethod(rootFileManagerClass, @selector(getDeviceInfo));
        if (m) method_setImplementation(m, (IMP)hook_getDeviceInfo);
    }

    // Look choice hook
    Class lookClass = NSClassFromString(@"TGLookManager");
    if (lookClass) {
        Method m = class_getInstanceMethod(lookClass, NSSelectorFromString(@"applyLook:"));
        if (m) orig_applyLook = method_setImplementation(m, (IMP)hook_applyLook);
    }

    // File listing hook
    Class fmClass = NSClassFromString(@"TGRootFileManager");
    if (fmClass) {
        Method m = class_getInstanceMethod(fmClass, @selector(contentsOfDirectoryAtPath:error:));
        if (m) orig_contentsOfDirectory = method_setImplementation(m, (IMP)hook_contentsOfDirectory);
    }
}
