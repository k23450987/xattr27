//
//  XFScanner.m
//  xattrfix27
//

#import "XFScanner.h"

#import <errno.h>
#import <string.h>
#import <sys/xattr.h>
#import <unistd.h>

NSString *const XFFreeProfileAttribute =
    @"com.apple.installd.validatedByFreeProfile";

static NSString *const kBundleRoot = @"/var/containers/Bundle/Application";

#pragma mark - Record

@implementation XFAppRecord
- (NSString *)description {
    return [NSString stringWithFormat:@"<%@ %@ state=%ld len=%ld errno=%ld>",
            self.displayName, self.bundleIdentifier, (long)self.state,
            (long)self.attributeLength, (long)self.errnoValue];
}
@end

#pragma mark - Attribute probe

/// Reads the free-profile attribute. Distinguishes "absent" (ENOATTR) from
/// "present" and from "could not ask", which are three different outcomes for
/// the caller.
static XFBypassState ProbeAttribute(NSString *path, NSInteger *length,
                                    NSInteger *errnoValue) {
    errno = 0;
    ssize_t size = getxattr(path.fileSystemRepresentation,
                            XFFreeProfileAttribute.UTF8String, NULL, 0, 0, 0);
    if (length) *length = size;
    if (errnoValue) *errnoValue = (size < 0) ? errno : 0;

    if (size >= 0) return XFBypassStateStillCounted;
    return (errno == ENOATTR) ? XFBypassStateBypassed : XFBypassStateUnknown;
}

static NSString *DescribeErrno(NSInteger code) {
    return [NSString stringWithFormat:@"%ld (%s)", (long)code,
            strerror((int)code)];
}

#pragma mark - Scanner

@implementation XFScanner

+ (BOOL)hasBundleAccess {
    NSFileManager *fileManager = NSFileManager.defaultManager;
    NSError *error = nil;
    NSArray *entries = [fileManager contentsOfDirectoryAtPath:kBundleRoot
                                                        error:&error];
    if (!entries) {
        NSLog(@"[xattrfix27] bundle root unreadable: %@", error.localizedDescription);
        return NO;
    }
    return YES;
}

+ (NSArray<XFAppRecord *> *)scan {
    NSMutableArray<XFAppRecord *> *records = [NSMutableArray array];
    NSFileManager *fileManager = NSFileManager.defaultManager;
    NSSet<NSString *> *keys = [NSSet setWithArray:@[
        NSURLIsDirectoryKey, NSURLIsSymbolicLinkKey
    ]];

    NSArray<NSString *> *uuidDirs =
        [fileManager contentsOfDirectoryAtPath:kBundleRoot error:nil];
    for (NSString *uuid in uuidDirs) {
        NSString *uuidPath = [kBundleRoot stringByAppendingPathComponent:uuid];

        NSArray<NSString *> *entries =
            [fileManager contentsOfDirectoryAtPath:uuidPath error:nil];
        for (NSString *entry in entries) {
            if (![entry.pathExtension isEqualToString:@"app"]) continue;

            NSString *bundlePath = [uuidPath stringByAppendingPathComponent:entry];

            NSDictionary *values = [fileManager
                attributesOfItemAtPath:bundlePath error:nil];
            if ([values[NSFileType] isEqual:NSFileTypeSymbolicLink]) continue;
            if (![values[NSFileType] isEqual:NSFileTypeDirectory]) continue;

            // Only certificate-signed bundles carry this attribute; App Store
            // apps never do, so they are skipped entirely.
            NSString *provision = [bundlePath
                stringByAppendingPathComponent:@"embedded.mobileprovision"];
            if (![fileManager fileExistsAtPath:provision]) continue;

            NSString *infoPath = [bundlePath stringByAppendingPathComponent:@"Info.plist"];
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:infoPath];

            XFAppRecord *record = [XFAppRecord new];
            record.bundlePath = bundlePath;
            record.sideloaded = YES;
            record.bundleIdentifier = info[@"CFBundleIdentifier"] ?: @"unknown";
            record.displayName = info[@"CFBundleDisplayName"]
                ?: info[@"CFBundleName"]
                ?: entry;

            NSInteger length = 0;
            NSInteger code = 0;
            record.state = ProbeAttribute(bundlePath, &length, &code);
            record.attributeLength = length;
            record.errnoValue = code;

            if (record.state == XFBypassStateUnknown) {
                record.detail = [@"getxattr failed: "
                    stringByAppendingString:DescribeErrno(code)];
            }

            // access(W_OK) on a directory reports whether removexattr would be
            // permitted, so the UI can warn before the user taps anything.
            record.writable = (access(bundlePath.fileSystemRepresentation, W_OK) == 0);

            [records addObject:record];
        }
    }

    [records sortUsingComparator:^NSComparisonResult(XFAppRecord *left,
                                                     XFAppRecord *right) {
        return [left.displayName localizedCaseInsensitiveCompare:right.displayName];
    }];
    return records;
}

+ (XFBypassState)bypassRecord:(XFAppRecord *)record
                       detail:(NSString *_Nullable *_Nullable)detail {
    const char *path = record.bundlePath.fileSystemRepresentation;
    const char *name = XFFreeProfileAttribute.UTF8String;

    errno = 0;
    int result = removexattr(path, name, 0);
    int code = (result == 0) ? 0 : errno;

    NSInteger length = 0;
    NSInteger readBackCode = 0;
    XFBypassState after = ProbeAttribute(record.bundlePath, &length, &readBackCode);

    if (detail) {
        NSMutableString *text = [NSMutableString string];
        if (result == 0) {
            [text appendString:@"removexattr returned 0"];
        } else if (code == ENOATTR) {
            [text appendString:@"removexattr: attribute was already absent"];
        } else {
            [text appendFormat:@"removexattr failed: %@", DescribeErrno(code)];
            if (code == EPERM || code == EACCES) {
                [text appendString:@" — the bundle is not owned by mobile, so a "
                    @"chown through the kernel would be required. This build "
                    @"does not perform kernel writes."];
            }
        }
        [text appendFormat:@"; read back: %@",
            after == XFBypassStateBypassed ? @"absent (bypassed)"
          : after == XFBypassStateStillCounted ? @"still present"
          : ([NSString stringWithFormat:@"unreadable %@",
              DescribeErrno(readBackCode)])];
        *detail = text;
    }

    return after;
}

@end
