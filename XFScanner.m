//
//  XFScanner.m
//  xattrfix27
//

#import "XFLog.h"
#import "XFKernel.h"
#import "XFScanner.h"

#import <errno.h>
#import <fcntl.h>
#import <inttypes.h>
#import <stdint.h>
#import <string.h>
#import <sys/stat.h>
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
    NSMutableString *text = [NSMutableString string];

    // Step 3 of lara's order: the bundle is rewritten to 501:501 first, so the
    // process owns it before the attribute is touched. Doing this after a
    // failed removexattr would mean the ownership was never the obstacle.
    NSString *chownDetail = nil;
    int chownResult = XFKernelOwnPath(path, 501, 501, &chownDetail);
    if (chownResult == 0) {
        [text appendFormat:@"chown 501:501 ok (%@)", chownDetail];
    } else {
        [text appendFormat:@"chown skipped/failed: %@", chownDetail ?: @"?"];
    }

    // Step 4: remove, then confirm the attribute is really gone.
    errno = 0;
    int result = removexattr(path, name, 0);
    int code = (result == 0) ? 0 : errno;

    NSInteger length = 0;
    NSInteger readBackCode = 0;
    XFBypassState after = ProbeAttribute(record.bundlePath, &length, &readBackCode);

    [text appendString:@" | "];
    if (result == 0) {
        [text appendString:@"removexattr -> 0"];
    } else if (code == ENOATTR) {
        [text appendString:@"removexattr -> ENOATTR (already absent)"];
    } else {
        [text appendFormat:@"removexattr -> %@", DescribeErrno(code)];
        if (code == EPERM) {
            [text appendString:@" (protected com.apple.* namespace, or not owner)"];
        }
    }
    [text appendFormat:@"; getxattr: %@",
        after == XFBypassStateBypassed ? @"ENOATTR, confirmed removed"
      : after == XFBypassStateStillCounted ? @"still present"
      : [@"failed " stringByAppendingString:DescribeErrno(readBackCode)]];

    if (detail) *detail = text;
    return after;
}

+ (NSString *)probeWriteModelAtBundle:(NSString *)bundlePath {
    const char *path = bundlePath.fileSystemRepresentation;
    NSMutableArray<NSString *> *lines = [NSMutableArray array];

    // A name in our own namespace: fails only when the directory itself is not
    // writable, which is the ownership case.
    const char *own = "com.k23450987.xattrprobe";
    errno = 0;
    int setOwn = setxattr(path, own, "1", 1, 0, 0);
    int setOwnErrno = (setOwn == 0) ? 0 : errno;
    errno = 0;
    int delOwn = (setOwn == 0) ? removexattr(path, own, 0) : -1;
    int delOwnErrno = (setOwn == 0 && delOwn != 0) ? errno : 0;

    [lines addObject:[NSString stringWithFormat:
        @"setxattr(user-ish name): %@", setOwn == 0 ? @"ok"
            : DescribeErrno(setOwnErrno)]];
    if (setOwn == 0) {
        [lines addObject:[NSString stringWithFormat:
            @"removexattr(user-ish name): %@", delOwn == 0 ? @"ok"
                : DescribeErrno(delOwnErrno)]];
    }

    // The attribute that matters, through setxattr: same protected-name gate
    // as removexattr, but with a distinguishable error when the check is what
    // stops us rather than ownership.
    errno = 0;
    int setApple = setxattr(path, XFFreeProfileAttribute.UTF8String, "1", 1,
                            XATTR_REPLACE, 0);
    int setAppleErrno = (setApple == 0) ? 0 : errno;
    [lines addObject:[NSString stringWithFormat:
        @"setxattr(%@): %@", XFFreeProfileAttribute,
        setApple == 0 ? @"ok (unexpected)" : DescribeErrno(setAppleErrno)]];

    NSString *verdict;
    if (setOwn == 0 && delOwn == 0 && setApple != 0 && setAppleErrno == EPERM) {
        verdict = @"VERDICT: ownership is fine; EPERM comes from the protected "
                   "com.apple.* namespace. chown would not help. Lifting it "
                   "needs a privileged credential or an in-kernel xattr edit.";
    } else if (setOwn != 0 && (setOwnErrno == EPERM || setOwnErrno == EACCES)) {
        verdict = @"VERDICT: the bundle directory is not writable by this "
                   "process. A chown through the kernel would change the "
                   "outcome for our own namespace, but the com.apple.* gate "
                   "still applies.";
    } else if (setOwn == 0 && delOwn == 0 && setApple == 0) {
        verdict = @"VERDICT: the attribute is writable from userland; the "
                   "earlier EPERM was not a permission limit.";
    } else {
        verdict = @"VERDICT: inconclusive; see the individual results above.";
    }
    [lines addObject:verdict];
    return [lines componentsJoinedByString:@"\n"];
}


#pragma mark - Evidence

/// The attribute is documented nowhere, so every belief about it has to be
/// turned into a measurement. Each line below answers one question that is
/// either confirmed or unconfirmed, and none of them touches the kernel.
+ (NSString *)evidenceReport {
    NSMutableString *report = [NSMutableString string];
    NSFileManager *files = NSFileManager.defaultManager;

    [report appendFormat:@"effective uid=%u gid=%u\n", getuid(), getgid()];

    // 1. Does the bundle root even open for us, and as what?
    NSString *root = @"/var/containers/Bundle/Application";
    struct stat rootInfo;
    BOOL rootStatted = stat(root.fileSystemRepresentation, &rootInfo) == 0;
    BOOL listable = [self hasBundleAccess];
    [report appendFormat:@"bundle root: stat=%s uid=%u gid=%u mode=%04o listable=%d\n",
        rootStatted ? "ok" : "failed", rootStatted ? rootInfo.st_uid : 0,
        rootStatted ? rootInfo.st_gid : 0,
        rootStatted ? (unsigned)(rootInfo.st_mode & 07777) : 0, listable ? 1 : 0];

    // 2. For each bundle: ownership, write access, and the attribute length.
    //    These are the three facts that were previously being conflated.
    NSArray<XFAppRecord *> *records = [self scan];
    for (XFAppRecord *record in records) {
        struct stat info;
        BOOL known = stat(record.bundlePath.fileSystemRepresentation, &info) == 0;
        [report appendFormat:
            @"%@\n  uid=%u gid=%u mode=%04o dev=%ju ino=%ju\n"
             "  process owns dir=%d  W_OK=%d  attribute length=%ld errno=%ld\n"
             "  state=%@\n",
            record.displayName,
            known ? info.st_uid : 0, known ? info.st_gid : 0,
            known ? (unsigned)(info.st_mode & 07777) : 0,
            known ? (uintmax_t)info.st_dev : 0, known ? (uintmax_t)info.st_ino : 0,
            known ? (info.st_uid == getuid()) : 0,
            access(record.bundlePath.fileSystemRepresentation, W_OK) == 0 ? 1 : 0,
            (long)record.attributeLength, (long)record.errnoValue,
            record.state == XFBypassStateBypassed ? @"bypassed"
                : record.state == XFBypassStateStillCounted ? @"still counted"
                                                            : @"unknown"];
    }

    // 3. The causal link is settled by observation elsewhere - removing this
    //    attribute does lift the limit - so it is not re-litigated here. What
    //    these lines establish is only the part this device has to answer:
    //    which bundles still carry it, who owns them, and whether the process
    //    may write there. The count itself has no public API.
    [report appendString:@"\ncausality: assumed (removal lifts the limit); this "
                           "device only needs the bundle to become writable so the "
                           "attribute can actually be removed\n"];

    // 4. The name-versus-ownership discriminator, run on the first bundle that
    //    still carries the attribute. This is the whole point: it decides
    //    whether a kernel chown can matter at all, entirely in userland.
    XFAppRecord *probeTarget = nil;
    for (XFAppRecord *record in records) {
        if (record.state == XFBypassStateStillCounted) {
            probeTarget = record;
            break;
        }
    }
    if (probeTarget) {
        [report appendFormat:@"\nwrite-model probe on %@:\n%@\n",
            probeTarget.displayName,
            [self probeWriteModelAtBundle:probeTarget.bundlePath]];
    } else {
        [report appendString:@"\nwrite-model probe: no bundle still carries the "
                               "attribute\n"];
    }

    // 5. What the previous run's own ending looked like, since a panic is
    //    otherwise indistinguishable from a slow run from the UI.
    [report appendFormat:@"previous run: %@\n",
        XFLogPreviousRunEndedCleanly() ? @"ended normally"
                                       : @"did NOT end (killed or panic)"];

    return report;
}

@end
