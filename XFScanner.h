//
//  XFScanner.h
//  xattrfix27
//
//  Read-only diagnosis first, mutation only on explicit confirmation.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// The extended attribute installd uses to count free-developer-signed apps.
/// Present on the .app bundle directory; its absence means the app no longer
/// counts against the 3-app allowance of a free Apple ID.
extern NSString *const XFFreeProfileAttribute;

typedef NS_ENUM(NSInteger, XFBypassState) {
    /// getxattr() returned ENOATTR: the app does not count against the limit.
    XFBypassStateBypassed = 0,
    /// getxattr() succeeded: the attribute is still there.
    XFBypassStateStillCounted,
    /// getxattr() failed for a reason other than ENOATTR; see detail.
    XFBypassStateUnknown,
};

@interface XFAppRecord : NSObject
@property (nonatomic, copy) NSString *bundlePath;
@property (nonatomic, copy) NSString *bundleIdentifier;
@property (nonatomic, copy) NSString *displayName;
/// Whether the .app directory carries an embedded.mobileprovision, i.e. it was
/// signed with a certificate rather than shipped by the App Store.
@property (nonatomic, assign) BOOL sideloaded;
/// Raw getxattr() result: attribute length, or -1 (errno in errnoValue).
@property (nonatomic, assign) NSInteger attributeLength;
@property (nonatomic, assign) NSInteger errnoValue;
@property (nonatomic, assign) XFBypassState state;
@property (nonatomic, assign) BOOL writable;
@property (nonatomic, copy, nullable) NSString *detail;
@end

@interface XFScanner : NSObject

/// True when /var/containers/Bundle/Application can be listed, i.e. the
/// sandbox tokens issued by Terminus are in effect for this process.
+ (BOOL)hasBundleAccess;

/// Read-only scan. Returns every .app under the bundle root, with its current
/// attribute state. Never mutates anything.
+ (NSArray<XFAppRecord *> *)scan;

/// Removes XFFreeProfileAttribute from one bundle and returns the state read
/// back afterwards. The only filesystem mutation this app performs.
+ (XFBypassState)bypassRecord:(XFAppRecord *)record
                       detail:(NSString *_Nullable *_Nullable)detail;

/// Everything the device can answer about the attribute without any kernel
/// access, in the order the questions have to be answered.
///
/// The causal claim this project rests on is "removing this attribute makes
/// installd stop counting the app", and that claim is not public knowledge. So
/// before any kernel write is attempted, record the observable that the claim
/// predicts: how many apps installd currently counts. If the count does not move
/// after a removal that is confirmed at the filesystem level, the attribute was
/// never the cause and the whole kernel route is wasted work.
///
/// Reported as a plain text block so it can be read off the log or exported.
+ (NSString *)evidenceReport;

/// Distinguishes the two reasons removexattr(2) can return EPERM here:
/// the bundle not being owned by this user, or com.apple.* living in the
/// protected xattr namespace, which no chown can lift. Writes one throwaway
/// xattr of its own on the bundle and removes it again; the com.apple.*
/// outcome alone decides nothing, the pair does.
+ (NSString *)probeWriteModelAtBundle:(NSString *)bundlePath;

@end

NS_ASSUME_NONNULL_END
