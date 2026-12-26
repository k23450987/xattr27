//
//  XFKernel.h
//  xattrfix27
//
//  lara's apfs_own, rebuilt on Terminus' read/write API.
//
//  removexattr(2) on a bundle directory can fail with EPERM for two different
//  reasons. One of them - the protected com.apple.* xattr namespace - cannot be
//  lifted from userland at all; the other is plain ownership, and that one is
//  fixed by rewriting apfs_fsnode.uid/gid in kernel memory, exactly as lara's
//  apfs_own does before calling removexattr.
//
//  Every write here is read back before the next byte moves, and the fsnode
//  layout is cross-checked against stat(2) first: if the kernel-read uid does
//  not match what the filesystem reports, the offsets are wrong and the whole
//  operation is abandoned instead of writing into an unrelated field.
//

#import <Foundation/Foundation.h>
#import <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

/// One line describing the live KRW session: slide, capability bits and the
/// patchfinder's process layout. Empty when no session has been started.
NSString *_Nullable XFKernelDescribeSession(void);

/// Prepares a chown pass on the session that is already open. Returns nil on
/// success, or the reason it cannot run: no session, a layout that does not
/// resolve, or a carrier without a checked non-zero write.
NSString *_Nullable XFKernelBeginChown(void);

/// Rewrites uid/gid on one path. Returns 0 and fills `detail` with the
/// before/after values, or -1 with the reason.
int XFKernelOwnPath(const char *path, uid_t uid, gid_t gid,
                    NSString *_Nullable *_Nullable detail);

/// Same, recursively over a .app bundle. Skips _CodeSignature and SC_Info,
/// which iOS validates by ownership.
long XFKernelOwnTree(const char *root, uid_t uid, gid_t gid,
                     NSString *_Nullable *_Nullable detail);

NS_ASSUME_NONNULL_END
