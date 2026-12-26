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

/// Prepares a chown pass on the session that is already open, starting from the
/// address of our own proc. Callers must pass the proc Terminus reports while
/// it walks allproc for the sandbox patch; walking allproc again here costs
/// about a hundred kernel reads and has panicked a device at roughly that
/// count. Returns nil on success, or the reason it cannot run: no session, no
/// proc address, a proc that does not carry our pid, a layout that does not
/// resolve, or a carrier without a checked non-zero write.
NSString *_Nullable XFKernelBeginChown(uint64_t selfProc);

/// Read-only walk of proc -> p_fd -> fd_ofiles -> fileproc -> fp_glob ->
/// fg_data -> vnode -> v_data, reporting every hop and the uid/gid the kernel
/// reports for the final fsnode. Nothing is written.
///
/// This is the answer to the two uncertainties the layout question splits into:
/// the offsets being right (layout) and the objects they reach being the ones we
/// mean (object identity). The only way to settle both without trusting either
/// is to make the walk prove itself against something measured outside the
/// kernel - and it can, because stat(2) already tells us the uid/gid that the
/// fsnode must carry. A match at the end of the walk is evidence the whole
/// chain is correct; a mismatch means it is not, and no write follows either way.
///
/// The same walk is repeated on a file this process owns, whose uid is known to
/// be mobile, so a single lucky hit cannot pass as proof.
NSString *XFKernelInspectPath(const char *path);

/// Rewrites uid/gid on one path. Returns 0 and fills `detail` with the
/// before/after values, or -1 with the reason. lara calls this for the .app
/// directory alone, never recursively: the bundle's files stay as installed.
int XFKernelOwnPath(const char *path, uid_t uid, gid_t gid,
                    NSString *_Nullable *_Nullable detail);


NS_ASSUME_NONNULL_END
