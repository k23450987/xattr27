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

/// Dumps a window of our own proc as hex, qword by qword, and dereferences
/// nothing. Every previous crash came from treating a value read out of proc as
/// a pointer and following it; this reports the values instead, so the layout
/// can be identified from the log without a single risky read.
///
/// The window is what makes it decisive. struct filedesc's first members are
/// fd_nfiles, fd_afterlast and fd_freefile - three small integers with a
/// signature nothing else in proc reproduces - and fd_ofiles is the pointer
/// that follows them. Where that pointer sits depends on whether
/// CONFIG_PROC_RESOURCE_LIMITS inserted its six counters, which moves it from
/// 0x28 to 0x40. Dumping the window shows both the integers and the pointers,
/// so the offset can be read off rather than guessed.
/// `emit` is called for every line as it is produced, not at the end: a single
/// large read through this transport takes minutes, so a dump that returned its
/// report only when finished looked exactly like a dead button.
NSString *XFKernelDumpProcWindow(uint64_t proc, uint64_t offset,
                                 uint64_t length, void (^_Nullable emit)(NSString *));

/// One probe path from proc to the fsnode, chosen by a short letter, so several
/// can be exposed as separate buttons at once. Each path reports its own
/// failure, which matters because a wrong hop can take the kernel down and every
/// reboot costs minutes: trying three shapes in one build beats three builds.
///
///   'A'  fd_cdir    proc+0xd0+0x48 -> vnode -> +0xe0             plain tagged
///   'B'  fd_ofiles  proc+0xd0+0x28 -> [fd] -> 0x10 -> 0x38       PAC-signed
///   'C'  v_data at 0xb8 instead of 0xe0, over the 'A' vnode
///   'D'  v_data at 0xd0 instead of 0xe0, over the 'A' vnode
///
/// Returns the fsnode, or 0 with `note` naming the hop that failed.
uint64_t XFKernelProbePath(char which, const char *filePath,
                           NSString *_Nullable *_Nullable note);

/// Reads one field of a probed fsnode: 0 = ino, 1 = uid/gid word. Exposed so the
/// UI can print a verdict without owning any kernel-read helper.
BOOL XFKernelReadFsnodeField(uint64_t fsnode, int field, uint64_t *out);

/// Confirms the vnode-to-fsnode chain in three reads, and only for the inode
/// stat(2) reports for this exact path. Tries v_data at 0xe0 first, then the
/// other kernel pointers the window scan observed. Writes nothing; a candidate
/// is accepted only if the fsnode it reaches reports that inode.
NSString *XFKernelConfirmChain(const char *path, void (^_Nullable emit)(NSString *));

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
