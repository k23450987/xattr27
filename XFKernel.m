//
//  XFKernel.m
//  xattrfix27
//

#import "XFKernel.h"
#import "XFLog.h"

#import "terminus/krw/krw.h"

#import <errno.h>
#import <fcntl.h>
#import <inttypes.h>
#import <limits.h>
#import <stddef.h>
#import <stdint.h>
#import <stdio.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>

// apfs_fsnode, verbatim from lara/kexploit/pe/apfs.m. Only uid, gid and mode
// are ever touched, but the whole layout is kept so offsetof() stays correct.
struct apfs_fsnode {
    uint8_t             type;
    uint8_t             _type_pad[7];
    uint64_t            ino;

    union {
        uint64_t        jhash_prev;
        struct {
            uint32_t    _jhash_prev_lo;
            uint16_t    xattr_count;
            uint16_t    xattr_flags;
        };
    };

    uint64_t            jhash_next;

    union {
        uint64_t        parent_ino_or_owner_vnode;
        struct {
            uint32_t    parent_ino_lo;
            uint16_t    parent_sub;
            uint16_t    _parent_pad;
        };
    };

    uint32_t            nstream_id;

    union {
        uint32_t        internal_flags;
        struct {
            uint8_t     reclaim_flag;
            uint8_t     busy_flag;
            uint16_t    internal_flags_hi;
        };
    };

    void                *jhash_gate;

    union {
        uint64_t        internal_link;
        struct {
            uint8_t     _link_base;
            uint8_t     snap_rename_flag;
            uint16_t    _link_pad;
            uint32_t    snap_mount_state;
        };
    };

    uint64_t            graft_state;
    uint64_t            snap_state;
    uint64_t            fake_getattr_data;
    uint64_t            mnomap_data;
    uint64_t            cleanup_data;

    union {
        uint64_t        crypto_state;
        struct {
            uint8_t     _crypto_base;
            uint8_t     crypto_class;
            uint8_t     crypto_flags;
            uint8_t     _crypto_pad;
            uint32_t    crypto_extra;
        };
    };

    uint32_t            bsd_flags;
    uint32_t            gen_flags;
    uint64_t            mmap_state;
    uid_t               uid;
    gid_t               gid;
    uint16_t            mode;
    uint16_t            open_refcnt;
    uint32_t            ino_flags_ext;
    uint64_t            raw_enc_data;
};

// Kernel offsets, from lara's kexploit/offsets.m 26.0+ block, which 27.0-27.2
// uses unchanged. Validated at runtime against stat(2) before any write.
// Measured on this device rather than carried over, after three panics from
// trusting an offset that had never been executed on 27.x. The dump of proc
// +0xc0..0x1c0 showed three consecutive ints 50 / 4 / 4 - fd_nfiles,
// fd_afterlast, fd_freefile - at +0xe4, and struct filedesc places them at
// base+0x14, so p_fd is 0xd0. fd_ofiles then sits at base+0x28 and fd_cdir at
// base+0x48, where the dump shows a plain tagged pointer.
static const uint32_t kOffProcPFd = 0xd0;
// Kept for the record but no longer used: fd_ofiles is PAC-signed, so reaching
// the vnode through fd_cdir avoids that class of mistake entirely. Marked unused
// so the compiler does not complain about a deliberately retained constant.
static const uint32_t kOffFiledescFdOfiles __attribute__((unused)) = 0x28;
static const uint32_t kOffFiledescFdCdir = 0x48;
static const uint32_t kOffFsnodeIno = 8;   // struct apfs_fsnode { type; pad[7]; ino; }
static const uint32_t kOffFileprocFpGlob __attribute__((unused)) = 0x10;
static const uint32_t kOffFileglobFgData __attribute__((unused)) = 0x38;
static const uint32_t kOffVnodeVData = 0xe0;

static BOOL gSessionReady;
static uint64_t gSelfProc;
static NSString *gSessionNote;
/// How the allproc walk ended, so a failure on a new build is diagnosable
/// instead of just "not found".
static NSString *gWalkNote;

static uint64_t PACStrip(uint64_t raw) {
    // XPACD, i.e. strip PAC using the CPU's own address-width/tag configuration
    // instead of a fixed mask. A fixed 39-bit mask is wrong here: the tagged
    // form of a kernel pointer on this build is 0xfbfffe29e17dd540, and
    // masking that to 39 bits yields 0x29e17dd540, which no longer looks like
    // a kernel address at all. Terminus' sandbox walk uses exactly this
    // instruction, and it decodes in arm64 as well as arm64e.
    register uint64_t address __asm__("x0") = raw;
    __asm__(".long 0xdac147e0" : "+r"(address));
    return address;
}

static BOOL IsKernelPointer(uint64_t value) {
    // Test the untagged form. A stored pointer may still carry its tag in the
    // top byte (0xfbff… rather than 0xfffffe…), so a bare range compare rejects
    // every valid one; OR-ing the tag nibble away and then range-checking is
    // what Terminus does, and the low bytes are unaffected by the tag so
    // arithmetic on the pointer keeps working.
    const uint64_t untagged = value | 0x0f00000000000000ULL;
    return untagged >= 0xfffffe0000000000ULL && untagged < 0xfffffffffffff000ULL;
}

/// Every kernel read is bracketed in the log. If the transport panics inside
/// one of them, the last two lines on disk name the exact address and width, and
/// the missing "ok" line proves it died during that call rather than after it.
static BOOL KRead32(uint64_t address, uint32_t *out) {
    XFLogMarker(@"kread32 0x%llx …", (unsigned long long)address);
    uint32_t value = 0;
    if (krw_kreadbuf(address, &value, sizeof value) != 0) {
        XFLogMarker(@"kread32 0x%llx FAILED: %@", (unsigned long long)address,
                    krw_last_error());
        return NO;
    }
    XFLogLine(@"kread32 0x%llx ok = 0x%x", (unsigned long long)address, value);
    *out = value;
    return YES;
}

static BOOL KRead64(uint64_t address, uint64_t *out) {
    XFLogMarker(@"kread64 0x%llx …", (unsigned long long)address);
    uint64_t value = 0;
    if (krw_kreadbuf(address, &value, sizeof value) != 0) {
        XFLogMarker(@"kread64 0x%llx FAILED: %@", (unsigned long long)address,
                    krw_last_error());
        return NO;
    }
    XFLogLine(@"kread64 0x%llx ok = 0x%llx", (unsigned long long)address,
              (unsigned long long)value);
    *out = value;
    return YES;
}

/// 32-bit store, read-modify-write so the neighbouring field survives. Goes
/// through the session's checked buffer write: on a socket carrier this is a
/// plain copy, never a zero-then-max composition.
static BOOL KWrite32(uint64_t address, uint32_t value) {
    uint64_t aligned = address & ~7ULL;
    uint32_t offset = (uint32_t)(address - aligned);
    uint64_t word = 0;
    if (!KRead64(aligned, &word)) return NO;

    uint8_t bytes[8];
    memcpy(bytes, &word, 8);
    memcpy(bytes + offset, &value, sizeof value);
    XFLogMarker(@"kwrite32 0x%llx = 0x%x (was 0x%llx) …",
                (unsigned long long)address, value,
                (unsigned long long)word);
    if (krw_kwritebuf(aligned, bytes, sizeof bytes) != 0) {
        XFLogMarker(@"kwrite32 0x%llx FAILED: %@", (unsigned long long)address,
                    krw_last_error());
        return NO;
    }
    XFLogLine(@"kwrite32 0x%llx wrote", (unsigned long long)address);

    uint64_t check = 0;
    if (!KRead64(aligned, &check)) return NO;
    uint32_t readback = 0;
    memcpy(&readback, ((uint8_t *)&check) + offset, sizeof readback);
    return readback == value;
}

/// Every hop of the fd-to-vnode chain, logged. Returns the vnode, or 0 with the
/// failing hop named in `note`. Used by both the read-only inspection and the
/// chown pass, so a diagnosis can never describe a different path than the one
/// the write would take.
/// The bundle's vnode, obtained through fd_cdir instead of fd_ofiles.
///
/// fd_cdir is what "the current directory" points at, so opening the bundle,
/// fchdir'ing into it and reading that field gives the vnode directly. The path
/// through fd_ofiles would be shorter, but fd_ofiles is declared
/// XNU_PTRAUTH_SIGNED_PTR - a PAC-signed pointer - and stripping it needs XPACI
/// with the right key, which is exactly what went wrong three times: XPACD left
/// signature bits in place, the result looked like a kernel address, and
/// dereferencing it panicked the machine. fd_cdir is an ordinary tagged
/// pointer, so it can be range-checked before use and the whole class of
/// mistake disappears.
static uint64_t VnodeForPathAnnotated(const char *path, NSString **note) {
    if (!gSelfProc || !IsKernelPointer(gSelfProc)) {
        if (note) *note = @"no proc address";
        return 0;
    }

    int bundleFD = open(path, O_RDONLY);
    if (bundleFD < 0) {
        if (note) *note = [NSString stringWithFormat:
            @"open failed for %s (errno %d)", path, errno];
        return 0;
    }
    // Remember where we were before moving: an unrestored cwd would quietly
    // change the meaning of every relative path the app opens later.
    int savedFD = open(".", O_RDONLY);
    if (savedFD < 0 || fchdir(bundleFD) != 0) {
        if (note) *note = [NSString stringWithFormat:
            @"could not enter %s (errno %d)", path, errno];
        if (savedFD >= 0) close(savedFD);
        close(bundleFD);
        return 0;
    }

    uint64_t vnode = 0;
    BOOL ok = KRead64(gSelfProc + kOffProcPFd + kOffFiledescFdCdir, &vnode);
    vnode = PACStrip(vnode);

    if (fchdir(savedFD) != 0) {
        if (note) *note = @"could not restore the working directory";
    }
    close(savedFD);
    close(bundleFD);

    if (!ok) {
        if (note) *note = @"fd_cdir unreadable";
        return 0;
    }
    if (!IsKernelPointer(vnode)) {
        if (note) *note = [NSString stringWithFormat:
            @"fd_cdir 0x%llx is not a vnode", (unsigned long long)vnode];
        return 0;
    }
    return vnode;
}

/// Dumps the filedesc slots and then the vnode that fd_cdir points at, without
/// dereferencing anything the caller did not ask for.
///
/// The chain died at vnode+0xe0 last run: fd_cdir read back a value that
/// normalises to a kernel address, and the read one hop further never returned.
/// That means either the value is not a vnode at all, or v_data is not 0xe0 -
/// and those two have opposite fixes, so guessing costs another reboot each.
/// Printing the vnode's own window distinguishes them: a real struct vnode
/// starts with a lock and a small usecount, and its v_data pointer is visible
/// as the only kernel pointer among the early qwords.
NSString *XFKernelConfirmChain(const char *path, void (^emit)(NSString *)) {
    NSMutableString *report = [NSMutableString string];
    void (^line)(NSString *) = ^(NSString *text) {
        [report appendString:text];
        [report appendString:@"\n"];
        if (emit) emit(text);
    };

    if (!krw_is_ready() || !gSelfProc) {
        line(@"not run: needs a live session and a proc address");
        return report;
    }

    // Three reads total, each logged before it is attempted. The transport
    // starts failing somewhere around thirty reads - the last window scan ran
    // 27 clean vnode reads and then hung for forty seconds - so a window is
    // exactly the wrong shape for the question that remains. The question is
    // one value: where does the vnode keep its v_data pointer. The fd_cdir
    // slot and the vnode's own identity are already settled (0xdeadb poison at
    // +0x18 proved it is a struct vnode), so only v_data and the fsnode are
    // still unknown.
    struct stat expect;
    if (lstat(path, &expect) != 0) {
        line([NSString stringWithFormat:@"lstat failed (errno %d)", errno]);
        return report;
    }
    line([NSString stringWithFormat:@"target ino=%ju uid=%u — the fsnode must agree "
              @"on both", (uintmax_t)expect.st_ino, expect.st_uid]);

    int bundleFD = open(path, O_RDONLY);
    if (bundleFD < 0) {
        line([NSString stringWithFormat:@"open failed (errno %d)", errno]);
        return report;
    }
    int savedFD = open(".", O_RDONLY);
    if (savedFD < 0 || fchdir(bundleFD) != 0) {
        line([NSString stringWithFormat:@"could not enter %s (errno %d)",
              path, errno]);
        if (savedFD >= 0) close(savedFD);
        close(bundleFD);
        return report;
    }

    line(@"read 1/3: fd_cdir");
    uint64_t vnode = 0;
    BOOL haveVnode = krw_kreadbuf(gSelfProc + kOffProcPFd + kOffFiledescFdCdir,
                                  &vnode, sizeof vnode) == KRWStatusOK;
    if (savedFD >= 0) fchdir(savedFD);
    close(savedFD);
    close(bundleFD);

    vnode = PACStrip(vnode);
    if (!haveVnode || !IsKernelPointer(vnode)) {
        line([NSString stringWithFormat:@"fd_cdir unusable (0x%llx)",
              (unsigned long long)vnode]);
        return report;
    }
    line([NSString stringWithFormat:@"vnode 0x%llx", (unsigned long long)vnode]);

    // The candidate list is ordered by confidence. 0xe0 is what lara uses
    // across 16/18/26. 0xd0 and 0xb8 are the other kernel pointers the window
    // scan actually observed, kept as fallbacks so one wrong guess does not end
    // the run. Each candidate costs two reads and is accepted only if the fsnode
    // it leads to reports this exact inode.
    const uint32_t candidates[3] = {0xe0, 0xd0, 0xb8};
    for (int i = 0; i < 3; i++) {
        const uint32_t at = candidates[i];
        line([NSString stringWithFormat:@"read %d/3: vnode+0x%x (v_data candidate)",
              i + 2, at]);
        uint64_t fsnode = 0;
        if (krw_kreadbuf(vnode + at, &fsnode, sizeof fsnode) != KRWStatusOK) {
            line([NSString stringWithFormat:@"  vnode+0x%x unreadable: %@", at,
                  krw_last_error()]);
            continue;
        }
        fsnode = PACStrip(fsnode);
        if (!IsKernelPointer(fsnode)) {
            line([NSString stringWithFormat:@"  vnode+0x%x = 0x%llx is not a "
                      @"pointer; not v_data", at, (unsigned long long)fsnode]);
            continue;
        }

        line([NSString stringWithFormat:@"  vnode+0x%x -> fsnode 0x%llx, reading ino",
              at, (unsigned long long)fsnode]);
        uint64_t ino = 0;
        if (krw_kreadbuf(fsnode + kOffFsnodeIno, &ino, sizeof ino) != KRWStatusOK) {
            line([NSString stringWithFormat:@"  fsnode+0x%x unreadable: %@",
                  kOffFsnodeIno, krw_last_error()]);
            continue;
        }
        if (ino != (uint64_t)expect.st_ino) {
            line([NSString stringWithFormat:@"  ino %llu != stat %ju; this is a "
                      @"different object, moving on",
                  (unsigned long long)ino, (uintmax_t)expect.st_ino]);
            continue;
        }

        // ino agreed. uid is the field about to be written, so check it too
        // before declaring the chain usable.
        uint32_t uid = 0, gid = 0;
        uint64_t uidWord = 0;
        BOOL haveIds = krw_kreadbuf(fsnode + offsetof(struct apfs_fsnode, uid),
                                    &uidWord, sizeof uidWord) == KRWStatusOK;
        memcpy(&uid, &uidWord, sizeof uid);
        memcpy(&gid, ((uint8_t *)&uidWord) + 4, sizeof gid);
        line([NSString stringWithFormat:@"  ino MATCH (%ju). v_data is +0x%x. "
                  @"uid=%u gid=%u (stat %u/%u) %@",
              (uintmax_t)expect.st_ino, at, uid, gid, expect.st_uid, expect.st_gid,
              haveIds && uid == expect.st_uid ? @"— CHAIN CONFIRMED"
                                              : @"— uid disagrees, do not write"]);
        return report;
    }

    line(@"none of the candidates resolved to this inode; no write may follow");
    return report;
}

static uint64_t FsNodeForPathAnnotated(const char *path, NSString **note) {
    uint64_t vnode = VnodeForPathAnnotated(path, note);
    if (!vnode) return 0;
    uint64_t fsnode = 0;
    if (!KRead64(vnode + kOffVnodeVData, &fsnode)) {
        if (note) *note = @"v_data unreadable";
        return 0;
    }
    fsnode = PACStrip(fsnode);
    if (!IsKernelPointer(fsnode)) {
        if (note) *note = [NSString stringWithFormat:
            @"v_data 0x%llx is not an fsnode", (unsigned long long)fsnode];
        return 0;
    }
    return fsnode;
}

static uint64_t FsNodeForPath(const char *path) {
    return FsNodeForPathAnnotated(path, NULL);
}

NSString *XFKernelDescribeSession(void) {
    KRWInfo info = krw_info();
    KRWProcessLayout layout;
    BOOL haveLayout = krw_process_layout(&layout);
    return [NSString stringWithFormat:
        @"session krw=%d chown=%d slide=0x%llx caps=0x%llx self_proc=0x%llx "
        @"layout=%d allproc=0x%llx pd@0x%x",
        krw_is_ready() ? 1 : 0, gSessionReady ? 1 : 0,
        (unsigned long long)info.kernelSlide,
        (unsigned long long)info.capabilities,
        (unsigned long long)gSelfProc, haveLayout ? 1 : 0,
        haveLayout ? (unsigned long long)layout.allproc : 0ULL,
        haveLayout ? layout.procPidOffset : 0];
}

NSString *XFKernelBeginChown(uint64_t selfProc) {
    gSessionReady = NO;
    gSelfProc = 0;
    gSessionNote = nil;
    gWalkNote = nil;

    XFLogMarker(@"chown: begin");
    if (!krw_is_ready()) {
        gSessionNote = @"no live KRW session";
        XFLogMarker(@"chown: %@", gSessionNote);
        return gSessionNote;
    }

    // A checked non-zero store is the whole point: the uid is neither zero nor
    // unsigned-max, so a carrier that can only compose zero + max would have to
    // blank the field first. Refuse rather than risk a live vnode with uid 0.
    KRWInfo info = krw_info();
    BOOL canWrite = (info.capabilities & KRWCapabilityArbitraryMappedWrite) ||
                    (info.capabilities & KRWCapabilityExactRelayRestore);
    if (!canWrite) {
        gSessionNote = [NSString stringWithFormat:
            @"carrier has no checked non-zero write (caps=0x%llx)",
            (unsigned long long)info.capabilities];
        return gSessionNote;
    }

    KRWProcessLayout layout;
    if (!krw_process_layout(&layout) || !layout.allproc) {
        gSessionNote = @"patchfinder did not produce a process layout";
        return gSessionNote;
    }

    // The proc comes from the line Terminus prints while it walks allproc for
    // the sandbox patch. Re-walking allproc here is what panicked this device:
    // that walk is roughly a hundred socket reads, and each one drives the ANE
    // queue. Starting from Terminus' own answer makes the whole chown pass a
    // single verification read plus the fd chain below.
    if (!selfProc || !IsKernelPointer(selfProc)) {
        gSessionNote = @"Terminus did not report our own proc this run";
        return gSessionNote;
    }

    // One read to prove the address really is our proc before anything is
    // written through it.
    uint32_t pidAtProc = 0;
    if (!KRead32(selfProc + layout.procPidOffset, &pidAtProc) ||
        (int32_t)pidAtProc != getpid()) {
        gSessionNote = [NSString stringWithFormat:
            @"proc 0x%llx does not carry our pid %d (read %d)",
            (unsigned long long)selfProc, getpid(), (int32_t)pidAtProc];
        return gSessionNote;
    }
    gSelfProc = selfProc;
    gWalkNote = [NSString stringWithFormat:@"proc 0x%llx pid %d (from Terminus)",
                 (unsigned long long)selfProc, getpid()];

    gSessionReady = YES;
    return nil;
}

NSString *XFKernelDumpProcWindow(uint64_t proc, uint64_t offset,
                                 uint64_t length, void (^emit)(NSString *)) {
    NSMutableString *report = [NSMutableString string];
    void (^line)(NSString *) = ^(NSString *text) {
        [report appendString:text];
        [report appendString:@"\n"];
        if (emit) emit(text);
    };

    if (!krw_is_ready()) {
        line(@"not run: no live KRW session");
        return report;
    }
    if (!proc) {
        line(@"not run: no proc address was supplied");
        return report;
    }

    const uint64_t window = length ? length : 0x80;
    if (window > 0x400) {
        line(@"requested window is too large (max 0x400)");
        return report;
    }
    line([NSString stringWithFormat:@"proc=0x%llx window=+0x%llx..+0x%llx, "
              @"%llu qwords, nothing is dereferenced",
          (unsigned long long)proc, (unsigned long long)offset,
          (unsigned long long)(offset + window),
          (unsigned long long)(window / 8)]);

    // One qword at a time, emitted as it arrives. A single 0x200-byte read
    // through this transport takes minutes, and reporting nothing until it
    // finished is what made the button look dead; streaming means the first
    // line appears immediately and progress is visible throughout.
    for (uint64_t at = 0; at + 8 <= window; at += 8) {
        uint64_t value = 0;
        const uint64_t address = proc + offset + at;
        if (krw_kreadbuf(address, &value, sizeof value) != KRWStatusOK) {
            line([NSString stringWithFormat:@"  +0x%03llx  read failed: %@",
                  (unsigned long long)(offset + at), krw_last_error()]);
            return report;
        }
        uint64_t normalised = value | 0x0f00000000000000ULL;
        const BOOL pointer = normalised >= 0xfffffe0000000000ULL &&
                             normalised < 0xfffffffffffff000ULL;
        line([NSString stringWithFormat:@"  +0x%03llx  %016llx  %@",
              (unsigned long long)(offset + at), (unsigned long long)value,
              pointer ? @"<kernel pointer>" :
                  (value < 0x100000 ? @"<small int>" : @"")]);
    }

    line(@"done: nothing was dereferenced or written");
    return report;
}

/// One inspection of one path: walk it, then check the uid the kernel reports
/// against the uid stat(2) reports. The two are measured by different routes -
/// one through the chain being tested, one through the filesystem - so agreement
/// is evidence about the chain, not a restatement of it.
static void InspectOne(NSMutableString *report, const char *path,
                       NSString *label) {
    struct stat expect;
    if (lstat(path, &expect) != 0) {
        [report appendFormat:@"\n%@: %s — lstat failed (errno %d)\n",
            label, path, errno];
        return;
    }

    NSString *note = nil;
    uint64_t fsnode = FsNodeForPathAnnotated(path, &note);
    [report appendFormat:@"\n%@: %s\n", label, path];
    [report appendFormat:@"  stat says uid=%u gid=%u mode=%04o dev=%ju ino=%ju\n",
        expect.st_uid, expect.st_gid, (unsigned)(expect.st_mode & 07777),
        (uintmax_t)expect.st_dev, (uintmax_t)expect.st_ino];

    if (!fsnode) {
        [report appendFormat:@"  walk failed: %@\n", note ?: @"unknown"];
        return;
    }

    // ino first, because it is the only field here that identifies the object
    // rather than describing it: uid/gid of 33/33 are shared by every bundle on
    // this volume, so agreeing on them would prove nothing. ino is unique per
    // filesystem object, and stat(2) reports the same number through a
    // completely different route.
    uint64_t kernelIno = 0;
    BOOL haveIno = KRead64(fsnode + kOffFsnodeIno, &kernelIno);
    uint32_t kernelUid = 0, kernelGid = 0, kernelMode = 0;
    BOOL haveUid = KRead32(fsnode + offsetof(struct apfs_fsnode, uid), &kernelUid);
    BOOL haveGid = KRead32(fsnode + offsetof(struct apfs_fsnode, gid), &kernelGid);
    BOOL haveMode = KRead32(fsnode + offsetof(struct apfs_fsnode, mode), &kernelMode);

    [report appendFormat:@"  fsnode ino: kernel %@ / stat %ju — %@\n",
        haveIno ? [NSString stringWithFormat:@"%llu", (unsigned long long)kernelIno]
                : @"unreadable",
        (uintmax_t)expect.st_ino,
        haveIno && kernelIno == (uint64_t)expect.st_ino ? @"MATCH"
            : @"NO MATCH"];

    // Plain buffers rather than -UTF8String: that returns a pointer into an
    // autoreleased string, so three of them in one variadic call is a lifetime
    // question that does not need to be asked.
    char uidText[16] = "?";
    char gidText[16] = "?";
    char modeText[16] = "?";
    if (haveUid) snprintf(uidText, sizeof uidText, "%u", kernelUid);
    if (haveGid) snprintf(gidText, sizeof gidText, "%u", kernelGid);
    if (haveMode) snprintf(modeText, sizeof modeText, "%04o", kernelMode);
    [report appendFormat:@"  fsnode 0x%llx -> uid=%s gid=%s mode=%s\n",
        (unsigned long long)fsnode, uidText, gidText, modeText];

    // The verdict. ino decides, because it is the one value that cannot
    // coincide by accident: matching uid/gid only says both are bundles, while
    // matching ino says this is *that* bundle.
    if (haveIno && kernelIno == (uint64_t)expect.st_ino) {
        [report appendFormat:@"  VERDICT: ino matches (%ju), so the chain reaches "
            @"this exact object — uid/gid also %@\n",
            (uintmax_t)expect.st_ino,
            (haveUid && haveGid && kernelUid == expect.st_uid &&
             kernelGid == expect.st_gid) ? @"agree" : @"DISAGREE, inspect further"];
    } else if (haveIno) {
        [report appendFormat:@"  VERDICT: ino MISMATCH (kernel %llu vs stat %ju) — "
            @"the chain reached a different object; no write may follow\n",
            (unsigned long long)kernelIno, (uintmax_t)expect.st_ino];
    } else {
        [report appendString:@"  VERDICT: ino unreadable — no conclusion\n"];
    }
}

NSString *XFKernelInspectPath(const char *path) {
    NSMutableString *report = [NSMutableString string];

    if (!krw_is_ready()) {
        [report appendString:@"not run: no live KRW session"];
        return report;
    }
    if (!gSelfProc) {
        [report appendString:@"not run: no self proc (Acquire Access must report "
                              @"one first)"];
        return report;
    }

    [report appendFormat:@"session slide=0x%llx proc=0x%llx",
        (unsigned long long)krw_info().kernelSlide,
        (unsigned long long)gSelfProc];

    InspectOne(report, path, @"target");

    // A second walk over something this process provably owns. If both paths
    // agree with their stat(), one lucky pointer cannot have carried the test.
    NSURL *documents = [NSFileManager.defaultManager
        URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject;
    NSString *reference = [documents URLByAppendingPathComponent:
        @"xattrfix27.log"].path;
    if (reference.length) {
        InspectOne(report, reference.fileSystemRepresentation,
                   @"reference (this app's own file)");
    }

    [report appendFormat:@"\nNo kernel write was performed by this inspection."];
    return report;
}

int XFKernelOwnPath(const char *path, uid_t uid, gid_t gid,
                    NSString *_Nullable *_Nullable detail) {
    if (!gSessionReady) {
        if (detail) *detail = gSessionNote ?: @"chown pass was not armed";
        return -1;
    }

    XFLogMarker(@"chown: resolve fsnode for %s", path);
    uint64_t fsnode = FsNodeForPath(path);
    if (!fsnode) {
        if (detail) *detail = [NSString stringWithFormat:
            @"vnode/fsnode unresolved for %s", path];
        return -1;
    }

    // Guard before any write. ino is checked first: uid/gid agree for every
    // bundle on this volume, so equality there is no evidence at all, whereas
    // ino comes from the same object only if the whole chain is right. The uid
    // check is kept as a second gate because uid is the field about to move.
    struct stat before;
    uint64_t kernelIno = 0;
    uint32_t kernelUid = 0;
    if (stat(path, &before) != 0 ||
        !KRead64(fsnode + kOffFsnodeIno, &kernelIno) ||
        !KRead32(fsnode + offsetof(struct apfs_fsnode, uid), &kernelUid)) {
        if (detail) *detail = [NSString stringWithFormat:
            @"could not cross-check %s", path];
        return -1;
    }
    if (kernelIno != (uint64_t)before.st_ino) {
        if (detail) *detail = [NSString stringWithFormat:
            @"ino mismatch on %s (stat %ju, kernel %llu) — this is not the object "
            @"we think it is; refusing to write",
            path, (uintmax_t)before.st_ino, (unsigned long long)kernelIno];
        return -1;
    }
    if (kernelUid != before.st_uid) {
        if (detail) *detail = [NSString stringWithFormat:
            @"uid mismatch on %s (stat uid=%u, kernel uid=%u) — refusing to write",
            path, before.st_uid, kernelUid];
        return -1;
    }

    XFLogMarker(@"chown: guard passed, writing uid/gid on %s", path);
    BOOL ok = KWrite32(fsnode + offsetof(struct apfs_fsnode, uid), uid);
    ok = ok && KWrite32(fsnode + offsetof(struct apfs_fsnode, gid), gid);
    XFLogMarker(@"chown: writes %@ for %s", ok ? @"ok" : @"failed", path);

    sync();
    sync();
    sync();

    struct stat after;
    if (stat(path, &after) != 0) {
        if (detail) *detail = [NSString stringWithFormat:
            @"stat failed after write on %s", path];
        return -1;
    }
    if (!ok || after.st_uid != uid || after.st_gid != gid) {
        if (detail) *detail = [NSString stringWithFormat:
            @"write did not take on %s (want %u/%u, got %u/%u)",
            path, uid, gid, after.st_uid, after.st_gid];
        return -1;
    }

    if (detail) *detail = [NSString stringWithFormat:
        @"%s: %u/%u -> %u/%u", path, before.st_uid, before.st_gid,
        after.st_uid, after.st_gid];
    return 0;
}
