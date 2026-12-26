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
static const uint32_t kOffProcPFd = 0xd0;
static const uint32_t kOffFiledescFdOfiles = 0x28;
static const uint32_t kOffFiledescFdCdir = 0x48;
static const uint32_t kOffFileprocFpGlob = 0x10;
static const uint32_t kOffFileglobFgData = 0x38;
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
static uint64_t VnodeForPathAnnotated(const char *path, NSString **note) {
    uint64_t proc = gSelfProc;
    if (!proc || !IsKernelPointer(proc)) {
        if (note) *note = @"no proc address";
        return 0;
    }

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        // Directories reachable only through x permission still resolve via
        // the cwd vnode, and cwd is restored immediately afterwards.
        XFLogMarker(@"walk: open failed (%d), falling back to fd_cdir", errno);
        char saved[PATH_MAX];
        BOOL haveSaved = getcwd(saved, sizeof saved) != NULL;
        if (chdir(path) != 0) {
            if (note) *note = [NSString stringWithFormat:@"open and chdir both "
                @"failed for %s (errno %d)", path, errno];
            return 0;
        }
        uint64_t vnode = 0;
        BOOL ok = KRead64(proc + kOffProcPFd + kOffFiledescFdCdir, &vnode);
        vnode = PACStrip(vnode);
        if (haveSaved) chdir(saved);
        if (ok && IsKernelPointer(vnode)) return vnode;
        if (note) *note = @"fd_cdir hop did not yield a vnode";
        return 0;
    }
    XFLogMarker(@"walk: %s opened as fd %d", path, fd);

    // p_fd is an embedded struct, not a pointer. Apple's bsd/sys/proc_internal.h
    // declares `struct filedesc p_fd;` inside struct proc, so p_fd + fd_ofiles is
    // a single member of proc and the fd table pointer lives at that address.
    // Dereferencing proc + p_fd on the way is wrong, and the build before this
    // one did exactly that.
    //
    // Getting this arithmetic right is still NOT established for this build.
    // The last run read 0x23b47e29ea0cd400 here, which normalises to a
    // perfectly plausible kernel address and then panicked when dereferenced -
    // the trap that makes a plausible value worthless as evidence.
    uint64_t table = 0;
    if (!KRead64(proc + kOffProcPFd + kOffFiledescFdOfiles, &table)) {
        close(fd);
        if (note) *note = @"fd_ofiles unreadable";
        return 0;
    }
    table = PACStrip(table);
    if (!IsKernelPointer(table)) {
        close(fd);
        if (note) *note = [NSString stringWithFormat:
            @"fd_ofiles 0x%llx is not a kernel pointer", (unsigned long long)table];
        return 0;
    }

    uint64_t fileproc = 0;
    if (!KRead64(table + 8ULL * (uint64_t)fd, &fileproc)) {
        close(fd);
        if (note) *note = @"fd_ofiles[fd] unreadable";
        return 0;
    }
    fileproc = PACStrip(fileproc);
    if (!IsKernelPointer(fileproc)) {
        close(fd);
        if (note) *note = [NSString stringWithFormat:
            @"fd_ofiles[%d] = 0x%llx is not a fileproc", fd,
            (unsigned long long)fileproc];
        return 0;
    }

    uint64_t fpglob = 0;
    if (!KRead64(fileproc + kOffFileprocFpGlob, &fpglob)) {
        close(fd);
        if (note) *note = @"fp_glob unreadable";
        return 0;
    }
    fpglob = PACStrip(fpglob);
    if (!IsKernelPointer(fpglob)) {
        close(fd);
        if (note) *note = [NSString stringWithFormat:
            @"fp_glob 0x%llx is not a kernel pointer", (unsigned long long)fpglob];
        return 0;
    }

    uint64_t vnode = 0;
    if (!KRead64(fpglob + kOffFileglobFgData, &vnode)) {
        close(fd);
        if (note) *note = @"fg_data unreadable";
        return 0;
    }
    vnode = PACStrip(vnode);
    close(fd);
    if (!IsKernelPointer(vnode)) {
        if (note) *note = [NSString stringWithFormat:
            @"fg_data 0x%llx is not a vnode", (unsigned long long)vnode];
        return 0;
    }
    return vnode;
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
                                 uint64_t length) {
    NSMutableString *report = [NSMutableString string];
    if (!krw_is_ready()) {
        [report appendString:@"not run: no live KRW session"];
        return report;
    }
    if (!proc) {
        [report appendString:@"not run: no proc address was supplied"];
        return report;
    }
    const uint64_t window = length ? length : 0x100;
    [report appendFormat:@"proc=0x%llx window=+0x%llx..+0x%llx (nothing is "
                           @"dereferenced)\n",
        (unsigned long long)proc, (unsigned long long)offset,
        (unsigned long long)(offset + window)];

    // Read the whole window in one call so the report cannot be half a dump if
    // the transport starts failing partway. Bound first, then declare the
    // buffer, so no read can be sized past it.
    if (window > 0x200) return @"requested window is too large (max 0x200)";
    uint8_t bytes[0x200];
    if (krw_kreadbuf(proc + offset, bytes, (size_t)window) != KRWStatusOK) {
        [report appendFormat:@"read failed: %@ — the transport is not reliable "
            @"here, so no conclusion can be drawn", krw_last_error()];
        return report;
    }

    for (uint64_t at = 0; at < window; at += 8) {
        uint64_t value = 0;
        memcpy(&value, bytes + at, sizeof value);
        uint64_t normalised = value | 0x0f00000000000000ULL;
        const BOOL pointer = normalised >= 0xfffffe0000000000ULL &&
                             normalised < 0xfffffffffffff000ULL;
        [report appendFormat:@"  +0x%03llx  %016llx  %@\n",
            (unsigned long long)(offset + at), (unsigned long long)value,
            pointer ? @"<kernel pointer>" :
                (value < 0x100000 ? @"<small int>" : @"")];
    }

    // Now decode it rather than leaving the reader to squint. struct filedesc
    // puts fd_nfiles, fd_afterlast and fd_freefile together as three consecutive
    // 32-bit ints, with fd_ofiles (a pointer) after them; whether an extra six
    // counters sit in between depends on CONFIG_PROC_RESOURCE_LIMITS, which is
    // exactly the uncertainty that has been crashing this walk.
    [report appendString:@"\nfd-table signature scan:\n"];
    unsigned found = 0;
    for (uint64_t at = 0; at + 32 <= window; at += 4) {
        uint32_t a = 0, b = 0, c = 0;
        memcpy(&a, bytes + at, 4);
        memcpy(&b, bytes + at + 4, 4);
        memcpy(&c, bytes + at + 8, 4);
        // A plausible filedesc: a capacity above the four descriptors we know
        // are open, a high-water mark between that and the capacity, and a next
        // free slot somewhere in the same range.
        const BOOL plausible = a >= 5 && a <= 0x10000 &&
                               b >= 1 && b <= a &&
                               c >= 0 && c <= b;
        if (!plausible) continue;
        // fd_ofiles is a pointer 0x18 after those three ints (0x28 - 0x10 for the
        // non-limits layout) or 0x30 after them (0x40 - 0x10 with the counters).
        for (uint64_t extra = 0x18; extra <= 0x30; extra += 8) {
            if (at + 12 + extra > window) continue;
            uint64_t candidate = 0;
            memcpy(&candidate, bytes + at + 12 + extra, 8);
            uint64_t norm = candidate | 0x0f00000000000000ULL;
            if (norm < 0xfffffe0000000000ULL || norm >= 0xfffffffffffff000ULL) {
                continue;
            }
            [report appendFormat:
                @"  three ints %u/%u/%u at +0x%03llx, pointer 0x%llx at +0x%03llx "
                 @"-> fd_ofiles offset inside filedesc would be 0x%llx\n",
                a, b, c, (unsigned long long)(offset + at),
                (unsigned long long)candidate,
                (unsigned long long)(offset + at + 12 + extra),
                (unsigned long long)(at + 12 + extra)];
            ++found;
        }
    }
    if (!found) {
        [report appendString:@"  none found: either the window missed the "
                               @"filedesc, or these offsets are wrong too\n"];
    }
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

    uint32_t kernelUid = 0, kernelGid = 0, kernelMode = 0;
    BOOL haveUid = KRead32(fsnode + offsetof(struct apfs_fsnode, uid), &kernelUid);
    BOOL haveGid = KRead32(fsnode + offsetof(struct apfs_fsnode, gid), &kernelGid);
    BOOL haveMode = KRead32(fsnode + offsetof(struct apfs_fsnode, mode), &kernelMode);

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

    // The verdict the whole design rests on.
    if (haveUid && haveGid) {
        if (kernelUid == expect.st_uid && kernelGid == expect.st_gid) {
            [report appendString:@"  VERDICT: chain agrees with stat — layout and "
                                   @"object identity both hold for this path\n"];
        } else {
            [report appendFormat:@"  VERDICT: MISMATCH (kernel %u/%u vs stat %u/%u) — "
                @"the chain reaches the wrong object or the offsets are wrong; "
                @"no write may follow\n",
                kernelUid, kernelGid, expect.st_uid, expect.st_gid];
        }
    } else {
        [report appendString:@"  VERDICT: uid/gid unreadable — no conclusion\n"];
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

    // Layout guard: the kernel's uid must agree with stat(2). A mismatch means
    // the struct offset is wrong and the write would land in another field.
    struct stat before;
    uint32_t kernelUid = 0;
    if (stat(path, &before) != 0 || !KRead32(fsnode + offsetof(struct apfs_fsnode, uid),
                                             &kernelUid)) {
        if (detail) *detail = [NSString stringWithFormat:
            @"could not cross-check %s", path];
        return -1;
    }
    if (kernelUid != before.st_uid) {
        if (detail) *detail = [NSString stringWithFormat:
            @"layout mismatch on %s (stat uid=%u, kernel uid=%u) — refusing to write",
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
