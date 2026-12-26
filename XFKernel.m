//
//  XFKernel.m
//  xattrfix27
//

#import "XFKernel.h"

#import "terminus/krw/krw.h"

#import <errno.h>
#import <fcntl.h>
#import <stddef.h>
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

static uint64_t PACStrip(uint64_t raw) {
    // arm64e pointers carry PAC in the high bits and, on these builds, are
    // 39-bit VAs with the top 25 bits sign-extended. lara's xpaci equivalent.
    uint64_t value = raw & 0x7fffffffffULL;
    if (value & 0x4000000000ULL) value |= 0xffffff8000000000ULL;
    return value;
}

static BOOL IsKernelPointer(uint64_t value) {
    return value >= 0xffffff8000000000ULL && value < 0xfffffff000000000ULL;
}

static BOOL KRead32(uint64_t address, uint32_t *out) {
    uint32_t value = 0;
    if (krw_kreadbuf(address, &value, sizeof value) != 0) return NO;
    *out = value;
    return YES;
}

static BOOL KRead64(uint64_t address, uint64_t *out) {
    uint64_t value = 0;
    if (krw_kreadbuf(address, &value, sizeof value) != 0) return NO;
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
    if (krw_kwritebuf(aligned, bytes, sizeof bytes) != 0) return NO;

    uint64_t check = 0;
    if (!KRead64(aligned, &check)) return NO;
    uint32_t readback = 0;
    memcpy(&readback, ((uint8_t *)&check) + offset, sizeof readback);
    return readback == value;
}

/// Finds our own proc by walking allproc and comparing the pid field, using
/// the layout the patchfinder derived for this exact build.
static uint64_t FindSelfProc(void) {
    KRWProcessLayout layout;
    if (!krw_process_layout(&layout) || !layout.allproc) return 0;

    KRWInfo info = krw_info();
    uint64_t listHead = layout.allproc + info.kernelSlide;
    int32_t pid = getpid();

    uint64_t proc = 0;
    if (!KRead64(listHead, &proc)) return 0;

    for (int i = 0; i < 4096 && IsKernelPointer(proc); i++) {
        uint32_t found = 0;
        if (KRead32(proc + layout.procPidOffset, &found) &&
            (int32_t)found == pid) {
            return proc;
        }
        uint64_t next = 0;
        if (!KRead64(proc, &next)) return 0;   // p_list.le_next at +0
        proc = PACStrip(next);
    }
    return 0;
}

/// Mirrors lara's getvnodefor(): fd -> fileproc -> fp_glob -> fg_data.
static uint64_t VnodeForPath(const char *path) {
    uint64_t proc = gSelfProc;
    if (!proc || !IsKernelPointer(proc)) return 0;

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        // Directories reachable only through x permission still resolve via
        // the cwd vnode, and cwd is restored immediately afterwards.
        char saved[PATH_MAX];
        BOOL haveSaved = getcwd(saved, sizeof saved) != NULL;
        if (chdir(path) != 0) return 0;
        uint64_t vnode = 0;
        KRead64(proc + kOffProcPFd + kOffFiledescFdCdir, &vnode);
        vnode = PACStrip(vnode);
        if (haveSaved) chdir(saved);
        return IsKernelPointer(vnode) ? vnode : 0;
    }

    uint64_t table = 0;
    if (!KRead64(proc + kOffProcPFd + kOffFiledescFdOfiles, &table)) {
        close(fd);
        return 0;
    }
    table = PACStrip(table);
    if (!IsKernelPointer(table)) { close(fd); return 0; }

    uint64_t fileproc = 0;
    if (!KRead64(table + 8ULL * (uint64_t)fd, &fileproc) || !fileproc) {
        close(fd);
        return 0;
    }

    uint64_t fpglob = 0;
    if (!KRead64(fileproc + kOffFileprocFpGlob, &fpglob)) { close(fd); return 0; }
    fpglob = PACStrip(fpglob);
    if (!IsKernelPointer(fpglob)) { close(fd); return 0; }

    uint64_t vnode = 0;
    if (!KRead64(fpglob + kOffFileglobFgData, &vnode)) { close(fd); return 0; }
    close(fd);
    vnode = PACStrip(vnode);
    return IsKernelPointer(vnode) ? vnode : 0;
}

static uint64_t FsNodeForPath(const char *path) {
    uint64_t vnode = VnodeForPath(path);
    if (!vnode) return 0;
    uint64_t fsnode = 0;
    if (!KRead64(vnode + kOffVnodeVData, &fsnode)) return 0;
    fsnode = PACStrip(fsnode);
    return IsKernelPointer(fsnode) ? fsnode : 0;
}

NSString *XFKernelDescribeSession(void) {
    KRWInfo info = krw_info();
    KRWProcessLayout layout;
    BOOL haveLayout = krw_process_layout(&layout);
    return [NSString stringWithFormat:
        @"session ready=%d slide=0x%llx caps=0x%llx self_proc=0x%llx "
        @"layout=%d allproc=0x%llx pd@0x%x",
        gSessionReady ? 1 : 0, (unsigned long long)info.kernelSlide,
        (unsigned long long)info.capabilities,
        (unsigned long long)gSelfProc, haveLayout ? 1 : 0,
        haveLayout ? (unsigned long long)layout.allproc : 0ULL,
        haveLayout ? layout.procPidOffset : 0];
}

NSString *XFKernelBeginChown(void) {
    gSessionReady = NO;
    gSelfProc = 0;
    gSessionNote = nil;

    if (!krw_is_ready()) {
        gSessionNote = @"no live KRW session";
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

    gSelfProc = FindSelfProc();
    if (!gSelfProc) {
        gSessionNote = @"could not locate our own proc by pid";
        return gSessionNote;
    }

    gSessionReady = YES;
    return nil;
}

int XFKernelOwnPath(const char *path, uid_t uid, gid_t gid,
                    NSString *_Nullable *_Nullable detail) {
    if (!gSessionReady) {
        if (detail) *detail = gSessionNote ?: @"chown pass was not armed";
        return -1;
    }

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

    BOOL ok = KWrite32(fsnode + offsetof(struct apfs_fsnode, uid), uid);
    ok = ok && KWrite32(fsnode + offsetof(struct apfs_fsnode, gid), gid);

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

static BOOL SkipEntryName(const char *name) {
    return strcmp(name, "_CodeSignature") == 0 ||
           strcmp(name, "SC_Info") == 0;
}

static long OwnWalk(const char *path, uid_t uid, gid_t gid, int depth,
                    long *failed, long *depthLimitHit) {
    if (depth > 32) { (*depthLimitHit)++; return 0; }

    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (S_ISLNK(st.st_mode)) return 0;

    long count = 0;
    NSString *detail = nil;
    if (XFKernelOwnPath(path, uid, gid, &detail) == 0) {
        count++;
    } else {
        (*failed)++;
    }

    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(path);
        if (!dir) return count;
        struct dirent *entry;
        while ((entry = readdir(dir)) != NULL) {
            if (strcmp(entry->d_name, ".") == 0 ||
                strcmp(entry->d_name, "..") == 0) continue;
            if (SkipEntryName(entry->d_name)) continue;
            char child[PATH_MAX];
            int length = snprintf(child, sizeof child, "%s/%s", path, entry->d_name);
            if (length <= 0 || length >= (int)sizeof child) continue;
            count += OwnWalk(child, uid, gid, depth + 1, failed, depthLimitHit);
        }
        closedir(dir);
    }
    return count;
}

long XFKernelOwnTree(const char *root, uid_t uid, gid_t gid,
                     NSString *_Nullable *_Nullable detail) {
    long failed = 0;
    long depthLimitHit = 0;
    long count = OwnWalk(root, uid, gid, 0, &failed, &depthLimitHit);
    if (detail) {
        *detail = [NSString stringWithFormat:
            @"chown tree: %ld rewritten, %ld unchanged or refused%s",
            count, failed - count < 0 ? 0 : failed,
            depthLimitHit ? " (depth limit hit)" : ""];
    }
    return count;
}
