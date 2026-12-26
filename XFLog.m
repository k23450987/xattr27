//
//  XFLog.m
//  xattrfix27
//

#import "XFLog.h"

#import <fcntl.h>
#import <stdarg.h>
#import <stdint.h>
#import <stdio.h>
#import <string.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/time.h>
#import <time.h>
#import <unistd.h>

static int gDescriptor = -1;
static uint64_t gLastSync = 0;
static NSString *gPath;

static uint64_t NowNanoseconds(void) {
    return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
}

/// A panic discards dirty pages, so the whole point is to not depend on them.
/// Markers sync unconditionally; ordinary lines sync at most every 20 ms, which
/// bounds what a sudden panic can swallow to a single line.
static void WriteLine(NSString *line, BOOL forceSync) {
    if (gDescriptor < 0) return;
    NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
    if (!data.length) return;
    ssize_t written = write(gDescriptor, data.bytes, data.length);
    if (written != (ssize_t)data.length) return;
    const uint64_t now = NowNanoseconds();
    if (forceSync || now - gLastSync > 20u * 1000u * 1000u) {
        fsync(gDescriptor);
        gLastSync = now;
    }
}

static NSString *Timestamp(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm broken;
    localtime_r(&tv.tv_sec, &broken);
    return [NSString stringWithFormat:@"%02d:%02d:%02d.%03d",
            broken.tm_hour, broken.tm_min, broken.tm_sec,
            (int)(tv.tv_usec / 1000)];
}

static NSString *Compose(NSString *format, va_list arguments) {
    NSString *body = [[NSString alloc] initWithFormat:format arguments:arguments];
    return [NSString stringWithFormat:@"%@ %@\n", Timestamp(), body];
}

static NSString *DefaultPath(void) {
    NSURL *documents = [NSFileManager.defaultManager
        URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject;
    return [documents URLByAppendingPathComponent:@"xattrfix27.log"].path;
}

void XFLogOpen(void) {
    if (gDescriptor >= 0) return;
    if (!gPath) gPath = DefaultPath();

    // Keep the log across boots, but bound it: a shared log is only useful if it
    // stays small enough to send. Once it outgrows the cap the old file is kept
    // as .1 so the crash that prompted the rotation is not lost.
    struct stat info;
    if (stat(gPath.fileSystemRepresentation, &info) == 0 &&
        info.st_size > 512 * 1024) {
        NSString *previous = [gPath stringByAppendingString:@".1"];
        unlink(previous.fileSystemRepresentation);
        rename(gPath.fileSystemRepresentation, previous.fileSystemRepresentation);
    }

    gDescriptor = open(gPath.fileSystemRepresentation,
                       O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (gDescriptor < 0) return;
    gLastSync = 0;

    char boot[128] = {0};
    size_t bootSize = sizeof boot - 1;
    sysctlbyname("kern.bootsessionuuid", boot, &bootSize, NULL, 0);
    char machine[64] = {0};
    size_t machineSize = sizeof machine - 1;
    sysctlbyname("hw.machine", machine, &machineSize, NULL, 0);
    char version[64] = {0};
    size_t versionSize = sizeof version - 1;
    sysctlbyname("kern.osversion", version, &versionSize, NULL, 0);

    // Read the verdict before this session's header lands, otherwise the
    // backwards search finds the header just written and judges its own output.
    const BOOL clean = XFLogPreviousRunEndedCleanly();
    XFLogMarker(@"=== session start pid=%d uptime=%.1fs boot=%s device=%s build=%s",
                getpid(), NowNanoseconds() / 1e9, boot, machine, version);
    XFLogMarker(@"=== previous run %@",
                clean ? @"ended normally"
                      : @"did NOT end: killed or kernel panic");
}

NSString *XFLogPath(void) {
    if (!gPath) gPath = DefaultPath();
    return gPath;
}

static NSString *ReadWhole(NSString *path) {
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data.length) return nil;
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

/// The previous session counts as finished only when it stopped on a marker
/// this app writes on purpose. Anything else - the last line being a kread
/// marker, say - means the process never got to write its own ending.
///
/// Judgment is scoped to whole sessions: everything after the *last* start
/// marker belongs to a run that is still going (or is this very call), so the
/// previous run is the block between the second-to-last and the last start.
BOOL XFLogPreviousRunEndedCleanly(void) {
    NSString *contents = ReadWhole(XFLogPath());
    if (!contents.length) return YES;   // nothing before this one

    const NSString *const startTag = @"=== session start";
    NSRange lastStart = [contents rangeOfString:startTag
                                        options:NSBackwardsSearch];
    if (lastStart.location == NSNotFound) return YES;

    NSString *beforeLast = [contents substringToIndex:lastStart.location];
    NSRange previousStart = [beforeLast rangeOfString:startTag
                                             options:NSBackwardsSearch];
    // A single session in the file, and it is the one just opened: nothing to
    // judge yet, so do not claim a crash.
    if (previousStart.location == NSNotFound) return YES;

    NSString *previousBody = [beforeLast substringFromIndex:
        NSMaxRange(previousStart)];
    for (NSString *line in [[previousBody componentsSeparatedByString:@"\n"]
            reverseObjectEnumerator]) {
        if (!line.length) continue;
        if ([line containsString:@"=== session end"]) return YES;
        if ([line containsString:@"=== session paused"]) return YES;
        return NO;   // last real line was something else: it died
    }
    return NO;
}

NSString *XFLogPreviousTail(NSUInteger lines) {
    NSString *contents = ReadWhole(XFLogPath());
    if (!contents.length) return nil;
    // Everything before the *last* start belongs to earlier runs; taking the
    // block between the last two starts isolates the run that died.
    NSRange lastStart = [contents rangeOfString:@"=== session start"
                                        options:NSBackwardsSearch];
    if (lastStart.location != NSNotFound) {
        contents = [contents substringToIndex:lastStart.location];
        NSRange previousStart = [contents rangeOfString:@"=== session start"
                                                options:NSBackwardsSearch];
        if (previousStart.location != NSNotFound) {
            contents = [contents substringFromIndex:
                NSMaxRange(previousStart)];
        }
    }
    NSArray<NSString *> *all = [contents componentsSeparatedByString:@"\n"];
    NSMutableArray<NSString *> *kept = [NSMutableArray array];
    for (NSString *line in all.reverseObjectEnumerator) {
        if (kept.count >= lines) break;
        if (line.length) [kept addObject:line];
    }
    if (!kept.count) return nil;
    return [[[kept reverseObjectEnumerator] allObjects]
        componentsJoinedByString:@"\n"];
}

void XFLogLine(NSString *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    NSString *line = Compose(format, arguments);
    va_end(arguments);
    WriteLine(line, NO);
}

void XFLogMarker(NSString *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    NSString *line = Compose(format, arguments);
    va_end(arguments);
    WriteLine(line, YES);
}

/// Backgrounding is a legitimate stop, not a crash, so it gets its own marker
/// and the descriptor stays open: closing it would silence logging for the rest
/// of the boot if the app came back to the foreground.
void XFLogPause(void) {
    XFLogMarker(@"=== session paused pid=%d", getpid());
}

void XFLogResume(void) {
    XFLogMarker(@"=== session resumed pid=%d", getpid());
}

void XFLogClose(void) {
    if (gDescriptor < 0) return;
    XFLogMarker(@"=== session end pid=%d (clean)", getpid());
    close(gDescriptor);
    gDescriptor = -1;
}
