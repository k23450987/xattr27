//
//  XFLog.h
//  xattrfix27
//
//  A log that survives a kernel panic.
//
//  A panic does not flush dirty page-cache pages, so anything sitting in a
//  buffered stream - stdio, or even a plain write(2) that has not been synced -
//  is gone when the device comes back up. Every line here therefore goes
//  straight to the descriptor with write(2) and is synced: immediately for
//  markers, and at most one line's worth of lag during bursts.
//
//  The file is appended across boots, so after a panic the tail of the previous
//  boot sits directly above the new session header and the crash point is
//  visible without any other tooling.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Opens (or rotates) Documents/xattrfix27.log and writes a session header.
void XFLogOpen(void);

/// Absolute path of the current log, for the share sheet and for reading back.
NSString *XFLogPath(void);

/// True when the previous run left no "session end" marker, i.e. it was killed
/// or the kernel panicked.
BOOL XFLogPreviousRunEndedCleanly(void);

/// The last lines of the previous run, for showing at launch.
NSString *_Nullable XFLogPreviousTail(NSUInteger lines);

/// One line. Cheap: unbuffered write, synced only if the previous sync is older
/// than the throttle window, so a burst loses at most one line to a panic.
void XFLogLine(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);

/// One line that must be on disk before the risky call that follows it runs.
/// Fully synced. Every kernel-touching step is bracketed by two of these so a
/// truncated log names the exact operation that killed the device.
void XFLogMarker(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);

/// Backgrounding counts as a legitimate stop for XFLogPreviousRunEndedCleanly,
/// but keeps the descriptor open so foregrounding can keep logging.
void XFLogPause(void);
void XFLogResume(void);

/// Writes the "session end" marker that XFLogPreviousRunEndedCleanly looks for.
void XFLogClose(void);

NS_ASSUME_NONNULL_END
