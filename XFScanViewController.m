//
//  XFScanViewController.m
//  xattrfix27
//
//  Three panes rather than one long list:
//
//    Log      a UITextView, so the text can be selected, copied and shared.
//             The previous UITableView of labels could not be copied at all.
//    Apps     a plain table of bundles, one row per app, rebuilt only when the
//             scan result actually changes instead of on every log line.
//    Actions  the buttons, pinned at the bottom so they never scroll away.
//

#import "XFScanViewController.h"

#import "XFLog.h"
#import "XFKernel.h"
#import "XFScanner.h"
#import "terminus/krw/krw.h"
#import "terminus/krw/sandbox_token.h"

#import <stdint.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <unistd.h>

extern int64_t sandbox_extension_consume(const char *token);

static NSString *SysctlString(const char *name) {
    char value[128] = {0};
    size_t size = sizeof value - 1;
    if (sysctlbyname(name, value, &size, NULL, 0) != 0) return nil;
    return @(value);
}

/// Tokens are bound to the boot they were issued in; a stale cache from an
/// earlier boot must never be consumed.
static NSString *BootIdentity(void) {
    NSString *session = SysctlString("kern.bootsessionuuid");
    if (session.length) return session;
    struct timeval boot = {0};
    size_t size = sizeof boot;
    if (sysctlbyname("kern.boottime", &boot, &size, NULL, 0) != 0) return nil;
    return [NSString stringWithFormat:@"boot-%ld", (long)boot.tv_sec];
}

static NSURL *StateURL(NSString *name) {
    NSURL *documents = [NSFileManager.defaultManager
        URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject;
    return [documents URLByAppendingPathComponent:name];
}

@interface XFScanViewController () <UITableViewDataSource, UITableViewDelegate>
@property (nonatomic, strong) UISegmentedControl *panes;
@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) UITableView *tableView;
@property (nonatomic, strong) UIStackView *buttons;
@property (nonatomic, strong) NSMutableString *logText;
@property (nonatomic, copy) NSArray<XFAppRecord *> *records;
@property (nonatomic, assign) BOOL tokensReady;
@property (nonatomic, assign) BOOL busy;
@property (nonatomic, assign) NSInteger visiblePane;
/// Our own proc, as reported by Terminus while it walks allproc for the sandbox
/// patch. Reusing it keeps the chown pass to a handful of kernel reads.
@property (nonatomic, assign) uint64_t terminusSelfProc;
- (void)reuseLiveSession;
- (void)consumeTokens:(NSDictionary<NSString *, NSString *> *)tokens;
@end

@implementation XFScanViewController

#pragma mark - Lifecycle

- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated];
    // Not XFLogClose(): this fires in the background too, and closing the
    // descriptor there would silence the log for the rest of the boot.
    XFLogPause();
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    if (!XFLogPath().length) return;
    XFLogResume();
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"3-App Bypass";
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:@"Close Session"
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(closeSession:)];
    self.navigationItem.rightBarButtonItems = @[
        [[UIBarButtonItem alloc] initWithBarButtonSystemItem:
            UIBarButtonSystemItemAction target:self action:@selector(shareLog:)],
        [[UIBarButtonItem alloc] initWithTitle:@"Evidence"
                                          style:UIBarButtonItemStylePlain
                                         target:self
                                         action:@selector(collectEvidence:)],
    ];
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    self.logText = [NSMutableString string];
    self.visiblePane = 1;   // open on the app list; the log is one tap away

    [self buildInterface];
    XFLogOpen();
    [self appendLog:[NSString stringWithFormat:@"device %@ build %@",
                     SysctlString("hw.machine") ?: @"?",
                     SysctlString("kern.osversion") ?: @"?"]];

    // A panic leaves no chance to read anything, so the previous run's tail is
    // shown immediately: it is the crash context, already on disk.
    if (!XFLogPreviousRunEndedCleanly()) {
        NSString *tail = XFLogPreviousTail(40);
        [self appendLog:@"previous run did not finish — last 40 lines follow"];
        if (tail.length) {
            for (NSString *line in [tail componentsSeparatedByString:@"\n"]) {
                if (line.length) [self appendLog:[@"| " stringByAppendingString:line]];
            }
        }
        [self appendLog:@"previous run tail ends here"];
    }

    // The diagnostic answer must be visible without running anything: if the
    // bundle root is already listable, an earlier run in this boot left the
    // tokens in place and the scan below is pure reads.
    if ([XFScanner hasBundleAccess]) {
        self.tokensReady = YES;
        [self appendLog:@"bundle root already reachable — scanning without touching the kernel"];
        [self rescan];
    } else {
        [self appendLog:@"bundle root closed — tap Acquire Access to issue sandbox tokens"];
    }
}

- (void)shareLog:(id)sender {
    NSURL *url = [NSURL fileURLWithPath:XFLogPath()];
    UIActivityViewController *share = [[UIActivityViewController alloc]
        initWithActivityItems:@[ url ] applicationActivities:nil];
    share.popoverPresentationController.sourceView = self.view;
    [self presentViewController:share animated:YES completion:nil];
}

- (void)buildInterface {
    self.panes = [[UISegmentedControl alloc] initWithItems:@[ @"Log", @"Apps" ]];
    self.panes.selectedSegmentIndex = self.visiblePane;
    [self.panes addTarget:self
                   action:@selector(paneChanged:)
         forControlEvents:UIControlEventValueChanged];
    self.panes.translatesAutoresizingMaskIntoConstraints = NO;

    self.logView = [[UITextView alloc] initWithFrame:CGRectZero];
    self.logView.editable = NO;
    self.logView.selectable = YES;          // the whole point of the pane
    self.logView.font = [UIFont monospacedSystemFontOfSize:11.0
                                                    weight:UIFontWeightRegular];
    self.logView.textContainerInset = UIEdgeInsetsMake(8, 8, 8, 8);
    self.logView.backgroundColor = UIColor.secondarySystemBackgroundColor;
    self.logView.layer.cornerRadius = 10.0;
    self.logView.alwaysBounceVertical = YES;
    self.logView.translatesAutoresizingMaskIntoConstraints = NO;

    self.tableView = [[UITableView alloc] initWithFrame:CGRectZero
                                                  style:UITableViewStylePlain];
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 58.0;
    self.tableView.translatesAutoresizingMaskIntoConstraints = NO;

    // Two rows of two. Four stacked buttons ate the log's height, and with five
    // in one column the log became unusable on a phone.
    // One row per probe path. Trying the shapes in a single build is the whole
    // point: a wrong hop can reboot the device, and each reboot costs minutes,
    // so three paths per install beats three installs.
    NSArray<NSArray<NSArray<NSString *> *> *> *rows = @[
        @[ @[ @"Acquire", NSStringFromSelector(@selector(acquireAccess:)) ],
           @[ @"Probe A cdir", NSStringFromSelector(@selector(probeA:)) ] ],
        @[ @[ @"Probe B ofiles", NSStringFromSelector(@selector(probeB:)) ],
           @[ @"Probe C b8", NSStringFromSelector(@selector(probeC:)) ] ],
        @[ @[ @"Probe D d0", NSStringFromSelector(@selector(probeD:)) ],
           @[ @"Dump Proc", NSStringFromSelector(@selector(dumpProcLayout:)) ] ],
        @[ @[ @"Inspect Chain", NSStringFromSelector(@selector(inspectChain:)) ],
           @[ @"Remove Attr", NSStringFromSelector(@selector(applyToCountedApps:)) ] ],
    ];
    UIStackView *buttonRows = [[UIStackView alloc] initWithFrame:CGRectZero];
    buttonRows.axis = UILayoutConstraintAxisVertical;
    buttonRows.spacing = 8.0;
    buttonRows.distribution = UIStackViewDistributionFillEqually;
    buttonRows.translatesAutoresizingMaskIntoConstraints = NO;
    for (NSArray<NSArray<NSString *> *> *row in rows) {
        UIStackView *line = [[UIStackView alloc] initWithFrame:CGRectZero];
        line.axis = UILayoutConstraintAxisHorizontal;
        line.spacing = 8.0;
        line.distribution = UIStackViewDistributionFillEqually;
        for (NSArray<NSString *> *spec in row) {
            [line addArrangedSubview:[self makeButton:spec[0]
                                               action:NSSelectorFromString(spec[1])]];
        }
        [buttonRows addArrangedSubview:line];
    }
    self.buttons = buttonRows;

    UIStackView *column = [[UIStackView alloc] initWithFrame:CGRectZero];
    column.axis = UILayoutConstraintAxisVertical;
    column.spacing = 10.0;
    column.translatesAutoresizingMaskIntoConstraints = NO;
    [column addArrangedSubview:self.panes];
    [column addArrangedSubview:self.logView];
    [column addArrangedSubview:self.tableView];
    [column addArrangedSubview:self.buttons];
    [self.view addSubview:column];

    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [column.topAnchor constraintEqualToAnchor:safe.topAnchor constant:12],
        [column.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:16],
        [column.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-16],
        [column.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor constant:-12],
        [self.buttons.heightAnchor constraintEqualToConstant:204],
    ]];

    // The log keeps a usable height while both panes stay in the layout, so
    // switching does not rebuild anything.
    [self updatePaneVisibility];
}

- (UIButton *)makeButton:(NSString *)title action:(SEL)action {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    [button setTitle:title forState:UIControlStateNormal];
    button.titleLabel.font = [UIFont systemFontOfSize:16.0 weight:UIFontWeightMedium];
    button.backgroundColor = UIColor.secondarySystemBackgroundColor;
    button.layer.cornerRadius = 10.0;
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (void)paneChanged:(UISegmentedControl *)control {
    self.visiblePane = control.selectedSegmentIndex;
    [self updatePaneVisibility];
}

- (void)updatePaneVisibility {
    BOOL showLog = (self.visiblePane == 0);
    self.logView.hidden = !showLog;
    self.tableView.hidden = showLog;
}

- (void)setBusy:(BOOL)busy {
    _busy = busy;
    for (UIView *view in self.buttons.arrangedSubviews) view.userInteractionEnabled = !busy;
    self.buttons.alpha = busy ? 0.45 : 1.0;
    self.panes.enabled = !busy;
}

#pragma mark - Log

- (void)appendLog:(NSString *)line {
    NSLog(@"[xattrfix27] %@", line);
    XFLogLine(@"%@", line);
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.logText appendString:line];
        [self.logText appendString:@"\n"];
        // Only touch the text view, never the table: this is what made the old
        // layout crawl while a scan was running.
        self.logView.text = self.logText;
        if (self.logView.text.length) {
            NSRange end = NSMakeRange(self.logView.text.length - 1, 1);
            [self.logView scrollRangeToVisible:end];
        }
    });
}

#pragma mark - Terminus

- (IBAction)acquireAccess:(id)sender {
    // krw_init owns the ANE transport, so a second call while the session is
    // already up is not free and not idempotent. Everything this button does -
    // issuing tokens, arming the chown pass - works fine on the live session.
    if (krw_is_ready()) {
        if (self.busy) return;   // this path used to leave busy unset
        [self appendLog:@"session already live; re-issuing tokens and re-arming "
                          @"the chown pass on it instead of initializing again"];
        self.busy = YES;
        [self switchToLogPane];
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            [self reuseLiveSession];
        });
        return;
    }
    if (self.busy) return;
    self.busy = YES;
    [self appendLog:@"krw_init…"];
    [self switchToLogPane];
    XFLogMarker(@"acquire: krw_init starting (the ANE stage is the long one)");

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        krw_log_block_t logger = ^(NSString *line) {
            [self noteProclineIn:line];
            [self appendLog:line];
        };

        int status = krw_init(logger);
        if (status == KRWStatusSlideStaged) status = krw_init(logger);
        if (status != KRWStatusOK) {
            NSString *error = krw_last_error() ?: @"unknown";
            [self appendLog:[NSString stringWithFormat:@"krw_init failed (%d): %@",
                             status, error]];
            dispatch_async(dispatch_get_main_queue(), ^{ self.busy = NO; });
            return;
        }

        KRWInfo info = krw_info();
        unsigned long long caps = (unsigned long long)info.capabilities;
        [self appendLog:[NSString stringWithFormat:
            @"KRW caps=0x%llx slide=0x%llx write_exact=%d mapped_write=%d zero=%d",
            caps, (unsigned long long)info.kernelSlide,
            (caps & KRWCapabilityExactRelayRestore) ? 1 : 0,
            (caps & KRWCapabilityArbitraryMappedWrite) ? 1 : 0,
            (caps & KRWCapabilityTransientZeroWrite) ? 1 : 0]];

        KRWProcessLayout layout;
        if (krw_process_layout(&layout)) {
            [self appendLog:[NSString stringWithFormat:
                @"KRW layout allproc=0x%llx pid@0x%x proc_ro@0x%x cred@0x%x",
                (unsigned long long)layout.allproc, layout.procPidOffset,
                layout.procROOffset, layout.procROCredOffset]];
        }

        NSString *failure = nil;
        NSDictionary<NSString *, NSString *> *tokens =
            krw_sandbox_issue_tokens(@[ @"/", @"/private/var" ], logger, &failure);

        // The session stays open on purpose. Issuing tokens needs it, but so
        // does the chown pass that has to run before removexattr; closing here
        // would leave every later step with no kernel access at all.
        if (!tokens.count) {
            [self appendLog:[NSString stringWithFormat:@"no tokens: %@",
                             failure ?: @"unknown"]];
            dispatch_async(dispatch_get_main_queue(), ^{ self.busy = NO; });
            return;
        }

        [self consumeTokens:tokens];
    });
}

/// Issuing and consuming tokens is safe to repeat on a live session, so this is
/// shared by the cold path (after krw_init) and the warm path (session already
/// up, which is what a second tap of Acquire Access hits).
- (void)reuseLiveSession {
    NSString *failure = nil;
    krw_log_block_t logger = ^(NSString *line) {
        [self noteProclineIn:line];
        [self appendLog:line];
    };
    NSDictionary<NSString *, NSString *> *tokens =
        krw_sandbox_issue_tokens(@[ @"/", @"/private/var" ], logger, &failure);
    if (!tokens.count) {
        [self appendLog:[NSString stringWithFormat:@"no tokens: %@",
                         failure ?: @"unknown"]];
        dispatch_async(dispatch_get_main_queue(), ^{ self.busy = NO; });
        return;
    }
    [self consumeTokens:tokens];
}

/// Terminus prints "[SBX] proc 0x... pid N (entry M of allproc)" once, in the
/// middle of the walk it does for the sandbox patch. That address is the only
/// free way to learn where our own proc lives.
- (void)noteProclineIn:(NSString *)line {
    NSRange marker = [line rangeOfString:@"proc 0x"];
    if (marker.location == NSNotFound) return;
    NSString *rest = [line substringFromIndex:NSMaxRange(marker)];
    NSString *hex = nil;
    for (NSUInteger length = 1; length <= 16 && length <= rest.length; length++) {
        unichar c = [rest characterAtIndex:length - 1];
        BOOL isHex = (c >= '0' && c <= '9') ||
                     (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!isHex) break;
        hex = [rest substringToIndex:length];
    }
    if (hex.length < 8) return;
    NSRange pidRange = [line rangeOfString:@" pid "];
    if (pidRange.location == NSNotFound) return;
    NSString *tail = [line substringFromIndex:NSMaxRange(pidRange)];
    int32_t pid = tail.intValue;
    if (pid != getpid()) return;
    unsigned long long value = 0;
    NSScanner *scanner = [NSScanner scannerWithString:hex];
    if (![scanner scanHexLongLong:&value] || !value) return;
    self.terminusSelfProc = (uint64_t)value;
}

- (void)consumeTokens:(NSDictionary<NSString *, NSString *> *)tokens {
    NSString *boot = BootIdentity();
    if (boot.length) {
        [@{ @"boot" : boot, @"tokens" : tokens }
            writeToURL:StateURL(@".xattrfix_tokens.tmp") atomically:YES];
        [NSFileManager.defaultManager moveItemAtURL:StateURL(@".xattrfix_tokens.tmp")
                                              toURL:StateURL(@".xattrfix_tokens")
                                              error:nil];
    }

    BOOL consumed = NO;
    for (NSString *path in tokens) {
        int64_t handle = sandbox_extension_consume(tokens[path].UTF8String);
        [self appendLog:[NSString stringWithFormat:@"consume %@ -> %lld", path, handle]];
        consumed = consumed || handle >= 0;
    }
    self.tokensReady = consumed && [XFScanner hasBundleAccess];
    [self appendLog:self.tokensReady
        ? @"sandbox tokens in effect (session kept open for chown)"
        : @"tokens issued but the bundle root is still closed"];

    [self appendLog:XFKernelDescribeSession()];
    XFLogMarker(@"acquire: tokens consumed, tokensReady=%d proc=0x%llx",
                self.tokensReady ? 1 : 0,
                (unsigned long long)self.terminusSelfProc);
    if (!self.terminusSelfProc) {
        [self appendLog:@"chown pass NOT armed: Terminus did not print our proc "
                          @"address, so there is no safe starting point"];
        dispatch_async(dispatch_get_main_queue(), ^{ self.busy = NO; });
        return;
    }
    NSString *armed = XFKernelBeginChown(self.terminusSelfProc);
    [self appendLog:armed ? [@"chown pass NOT armed: " stringByAppendingString:armed]
                         : [NSString stringWithFormat:
                             @"chown pass armed on proc 0x%llx",
                             (unsigned long long)self.terminusSelfProc]];

    dispatch_async(dispatch_get_main_queue(), ^{
        self.busy = NO;
        if (self.tokensReady) [self rescan];
    });
}

- (IBAction)closeSession:(id)sender {
    if (!krw_is_ready()) {
        [self appendLog:@"no live session to close"];
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int closed = krw_deinit();
        [self appendLog:[NSString stringWithFormat:@"krw_deinit=%d", closed]];
    });
}

#pragma mark - Scanning

- (void)rescan {
    NSArray<XFAppRecord *> *records = [XFScanner scan];
    NSUInteger counted = 0, bypassed = 0, unknown = 0;
    for (XFAppRecord *record in records) {
        if (record.state == XFBypassStateStillCounted) counted++;
        else if (record.state == XFBypassStateBypassed) bypassed++;
        else unknown++;
    }
    self.records = records;
    [self.tableView reloadData];
    [self appendLog:[NSString stringWithFormat:
        @"scanned %lu sideloaded app(s): %lu counted, %lu bypassed, %lu unknown",
        (unsigned long)records.count, (unsigned long)counted,
        (unsigned long)bypassed, (unsigned long)unknown]];
}

#pragma mark - Actions

- (IBAction)applyToCountedApps:(id)sender {
    if (self.busy) return;

    NSMutableArray<XFAppRecord *> *targets = [NSMutableArray array];
    for (XFAppRecord *record in self.records) {
        if (record.state == XFBypassStateStillCounted) [targets addObject:record];
    }
    if (!targets.count) {
        [self appendLog:@"nothing to do: no app still carries the attribute"];
        return;
    }

    if (!krw_is_ready()) {
        [self appendLog:@"aborted: no live KRW session, so uid/gid cannot be "
                          @"rewritten. Tap Acquire Access first."];
        [self switchToLogPane];
        return;
    }

    UIAlertController *confirm = [UIAlertController
        alertControllerWithTitle:@"Remove the attribute?"
                         message:[NSString stringWithFormat:
            @"chown %lu bundle(s) to 501:501, then remove %@ from each and verify "
            @"with getxattr. Repeat after every new sideload.",
            (unsigned long)targets.count, XFFreeProfileAttribute]
                  preferredStyle:UIAlertControllerStyleActionSheet];
    [confirm addAction:[UIAlertAction actionWithTitle:@"Remove"
                                                style:UIAlertActionStyleDestructive
                                              handler:^(UIAlertAction *action) {
        [self performBypassOn:targets];
    }]];
    [confirm addAction:[UIAlertAction actionWithTitle:@"Cancel"
                                                style:UIAlertActionStyleCancel
                                              handler:nil]];
    confirm.popoverPresentationController.sourceView = self.view;
    [self presentViewController:confirm animated:YES completion:nil];
}

- (void)performBypassOn:(NSArray<XFAppRecord *> *)targets {
    NSString *armed = self.terminusSelfProc
        ? XFKernelBeginChown(self.terminusSelfProc)
        : @"Terminus never reported our proc address this run";
    [self appendLog:[XFKernelDescribeSession() stringByAppendingString:
                     armed ? @" — chown pass NOT armed" : @" — chown pass armed"]];
    if (armed) {
        [self appendLog:armed];
        [self switchToLogPane];
        return;
    }

    self.busy = YES;
    [self switchToLogPane];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSUInteger succeeded = 0;
        for (XFAppRecord *record in targets) {
            NSString *detail = nil;
            XFBypassState after = [XFScanner bypassRecord:record detail:&detail];
            [self appendLog:[NSString stringWithFormat:@"%@ — %@",
                             record.displayName, detail]];
            if (after == XFBypassStateBypassed) succeeded++;
        }
        [self appendLog:[NSString stringWithFormat:@"done: %lu/%lu now bypassed",
                         (unsigned long)succeeded, (unsigned long)targets.count]];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.busy = NO;
            [self rescan];
        });
    });
}

- (IBAction)dumpProcLayout:(id)sender {
    if (!krw_is_ready()) {
        [self appendLog:@"dump needs a live session: tap Acquire Access first."];
        [self switchToLogPane];
        return;
    }
    // Not gSelfProc: that is only set once the chown pass arms, so a dump used
    // to silently answer "no self proc" whenever arming had failed - which
    // looks exactly like the button doing nothing.
    if (!self.terminusSelfProc) {
        [self appendLog:@"dump needs our proc address, and Acquire Access did not "
                          @"report one this run. Re-run Acquire Access."];
        [self switchToLogPane];
        return;
    }
    if (self.busy) return;
    self.busy = YES;
    [self switchToLogPane];
    XFLogMarker(@"dump: proc 0x%llx window +0x0..0x200 (no dereferences)",
                (unsigned long long)self.terminusSelfProc);

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        // 0xd0..0x2d8 covers p_fd whether it sits at 0xd0 or has moved, and
        // reaches fd_ofiles at either 0x28 or 0x40 inside it. Lines are printed
        // as each qword arrives: one read costs about two seconds here, so the
        // window is a couple of minutes and progress has to be visible.
        XFKernelDumpProcWindow(self.terminusSelfProc, 0xc0, 0x100, ^(NSString *line) {
            [self appendLog:line];
        });
        XFLogMarker(@"dump: done (nothing was dereferenced or written)");
        dispatch_async(dispatch_get_main_queue(), ^{ self.busy = NO; });
    });
}

- (IBAction)collectEvidence:(id)sender {
    if (self.busy) return;
    self.busy = YES;
    [self switchToLogPane];
    XFLogMarker(@"evidence: collecting (no kernel access)");

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *report = [XFScanner evidenceReport];
        for (NSString *line in [report componentsSeparatedByString:@"\n"]) {
            if (line.length) [self appendLog:line];
        }
        XFLogMarker(@"evidence: done");
        dispatch_async(dispatch_get_main_queue(), ^{ self.busy = NO; });
    });
}

/// Shared body for the four probe buttons: one path, one target, one report.
- (void)runProbe:(char)which title:(NSString *)title {
    XFAppRecord *target = nil;
    for (XFAppRecord *record in self.records) {
        if (record.state != XFBypassStateBypassed) { target = record; break; }
    }
    if (!target) { [self appendLog:@"no non-bypassed app to probe"]; return; }
    if (!krw_is_ready() || !self.terminusSelfProc) {
        [self appendLog:@"probe needs a live session: tap Acquire first"];
        [self switchToLogPane];
        return;
    }
    if (self.busy) return;
    self.busy = YES;
    [self switchToLogPane];
    XFLogMarker(@"probe %c: %@ on %@", which, title, target.bundlePath);

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        struct stat expect;
        const char *path = target.bundlePath.fileSystemRepresentation;
        BOOL haveExpect = lstat(path, &expect) == 0;
        NSString *note = nil;
        uint64_t fsnode = XFKernelProbePath(which, path, &note);
        if (!fsnode) {
            [self appendLog:[NSString stringWithFormat:@"%c: %@", which,
                             note ?: @"failed with no reason"]];
            [self appendLog:[NSString stringWithFormat:@"%c: RESULT = path does not "
                @"reach an fsnode", which]];
            dispatch_async(dispatch_get_main_queue(), ^{ self.busy = NO; });
            return;
        }
        uint64_t ino = 0;
        BOOL haveIno = XFKernelReadFsnodeField(fsnode, 0, &ino);
        NSString *verdict;
        if (!haveIno) {
            verdict = @"fsnode reached but ino unreadable";
        } else if (haveExpect && ino == (uint64_t)expect.st_ino) {
            verdict = @"RESULT = CHAIN OK (ino matches)";
        } else {
            verdict = @"RESULT = fsnode reached but ino does NOT match";
        }
        [self appendLog:[NSString stringWithFormat:
            @"%c: fsnode 0x%llx ino=kernel %llu stat %ju -> %@",
            which, (unsigned long long)fsnode, (unsigned long long)ino,
            haveExpect ? (uintmax_t)expect.st_ino : 0, verdict]];
        XFLogMarker(@"probe %c done: %@", which, verdict);
        dispatch_async(dispatch_get_main_queue(), ^{ self.busy = NO; });
    });
}

- (IBAction)probeA:(id)sender { [self runProbe:'A' title:@"fd_cdir -> 0xe0"]; }
- (IBAction)probeB:(id)sender { [self runProbe:'B' title:@"fd_ofiles chain"]; }
- (IBAction)probeC:(id)sender { [self runProbe:'C' title:@"fd_cdir -> 0xb8"]; }
- (IBAction)probeD:(id)sender { [self runProbe:'D' title:@"fd_cdir -> 0xd0"]; }

- (IBAction)inspectChain:(id)sender {
    XFAppRecord *target = nil;
    for (XFAppRecord *record in self.records) {
        if (record.state != XFBypassStateBypassed) { target = record; break; }
    }
    if (!target) {
        [self appendLog:@"inspect needs at least one non-bypassed app"];
        return;
    }
    if (!krw_is_ready()) {
        [self appendLog:@"inspect needs a live session (Acquire Access first)."];
        [self switchToLogPane];
        return;
    }
    if (!self.terminusSelfProc) {
        [self appendLog:@"inspect needs our proc address; re-run Acquire Access."];
        [self switchToLogPane];
        return;
    }
    if (self.busy) return;
    self.busy = YES;
    [self switchToLogPane];

    // Two stages. The vnode probe reads only proc and then the vnode's own
    // window, so it reports which slot is fd_cdir and whether v_data is where
    // we think. Following v_data blind, as the last build did, is what spent a
    // reboot without saying which of the two assumptions was wrong.
    // Five kernel reads at most, not a window. The previous scan did 27 clean
    // reads and then hung for forty seconds - the transport gives out somewhere
    // past thirty - so the confirmation is deliberately tiny: fd_cdir, then each
    // v_data candidate plus its ino, accepted only when the inode matches.
    [self appendLog:@"confirming the chain (at most 5 reads, writes nothing)"];
    XFLogMarker(@"inspect: chain confirmation on %@", target.bundlePath);

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        XFKernelConfirmChain(target.bundlePath.fileSystemRepresentation,
                             ^(NSString *line) {
            [self appendLog:line];
        });
        XFLogMarker(@"inspect: confirmation done (nothing written)");
        dispatch_async(dispatch_get_main_queue(), ^{ self.busy = NO; });
    });
}

- (void)switchToLogPane {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.visiblePane = 0;
        self.panes.selectedSegmentIndex = 0;
        [self updatePaneVisibility];
    });
}

#pragma mark - Table view

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return (NSInteger)self.records.count;
}

- (UITableViewCell *)tableView:(UITableView *)tableView
         cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *const identifier = @"app";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:identifier];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle
                                     reuseIdentifier:identifier];
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        cell.detailTextLabel.numberOfLines = 2;
    }

    XFAppRecord *record = self.records[indexPath.row];
    cell.textLabel.text = record.displayName;

    NSString *state;
    UIColor *color;
    switch (record.state) {
        case XFBypassStateBypassed:
            state = @"bypassed";
            color = UIColor.systemGreenColor;
            break;
        case XFBypassStateStillCounted:
            state = [NSString stringWithFormat:@"counted · attr %ld B · %@",
                     (long)record.attributeLength,
                     record.writable ? @"writable" : @"not writable"];
            color = UIColor.systemOrangeColor;
            break;
        default:
            state = @"unknown";
            color = UIColor.systemRedColor;
            break;
    }
    cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ · %@",
                                 record.bundleIdentifier, state];
    cell.detailTextLabel.textColor = color;

    NSInteger counted = 0;
    for (XFAppRecord *candidate in self.records) {
        if (candidate.state == XFBypassStateStillCounted) counted++;
    }
    self.navigationItem.prompt = counted
        ? [NSString stringWithFormat:@"%ld app(s) still counted", (long)counted]
        : @"all scanned apps are bypassed";
    return cell;
}

@end
