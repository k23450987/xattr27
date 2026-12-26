//
//  XFScanViewController.m
//  xattrfix27
//
//  One screen: a status line for the Terminus sandbox tokens, the scanned app
//  list, and a single destructive action that only touches the rows that were
//  explicitly confirmed to still carry the attribute.
//

#import "XFScanViewController.h"

#import "XFKernel.h"
#import "XFScanner.h"
#import "terminus/krw/krw.h"
#import "terminus/krw/sandbox_token.h"

#import <sys/sysctl.h>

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

@interface XFScanViewController ()
@property (nonatomic, strong) NSMutableArray<NSString *> *logLines;
@property (nonatomic, copy) NSArray<XFAppRecord *> *records;
@property (nonatomic, assign) BOOL tokensReady;
@end

@implementation XFScanViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"3-App Bypass";
    self.logLines = [NSMutableArray array];
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 84.0;
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:@"Scan"
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(rescan)];
    [self appendLog:[NSString stringWithFormat:@"device %@ build %@",
                     SysctlString("hw.machine") ?: @"?",
                     SysctlString("kern.osversion") ?: @"?"]];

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

#pragma mark - Terminus

- (IBAction)acquireAccess:(id)sender {
    if ([XFScanner hasBundleAccess]) {
        [self appendLog:@"already reachable; nothing to acquire"];
        return;
    }

    self.navigationItem.rightBarButtonItem.enabled = NO;
    [self appendLog:@"krw_init…"];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        krw_log_block_t logger = ^(NSString *line) {
            dispatch_async(dispatch_get_main_queue(), ^{ [self appendLog:line]; });
        };

        int status = krw_init(logger);
        if (status == KRWStatusSlideStaged) status = krw_init(logger);
        if (status != KRWStatusOK) {
            NSString *error = krw_last_error() ?: @"unknown";
            dispatch_async(dispatch_get_main_queue(), ^{
                [self appendLog:[NSString stringWithFormat:
                    @"krw_init failed (%d): %@", status, error]];
                self.navigationItem.rightBarButtonItem.enabled = YES;
            });
            return;
        }

        KRWInfo info = krw_info();
        unsigned long long caps = (unsigned long long)info.capabilities;
        logger([NSString stringWithFormat:
            @"KRW caps=0x%llx slide=0x%llx write_exact=%d mapped_write=%d "
            @"zero=%d max=%d",
            caps, (unsigned long long)info.kernelSlide,
            (caps & KRWCapabilityExactRelayRestore) ? 1 : 0,
            (caps & KRWCapabilityArbitraryMappedWrite) ? 1 : 0,
            (caps & KRWCapabilityTransientZeroWrite) ? 1 : 0,
            (caps & KRWCapabilityNoTargetZero) ? 1 : 0]);

        KRWProcessLayout layout;
        if (krw_process_layout(&layout)) {
            logger([NSString stringWithFormat:
                @"KRW layout allproc=0x%llx pid@0x%x proc_ro@0x%x cred@0x%x "
                @"label@0x%x sandbox@0x%x",
                (unsigned long long)layout.allproc, layout.procPidOffset,
                layout.procROOffset, layout.procROCredOffset,
                layout.credLabelOffset, layout.labelSandboxOffset]);
        }

        NSString *failure = nil;
        NSDictionary<NSString *, NSString *> *tokens =
            krw_sandbox_issue_tokens(@[ @"/", @"/private/var" ], logger, &failure);

        // The session stays open on purpose. Issuing tokens needs it, but so
        // does the chown pass that has to run before removexattr; closing here
        // would leave every later step with no kernel access at all.
        dispatch_async(dispatch_get_main_queue(), ^{
            self.navigationItem.rightBarButtonItem.enabled = YES;

            if (!tokens.count) {
                [self appendLog:[NSString stringWithFormat:@"no tokens: %@",
                                 failure ?: @"unknown"]];
                return;
            }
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
                [self appendLog:[NSString stringWithFormat:@"consume %@ -> %lld",
                                 path, handle]];
                consumed = consumed || handle >= 0;
            }
            self.tokensReady = consumed && [XFScanner hasBundleAccess];
            [self appendLog:self.tokensReady
                ? @"sandbox tokens in effect (session kept open for chown)"
                : @"tokens issued but the bundle root is still closed"];

            [self appendLog:XFKernelDescribeSession()];
            NSString *armed = XFKernelBeginChown();
            [self appendLog:armed ? [@"chown pass NOT armed: " stringByAppendingString:armed]
                                 : @"chown pass armed"];
            if (self.tokensReady) [self rescan];
        });
    });
}

/// Cheap path: reuse tokens cached during this boot instead of going through
/// ANE again.
- (IBAction)reuseCachedTokens:(id)sender {
    NSDictionary *cache = [NSDictionary dictionaryWithContentsOfURL:
        StateURL(@".xattrfix_tokens")];
    NSString *boot = BootIdentity();
    NSDictionary<NSString *, NSString *> *tokens = cache[@"tokens"];
    if (![cache[@"boot"] isEqual:boot] || ![tokens isKindOfClass:NSDictionary.class]) {
        [self appendLog:@"no token cache for this boot"];
        return;
    }
    for (NSString *path in tokens) {
        NSString *token = tokens[path];
        if (![token isKindOfClass:NSString.class] || token.length == 0) {
            [self appendLog:[NSString stringWithFormat:@"invalid cached token for %@", path]];
            continue;
        }
        int64_t handle = sandbox_extension_consume(token.UTF8String);
        [self appendLog:[NSString stringWithFormat:@"re-consume %@ -> %lld", path, handle]];
    }
    self.tokensReady = [XFScanner hasBundleAccess];
    [self appendLog:self.tokensReady ? @"cached tokens in effect" : @"cached tokens rejected"];
    if (self.tokensReady) [self rescan];
}

#pragma mark - Scanning

- (void)rescan {
    self.records = [XFScanner scan];
    NSUInteger counted = 0;
    NSUInteger bypassed = 0;
    NSUInteger unknown = 0;
    for (XFAppRecord *record in self.records) {
        if (record.state == XFBypassStateStillCounted) counted++;
        else if (record.state == XFBypassStateBypassed) bypassed++;
        else unknown++;
    }
    [self appendLog:[NSString stringWithFormat:
        @"scanned %lu sideloaded app(s): %lu counted, %lu bypassed, %lu unknown",
        (unsigned long)self.records.count,
        (unsigned long)counted, (unsigned long)bypassed, (unsigned long)unknown]];
    [self.tableView reloadData];
}

- (IBAction)applyToCountedApps:(id)sender {
    NSMutableArray<XFAppRecord *> *targets = [NSMutableArray array];
    for (XFAppRecord *record in self.records) {
        if (record.state == XFBypassStateStillCounted) [targets addObject:record];
    }
    if (!targets.count) {
        [self appendLog:@"nothing to do: no app still carries the attribute"];
        return;
    }

    UIAlertController *confirm = [UIAlertController
        alertControllerWithTitle:@"Remove the attribute?"
                         message:[NSString stringWithFormat:
            @"This removes %@ from %lu app bundle(s). The change is what stops "
            @"installd from counting them, and it has to be repeated after each "
            @"new sideload. Nothing else is modified.",
            XFFreeProfileAttribute, (unsigned long)targets.count]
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

- (IBAction)closeSession:(id)sender {
    if (!krw_is_ready()) {
        [self appendLog:@"no live session to close"];
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int closed = krw_deinit();
        dispatch_async(dispatch_get_main_queue(), ^{
            [self appendLog:[NSString stringWithFormat:@"krw_deinit=%d", closed]];
        });
    });
}

- (IBAction)probeWriteModel:(id)sender {
    XFAppRecord *target = nil;
    for (XFAppRecord *record in self.records) {
        if (record.state != XFBypassStateBypassed) { target = record; break; }
    }
    if (!target) {
        [self appendLog:@"probe needs at least one non-bypassed app"];
        return;
    }
    [self appendLog:[NSString stringWithFormat:@"probing %@ …", target.bundlePath]];
    NSString *report = [XFScanner probeWriteModelAtBundle:target.bundlePath];
    for (NSString *line in [report componentsSeparatedByString:@"\n"]) {
        [self appendLog:line];
    }
}

- (void)performBypassOn:(NSArray<XFAppRecord *> *)targets {
    // Step 1 of lara's order: the sandbox escape has to be in effect, otherwise
    // the bundle root is not even listable and every later step is meaningless.
    if (![XFScanner hasBundleAccess]) {
        [self appendLog:@"aborted: sandbox escape not active (bundle root closed). "
                          @"Run Acquire Access first."];
        return;
    }

    if (!krw_is_ready()) {
        [self appendLog:@"aborted: no live KRW session, so uid/gid cannot be "
                          @"rewritten. Tap Acquire Access first."];
        return;
    }

    NSString *armed = XFKernelBeginChown();
    [self appendLog:[XFKernelDescribeSession() stringByAppendingString:
                     armed ? @" — chown pass NOT armed" : @" — chown pass armed"]];
    if (armed) {
        [self appendLog:armed];
        return;
    }

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSUInteger succeeded = 0;
        for (XFAppRecord *record in targets) {
            NSString *detail = nil;
            XFBypassState after = [XFScanner bypassRecord:record detail:&detail];
            dispatch_async(dispatch_get_main_queue(), ^{
                [self appendLog:[NSString stringWithFormat:@"%@ — %@",
                                 record.displayName, detail]];
            });
            if (after == XFBypassStateBypassed) succeeded++;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [self appendLog:[NSString stringWithFormat:@"done: %lu/%lu now bypassed",
                             (unsigned long)succeeded, (unsigned long)targets.count]];
            [self rescan];
        });
    });
}

- (void)appendLog:(NSString *)line {
    NSLog(@"[xattrfix27] %@", line);
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.logLines addObject:line];
        [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:0]
                      withRowAnimation:UITableViewRowAnimationNone];
        [[NSUserDefaults standardUserDefaults] setObject:self.logLines
                                                  forKey:@"XFLog"];
    });
}

#pragma mark - Table view

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView { return 2; }

- (NSString *)tableView:(UITableView *)tableView
titleForHeaderInSection:(NSInteger)section {
    return section == 0 ? @"Log" : @"Sideloaded apps";
}

- (NSInteger)tableView:(UITableView *)tableView
 numberOfRowsInSection:(NSInteger)section {
    return section == 0 ? (NSInteger)self.logLines.count
                        : (NSInteger)self.records.count;
}

- (UITableViewCell *)tableView:(UITableView *)tableView
         cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc]
        initWithStyle:UITableViewCellStyleSubtitle
      reuseIdentifier:nil];
    cell.selectionStyle = UITableViewCellSelectionStyleNone;

    if (indexPath.section == 0) {
        cell.textLabel.text = self.logLines[indexPath.row];
        cell.textLabel.numberOfLines = 0;
        cell.textLabel.font = [UIFont monospacedSystemFontOfSize:11
                                                         weight:UIFontWeightRegular];
        cell.textLabel.textColor = [UIColor secondaryLabelColor];
        return cell;
    }

    XFAppRecord *record = self.records[indexPath.row];
    cell.textLabel.text = record.displayName;
    cell.textLabel.numberOfLines = 0;

    NSString *state;
    UIColor *color;
    switch (record.state) {
        case XFBypassStateBypassed:
            state = @"bypassed";
            color = [UIColor systemGreenColor];
            break;
        case XFBypassStateStillCounted:
            state = [NSString stringWithFormat:@"counted (attr %ld B)",
                     (long)record.attributeLength];
            color = [UIColor systemOrangeColor];
            break;
        default:
            state = record.detail ?: @"unknown";
            color = [UIColor systemRedColor];
            break;
    }
    if (record.state == XFBypassStateStillCounted && !record.writable) {
        state = [state stringByAppendingString:@" · not writable"];
        color = [UIColor systemRedColor];
    }
    cell.detailTextLabel.text = [NSString stringWithFormat:@"%@ · %@",
                                 record.bundleIdentifier, state];
    cell.detailTextLabel.numberOfLines = 0;
    cell.detailTextLabel.textColor = color;
    return cell;
}

#pragma mark - Actions row

- (UIView *)tableView:(UITableView *)tableView
viewForFooterInSection:(NSInteger)section {
    if (section != 1) return nil;
    UIView *container = [[UIView alloc] initWithFrame:CGRectMake(0, 0,
        tableView.bounds.size.width, 220)];
    UIStackView *stack = [[UIStackView alloc] initWithFrame:
        UIEdgeInsetsInsetRect(container.bounds, UIEdgeInsetsMake(8, 16, 8, 16))];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 8;
    stack.distribution = UIStackViewDistributionFillEqually;

    NSArray *buttons = @[
        [self makeButton:@"Acquire Access" action:@selector(acquireAccess:)],
        [self makeButton:@"Probe Write Model" action:@selector(probeWriteModel:)],
        [self makeButton:@"Remove Attribute" action:@selector(applyToCountedApps:)],
        [self makeButton:@"Close Session" action:@selector(closeSession:)],
    ];
    for (UIButton *button in buttons) [stack addArrangedSubview:button];
    [container addSubview:stack];
    return container;
}

- (UIButton *)makeButton:(NSString *)title action:(SEL)action {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    [button setTitle:title forState:UIControlStateNormal];
    button.backgroundColor = [UIColor secondarySystemBackgroundColor];
    button.layer.cornerRadius = 8.0;
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (CGFloat)tableView:(UITableView *)tableView
heightForFooterInSection:(NSInteger)section {
    return section == 1 ? 220.0 : 0.0;
}

@end
