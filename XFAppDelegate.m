//
//  XFAppDelegate.m
//  xattrfix27
//

#import "XFAppDelegate.h"

#import "XFScanViewController.h"

@implementation XFAppDelegate

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)options {
    (void)options;
    application.idleTimerDisabled = YES;

    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    XFScanViewController *root = [[XFScanViewController alloc]
        initWithStyle:UITableViewStyleInsetGrouped];
    UINavigationController *navigation = [[UINavigationController alloc]
        initWithRootViewController:root];
    self.window.rootViewController = navigation;
    [self.window makeKeyAndVisible];
    return YES;
}

@end
