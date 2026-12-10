#import <AppKit/AppKit.h>
#import <objc/message.h>

// Native macOS window materials (macOS 26 Liquid Glass with macOS 11–15 NSVisualEffectView fallback)
// and floating menubar popover window configuration.

static NSString * const FRAMELEAF_BACKDROP_ID = @"frameleaf.backdrop";

static NSView *findBackdrop(NSView *parent) {
    for (NSView *sub in parent.subviews) {
        if ([sub.identifier isEqualToString:FRAMELEAF_BACKDROP_ID]) {
            return sub;
        }
    }
    return nil;
}

static void makeWebViewsTransparent(NSView *view) {
    if (!view) return;
    Class wkWebViewClass = NSClassFromString(@"WKWebView");
    if ((wkWebViewClass && [view isKindOfClass:wkWebViewClass])
        || [NSStringFromClass([view class]) containsString:@"WKWebView"]) {
        @try {
            [view setValue:@NO forKey:@"drawsBackground"];
        } @catch (NSException *ignored) {
            (void)ignored;
        }
    }
    for (NSView *sub in view.subviews) {
        makeWebViewsTransparent(sub);
    }
}

static void runOnMainThread(dispatch_block_t block) {
    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_async(dispatch_get_main_queue(), block);
    }
}

void frameleaf_apply_macos_vibrancy(void *ns_window_ptr, int theme_mode, bool is_popover) {
    if (!ns_window_ptr) return;
    NSWindow *window = (__bridge NSWindow *)ns_window_ptr;
    runOnMainThread(^{
        if (theme_mode == 1) {
            window.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
        } else if (theme_mode == 2) {
            window.appearance = [NSAppearance appearanceNamed:NSAppearanceNameAqua];
        } else {
            window.appearance = nil;
        }

        window.opaque = NO;
        window.backgroundColor = [NSColor clearColor];

        NSView *contentView = window.contentView;
        if (!contentView) return;
        makeWebViewsTransparent(contentView);

        NSView *existing = findBackdrop(contentView);
        if (existing) {
            existing.frame = contentView.bounds;
            return;
        }

        NSView *backdrop = nil;
        // Prefer macOS 26 Tahoe NSGlassEffectView when running on Tahoe+.
        Class glassClass = NSClassFromString(@"NSGlassEffectView");
        if (glassClass) {
            NSView *glass = [[glassClass alloc] initWithFrame:contentView.bounds];
            if ([glass respondsToSelector:NSSelectorFromString(@"setCornerRadius:")] && is_popover) {
                @try {
                    [glass setValue:@(16.0) forKey:@"cornerRadius"];
                } @catch (NSException *ignored) {
                    (void)ignored;
                }
            }
            backdrop = glass;
        } else {
            NSVisualEffectView *vev = [[NSVisualEffectView alloc] initWithFrame:contentView.bounds];
            vev.material = is_popover ? NSVisualEffectMaterialPopover : NSVisualEffectMaterialSidebar;
            vev.blendingMode = NSVisualEffectBlendingModeBehindWindow;
            vev.state = is_popover
                ? NSVisualEffectStateActive
                : NSVisualEffectStateFollowsWindowActiveState;
            backdrop = vev;
        }

        backdrop.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        backdrop.identifier = FRAMELEAF_BACKDROP_ID;
        [contentView addSubview:backdrop positioned:NSWindowBelow relativeTo:nil];
    });
}

void frameleaf_configure_popover_panel(void *ns_window_ptr) {
    if (!ns_window_ptr) return;
    NSWindow *window = (__bridge NSWindow *)ns_window_ptr;
    runOnMainThread(^{
        window.level = NSStatusWindowLevel;
        window.collectionBehavior =
            NSWindowCollectionBehaviorCanJoinAllSpaces
            | NSWindowCollectionBehaviorFullScreenAuxiliary
            | NSWindowCollectionBehaviorTransient;
        window.hasShadow = YES;
        window.movableByWindowBackground = NO;
        window.titleVisibility = NSWindowTitleHidden;
        window.titlebarAppearsTransparent = YES;
    });
}
