package desktop

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa
#import <Cocoa/Cocoa.h>

static void espcryptHideButtons(void) {
	for (NSWindow *w in [NSApp windows]) {
		if (![w isKindOfClass:NSClassFromString(@"WailsWindow")]) continue;
		[[w standardWindowButton:NSWindowCloseButton] setHidden:YES];
		[[w standardWindowButton:NSWindowMiniaturizeButton] setHidden:YES];
		[[w standardWindowButton:NSWindowZoomButton] setHidden:YES];
	}
}

static void espcryptOwnTitleBar(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		espcryptHideButtons();
		for (NSNotificationName name in @[NSWindowDidEnterFullScreenNotification, NSWindowDidExitFullScreenNotification]) {
			[[NSNotificationCenter defaultCenter] addObserverForName:name object:nil queue:[NSOperationQueue mainQueue]
				usingBlock:^(NSNotification *n) { espcryptHideButtons(); }];
		}
	});
}
*/
import "C"

// ownTitleBar hides the three buttons of macOS: the page draws its own. The
// window stays a normal one, so it keeps its round corners, shadow and full screen.
func ownTitleBar() { C.espcryptOwnTitleBar() }
