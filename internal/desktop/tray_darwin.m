//go:build darwin

#include <dispatch/dispatch.h>

extern void espcryptTrayStart(void);

// Creates the menu bar icon on the main thread, where AppKit requires it.
void espcryptTrayStartOnMain(void) {
  dispatch_async(dispatch_get_main_queue(), ^{
    espcryptTrayStart();
  });
}
