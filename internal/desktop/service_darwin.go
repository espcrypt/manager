package desktop

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Cocoa
#include <stdlib.h>
void espcryptFileService(void);
*/
import "C"

import "strings"

var encryptFiles func([]string)

// fileService answers "Encrypt with espcrypt" of the Finder, which Info.plist
// adds to the menu of the right mouse button.
func fileService(encrypt func([]string)) {
	encryptFiles = encrypt
	C.espcryptFileService()
}

//export espcryptEncryptFiles
func espcryptEncryptFiles(paths *C.char) {
	var list []string
	for _, p := range strings.Split(C.GoString(paths), "\n") {
		if p != "" {
			list = append(list, p)
		}
	}
	if encryptFiles != nil && len(list) > 0 {
		go encryptFiles(list)
	}
}
