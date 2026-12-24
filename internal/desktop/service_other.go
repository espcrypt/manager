//go:build !darwin

package desktop

// fileService: elsewhere the file manager starts espcrypt with the files.
func fileService(func([]string)) {}
