//go:build !windows

package main

import "errors"

type DragResult struct {
	Inside bool   `json:"inside"`
	Copy   bool   `json:"copy"`
	Done   bool   `json:"done"`
	Error  string `json:"error"`
}

// DragOutFiles is only native on Windows; elsewhere the page keeps the drag
// inside the window.
func (a *App) DragOutFiles(place string, paths []string) (DragResult, error) {
	return DragResult{}, errors.New("dragging out of the window is not supported here")
}
