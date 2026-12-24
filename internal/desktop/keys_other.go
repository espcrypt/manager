//go:build !windows

package desktop

import "context"

type keyGrab struct{}

func (*keyGrab) grab(context.Context, bool) {}
