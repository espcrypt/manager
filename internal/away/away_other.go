//go:build !windows && !darwin && !linux

package away

import "time"

func idleTime() (time.Duration, bool)    { return 0, false }
func screenLocked() (locked, known bool) { return false, false }
func onSleep(func()) (stop func())       { return func() {} }
