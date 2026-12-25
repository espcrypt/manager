//go:build !darwin

package veracrypt

import "context"

func CleanupLeftovers(context.Context) int { return 0 }

func closeOne(_ context.Context, _ string, dismount func() (string, error)) (string, error) {
	return dismount()
}

func anyOpen(context.Context) bool { return false }

func fuseTVersion() string { return "" }
