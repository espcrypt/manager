//go:build !linux && !windows

package vmachine

import "context"

func PrepareUSB(ctx context.Context, id string) (string, error) {
	return "Nothing to set up on this computer.", nil
}
