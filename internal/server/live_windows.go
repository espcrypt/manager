package server

import (
	"context"
	"strings"

	"espcrypt/internal/iscsi"
)

// attachDisk offers the live disk to Windows as an iSCSI disk and returns the
// device path that VeraCrypt mounts.
func attachDisk(ctx context.Context, id, name string, disk *LiveDisk, log func(string, ...any)) (string, func() error, error) {
	serial := "ESPV" + strings.ToUpper(id)
	if len(serial) > 20 {
		serial = serial[:20]
	}
	target := &iscsi.Target{
		IQN:    "iqn.2026-12.nl.espcrypt:" + strings.ToLower(id) + "-" + NewSession()[:8],
		Serial: serial,
		Size:   disk.Size(),
		Disk:   disk,
		Log:    log,
	}
	return iscsi.Attach(ctx, target)
}

func dropLiveDir(string) {}
