package app

import (
	"strings"
	"time"

	"espcrypt/internal/health"
)

type HealthView = health.View

// lastBackup: when the espvault was last saved, to a file or by the mirror.
func (a *App) lastBackup(serial, id string) (time.Time, string) {
	a.mu.Lock()
	file := a.settings.Backups[strings.ToUpper(serial)]
	mirror := a.settings.Mirror
	a.mu.Unlock()
	inMirror := false
	for _, m := range []string{mirror.Main, mirror.Backup} {
		if m != "" && (strings.EqualFold(m, id) || strings.EqualFold(m, serial)) {
			inMirror = true
		}
	}
	return health.LastBackup(file, inMirror, mirror.LastSync)
}

// Health is the overview of the active espvault.
func (a *App) Health() (HealthView, error) {
	entry, err := a.activeVault()
	if err != nil {
		return HealthView{}, err
	}
	st, ok := entry.Device.LastStatus(2 * time.Minute)
	if !ok {
		if st, err = entry.Device.Status(); err != nil {
			return HealthView{}, err
		}
	}
	avg, worst, fails, calls := entry.Device.LinkQuality()
	when, how := a.lastBackup(entry.Info.Serial, entry.Info.ID)
	return health.Of(entry.Info.Label, st, health.Link{Transport: entry.Info.Transport, Avg: avg, Worst: worst, Fails: fails, Calls: calls}, when, how), nil
}
