//go:build !windows && !darwin

package app

func setStartAtLogin(bool) error { return nil }
