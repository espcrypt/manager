//go:build !windows && !darwin

package main

func setStartAtLogin(bool) error { return nil }
