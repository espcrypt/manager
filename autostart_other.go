//go:build !windows

package main

func setStartAtLogin(bool) error { return nil }
