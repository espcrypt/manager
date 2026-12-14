//go:build !darwin && !windows

package quickunlock

import "errors"

const Name = ""

var errUnsupported = errors.New("not available on this system")

func Available() bool { return false }

func seal(string, []byte) error { return errUnsupported }

func open(string, string) ([]byte, error) { return nil, errUnsupported }
