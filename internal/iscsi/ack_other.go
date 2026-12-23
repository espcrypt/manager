//go:build !windows

package iscsi

import "net"

func ackAtOnce(net.Conn) {}
