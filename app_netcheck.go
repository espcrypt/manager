package main

import (
	"errors"
	"net"
	"syscall"
)

func localNetworkBlocked() bool {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return false
	}
	defer conn.Close()
	_, err = conn.WriteToUDP([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353})
	return errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EPERM)
}
