package iscsi

import (
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ackAtOnce makes Windows acknowledge every packet on this connection. By
// default it holds an acknowledgement back for about 40 ms, and the iSCSI
// initiator waits for it before it sends the rest of a write.
func ackAtOnce(c net.Conn) {
	const sioTCPSetAckFrequency = 0x98000017
	sc, ok := c.(syscall.Conn)
	if !ok {
		return
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		every, n := uint32(1), uint32(0)
		_ = windows.WSAIoctl(windows.Handle(fd), sioTCPSetAckFrequency, (*byte)(unsafe.Pointer(&every)), 4, nil, 0, &n, nil, 0)
	})
}
