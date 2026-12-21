package vmachine

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

type memoryStatus struct {
	length               uint32
	load                 uint32
	totalPhys, availPhys uint64
	totalPage, availPage uint64
	totalVirt, availVirt uint64
	availExtended        uint64
}

func hostMemoryMB() int {
	s := memoryStatus{}
	s.length = uint32(unsafe.Sizeof(s))
	if ok, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx").Call(uintptr(unsafe.Pointer(&s))); ok == 0 {
		return 0
	}
	return int(s.totalPhys >> 20)
}
