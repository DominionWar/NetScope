package probe

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The IP Helper API sends echo requests without administrator rights.
var (
	library     = windows.NewLazySystemDLL("iphlpapi.dll")
	createFile  = library.NewProc("IcmpCreateFile")
	createFile6 = library.NewProc("Icmp6CreateFile")
	closeHandle = library.NewProc("IcmpCloseHandle")
	sendEcho    = library.NewProc("IcmpSendEcho")
	sendEcho6   = library.NewProc("Icmp6SendEcho2")
)

const (
	statusSuccess  = 0
	statusTimedOut = 11010
)

func echo(ctx context.Context, address netip.Addr, timeout time.Duration) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	create := createFile
	if address.Is6() {
		create = createFile6
	}
	handle, _, err := create.Call()
	if windows.Handle(handle) == windows.InvalidHandle {
		return 0, fmt.Errorf("cannot open ICMP: %w", err)
	}
	defer func() { _, _, _ = closeHandle.Call(handle) }()
	data := [32]byte{}
	copy(data[:], "NetScope latency measurement")
	reply := make([]uint64, 64) // Aligned, with room for the reply, the data and an ICMP error.
	size := uintptr(len(reply) * 8)
	limit := uintptr(timeout.Milliseconds())
	var count uintptr
	var statusOffset int
	start := stamp()
	if address.Is4() {
		target := address.As4()
		count, _, err = sendEcho.Call(handle, uintptr(binary.LittleEndian.Uint32(target[:])), uintptr(unsafe.Pointer(&data)), uintptr(len(data)),
			0, uintptr(unsafe.Pointer(&reply[0])), size, limit)
		statusOffset = 4
	} else {
		source := windows.RawSockaddrInet6{Family: windows.AF_INET6}
		target := windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: address.As16()}
		count, _, err = sendEcho6.Call(handle, 0, 0, 0, uintptr(unsafe.Pointer(&source)), uintptr(unsafe.Pointer(&target)),
			uintptr(unsafe.Pointer(&data)), uintptr(len(data)), 0, uintptr(unsafe.Pointer(&reply[0])), size, limit)
		statusOffset = 28
	}
	elapsed := since(start)
	runtime.KeepAlive(reply)
	if count == 0 {
		if code, ok := err.(windows.Errno); ok && code == statusTimedOut {
			return 0, ErrTimeout
		}
		return 0, fmt.Errorf("echo request failed: %w", err)
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&reply[0])), int(size))
	switch status := binary.LittleEndian.Uint32(raw[statusOffset:]); status {
	case statusSuccess:
		return elapsed, nil
	case statusTimedOut:
		return 0, ErrTimeout
	default:
		return 0, fmt.Errorf("the network answered with status %d", status)
	}
}
